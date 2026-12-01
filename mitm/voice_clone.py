"""
mitm/voice_clone.py
===================

CS401 security coursework -- voice synthesis plug-in for the MITM demonstration.

PURPOSE (educational): In the active part of the MITM demonstration, this module
produces the substitute audio. It uses Coqui XTTS-v2 to synthesise a chosen piece
of text in a *reference* voice. In the demo, the reference voice is the audio the
proxy just observed, so the point being illustrated is concrete and defensive:
once the symmetric key is exposed, an attacker can not only read the message but
convincingly fabricate a new one -- which is exactly why sender authentication
(digital signatures / identity keys) is necessary. That is the project's
conclusion / future-work argument.

Where this runs
---------------
XTTS-v2 needs PyTorch and a model download (~1.8 GB). It is meant to run on the
Ubuntu lab machine with the GPU (GTX 1050 Ti). It also runs on CPU, just slower
(a minute or two per clip) -- fine here because the project sends a recorded file,
not a live stream.

The torch / TTS imports are done INSIDE the functions on purpose, so this file
imports cleanly on a machine without those libraries (e.g. a Windows dev laptop);
only the actual synthesis call requires them.

Public interface (this is what mitm_proxy.py calls):
    synthesize(reference_wav: bytes, text: str, language: str = "en") -> bytes
"""

import os
import tempfile

# XTTS-v2 model identifier in the Coqui model zoo.
_MODEL_NAME = "tts_models/multilingual/multi-dataset/xtts_v2"
# FreeVC voice-conversion model: converts SOURCE speech to a TARGET speaker's
# voice (audio -> audio), used for "record my voice, make it the sender's".
_VC_MODEL_NAME = "voice_conversion_models/multilingual/vctk/freevc24"

# Loaded once and reused -- loading the model is the slow part, so we keep it.
_model = None
_vc_model = None


def _get_model(force_cpu: bool = False):
    """Load XTTS-v2 once (on GPU if available, else CPU) and cache it.

    Handles the two things that break XTTS on modern PyTorch:
      1. torch >= 2.6 defaults torch.load(weights_only=True), which refuses to
         unpickle the XTTS checkpoint. We allow-list the XTTS classes and, as a
         belt-and-braces fallback, force weights_only=False (safe: this is the
         official Coqui model, not untrusted data).
      2. a 4 GB GPU can run out of memory on XTTS -- callers can retry on CPU.
    """
    global _model
    if _model is not None:
        return _model

    # Auto-accept the Coqui model's non-commercial license for this academic use
    # so the first download is not interactive.
    os.environ.setdefault("COQUI_TOS_AGREED", "1")

    import torch                   # lazy: only needed on the synthesis machine
    _prepare_torch(torch)

    from TTS.api import TTS        # pip package: coqui-tts  (the maintained fork)

    device = _pick_device(torch, force_cpu)
    print(f"[voice_clone] loading XTTS-v2 on {device} (first run downloads ~1.8 GB)…")
    _model = TTS(_MODEL_NAME).to(device)
    print("[voice_clone] model ready")
    return _model


def _prepare_torch(torch):
    """Apply the fixes that let modern PyTorch load the trusted Coqui models:
      1. torch >= 2.6 defaults torch.load(weights_only=True) and refuses the
         checkpoint — allow-list the config classes and force weights_only=False.
      2. newer torchaudio routes audio IO through torchcodec/FFmpeg, which may be
         absent — reroute torchaudio.load/save to soundfile.
    """
    try:
        from TTS.tts.configs.xtts_config import XttsConfig
        from TTS.tts.models.xtts import XttsAudioConfig, XttsArgs
        from TTS.config.shared_configs import BaseDatasetConfig
        torch.serialization.add_safe_globals(
            [XttsConfig, XttsAudioConfig, XttsArgs, BaseDatasetConfig]
        )
    except Exception:
        pass  # the monkeypatch below still covers us
    if not getattr(torch.load, "_xtts_patched", False):
        _orig_load = torch.load

        def _load(*a, **k):
            k.setdefault("weights_only", False)   # trusted official model
            return _orig_load(*a, **k)

        _load._xtts_patched = True
        torch.load = _load
    _patch_audio_io(torch)


def _pick_device(torch, force_cpu):
    """Choose cuda only if the installed torch actually has kernels for this GPU.

    An old card (e.g. GTX 1050 Ti, sm_61) with a torch built only for newer
    architectures will "load" but crash on compute, so we fall back to CPU.
    """
    if force_cpu or not torch.cuda.is_available():
        return "cpu"
    try:
        major, minor = torch.cuda.get_device_capability()
        gpu_sm = major * 10 + minor
        archs = [a for a in torch.cuda.get_arch_list() if a.startswith("sm_")]
        supported = [int(a.split("_")[1]) for a in archs]
        if supported and gpu_sm < min(supported):
            print(f"[voice_clone] GPU sm_{gpu_sm} is older than this torch build "
                  f"supports {sorted(supported)}; using CPU instead.")
            return "cpu"
    except Exception:
        pass
    return "cuda"


def _patch_audio_io(torch):
    """Make torchaudio.load/save use soundfile, bypassing torchcodec/FFmpeg."""
    try:
        import torchaudio
    except Exception:
        return
    if getattr(torchaudio, "_sf_patched", False):
        return
    try:
        import soundfile as sf
    except Exception:
        return  # nothing we can do; leave torchaudio as-is

    def _load(filepath, *a, **k):
        data, sr = sf.read(str(filepath), dtype="float32", always_2d=True)
        return torch.from_numpy(data.T.copy()), sr   # (channels, frames), rate

    def _save(filepath, tensor, sample_rate, *a, **k):
        import numpy as np
        arr = tensor.detach().cpu().numpy()
        if arr.ndim == 2:            # (channels, frames) -> (frames, channels)
            arr = arr.T
        sf.write(str(filepath), arr, int(sample_rate))

    torchaudio.load = _load
    torchaudio.save = _save
    torchaudio._sf_patched = True


def synthesize(reference_wav: bytes, text: str, language: str = "en") -> bytes:
    """Speak `text` in the voice of `reference_wav`, returning WAV bytes.

    Args:
      reference_wav : WAV bytes of the voice to imitate (in the demo, the audio
                      the proxy observed). XTTS needs only a few seconds; our
                      ~1-minute clip is more than enough.
      text          : the words to synthesise.
      language      : XTTS language code. "en" English, "ar" Arabic, etc.

    Returns:
      WAV bytes (XTTS outputs 24 kHz mono) ready to be re-encrypted and relayed.
    """
    if not text:
        raise ValueError("text must not be empty")

    def _run(model):
        # XTTS's high-level API works with file paths, so we bridge bytes<->files
        # through a short-lived temporary directory.
        with tempfile.TemporaryDirectory() as tmp:
            ref_path = os.path.join(tmp, "reference.wav")
            out_path = os.path.join(tmp, "output.wav")
            with open(ref_path, "wb") as f:
                f.write(reference_wav)
            model.tts_to_file(
                text=text,
                speaker_wav=ref_path,   # the voice to clone
                language=language,
                file_path=out_path,
            )
            with open(out_path, "rb") as f:
                return f.read()

    try:
        return _run(_get_model())
    except Exception as exc:
        # A 4 GB GPU often OOMs on XTTS; retry once on CPU (slower but reliable).
        if "out of memory" in str(exc).lower() or "cuda" in str(exc).lower():
            global _model
            print(f"[voice_clone] GPU failed ({exc}); retrying on CPU…")
            _model = None
            try:
                import torch
                torch.cuda.empty_cache()
            except Exception:
                pass
            return _run(_get_model(force_cpu=True))
        raise


# ---------------------------------------------------------------------------
# Standalone test (run on the Ubuntu GPU box to check XTTS works on its own,
# before wiring it into the proxy):
#
#   python mitm/voice_clone.py --reference sample_voice.wav \
#          --text "This is a synthesised sentence." --out fake.wav
#
# Then play fake.wav and compare it to sample_voice.wav.
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="XTTS-v2 voice synthesis test")
    parser.add_argument("--reference", required=True, help="reference voice WAV file")
    parser.add_argument("--text", required=True, help="text to synthesise")
    parser.add_argument("--out", default="fake.wav", help="output WAV path")
    parser.add_argument("--language", default="en", help='e.g. "en", "ar"')
    args = parser.parse_args()

    with open(args.reference, "rb") as f:
        ref_bytes = f.read()

    result = synthesize(ref_bytes, args.text, language=args.language)

    with open(args.out, "wb") as f:
        f.write(result)
    print(f"[voice_clone] wrote {len(result):,} bytes -> {args.out}")


# ---------------------------------------------------------------------------
# Fallback TTS that needs NO PyTorch (for machines where XTTS is unavailable).
# Uses pyttsx3: Windows SAPI5 (built in) or, on Linux, the espeak-ng binary.
# It produces a generic voice (not a clone of the sender) but a real, intelligible
# spoken message — enough to forge and demonstrate the active attack.
# ---------------------------------------------------------------------------
def tts_fallback(text: str, language: str = "en") -> bytes:
    """Return WAV bytes of `text` spoken by the OS text-to-speech engine."""
    if not text:
        raise ValueError("text must not be empty")
    import pyttsx3

    engine = pyttsx3.init()
    # best-effort: choose a voice whose id/name mentions the language
    try:
        for v in engine.getProperty("voices"):
            meta = f"{getattr(v, 'id', '')} {getattr(v, 'name', '')}".lower()
            langs = [l.decode() if isinstance(l, bytes) else str(l)
                     for l in getattr(v, "languages", [])]
            if language in meta or any(language in str(l).lower() for l in langs):
                engine.setProperty("voice", v.id)
                break
    except Exception:
        pass

    with tempfile.TemporaryDirectory() as tmp:
        out_path = os.path.join(tmp, "tts.wav")
        engine.save_to_file(text, out_path)
        engine.runAndWait()
        with open(out_path, "rb") as f:
            return f.read()


def tts_available() -> bool:
    """True if the offline fallback TTS engine can be initialised."""
    try:
        import pyttsx3
        pyttsx3.init()
        return True
    except Exception:
        return False


# Voice-conversion models to try, in order. FreeVC's download manifest is broken
# in some coqui-tts builds, so we fall through to OpenVoice / kNN-VC.
_VC_CANDIDATES = [
    "voice_conversion_models/multilingual/multi-dataset/openvoice_v2",
    "voice_conversion_models/multilingual/vctk/freevc24",
    "voice_conversion_models/multilingual/multi-dataset/knnvc",
]


def _get_vc_model(force_cpu: bool = False):
    """Load a voice-conversion model once and cache it (first that works)."""
    global _vc_model
    if _vc_model is not None:
        return _vc_model
    os.environ.setdefault("COQUI_TOS_AGREED", "1")
    import torch
    _prepare_torch(torch)
    from TTS.api import TTS
    device = _pick_device(torch, force_cpu)
    errors = []
    for name in _VC_CANDIDATES:
        try:
            print(f"[voice_clone] loading voice-conversion '{name}' on {device}…")
            _vc_model = TTS(model_name=name).to(device)
            print(f"[voice_clone] voice-conversion ready ({name})")
            return _vc_model
        except Exception as exc:  # noqa: BLE001
            print(f"[voice_clone] {name} unavailable: {exc}")
            errors.append(f"{name}: {exc}")
    raise RuntimeError("no voice-conversion model could be loaded — " + " | ".join(errors))


def convert_voice(source_wav: bytes, target_ref_wav: bytes) -> bytes:
    """Convert SOURCE speech so it sounds like the TARGET speaker.

    Args:
      source_wav     : WAV bytes the attacker recorded (the words to say).
      target_ref_wav : WAV bytes of the voice to imitate (the intercepted
                       sender audio). The output keeps the source's words but
                       the target's voice.
    Returns WAV bytes. Needs PyTorch (same machine as XTTS).
    """
    def _run(model):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "src.wav")
            tgt = os.path.join(tmp, "tgt.wav")
            out = os.path.join(tmp, "out.wav")
            with open(src, "wb") as f:
                f.write(source_wav)
            with open(tgt, "wb") as f:
                f.write(target_ref_wav)
            model.voice_conversion_to_file(source_wav=src, target_wav=tgt,
                                           file_path=out)
            with open(out, "rb") as f:
                return f.read()

    try:
        return _run(_get_vc_model())
    except Exception as exc:
        if "out of memory" in str(exc).lower() or "cuda" in str(exc).lower():
            global _vc_model
            print(f"[voice_clone] VC GPU failed ({exc}); retrying on CPU…")
            _vc_model = None
            try:
                import torch
                torch.cuda.empty_cache()
            except Exception:
                pass
            return _run(_get_vc_model(force_cpu=True))
        raise
