"""
voice_live.py - chunked, zero-shot voice conversion for the live MITM.

The MITM microphone supplies the words; a reference WAV supplies the timbre.
Coqui TTS voice-conversion models (OpenVoice v2 first, FreeVC/kNN-VC fallback)
are loaded lazily so the GUI still imports on a machine without PyTorch.
"""

import hashlib
import os
import tempfile
import threading
import wave

import numpy as np

import stream_proto as sp

SAMPLE_RATE = sp.SAMPLE_RATE
BYTES_PER_SAMPLE = 2
BLOCK_BYTES = sp.BLOCK * BYTES_PER_SAMPLE
CHUNK_SECONDS = 1.4
OVERLAP_SECONDS = 0.25
MODEL_CANDIDATES = [
    "voice_conversion_models/multilingual/multi-dataset/openvoice_v2",
    "voice_conversion_models/multilingual/vctk/freevc24",
    "voice_conversion_models/multilingual/multi-dataset/knnvc",
]

_LOCK = threading.RLock()
_STATE = {
    "tts": None,
    "model": "",
    "device": "",
    "reference": "",
    "speaker": "",
    "voice_dir": os.path.join(tempfile.gettempdir(), "cs401_live_voice"),
    "input_rate": SAMPLE_RATE,
    "output_rate": SAMPLE_RATE,
    "cache_ok": False,
}


def available():
    """True when the optional voice-conversion stack can be imported."""
    try:
        import importlib.util
        return (importlib.util.find_spec("torch") is not None
                and importlib.util.find_spec("TTS") is not None)
    except Exception:
        return False


def status():
    with _LOCK:
        return {
            "ready": _STATE["tts"] is not None,
            "model": _STATE["model"],
            "device": _STATE["device"],
            "reference": _STATE["reference"],
            "input_rate": _STATE["input_rate"],
            "output_rate": _STATE["output_rate"],
        }


def rms_level(pcm):
    if not pcm:
        return 0.0
    a = np.frombuffer(pcm, dtype="<i2").astype(np.float32) / 32768.0
    if a.size == 0:
        return 0.0
    return float(np.sqrt(np.mean(a * a)))


def pcm_duration(pcm):
    return len(pcm) / float(SAMPLE_RATE * BYTES_PER_SAMPLE)


def resample_pcm16(pcm, src_rate=SAMPLE_RATE, dst_rate=SAMPLE_RATE):
    if not pcm or src_rate == dst_rate:
        return pcm
    a = np.frombuffer(pcm, dtype="<i2").astype(np.float32)
    if a.size == 0:
        return b""
    n = max(1, int(round(a.size * float(dst_rate) / float(src_rate))))
    xp = np.linspace(0.0, 1.0, a.size, endpoint=False)
    x = np.linspace(0.0, 1.0, n, endpoint=False)
    out = np.interp(x, xp, a)
    return np.clip(out, -32768, 32767).astype("<i2").tobytes()


def fade_edges(pcm, fade_samples=160):
    if not pcm:
        return pcm
    a = np.frombuffer(pcm, dtype="<i2").astype(np.float32)
    n = min(int(fade_samples), a.size // 2)
    if n > 0:
        ramp = np.linspace(0.0, 1.0, n, dtype=np.float32)
        a[:n] *= ramp
        a[-n:] *= ramp[::-1]
    return np.clip(a, -32768, 32767).astype("<i2").tobytes()


def _reference_speaker(reference_path):
    try:
        with open(reference_path, "rb") as f:
            digest = hashlib.sha1(f.read()).hexdigest()[:12]
    except Exception:
        digest = hashlib.sha1(str(reference_path).encode()).hexdigest()[:12]
    return "sender_" + digest


def _prepare_torch(torch):
    try:
        from TTS.tts.configs.xtts_config import XttsConfig
        from TTS.tts.models.xtts import XttsAudioConfig, XttsArgs
        from TTS.config.shared_configs import BaseDatasetConfig
        torch.serialization.add_safe_globals(
            [XttsConfig, XttsAudioConfig, XttsArgs, BaseDatasetConfig]
        )
    except Exception:
        pass
    if not getattr(torch.load, "_live_voice_patched", False):
        original_load = torch.load

        def _load(*args, **kwargs):
            kwargs.setdefault("weights_only", False)
            return original_load(*args, **kwargs)

        _load._live_voice_patched = True
        torch.load = _load
    _patch_audio_io()


def _patch_audio_io():
    try:
        import torchaudio
        import soundfile as sf
    except Exception:
        return
    if getattr(torchaudio, "_live_voice_patched", False):
        return
    import torch

    def _load(filepath, *args, **kwargs):
        data, sr = sf.read(str(filepath), dtype="float32", always_2d=True)
        return torch.from_numpy(data.T.copy()), sr

    def _save(filepath, tensor, sample_rate, *args, **kwargs):
        arr = tensor.detach().cpu().numpy()
        if arr.ndim == 2:
            arr = arr.T
        sf.write(str(filepath), arr, int(sample_rate))

    torchaudio.load = _load
    torchaudio.save = _save
    torchaudio._live_voice_patched = True


def _pick_device(torch, force_cpu=False):
    if force_cpu or not torch.cuda.is_available():
        return "cpu"
    try:
        major, minor = torch.cuda.get_device_capability()
        gpu_sm = major * 10 + minor
        archs = [a for a in torch.cuda.get_arch_list() if a.startswith("sm_")]
        supported = sorted(int(a.split("_")[1]) for a in archs)
        if supported and gpu_sm < supported[0]:
            return "cpu"
    except Exception:
        pass
    return "cuda"


def _model_rates(tts):
    input_rate = output_rate = SAMPLE_RATE
    try:
        vc = tts.voice_converter
        cfg = getattr(vc, "vc_config", None)
        audio = getattr(cfg, "audio", None)
        input_rate = int(getattr(audio, "input_sample_rate", None)
                         or getattr(audio, "sample_rate", None)
                         or SAMPLE_RATE)
        output_rate = int(getattr(audio, "output_sample_rate", None) or input_rate)
    except Exception:
        pass
    return input_rate, output_rate


def _write_wav(path, pcm, rate):
    with wave.open(path, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(int(rate))
        wf.writeframes(pcm)


def _read_pcm(path):
    return sp.wav_to_pcm16_mono(path, rate=SAMPLE_RATE)


def _run_conversion(tts, source, target, out, speaker, voice_dir):
    if speaker:
        try:
            tts.voice_conversion_to_file(
                source_wav=source, target_wav=target, file_path=out,
                speaker=speaker, voice_dir=voice_dir,
            )
            return True
        except Exception:
            if not target:
                raise
    tts.voice_conversion_to_file(source_wav=source, target_wav=target,
                                 file_path=out)
    return False


def _warm_reference(tts, reference_path, input_rate, speaker, voice_dir):
    with tempfile.TemporaryDirectory() as tmp:
        silence = b"\x00\x00" * max(1, int(input_rate * 0.45))
        source = os.path.join(tmp, "silence.wav")
        out = os.path.join(tmp, "warm.wav")
        _write_wav(source, silence, input_rate)
        return _run_conversion(tts, source, reference_path, out,
                               speaker, voice_dir)


def load_converter(reference_path=None, force_cpu=False):
    """Load the first working VC model and optionally cache the reference voice."""
    os.environ.setdefault("COQUI_TOS_AGREED", "1")
    import torch
    _prepare_torch(torch)
    from TTS.api import TTS

    with _LOCK:
        if _STATE["tts"] is None:
            device = _pick_device(torch, force_cpu)
            errors = []
            for name in MODEL_CANDIDATES:
                try:
                    tts = TTS(model_name=name, progress_bar=False).to(device)
                    _STATE.update({"tts": tts, "model": name, "device": device})
                    break
                except Exception as exc:
                    errors.append(f"{name}: {exc}")
            else:
                raise RuntimeError("no voice-conversion model loaded: "
                                   + " | ".join(errors))

        tts = _STATE["tts"]
        input_rate, output_rate = _model_rates(tts)
        _STATE["input_rate"] = input_rate
        _STATE["output_rate"] = output_rate

        if reference_path and os.path.exists(reference_path):
            reference = os.path.abspath(reference_path)
            speaker = _reference_speaker(reference)
            if (_STATE["reference"] != reference
                    or _STATE["speaker"] != speaker):
                _STATE.update({"reference": reference, "speaker": speaker,
                               "cache_ok": False})
                try:
                    cached = _warm_reference(tts, reference, input_rate,
                                             speaker, _STATE["voice_dir"])
                    _STATE["cache_ok"] = bool(cached)
                except Exception:
                    _STATE["cache_ok"] = False
            return status()

        return status()


def convert_pcm(pcm, reference_path=None):
    """Convert 16 kHz mono int16 PCM, returning 16 kHz mono int16 PCM."""
    if not pcm:
        return b""
    with _LOCK:
        st = load_converter(reference_path)
        tts = _STATE["tts"]
        reference = _STATE["reference"]
        speaker = _STATE["speaker"]
        voice_dir = _STATE["voice_dir"]
        input_rate = st["input_rate"]
        cached = _STATE["cache_ok"]

        source_pcm = resample_pcm16(pcm, SAMPLE_RATE, input_rate)
        with tempfile.TemporaryDirectory() as tmp:
            source = os.path.join(tmp, "chunk.wav")
            out = os.path.join(tmp, "converted.wav")
            _write_wav(source, source_pcm, input_rate)
            try:
                used_cache = _run_conversion(
                    tts, source, None if cached else reference, out,
                    speaker if cached else "", voice_dir,
                )
            except Exception:
                used_cache = _run_conversion(
                    tts, source, reference, out, "", voice_dir,
                )
            _STATE["cache_ok"] = bool(used_cache)
            return _read_pcm(out)


def convert_file(source_wav, reference_wav, out_wav):
    reference = os.path.abspath(reference_wav)
    load_converter(reference)
    pcm = sp.wav_to_pcm16_mono(source_wav, rate=SAMPLE_RATE)
    converted = convert_pcm(pcm, reference)
    _write_wav(out_wav, converted, SAMPLE_RATE)
    return out_wav


def _benchmark(source_wav, reference_wav, out_wav):
    import time
    reference = os.path.abspath(reference_wav)
    load_converter(reference)
    pcm = sp.wav_to_pcm16_mono(source_wav, rate=SAMPLE_RATE)
    chunk_bytes = int(CHUNK_SECONDS * SAMPLE_RATE * BYTES_PER_SAMPLE)
    overlap_bytes = int(OVERLAP_SECONDS * SAMPLE_RATE * BYTES_PER_SAMPLE)
    step = max(1, chunk_bytes - overlap_bytes)
    parts, times, durations = [], [], []
    first = True
    for start in range(0, max(1, len(pcm)), step):
        chunk = pcm[start:start + chunk_bytes]
        if not chunk:
            break
        t0 = time.perf_counter()
        converted = convert_pcm(chunk, reference)
        times.append(time.perf_counter() - t0)
        durations.append(pcm_duration(chunk))
        if not first:
            drop = int(len(converted) * overlap_bytes / max(1, len(chunk)))
            converted = converted[drop:]
        parts.append(fade_edges(converted))
        first = False
        if start + chunk_bytes >= len(pcm):
            break
    output = b"".join(parts)
    _write_wav(out_wav, output, SAMPLE_RATE)
    total_time = sum(times)
    total_audio = sum(durations)
    rtf = total_time / total_audio if total_audio else 0.0
    print(f"model        : {_STATE['model']} on {_STATE['device']}")
    print(f"reference    : {reference}")
    print(f"chunks       : {len(times)}")
    print(f"audio        : {total_audio:.2f}s")
    print(f"compute      : {total_time:.2f}s")
    print(f"real-time f. : {rtf:.3f} (lower is better; <1 is faster than live)")
    print(f"chunk latency: {CHUNK_SECONDS:.2f}s buffer + {total_time / max(1, len(times)):.2f}s compute")
    print(f"wrote        : {out_wav}")
    return output


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Live voice conversion helper")
    parser.add_argument("--reference", required=True, help="sender reference WAV")
    parser.add_argument("--source", required=True, help="source speech WAV")
    parser.add_argument("--out", default="converted.wav", help="output WAV")
    parser.add_argument("--benchmark", action="store_true",
                        help="convert in live-sized chunks and print RTF")
    args = parser.parse_args()
    if args.benchmark:
        _benchmark(args.source, args.reference, args.out)
    else:
        convert_file(args.source, args.reference, args.out)
        print(f"wrote {args.out}")
