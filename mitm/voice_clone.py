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

# Loaded once and reused -- loading the model is the slow part, so we keep it.
_model = None


def _get_model():
    """Load XTTS-v2 once (on GPU if available, else CPU) and cache it."""
    global _model
    if _model is not None:
        return _model

    # Auto-accept the Coqui model's non-commercial license for this academic use
    # so the first download is not interactive.
    os.environ.setdefault("COQUI_TOS_AGREED", "1")

    import torch                   # lazy: only needed on the synthesis machine
    from TTS.api import TTS        # pip package: coqui-tts  (the maintained fork)

    device = "cuda" if torch.cuda.is_available() else "cpu"
    print(f"[voice_clone] loading XTTS-v2 on {device} (first run downloads ~1.8 GB)…")
    _model = TTS(_MODEL_NAME).to(device)
    print("[voice_clone] model ready")
    return _model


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

    model = _get_model()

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
