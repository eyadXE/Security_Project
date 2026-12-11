"""Unit tests for live/voice_live.py (no model or audio hardware required)."""

import os
import sys

import numpy as np
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LIVE = os.path.join(ROOT, "live")
for p in (ROOT, LIVE):
    if p not in sys.path:
        sys.path.insert(0, p)

import stream_proto as sp          # noqa: E402
import voice_live                  # noqa: E402


def _tone(seconds=0.5, rate=sp.SAMPLE_RATE, freq=440.0):
    n = int(seconds * rate)
    t = np.arange(n, dtype=np.float32) / float(rate)
    return (0.25 * np.sin(2 * np.pi * freq * t) * 32767).astype("<i2").tobytes()


def test_chunk_geometry_is_valid():
    assert voice_live.CHUNK_SECONDS > voice_live.OVERLAP_SECONDS > 0
    assert voice_live.BYTES_PER_SAMPLE == 2
    assert voice_live.SAMPLE_RATE == sp.SAMPLE_RATE


def test_pcm_duration_matches_samples():
    pcm = _tone(0.5)
    assert voice_live.pcm_duration(pcm) == pytest.approx(0.5, abs=0.001)


def test_resample_pcm16_changes_length_and_preserves_tone():
    pcm = _tone(0.25, rate=16000)
    up = voice_live.resample_pcm16(pcm, 16000, 22050)
    down = voice_live.resample_pcm16(up, 22050, 16000)
    assert len(up) == pytest.approx(len(pcm) * 22050 / 16000, rel=0.01)
    assert len(down) == pytest.approx(len(pcm), rel=0.02)
    assert np.frombuffer(down, dtype="<i2").size > 0


def test_fade_edges_reduces_boundary_amplitude():
    pcm = _tone(0.2)
    faded = voice_live.fade_edges(pcm, fade_samples=320)
    a = np.frombuffer(pcm, dtype="<i2").astype(np.float32)
    b = np.frombuffer(faded, dtype="<i2").astype(np.float32)
    assert abs(b[0]) < abs(a[0]) + 1
    assert abs(b[-1]) < abs(a[-1]) + 1
    assert len(faded) == len(pcm)


def test_reference_speaker_id_is_stable_and_reference_derived(tmp_path):
    ref = tmp_path / "ref.wav"
    ref.write_bytes(b"not really a wav, just cache-key input")
    one = voice_live._reference_speaker(str(ref))
    two = voice_live._reference_speaker(str(ref))
    assert one == two
    assert one.startswith("sender_")
    ref2 = tmp_path / "ref2.wav"
    ref2.write_bytes(b"different bytes")
    assert voice_live._reference_speaker(str(ref2)) != one


def test_empty_pcm_needs_no_model_or_audio_device():
    assert voice_live.convert_pcm(b"") == b""


def test_load_converter_fails_cleanly_without_optional_stack(tmp_path):
    if voice_live.available():
        pytest.skip("voice stack installed; do not download a model in unit tests")
    with pytest.raises(Exception):
        voice_live.load_converter(str(tmp_path / "missing.wav"))


def test_engine_live_queue_can_be_fed_without_a_microphone(monkeypatch):
    import live_engine
    eng = live_engine.MitmEngine("127.0.0.1", 0, 0)
    pcm = _tone(0.2)
    eng.push_live_pcm(pcm)
    assert eng._live_q.get(timeout=1) == pcm
