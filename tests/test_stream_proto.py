"""
Unit tests for the LIVE wire protocol (live/stream_proto.py).

Each function is checked in isolation over an in-memory socketpair (no real
network, no audio): the handshake, per-frame encrypt/decrypt, raw re-encode for
the passive relay, and the WAV→PCM→frames helpers used for the cloned voice.
"""
import os
import socket
import sys
import wave

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LIVE = os.path.join(ROOT, "live")
for p in (ROOT, LIVE):
    if p not in sys.path:
        sys.path.insert(0, p)

pytest.importorskip("numpy")
import crypto_core              # noqa: E402
import stream_proto as sp      # noqa: E402


# --- handshake --------------------------------------------------------------
def test_handshake_round_trip_carries_key_cipher_rate_channels():
    a, b = socket.socketpair()
    try:
        key = crypto_core.generate_key(crypto_core.CIPHER_AES)
        sp.send_handshake(a, key, crypto_core.CIPHER_AES, rate=16000, channels=1)
        hs = sp.read_handshake(b)
    finally:
        a.close(); b.close()
    assert hs["key"] == key
    assert hs["cipher"] == crypto_core.CIPHER_AES
    assert hs["rate"] == 16000
    assert hs["channels"] == 1


def test_handshake_bad_magic_is_rejected():
    a, b = socket.socketpair()
    try:
        a.sendall(b"XXXX" + b"\x00" * (sp.HS_SIZE - 4))
        with pytest.raises(ValueError):
            sp.read_handshake(b)
    finally:
        a.close(); b.close()


# --- frames -----------------------------------------------------------------
@pytest.mark.parametrize("cipher", [crypto_core.CIPHER_AES, crypto_core.CIPHER_DES])
def test_frame_round_trip_and_decrypt_restores_pcm(cipher):
    a, b = socket.socketpair()
    try:
        key = crypto_core.generate_key(cipher)
        pcm = bytes(range(256)) * 8           # arbitrary PCM bytes
        sp.send_frame(a, key, pcm, cipher)
        nonce, tag, ct = sp.read_frame(b)
        # ciphertext is NOT the plaintext (it would play as noise)...
        assert ct != pcm
        # ...but decrypting with the (stolen) key recovers it exactly.
        assert sp.decrypt_frame(key, nonce, tag, ct, cipher) == pcm
    finally:
        a.close(); b.close()


def test_raw_reencode_is_byte_identical_for_passive_relay():
    a, b = socket.socketpair()
    try:
        key = crypto_core.generate_key(crypto_core.CIPHER_AES)
        pcm = b"\x11\x22\x33\x44" * 100
        sp.send_frame(a, key, pcm, crypto_core.CIPHER_AES)
        nonce, tag, ct = sp.read_frame(b)
        # the MITM passive relay re-sends the exact same bytes
        assert sp.reencode_frame(nonce, tag, ct) == \
            __import__("struct").pack("!I", len(nonce + tag + ct)) + nonce + tag + ct
        # and a receiver can still decrypt the relayed frame
        c, d = socket.socketpair()
        try:
            sp.send_raw_frame(c, nonce, tag, ct)
            n2, t2, ct2 = sp.read_frame(d)
            assert sp.decrypt_frame(key, n2, t2, ct2, crypto_core.CIPHER_AES) == pcm
        finally:
            c.close(); d.close()
    finally:
        a.close(); b.close()


def test_end_of_stream_marker_returns_none():
    a, b = socket.socketpair()
    try:
        sp.end_stream(a)             # sends a zero-length frame
        assert sp.read_frame(b) is None
    finally:
        a.close(); b.close()


def test_closed_socket_reads_as_end():
    a, b = socket.socketpair()
    a.close()
    try:
        assert sp.read_frame(b) is None
    finally:
        b.close()


# --- WAV → PCM → frames (the cloned-voice path) -----------------------------
def _write_wav(path, seconds=0.5, rate=16000, freq=440):
    import math
    with wave.open(path, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(rate)
        w.writeframes(b"".join(
            int(10000 * math.sin(2 * math.pi * freq * i / rate)).to_bytes(2, "little", signed=True)
            for i in range(int(rate * seconds))))


def test_wav_to_pcm16_mono_resamples_to_stream_rate(tmp_path):
    pytest.importorskip("soundfile")
    p = str(tmp_path / "clip.wav")
    _write_wav(p, seconds=0.5, rate=8000)        # a different source rate
    pcm = sp.wav_to_pcm16_mono(p, rate=sp.SAMPLE_RATE)
    assert isinstance(pcm, (bytes, bytearray))
    assert len(pcm) % 2 == 0                     # whole int16 samples
    # ~0.5 s at 16 kHz mono int16 ≈ 16000 bytes (allow slack for rounding)
    assert 12000 < len(pcm) < 20000


def test_pcm_to_frames_blocks_and_zero_pads_last():
    block_bytes = sp.BLOCK * 2 * sp.CHANNELS
    # 2.5 blocks of data → 3 frames, last one zero-padded to a full block
    pcm = b"\xAB" * (block_bytes * 2 + block_bytes // 2)
    frames = sp.pcm_to_frames(pcm)
    assert len(frames) == 3
    assert all(len(f) == block_bytes for f in frames)
    assert frames[-1].endswith(b"\x00")          # padding present
