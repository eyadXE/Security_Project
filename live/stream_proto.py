"""
stream_proto.py  —  wire format + crypto + audio helpers for LIVE voice.

The live demo streams microphone audio as a sequence of small AES-GCM-encrypted
frames over TCP. As with the file version, the key is sent in the clear in the
opening handshake (the deliberate weakness): anyone on the path can decrypt.

Key demonstration: a frame's *ciphertext* has the same length as its PCM, so if
you feed the ciphertext straight to the speaker it plays as NOISE. Only after you
decrypt does it become clear speech. The receiver (and the MITM) therefore hear
static until they "decrypt the channel".

Wire format
-----------
Handshake (once, at stream start):
    MAGIC(4) VERSION(1) CIPHER(1) KEY(32) SAMPLE_RATE(4) CHANNELS(1)
Then a stream of frames, each:
    LEN(4, big-endian)  then  LEN bytes = NONCE(12) + TAG(16) + CIPHERTEXT
A LEN of 0 (or a closed socket) ends the stream.
"""

import os
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for p in (_ROOT, _HERE):
    if p not in sys.path:
        sys.path.insert(0, p)

import crypto_core  # noqa: E402  (AES-256-GCM / DES, reused from the project)

# --- audio settings (sender, receiver and MITM must agree) ------------------
SAMPLE_RATE = 16000     # Hz
CHANNELS = 1            # mono
DTYPE = "int16"         # 2 bytes / sample
BLOCK = 2048            # samples per frame (~128 ms at 16 kHz)

MAGIC = b"LIVE"
VERSION = 1
_HS_FMT = "!4sBB32sIB"
HS_SIZE = struct.calcsize(_HS_FMT)


# --- socket helpers ---------------------------------------------------------
def recv_exact(sock, n):
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


# --- handshake --------------------------------------------------------------
def send_handshake(sock, key, cipher=crypto_core.CIPHER_AES,
                   rate=SAMPLE_RATE, channels=CHANNELS):
    key = key.ljust(crypto_core.KEY_SIZE, b"\x00")[:crypto_core.KEY_SIZE]
    sock.sendall(struct.pack(_HS_FMT, MAGIC, VERSION, cipher, key, rate, channels))


def read_handshake(sock):
    """Return dict(key, cipher, rate, channels) or None if the stream closed."""
    hdr = recv_exact(sock, HS_SIZE)
    if not hdr:
        return None
    magic, ver, cipher, key, rate, channels = struct.unpack(_HS_FMT, hdr)
    if magic != MAGIC:
        raise ValueError(f"bad live magic: {magic!r}")
    return {"key": key, "cipher": cipher, "rate": rate, "channels": channels}


# --- frames -----------------------------------------------------------------
def send_frame(sock, key, pcm_bytes, cipher=crypto_core.CIPHER_AES):
    nonce, ct, tag = crypto_core.encrypt(pcm_bytes, key, cipher)
    payload = nonce + tag + ct
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def read_frame(sock):
    """Return (nonce, tag, ciphertext) for one frame, or None at end of stream."""
    hdr = recv_exact(sock, 4)
    if not hdr:
        return None
    (length,) = struct.unpack("!I", hdr)
    if length == 0:
        return None
    payload = recv_exact(sock, length)
    if not payload or len(payload) < crypto_core.NONCE_SIZE + crypto_core.TAG_SIZE:
        return None
    nonce = payload[:crypto_core.NONCE_SIZE]
    tag = payload[crypto_core.NONCE_SIZE:crypto_core.NONCE_SIZE + crypto_core.TAG_SIZE]
    ct = payload[crypto_core.NONCE_SIZE + crypto_core.TAG_SIZE:]
    return nonce, tag, ct


def reencode_frame(nonce, tag, ct):
    """Re-serialize a frame exactly (for the MITM passive relay)."""
    payload = nonce + tag + ct
    return struct.pack("!I", len(payload)) + payload


def send_raw_frame(sock, nonce, tag, ct):
    sock.sendall(reencode_frame(nonce, tag, ct))


def decrypt_frame(key, nonce, tag, ct, cipher=crypto_core.CIPHER_AES):
    return crypto_core.decrypt(key, nonce, ct, tag, cipher)


def end_stream(sock):
    try:
        sock.sendall(struct.pack("!I", 0))
    except Exception:
        pass


# --- audio file helpers (for the MITM's pre-made cloned voice) --------------
def wav_to_pcm16_mono(path, rate=SAMPLE_RATE):
    """Load any WAV, return int16 mono PCM bytes at `rate` (simple resample)."""
    import numpy as np
    import soundfile as sf
    data, sr = sf.read(path, dtype="float32", always_2d=True)
    data = data.mean(axis=1)                      # -> mono
    if sr != rate:                                # linear resample
        n = int(round(len(data) * rate / sr))
        if n > 0:
            xp = np.linspace(0, 1, len(data), endpoint=False)
            x = np.linspace(0, 1, n, endpoint=False)
            data = np.interp(x, xp, data)
    pcm = np.clip(data, -1.0, 1.0)
    return (pcm * 32767.0).astype("<i2").tobytes()


def pcm_to_frames(pcm_bytes, block_bytes=None):
    """Split PCM into fixed-size frames (last one zero-padded)."""
    if block_bytes is None:
        block_bytes = BLOCK * 2 * CHANNELS       # int16
    out = []
    for i in range(0, len(pcm_bytes), block_bytes):
        chunk = pcm_bytes[i:i + block_bytes]
        if len(chunk) < block_bytes:
            chunk = chunk + b"\x00" * (block_bytes - len(chunk))
        out.append(chunk)
    return out
