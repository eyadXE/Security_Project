"""
protocol.py
===========

Defines the "wire format": how one encrypted voice message is laid out as a
flat sequence of bytes to travel across the TCP network, and how to read it
back. The Sender, the Receiver, AND the Man-in-the-Middle all speak this format.

Why we need this
----------------
A network socket only moves raw bytes. It has no idea where the key ends and the
audio begins. So we agree on a fixed layout:

    ┌───────────────────── HEADER (57 bytes, in the clear) ─────────────────────┐
    │ magic(4) │ version(1) │ aes_key(32) │ nonce(12) │ payload_len(8)          │
    └───────────────────────────────────────────────────────────────────────────┘
    ┌───────────────── PAYLOAD ─────────────────┐
    │ ciphertext(payload_len) │ tag(16)         │
    └────────────────────────────────────────────┘

  * magic        : the 4 bytes b"VOIC". Lets the receiver confirm "yes, this is
                   one of our messages" before trusting anything else.
  * version      : protocol version (1). Lets us change the format later safely.
  * aes_key      : the 32-byte AES-256 key -- SENT IN THE CLEAR. This is the
                   deliberate weakness our project demonstrates: anyone who can
                   read the traffic (the MITM) gets the key and can decrypt.
  * nonce        : the 12-byte GCM nonce (not secret, needed to decrypt).
  * payload_len  : how many bytes of ciphertext follow (so the receiver knows
                   exactly how much to read before the 16-byte tag).

The tag (GCM's integrity fingerprint) sits right after the ciphertext.
"""

import struct

import crypto_core  # reuse the exact sizes so everything stays consistent

MAGIC = b"VOIC"      # 4 bytes that mark the start of our message
VERSION = 1          # protocol version number

# struct format string. "!" = network byte order (big-endian), the standard on
# the wire. 4s=4 bytes, B=1 byte, 32s=32 bytes, 12s=12 bytes, Q=8-byte unsigned.
# "!" = network byte order. 4s magic, B version, B cipher-id, 32s key,
# 12s nonce, Q payload_len. The cipher-id byte tells the receiver/MITM whether
# this message is AES-256-GCM (0) or DES-56 (1).
HEADER_FORMAT = "!4sBB32s12sQ"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)   # = 58 bytes
TAG_SIZE = crypto_core.TAG_SIZE                # = 16 bytes


def pack(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes,
         cipher: int = crypto_core.CIPHER_AES) -> bytes:
    """Turn the parts of an encrypted message into ONE byte string.

    `key` is stored as a fixed 32-byte field (DES keys are padded).
    This is what the Sender hands to the socket's sendall().
    """
    key = key.ljust(crypto_core.KEY_SIZE, b"\x00")[:crypto_core.KEY_SIZE]
    header = struct.pack(HEADER_FORMAT, MAGIC, VERSION, cipher, key, nonce,
                         len(ciphertext))
    return header + ciphertext + tag


def unpack(message: bytes) -> tuple[bytes, bytes, bytes, bytes, int]:
    """Reverse of pack(): split a complete message into its parts.

    Returns (key, nonce, ciphertext, tag, cipher). Raises ValueError if the
    bytes are not a valid message (wrong magic, wrong version, or truncated).
    """
    if len(message) < HEADER_SIZE:
        raise ValueError("message too short to contain a header")

    magic, version, cipher, key, nonce, payload_len = struct.unpack(
        HEADER_FORMAT, message[:HEADER_SIZE]
    )

    if magic != MAGIC:
        raise ValueError(f"bad magic: expected {MAGIC!r}, got {magic!r}")
    if version != VERSION:
        raise ValueError(f"unsupported version: {version}")

    expected_total = HEADER_SIZE + payload_len + TAG_SIZE
    if len(message) < expected_total:
        raise ValueError("message is truncated (not all bytes arrived)")

    ciphertext = message[HEADER_SIZE:HEADER_SIZE + payload_len]
    tag = message[HEADER_SIZE + payload_len:expected_total]
    return key, nonce, ciphertext, tag, cipher


# ---------------------------------------------------------------------------
# Socket helpers. TCP is a *stream*: one recv() may return fewer bytes than you
# asked for, so you must loop until you have them all. These wrap that for us.
# ---------------------------------------------------------------------------
def recv_exact(sock, n: int) -> bytes:
    """Read EXACTLY n bytes from a socket, looping until they all arrive."""
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:  # the other side closed the connection early
            raise ConnectionError("connection closed before the full message arrived")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_message(sock) -> tuple[bytes, bytes, bytes, bytes, int]:
    """Read one full message straight from a socket: header, then ciphertext,
    then tag. Returns (key, nonce, ciphertext, tag, cipher).

    The Receiver and the MITM both use this to pull a message off the wire.
    """
    header = recv_exact(sock, HEADER_SIZE)
    magic, version, cipher, key, nonce, payload_len = struct.unpack(HEADER_FORMAT, header)

    if magic != MAGIC:
        raise ValueError(f"bad magic: expected {MAGIC!r}, got {magic!r}")
    if version != VERSION:
        raise ValueError(f"unsupported version: {version}")

    ciphertext = recv_exact(sock, payload_len)
    tag = recv_exact(sock, TAG_SIZE)
    return key, nonce, ciphertext, tag, cipher


# ---------------------------------------------------------------------------
# Self-demo:  run `uv run python protocol.py`
# Shows the full chain: encrypt -> pack -> (bytes on the wire) -> unpack -> decrypt
# and prints the header so you can SEE the key sitting in the clear.
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    original = b"Meet me at 5pm."
    key = crypto_core.generate_key()

    nonce, ciphertext, tag = crypto_core.encrypt(original, key)
    wire_bytes = pack(key, nonce, ciphertext, tag)

    print("Header size        :", HEADER_SIZE, "bytes")
    print("Total message size :", len(wire_bytes), "bytes")
    print("Header (hex)       :", wire_bytes[:HEADER_SIZE].hex())
    print("  ^ notice the 32-byte AES key is right there in the header, readable")

    # The receiver side:
    r_key, r_nonce, r_ct, r_tag, r_cipher = unpack(wire_bytes)
    recovered = crypto_core.decrypt(r_key, r_nonce, r_ct, r_tag, r_cipher)
    print("Recovered message  :", recovered)
    print("Matches original?  :", recovered == original)
