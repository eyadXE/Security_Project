"""
test_protocol.py
================

Unit tests for protocol.py (pack / unpack the wire format).

Run with:  uv run pytest -v
"""

import pytest

import crypto_core
import protocol


# ---------------------------------------------------------------------------
# CASE 1: pack -> unpack round-trip. The four parts that go in must come back
#         out unchanged.
# ---------------------------------------------------------------------------
def test_pack_unpack_round_trip():
    key = crypto_core.generate_key()
    nonce = b"0123456789ab"            # 12 bytes
    ciphertext = b"some scrambled audio bytes"
    tag = b"0123456789abcdef"          # 16 bytes

    wire = protocol.pack(key, nonce, ciphertext, tag)
    out_key, out_nonce, out_ct, out_tag = protocol.unpack(wire)

    assert out_key == key
    assert out_nonce == nonce
    assert out_ct == ciphertext
    assert out_tag == tag


# ---------------------------------------------------------------------------
# CASE 2: Full chain. encrypt -> pack -> unpack -> decrypt must return the
#         original message. This ties crypto_core and protocol together --
#         exactly what the Sender and Receiver do end to end.
# ---------------------------------------------------------------------------
def test_full_chain_encrypt_pack_unpack_decrypt():
    message = b"Full end-to-end voice message"
    key = crypto_core.generate_key()

    nonce, ciphertext, tag = crypto_core.encrypt(message, key)
    wire = protocol.pack(key, nonce, ciphertext, tag)

    r_key, r_nonce, r_ct, r_tag = protocol.unpack(wire)
    recovered = crypto_core.decrypt(r_key, r_nonce, r_ct, r_tag)

    assert recovered == message


# ---------------------------------------------------------------------------
# CASE 3: Header is exactly 57 bytes (4 + 1 + 32 + 12 + 8).
# ---------------------------------------------------------------------------
def test_header_size_is_57():
    assert protocol.HEADER_SIZE == 57


# ---------------------------------------------------------------------------
# CASE 4: Wrong magic is rejected. Random/foreign bytes must not be accepted
#         as one of our messages.
# ---------------------------------------------------------------------------
def test_bad_magic_is_rejected():
    garbage = b"XXXX" + b"\x00" * 60
    with pytest.raises(ValueError):
        protocol.unpack(garbage)


# ---------------------------------------------------------------------------
# CASE 5: Truncated message is rejected. If not all the ciphertext arrived,
#         unpack must refuse rather than return half a message.
# ---------------------------------------------------------------------------
def test_truncated_message_is_rejected():
    key = crypto_core.generate_key()
    nonce, ciphertext, tag = crypto_core.encrypt(b"hello", key)
    wire = protocol.pack(key, nonce, ciphertext, tag)

    chopped = wire[:-5]  # drop the last 5 bytes
    with pytest.raises(ValueError):
        protocol.unpack(chopped)
