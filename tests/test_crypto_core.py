"""
test_crypto_core.py
===================

Unit tests for crypto_core.py (the rubric asks for >= 5 case studies).

How to read a test:
  * Each function named `test_...` is one case. pytest runs them all.
  * `assert <something true>`  -> the test passes.
  * `with pytest.raises(ValueError):` -> the test passes ONLY IF the code
    inside raises a ValueError. We use this to prove that bad input is rejected.

Run them with:   uv run pytest -v
"""

import pytest

import crypto_core


# ---------------------------------------------------------------------------
# CASE 1: Round-trip. Encrypt then decrypt must return the ORIGINAL message.
#         This is the most important correctness test.
# ---------------------------------------------------------------------------
def test_round_trip_returns_original():
    message = b"Secret voice message for CS401"
    key = crypto_core.generate_key()

    nonce, ciphertext, tag = crypto_core.encrypt(message, key)
    recovered = crypto_core.decrypt(key, nonce, ciphertext, tag)

    assert recovered == message


# ---------------------------------------------------------------------------
# CASE 2: Key generation. A key must be exactly 32 bytes (256-bit, slide 42),
#         and two freshly generated keys must differ (proves randomness).
# ---------------------------------------------------------------------------
def test_generate_key_length_and_randomness():
    key1 = crypto_core.generate_key()
    key2 = crypto_core.generate_key()

    assert len(key1) == crypto_core.KEY_SIZE == 32  # 256-bit key
    assert key1 != key2                             # not the same every time


# ---------------------------------------------------------------------------
# CASE 3: Wrong key is rejected. Decrypting with a DIFFERENT key must fail,
#         not return garbage. This is GCM's authentication protecting us.
# ---------------------------------------------------------------------------
def test_wrong_key_is_rejected():
    message = b"Only the right key should open this"
    key = crypto_core.generate_key()
    wrong_key = crypto_core.generate_key()

    nonce, ciphertext, tag = crypto_core.encrypt(message, key)

    with pytest.raises(ValueError):
        crypto_core.decrypt(wrong_key, nonce, ciphertext, tag)


# ---------------------------------------------------------------------------
# CASE 4: Tamper detection (THE HIGHLIGHT). If an attacker flips even ONE byte
#         of the ciphertext, decryption must fail. This is exactly what stops
#         silent modification of the audio in transit (GCM integrity).
# ---------------------------------------------------------------------------
def test_tampered_ciphertext_is_rejected():
    message = b"This message must not be altered"
    key = crypto_core.generate_key()

    nonce, ciphertext, tag = crypto_core.encrypt(message, key)

    # Flip the first byte (XOR with 1 changes its lowest bit).
    tampered = bytes([ciphertext[0] ^ 0x01]) + ciphertext[1:]

    with pytest.raises(ValueError):
        crypto_core.decrypt(key, nonce, tampered, tag)


# ---------------------------------------------------------------------------
# CASE 5: Tampered TAG is rejected too. The integrity fingerprint itself is
#         protected -- an attacker cannot forge it.
# ---------------------------------------------------------------------------
def test_tampered_tag_is_rejected():
    message = b"The tag protects the whole message"
    key = crypto_core.generate_key()

    nonce, ciphertext, tag = crypto_core.encrypt(message, key)
    tampered_tag = bytes([tag[0] ^ 0x01]) + tag[1:]

    with pytest.raises(ValueError):
        crypto_core.decrypt(key, nonce, ciphertext, tampered_tag)


# ---------------------------------------------------------------------------
# CASE 6: Fresh nonce every time. Encrypting the SAME message twice must give
#         different ciphertext (because the nonce is random each call). This
#         hides whether two messages are identical -- "semantic security".
# ---------------------------------------------------------------------------
def test_same_message_encrypts_differently_each_time():
    message = b"Same words, different ciphertext"
    key = crypto_core.generate_key()

    nonce1, ct1, tag1 = crypto_core.encrypt(message, key)
    nonce2, ct2, tag2 = crypto_core.encrypt(message, key)

    assert nonce1 != nonce2
    assert ct1 != ct2
    # ...yet both still decrypt back to the same original:
    assert crypto_core.decrypt(key, nonce1, ct1, tag1) == message
    assert crypto_core.decrypt(key, nonce2, ct2, tag2) == message


# ---------------------------------------------------------------------------
# CASE 7: Large binary input (simulated audio). A 1-minute voice file is ~2 MB
#         of raw bytes, so prove the round-trip works on a big binary blob.
# ---------------------------------------------------------------------------
def test_large_binary_round_trip():
    import os

    fake_audio = os.urandom(2_000_000)  # ~2 MB of random bytes, like real audio
    key = crypto_core.generate_key()

    nonce, ciphertext, tag = crypto_core.encrypt(fake_audio, key)
    recovered = crypto_core.decrypt(key, nonce, ciphertext, tag)

    assert recovered == fake_audio


# ---------------------------------------------------------------------------
# CASE 8: Empty input. An edge case -- encrypting zero bytes should still work
#         and round-trip cleanly.
# ---------------------------------------------------------------------------
def test_empty_message_round_trip():
    message = b""
    key = crypto_core.generate_key()

    nonce, ciphertext, tag = crypto_core.encrypt(message, key)
    recovered = crypto_core.decrypt(key, nonce, ciphertext, tag)

    assert recovered == b""


# ---------------------------------------------------------------------------
# CASE 7: DES (the weak cipher) still round-trips. The sender can choose DES;
#         it must encrypt and decrypt correctly, just like AES.
# ---------------------------------------------------------------------------
def test_des_round_trip():
    message = b"meet me at the old bridge"
    key = crypto_core.generate_key(crypto_core.CIPHER_DES)
    nonce, ciphertext, tag = crypto_core.encrypt(message, key, crypto_core.CIPHER_DES)
    recovered = crypto_core.decrypt(key, nonce, ciphertext, tag, crypto_core.CIPHER_DES)
    assert recovered == message


# ---------------------------------------------------------------------------
# CASE 8: a DES key is only 8 bytes of real key material (56 effective bits) --
#         which is exactly why it is brute-forceable and AES-256 is not.
# ---------------------------------------------------------------------------
def test_des_key_is_small():
    key = crypto_core.generate_key(crypto_core.CIPHER_DES)
    assert len(key) == crypto_core.KEY_SIZE          # padded to 32 on the wire
    assert key[crypto_core.DES_KEY_SIZE:] == b"\x00" * (crypto_core.KEY_SIZE
                                                        - crypto_core.DES_KEY_SIZE)
