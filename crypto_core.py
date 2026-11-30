"""
crypto_core.py
==============

The encryption engine for the whole project. The Sender, the Receiver, and even
the Man-in-the-Middle all import these functions.

We use AES-256 in GCM mode. Three words to understand:

  * AES   : the encryption algorithm (turns readable data into scrambled bytes).
            It is a SYMMETRIC BLOCK CIPHER -- same key for encrypt & decrypt,
            working on 128-bit (16-byte) blocks arranged in a 4x4 "state" matrix.
            (Chapter 06 slides 39-40.) Internally, each round applies the four
            transformations from the slides: SubBytes, ShiftRows, MixColumns,
            AddRoundKey (slides 43-53). We call a vetted library instead of
            hand-coding those steps -- but it IS the exact algorithm the slides
            describe.
  * 256   : the key length in bits (32 bytes). Per the slides' table, the key
            size sets the number of rounds: 128->10, 192->12, 256->14 rounds
            (slides 41-42). We use 256-bit = 14 rounds, the strongest option
            (slide 55: secure even against quantum computers).
  * GCM   : the "mode of operation". The slides encrypt a single 16-byte block;
            a real file is thousands of blocks, so a mode is needed to apply AES
            across all of them. GCM does two jobs at once:
              1. Confidentiality  -> nobody without the key can read the data.
              2. Authentication   -> if even ONE byte is changed, decryption fails.
            Job #2 is why GCM also produces a "tag" (a fingerprint of the data).

Three pieces of data flow through this module:

  * key   (32 bytes) : the secret. Whoever has it can both encrypt AND decrypt.
  * nonce (12 bytes) : a "number used once". NOT secret, but must be different
                       for every message encrypted with the same key.
  * tag   (16 bytes) : the integrity fingerprint GCM creates during encryption.
                       The receiver re-checks it to detect tampering.
"""

from Crypto.Cipher import AES, DES
from Crypto.Random import get_random_bytes

# --- fixed sizes, in bytes (these match the wire protocol in PROJECT_PLAN.md) ---
KEY_SIZE = 32    # 256-bit AES key -> AES-256 = 14 rounds (slides 41-42)
NONCE_SIZE = 12  # 96-bit nonce  (the recommended size for GCM)
TAG_SIZE = 16    # 128-bit authentication tag (the fixed wire field)
DES_KEY_SIZE = 8  # 64-bit DES key (only 56 bits are effective: the weak cipher)
DES_TAG_SIZE = 8  # DES-EAX tag is one block (8 bytes); padded to TAG_SIZE on wire

# Which cipher a message uses. The sender chooses; the byte travels in the header
# so the receiver and the MITM both know how to decrypt.
CIPHER_AES = 0   # AES-256-GCM  — strong, modern (the project's default)
CIPHER_DES = 1   # DES in EAX   — the weak 56-bit cipher from the article;
                 #                brute-forceable, kept to demonstrate that.
CIPHER_NAMES = {CIPHER_AES: "AES-256-GCM", CIPHER_DES: "DES-56 (weak)"}


def generate_key(cipher: int = CIPHER_AES) -> bytes:
    """Create a fresh random key, returned as a 32-byte field for the wire.

    For DES only the first 8 bytes are the real key (the rest are padding), so
    the on-the-wire key field is always 32 bytes regardless of cipher.
    """
    if cipher == CIPHER_DES:
        return get_random_bytes(DES_KEY_SIZE) + b"\x00" * (KEY_SIZE - DES_KEY_SIZE)
    return get_random_bytes(KEY_SIZE)


def _cipher_obj(key: bytes, nonce: bytes, cipher: int):
    """Build the right cipher object for `cipher`, slicing the key to size."""
    if cipher == CIPHER_DES:
        return DES.new(key[:DES_KEY_SIZE], DES.MODE_EAX, nonce=nonce,
                       mac_len=DES_TAG_SIZE)
    return AES.new(key[:KEY_SIZE], AES.MODE_GCM, nonce=nonce)


def encrypt(plaintext: bytes, key: bytes, cipher: int = CIPHER_AES) -> tuple[bytes, bytes, bytes]:
    """Encrypt `plaintext` with `key` using `cipher`.

    Returns (nonce, ciphertext, tag). Both AES-GCM and DES-EAX produce a nonce
    and an authentication tag, so the wire format is identical for either.
    """
    nonce = get_random_bytes(NONCE_SIZE)          # new random nonce every time
    c = _cipher_obj(key, nonce, cipher)
    ciphertext, tag = c.encrypt_and_digest(plaintext)  # scramble + fingerprint
    tag = tag.ljust(TAG_SIZE, b"\x00")[:TAG_SIZE]   # pad DES's short tag to 16
    return nonce, ciphertext, tag


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes,
            cipher: int = CIPHER_AES) -> bytes:
    """Reverse of encrypt(): turn the scrambled bytes back into the original.

    decrypt_and_verify() checks the tag first. If anything was altered in
    transit, it raises ValueError instead of returning garbage.
    """
    c = _cipher_obj(key, nonce, cipher)
    if cipher == CIPHER_DES:
        tag = tag[:DES_TAG_SIZE]        # strip the wire padding back to 8 bytes
    return c.decrypt_and_verify(ciphertext, tag)  # raises ValueError if tampered


# -------------------------------------------------------------------------
# A tiny self-demo so you can SEE it work:  run `python crypto_core.py`
# -------------------------------------------------------------------------
if __name__ == "__main__":
    message = b"Hello, this is a secret voice message!"
    print("1. Original message :", message)

    key = generate_key()
    print("2. Random key (hex) :", key.hex())

    nonce, ciphertext, tag = encrypt(message, key)
    print("3. Encrypted (hex)  :", ciphertext.hex())
    print("   nonce (hex)      :", nonce.hex())
    print("   tag   (hex)      :", tag.hex())

    recovered = decrypt(key, nonce, ciphertext, tag)
    print("4. Decrypted back   :", recovered)
    print("   Matches original?:", recovered == message)
