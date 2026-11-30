#!/usr/bin/env python3
"""
brute_force_demo.py  --  breaking encryption by brute force (CS401 discussion).

This script demonstrates, with real timings, WHY some encryption falls to brute
force and some does not. It backs up the project's conclusion: strong encryption
(AES-256) is not broken by brute force -- the weakness is always a short KEY or a
guessable PASSWORD.

It shows three things:

  TECHNIQUE 1 — DES (a deliberately weak, 56-bit cipher).
      We brute-force a DES key. DES's 56-bit key was shown to be too small: the
      EFF's "Deep Crack" machine (1998) recovered a DES key in 56 hours, and by
      1999 distributed.net + EFF did it in 22h15m. We reproduce the *method* on a
      reduced key space so it finishes in seconds, then extrapolate to full DES.
      (Ref: EFF DES Cracker / "Cracking DES", O'Reilly 1998.)

  TECHNIQUE 2 — AES with a WEAK PASSWORD (a dictionary attack).
      Here AES-256 is used correctly, but the key is derived from a human password
      with PBKDF2. If that password is guessable, an attacker recovers it from a
      word list -- exactly how password-protected ZIP/Office/PDF files fall.
      (Ref: Hranicky et al., "Experimental Evaluation of Password Recovery in
      Encrypted Documents", SciTePress 2016.)

  CONTRAST — AES-256 with a RANDOM key.
      Brute-forcing a full 256-bit key is physically impossible. We print the
      numbers so the gap is obvious.

Only needs pycryptodome (already in the project) + the standard library.
"""

import os
import time

from Crypto.Cipher import AES, DES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes

_HERE = os.path.dirname(os.path.abspath(__file__))
WORDLIST = os.path.join(_HERE, "wordlist.txt")


def rule(title):
    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)


def human_time(seconds):
    """Turn a huge number of seconds into readable units."""
    units = [("years", 31_557_600), ("days", 86_400), ("hours", 3600),
             ("minutes", 60), ("seconds", 1)]
    for name, size in units:
        if seconds >= size:
            return f"{seconds / size:,.1f} {name}"
    return f"{seconds:.2g} seconds"


# ---------------------------------------------------------------------------
# TECHNIQUE 1 — brute force a DES key (weak 56-bit cipher)
# ---------------------------------------------------------------------------
def demo_des_bruteforce(unknown_bits=20):
    rule("TECHNIQUE 1 — DES (56-bit key): brute force a reduced key space")
    print("DES uses a 56-bit key. That was broken in practice by the EFF's")
    print("'Deep Crack' in 1998 (56 hours). We show the SAME method here, but we")
    print(f"only leave the last {unknown_bits} bits unknown so it finishes quickly,")
    print("then extrapolate to the full 56-bit key.\n")

    # A known plaintext/ciphertext pair -- the classic "known-plaintext attack".
    known_plaintext = b"ATTACK!!"            # 8 bytes = one DES block
    secret_key = get_random_bytes(8)         # real 8-byte DES key
    ciphertext = DES.new(secret_key, DES.MODE_ECB).encrypt(known_plaintext)

    # The attacker knows all key bytes EXCEPT the lowest `unknown_bits`.
    fixed = int.from_bytes(secret_key, "big") & ~((1 << unknown_bits) - 1)
    space = 1 << unknown_bits
    print(f"[*] searching {space:,} candidate keys for a match…")

    t0 = time.time()
    found = None
    for i in range(space):
        cand = (fixed | i).to_bytes(8, "big")
        if DES.new(cand, DES.MODE_ECB).encrypt(known_plaintext) == ciphertext:
            found = cand
            break
    dt = time.time() - t0

    tried = i + 1
    rate = tried / dt if dt else tried
    # DES ignores the low parity bit of each byte, so the recovered key may
    # differ from the original in those bits yet still decrypt perfectly -- which
    # is the real test of a successful break.
    decrypts_ok = DES.new(found, DES.MODE_ECB).decrypt(ciphertext) == known_plaintext
    print(f"[+] KEY FOUND after {tried:,} tries in {dt:.2f}s "
          f"({rate:,.0f} keys/sec)")
    print(f"    recovered key = {found.hex()}  (decrypts the message: {decrypts_ok})")
    full = 2 ** 56 / rate
    print(f"\n[=] At this Python rate, the FULL 2^56 DES key space would take")
    print(f"    ~{human_time(full)} on one core. Deep Crack's custom hardware did")
    print("    it in 56 hours in 1998 -- which is exactly why DES was retired.")


# ---------------------------------------------------------------------------
# TECHNIQUE 2 — AES-256 with a weak password (dictionary attack)
# ---------------------------------------------------------------------------
def demo_aes_password_dictionary():
    rule("TECHNIQUE 2 — AES-256 with a WEAK PASSWORD: dictionary attack")
    print("AES-256 is used correctly here. The catch: the key is derived from a")
    print("human-chosen PASSWORD (PBKDF2). If the password is guessable, the")
    print("attacker just tries a word list -- the cipher is never 'broken'.\n")

    if not os.path.exists(WORDLIST):
        print(f"[!] word list not found at {WORDLIST}; skipping.")
        return
    with open(WORDLIST) as f:
        words = [w.strip() for w in f if w.strip()]

    # The victim encrypts a secret using a password from the list.
    true_password = "eyadmg8910"
    salt = get_random_bytes(16)
    key = PBKDF2(true_password, salt, dkLen=32, count=200_000,
                 hmac_hash_module=SHA256)
    cipher = AES.new(key, AES.MODE_GCM)
    secret = b"Transfer $10,000 to account 55512345"
    ct, tag = cipher.encrypt_and_digest(secret)
    nonce = cipher.nonce
    print(f"[*] captured an AES-256-GCM blob ({len(ct)} bytes). Trying "
          f"{len(words):,} passwords…\n")

    t0 = time.time()
    recovered = None
    for n, guess in enumerate(words, 1):
        k = PBKDF2(guess, salt, dkLen=32, count=200_000,
                   hmac_hash_module=SHA256)
        try:
            pt = AES.new(k, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ct, tag)
            recovered = (guess, pt)
            print(f"    [{n:>3}/{len(words)}] {guess:<16} ✔  PASSWORD FOUND")
            break
        except ValueError:
            print(f"    [{n:>3}/{len(words)}] {guess:<16} ✗")
    dt = time.time() - t0

    if recovered:
        guess, pt = recovered
        print(f"\n[+] cracked in {dt:.2f}s after {n} guesses")
        print(f"    password  = {guess!r}")
        print(f"    decrypted = {pt.decode(errors='replace')!r}")
    else:
        print(f"\n[!] password not in the list ({dt:.2f}s) — a strong password resists this.")
    print("\n[=] AES was NOT broken. The WEAK PASSWORD was. Fixes: long random")
    print("    passphrases + a slow KDF (PBKDF2/scrypt/Argon2) to make each guess costly.")


# ---------------------------------------------------------------------------
# CONTRAST — full AES-256 key brute force is physically impossible
# ---------------------------------------------------------------------------
def demo_aes_key_infeasible():
    rule("CONTRAST — brute-forcing a full AES-256 key is impossible")
    # Benchmark how fast we can test AES keys, then compute the time for 2^256.
    key = get_random_bytes(32)
    ct = AES.new(key, AES.MODE_ECB).encrypt(b"A" * 16)
    t0 = time.time()
    tries = 200_000
    for _ in range(tries):
        AES.new(get_random_bytes(32), AES.MODE_ECB).encrypt(b"A" * 16)
    rate = tries / (time.time() - t0)
    print(f"[*] this machine tests ~{rate:,.0f} AES keys/sec (one core).")
    for bits in (56, 128, 256):
        secs = 2 ** bits / rate
        print(f"    2^{bits:<3} keys  ->  ~{human_time(secs)}")
    print("\n[=] 2^256 dwarfs the age of the universe (~1.4e10 years) by ~50 orders")
    print("    of magnitude. No computer, present or future, brute-forces AES-256.")
    print("    That is why our project's attack does NOT brute-force AES — it steals")
    print("    the key, which the sender transmits in the clear. Same lesson, from")
    print("    the other side: encryption strength is useless if the key leaks.")


def main():
    print("CS401 — Breaking encryption by brute force: what works and what doesn't")
    demo_des_bruteforce(unknown_bits=int(os.environ.get("DES_BITS", "20")))
    demo_aes_password_dictionary()
    demo_aes_key_infeasible()
    print("\nDone. See the module docstring for the cited papers.")


if __name__ == "__main__":
    main()
