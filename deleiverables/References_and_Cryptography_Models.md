# CS401 — References & Cryptography Models (deliverable companion)

These map directly to the rubric items. Full discussion is in **CS401_MITM_Paper.docx**
(Section II – Related Work, Section III – Cryptography Models).

---

## Related Articles / References  *(Rubric: Related Article(s) — 1 Mark)*

1. D. Plummer, *An Ethernet Address Resolution Protocol*, RFC 826, IETF, 1982. — ARP has no authentication, which is what makes ARP cache poisoning possible.
2. A. M. Morsy and D. Nashat, "D-ARP: An Efficient Scheme to Detect and Prevent ARP Spoofing," *IEEE Access*, vol. 10, pp. 49142–49153, 2022. — Detection/prevention of ARP-spoofing MITM.
3. NIST, *Advanced Encryption Standard (AES)*, FIPS PUB 197, 2001. — The AES cipher we use.
4. M. Dworkin, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, NIST SP 800-38D, 2007. — AES-GCM authenticated encryption (confidentiality + integrity tag).
5. D. McGrew and J. Viega, "The Security and Performance of the Galois/Counter Mode (GCM)," *INDOCRYPT*, LNCS 3348, pp. 343–355, 2004. — Security analysis of GCM.
6. Electronic Frontier Foundation, *Cracking DES*, O'Reilly, 1998. — "Deep Crack" brute-forced the 56-bit DES key in 56 hours; why DES is weak.
7. R. Hranický et al., "Experimental Evaluation of Password Recovery in Encrypted Documents," *ICISSP*, SciTePress, 2016. — The password/KDF is usually the weak point, not the cipher.
8. S. Oei, Y. Suyanto, and R. Pulungan, "A Comprehensive Approach for Detecting and Handling MitM-ARP Spoofing Attacks," *IEEE Access*, vol. 13, pp. 115503–115519, 2025. — Recent (post-2024) host+router MitM-ARP detection/mitigation; reverts diverted routes and prevents credential sniffing.

---

## Cryptography Models (based on the articles above)  *(Rubric: Cryptography Models — 2 Marks)*

### 1. AES-256-GCM — Authenticated Encryption (AEAD)  — refs [3], [4], [5]
- **Cipher:** AES, a symmetric block cipher on 128-bit blocks, 256-bit key, 14 rounds (SubBytes, ShiftRows, MixColumns, AddRoundKey).
- **Confidentiality:** GCM runs AES in counter mode → a keystream that hides the data.
- **Integrity/authenticity:** GCM computes a 128-bit tag using a Galois-field hash; decryption verifies the tag first, so any 1-bit change fails.
- **Security assumptions:** the key must stay **secret** and each (key, nonce) pair must be **unique**. Our project breaks the first assumption on purpose (key sent in the clear).
- **Strength:** 2²⁵⁶ keys → brute force is infeasible.

### 2. DES — a weak symmetric cipher (for contrast)  — ref [6]
- Effective **56-bit** key → key space 2⁵⁶ ≈ 7.2×10¹⁶.
- Small enough to exhaust: EFF's "Deep Crack" recovered a key in **56 hours (1998)**.
- Included so the sender can pick DES and show brute force succeeds where it fails against AES-256.

### 3. The threat model + the *missing* model: sender authentication  — refs [1], [2], [7], [8]
- **Attacker:** active on-path adversary (reads/drops/injects) after ARP poisoning [1], [2], [8].
- **What's sound:** confidentiality (AES-GCM).
- **What's missing:** nothing cryptographically binds a message to the **sender's identity**. GCM's tag only proves the message came from *someone with the key* — which, once the key leaks, includes the attacker.
- **Correct additional model:** an asymmetric **digital signature** (RSA/ECDSA) — sender signs with a private key the attacker can't get; receiver verifies with the sender's public key. A stolen symmetric key cannot forge a signature.
- Related finding [7]: where keys come from passwords, weak passwords + fast KDFs are the real break — use PBKDF2/scrypt/Argon2.

---

### One-line takeaway
AES-256-GCM is never broken; the system fails because the **key is exposed** and there is **no sender authentication**. Confidentiality and authenticity are independent properties — a system needs **both**.
