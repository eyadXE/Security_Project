// IEEE-format conference paper for the CS401 MITM voice-interception project.
const docx = require("docx");
const {
  Document, Packer, Paragraph, TextRun, HeadingLevel, AlignmentType,
  SectionType, PageNumber, Footer, BorderStyle,
} = docx;
const fs = require("fs");

// ---- helpers ---------------------------------------------------------------
const TNR = "Times New Roman";
function body(text, opts = {}) {
  return new Paragraph({
    alignment: AlignmentType.JUSTIFIED,
    spacing: { after: 80, line: 240 },
    indent: { firstLine: 220 },
    children: [new TextRun({ text, font: TNR, size: 20, ...opts })],
  });
}
function plain(text, opts = {}) {
  return new Paragraph({
    alignment: AlignmentType.JUSTIFIED,
    spacing: { after: 80, line: 240 },
    children: [new TextRun({ text, font: TNR, size: 20, ...opts })],
  });
}
function h1(num, text) {
  return new Paragraph({
    alignment: AlignmentType.CENTER,
    spacing: { before: 160, after: 80 },
    keepNext: true,
    children: [new TextRun({ text: `${num}. ${text}`, font: TNR, size: 20,
      allCaps: true, bold: false })],
  });
}
function h2(text) {
  return new Paragraph({
    spacing: { before: 100, after: 60 }, keepNext: true,
    children: [new TextRun({ text, font: TNR, size: 20, italics: true })],
  });
}
function bullet(text) {
  return new Paragraph({
    alignment: AlignmentType.JUSTIFIED, spacing: { after: 40, line: 240 },
    bullet: { level: 0 },
    children: [new TextRun({ text, font: TNR, size: 20 })],
  });
}
function ref(n, text) {
  return new Paragraph({
    alignment: AlignmentType.JUSTIFIED, spacing: { after: 40, line: 230 },
    indent: { left: 260, hanging: 260 },
    children: [new TextRun({ text: `[${n}] ${text}`, font: TNR, size: 18 })],
  });
}

// ---- single-column header block (title + authors + abstract) --------------
const headerChildren = [
  new Paragraph({
    alignment: AlignmentType.CENTER, spacing: { after: 80 },
    children: [new TextRun({
      text: "Interception and Forgery of Encrypted Voice Messages over a Wireless LAN: A Practical Man-in-the-Middle Demonstration",
      font: TNR, size: 40 })],
  }),
  new Paragraph({
    alignment: AlignmentType.CENTER, spacing: { after: 40 },
    children: [new TextRun({ text: "Eyad Magdy", font: TNR, size: 22 })],
  }),
  new Paragraph({
    alignment: AlignmentType.CENTER, spacing: { after: 0 },
    children: [new TextRun({ text: "Faculty of Computer Science, October University for Modern Sciences and Arts (MSA University)", font: TNR, size: 18, italics: true })],
  }),
  new Paragraph({
    alignment: AlignmentType.CENTER, spacing: { after: 160 },
    children: [new TextRun({ text: "CS401 — Network & Information Security • Cairo, Egypt", font: TNR, size: 18, italics: true })],
  }),
  new Paragraph({
    alignment: AlignmentType.JUSTIFIED, spacing: { after: 100 },
    children: [
      new TextRun({ text: "Abstract—", font: TNR, size: 18, bold: true, italics: true }),
      new TextRun({ text:
        "This paper presents the design, implementation, and evaluation of a practical man-in-the-middle (MITM) attack against an encrypted voice-messaging system, built to demonstrate a fundamental cryptographic principle: encryption provides confidentiality but not, by itself, authenticity. A three-node testbed (sender, receiver, attacker) exchanges AES-256-GCM-encrypted voice over TCP on an isolated wireless LAN. Because the symmetric key is transmitted in the clear within the message header—a deliberate design weakness representative of key-distribution failures—an attacker positioned on the path via ARP cache poisoning can decrypt every message (a passive attack) and, more seriously, re-encrypt a fabricated message with the stolen key so that it passes the receiver’s integrity check and is accepted as genuine (an active attack). We additionally contrast a strong cipher (AES-256) with a historically weak one (56-bit DES) to show why brute force breaks one and not the other, and we implement voice synthesis/cloning to make the forged message convincing. The work confirms that an authenticated-encryption tag protects integrity only while the key stays secret, and that per-sender digital signatures are required to bind a message to its origin. All interception, decryption, and forgery steps are fully functional; the forged message is accepted by the receiver with no indication of tampering.",
        font: TNR, size: 18, italics: true })],
  }),
  new Paragraph({
    alignment: AlignmentType.JUSTIFIED, spacing: { after: 160 },
    children: [
      new TextRun({ text: "Index Terms—", font: TNR, size: 18, bold: true, italics: true }),
      new TextRun({ text: "man-in-the-middle, ARP spoofing, AES-GCM, authenticated encryption, DES, brute-force attack, key distribution, digital signatures, voice cloning.",
        font: TNR, size: 18, italics: true })],
  }),
];

// ---- two-column body -------------------------------------------------------
const bodyChildren = [];
const P = (...a) => bodyChildren.push(...a);

P(h1("I", "Introduction"));
P(body("Modern messaging applications rely on cryptography to protect the confidentiality of user communications. A common misconception, however, is that “encrypted” is synonymous with “secure.” Encryption hides the content of a message, but on its own it does not prove who sent the message or guarantee that the message was not replaced in transit. These are distinct security goals: confidentiality versus authenticity and integrity."));
P(body("This project demonstrates the gap between the two by building a complete, working voice-messaging system and then attacking it. A sender records a voice clip, encrypts it with AES-256 in Galois/Counter Mode (GCM), and transmits it over TCP to a receiver. An attacker machine uses Address Resolution Protocol (ARP) cache poisoning to insert itself on the communication path. The deliberate vulnerability under study is that the symmetric key is carried in the clear inside the message header—a stand-in for the many real systems that have failed at secure key distribution. We show that this single weakness collapses both confidentiality (the attacker reads every message) and authenticity (the attacker forges new messages the receiver cannot distinguish from genuine ones)."));
P(body("The contributions of this work are: (i) a reproducible three-laptop testbed for an ARP-spoofing MITM against an encrypted application-layer protocol; (ii) a side-by-side comparison of AES-256 and 56-bit DES under brute-force analysis; (iii) a working active attack that re-encrypts a forged, voice-cloned message with the stolen key; and (iv) a clear articulation of the defensive lesson and the digital-signature countermeasure that closes the gap."));

P(h1("II", "Related Work"));
P(body("ARP was designed without authentication, which makes ARP cache poisoning a classic enabler of MITM attacks on local networks [1]. Morsy and Nashat propose D-ARP, a detection scheme compatible with the original protocol that identifies ARP-spoofing-based MITM with very low false-positive and false-negative rates [2]; such detection mechanisms are the practical defence against the positioning step used in this paper. More recently, Oei et al. present a comprehensive MitM-ARP detection and handling approach that combines host-side RTT anomaly detection, static entries, and router-side DHCP-leases and “reply-only” ARP mode to revert diverted routes and prevent credential sniffing [8]."));
P(body("For the cryptography itself, AES is the symmetric block cipher standardized by NIST in FIPS 197 [3], and GCM is the authenticated-encryption mode specified in NIST SP 800-38D [4], which simultaneously provides confidentiality and an integrity tag. The security and performance of GCM were analysed by McGrew and Viega [5]. Crucially, GCM’s guarantees hold only under correct key management and unique nonces; a disclosed key or a reused nonce voids them."));
P(body("The fragility of short keys is well established: the Electronic Frontier Foundation’s “Deep Crack” machine exhaustively searched the 56-bit DES key space in 1998, recovering a key in 56 hours [6], which motivated the migration to AES. Where keys are derived from human passwords, Hranický et al. show that dictionary and rule-based attacks recover weak passwords from encrypted documents efficiently [7]—the cipher is rarely the weak point; the key or password is."));

P(h1("III", "Cryptography Models"));
P(body("The system combines three cryptographic models, each chosen to illustrate a specific property."));
P(h2("A. AES-256-GCM: Authenticated Encryption"));
P(body("AES is a symmetric block cipher operating on 128-bit blocks with a 256-bit key, applying 14 rounds of SubBytes, ShiftRows, MixColumns, and AddRoundKey [3]. GCM wraps AES in a counter-mode stream for confidentiality and computes a 128-bit authentication tag over a Galois-field hash for integrity [4], [5]. Decryption verifies the tag before releasing plaintext, so any single-bit modification of the ciphertext, nonce, or tag causes verification to fail. This is authenticated encryption with associated data (AEAD). Its security rests on two assumptions: the key is secret, and each (key, nonce) pair is used once."));
P(h2("B. DES: A Weak Symmetric Cipher"));
P(body("DES is included as a contrasting model. It uses an effective 56-bit key, which defines a key space of 2^56 ≈ 7.2×10^16 keys—small enough to be exhausted by dedicated hardware [6]. In our implementation the sender may choose DES to show that the same plaintext protected by a weak cipher is recoverable by brute force, whereas AES-256 (2^256 keys) is not."));
P(h2("C. The Threat Model and the Missing Model: Authentication"));
P(body("The attacker is an active on-path adversary with the ability to read, drop, and inject packets after ARP poisoning. The system’s confidentiality model (AES-GCM) is sound, but the design omits an origin-authentication model: nothing cryptographically binds a message to the identity of its sender. GCM’s tag authenticates the message to whoever holds the key—and in this system the attacker does. The correct additional model is an asymmetric digital signature (e.g., RSA or ECDSA): the sender signs with a private key the attacker cannot obtain, and the receiver verifies with the sender’s public key, so a stolen symmetric key no longer suffices to forge a message."));

P(h1("IV", "System Design and Threat Model"));
P(body("The testbed comprises three nodes on one isolated wireless LAN: a Sender and a Receiver (the victims) and a Man-in-the-Middle (the attacker). Each encrypted message is serialized with a fixed wire format: a 58-byte header containing a magic value, a version byte, a cipher-identifier byte, the 32-byte key field, a 12-byte nonce, and an 8-byte payload length, followed by the ciphertext and the 16-byte authentication tag."));
P(plain("The deliberate weakness is the presence of the key in the header. In a correct system the key would be established out of band or via an authenticated key-exchange; here it is exposed to anyone on the path, modelling a key-distribution failure."));

P(h1("V", "Methodology and Implementation"));
P(body("The system is implemented in Python using the PyCryptodome library for cryptographic primitives and a Streamlit web interface for the attacker console. The attack proceeds in five phases."));
P(h2("A. Network Access"));
P(body("The attacker first obtains access to the wireless network. A dictionary attack against a captured/weak Wi-Fi password is demonstrated, after which the attacker joins the LAN and obtains an IP address."));
P(h2("B. Becoming the Man-in-the-Middle (ARP Spoofing)"));
P(body("Using bettercap, the attacker sends forged ARP replies so that the sender maps the receiver’s IP to the attacker’s MAC address and vice-versa. Critically, internal (client-to-client) spoofing is enabled so that intra-LAN traffic—not merely gateway-bound traffic—is redirected. With IP forwarding and an iptables redirect in place, the sender’s TCP stream is transparently delivered to the attacker’s interception proxy, which recovers the original destination to relay transparently."));
P(h2("C. Passive Attack: Decryption"));
P(body("The proxy parses the header, reads the in-clear key, and decrypts the payload with AES-GCM. The attacker thus hears every message while, in eavesdrop mode, the receiver still receives the original—an undetectable passive compromise of confidentiality."));
P(h2("D. Active Attack: Forgery"));
P(body("In cut mode the attacker withholds the original and instead constructs a replacement. The replacement audio is encrypted with the same stolen key and a fresh nonce, producing a valid GCM tag. The receiver verifies the tag successfully and accepts the fabricated message as authentic—a complete break of integrity/authenticity in the absence of sender authentication."));
P(h2("E. Voice Synthesis and Cloning"));
P(body("To make forgeries convincing, the attacker can synthesize speech in the sender’s voice from typed text (neural text-to-speech conditioned on the intercepted audio) or convert the attacker’s own recording into the sender’s voice. The forged message therefore matches both the cryptographic format and the perceived speaker."));

P(h1("VI", "Experimental Results"));
P(body("On the three-laptop testbed the attack succeeded end to end. ARP poisoning with internal spoofing enabled redirected the sender’s traffic through the attacker, confirmed by inspecting the victim’s ARP table (the receiver’s IP resolved to the attacker’s MAC) and by packet capture. The passive attack recovered the AES-256 key from every header and decrypted the audio with no errors. The active attack delivered a forged, re-encrypted message that the receiver accepted as genuine with no warning."));
P(body("The cipher comparison confirmed the theory: a reduced-key-space DES search recovered a working key in seconds and extrapolates to the historical 56-hour full-DES result [6], while the analogous brute force against AES-256 is computationally infeasible (2^256 keys). Reinforcing [7], the only practical “break” of AES occurs when the key is derived from a weak, guessable password—not against the cipher itself."));
P(body("A notable practical finding is that ARP-spoofing MITM is mitigated by Wi-Fi access-point client isolation, which is enabled by default on mobile hotspots and many routers. Where client isolation is active, on-path redirection fails—an illustration that a network-layer control can neutralize the positioning step, consistent with the detection/prevention literature [1], [2]."));

P(h1("VII", "Discussion"));
P(body("The results isolate the precise failure. AES-256-GCM is not broken; brute force does not succeed; the nonce discipline is respected. The system falls solely because the key is exposed and because no mechanism authenticates the sender. GCM’s integrity tag answers the question “was this message produced by someone holding the key?”—which, once the key leaks, includes the attacker. It cannot answer “was this message produced by the legitimate sender?” Confidentiality and authenticity are therefore independent properties, and a system can satisfy one while completely failing the other."));

P(h1("VIII", "Countermeasures and Future Work"));
P(bullet("Secure key management: never transmit the symmetric key in the clear; establish it via an authenticated key-exchange (e.g., ephemeral Diffie-Hellman) so an on-path attacker cannot learn it."));
P(bullet("Per-sender digital signatures: each sender signs messages with a private key (RSA/ECDSA); the receiver verifies with the sender’s public key. A stolen symmetric key cannot forge a signature, so the active attack is detected and rejected."));
P(bullet("Network-layer defences: dynamic ARP inspection, DHCP snooping, static ARP entries, or detection schemes such as D-ARP [2] and the host/router mitigation approach of Oei et al. [8]; client isolation on the access point."));
P(bullet("Strong ciphers and key derivation: AES-256 over legacy DES, and slow memory-hard KDFs (PBKDF2/scrypt/Argon2) for any password-derived key [7]."));

P(h1("IX", "Conclusion"));
P(body("We built and attacked an encrypted voice-messaging system to show, concretely, that encryption guarantees confidentiality but not authenticity. With the symmetric key exposed in transit, an ARP-spoofing man-in-the-middle decrypted every message and forged new ones that the receiver accepted without question. The defence is not a stronger cipher—AES-256-GCM was never broken—but correct key management and cryptographic sender authentication through digital signatures."));

// References
P(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 160, after: 80 },
  children: [new TextRun({ text: "References", font: TNR, size: 20, allCaps: true })] }));
P(ref(1, "D. Plummer, “An Ethernet Address Resolution Protocol,” RFC 826, IETF, 1982."));
P(ref(2, "A. M. Morsy and D. Nashat, “D-ARP: An Efficient Scheme to Detect and Prevent ARP Spoofing,” IEEE Access, vol. 10, pp. 49142–49153, 2022."));
P(ref(3, "National Institute of Standards and Technology, “Advanced Encryption Standard (AES),” FIPS PUB 197, 2001."));
P(ref(4, "M. Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” NIST SP 800-38D, 2007."));
P(ref(5, "D. McGrew and J. Viega, “The Security and Performance of the Galois/Counter Mode (GCM) of Operation,” in Progress in Cryptology – INDOCRYPT, LNCS 3348, pp. 343–355, 2004."));
P(ref(6, "Electronic Frontier Foundation, Cracking DES: Secrets of Encryption Research, Wiretap Politics & Chip Design. O’Reilly, 1998."));
P(ref(7, "R. Hranický, P. Matůš, O. Ryšavý, et al., “Experimental Evaluation of Password Recovery in Encrypted Documents,” in Proc. ICISSP, SciTePress, 2016."));
P(ref(8, "S. Oei, Y. Suyanto, and R. Pulungan, “A Comprehensive Approach for Detecting and Handling MitM-ARP Spoofing Attacks,” IEEE Access, vol. 13, pp. 115503–115519, 2025."));

// ---- document --------------------------------------------------------------
const doc = new Document({
  creator: "CS401",
  styles: { default: {
    document: { run: { font: TNR, size: 20 } },
    heading1: { run: { font: TNR, size: 20 }, paragraph: { spacing: { before: 160, after: 80 }, keepNext: true } },
    heading2: { run: { font: TNR, size: 20, italics: true }, paragraph: { spacing: { before: 100, after: 60 }, keepNext: true } },
  } },
  sections: [
    { // single-column header
      properties: { column: { count: 1 },
        page: { size: { width: 12240, height: 15840 },
          margin: { top: 1080, bottom: 1080, left: 1080, right: 1080 } } },
      children: headerChildren,
    },
    { // two-column body (continuous so it flows on the same page)
      properties: { type: SectionType.CONTINUOUS, column: { count: 2, space: 480 },
        page: { size: { width: 12240, height: 15840 },
          margin: { top: 1080, bottom: 1080, left: 1080, right: 1080 } } },
      children: bodyChildren,
    },
  ],
});

Packer.toBuffer(doc).then((buf) => {
  fs.writeFileSync(__dirname + "/CS401_MITM_Paper.docx", buf);
  console.log("wrote CS401_MITM_Paper.docx");
});
