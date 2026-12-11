#!/usr/bin/env python3
"""CS401 MITM project — slide deck (9 slides)."""
import os
from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR

NAVY = RGBColor(0x0E, 0x1B, 0x2E)
BLUE = RGBColor(0x2D, 0x6C, 0xDF)
RED = RGBColor(0xD1, 0x3B, 0x3B)
GREEN = RGBColor(0x1E, 0x8E, 0x3E)
LIGHT = RGBColor(0xF4, 0xF6, 0xFA)
GREY = RGBColor(0x5A, 0x66, 0x75)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
BLANK = prs.slide_layouts[6]
SW, SH = prs.slide_width, prs.slide_height


def bg(slide, color):
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = color


def box(slide, l, t, w, h):
    return slide.shapes.add_textbox(Inches(l), Inches(t), Inches(w), Inches(h)).text_frame


def para(tf, text, size, color, bold=False, align=PP_ALIGN.LEFT, before=4, bullet=False, italic=False):
    p = tf.paragraphs[0] if (len(tf.paragraphs) == 1 and not tf.paragraphs[0].runs) else tf.add_paragraph()
    p.alignment = align
    p.space_before = Pt(before)
    p.space_after = Pt(2)
    r = p.add_run()
    r.text = ("•  " if bullet else "") + text
    r.font.size = Pt(size)
    r.font.bold = bold
    r.font.italic = italic
    r.font.color.rgb = color
    r.font.name = "Calibri"
    return p


def bar(slide, color=BLUE, h=0.18):
    s = slide.shapes.add_shape(1, 0, 0, SW, Inches(h))
    s.fill.solid(); s.fill.fore_color.rgb = color; s.line.fill.background()


def header(slide, title, idx):
    bar(slide)
    tf = box(slide, 0.6, 0.45, 12.1, 1.0)
    para(tf, title, 32, NAVY, bold=True)
    # slide number
    nf = box(slide, 12.4, 6.95, 0.8, 0.4)
    para(nf, str(idx), 12, GREY, align=PP_ALIGN.RIGHT)


def chip(slide, l, t, w, h, text, color, tcolor=WHITE, size=14):
    s = slide.shapes.add_shape(5, Inches(l), Inches(t), Inches(w), Inches(h))  # rounded rect
    s.fill.solid(); s.fill.fore_color.rgb = color; s.line.fill.background()
    tf = s.text_frame; tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf.paragraphs[0]; p.alignment = PP_ALIGN.CENTER
    r = p.add_run(); r.text = text; r.font.size = Pt(size); r.font.bold = True
    r.font.color.rgb = tcolor; r.font.name = "Calibri"
    return s


# ---- Slide 1: title -------------------------------------------------------
s = prs.slides.add_slide(BLANK); bg(s, NAVY)
bar(s, BLUE, 0.25)
tf = box(s, 1.0, 2.1, 11.3, 2.6)
para(tf, "Interception & Forgery of Encrypted Voice Messages", 40, WHITE, bold=True)
para(tf, "A Practical Man-in-the-Middle Demonstration", 26, RGBColor(0x9F,0xC0,0xFF), before=10)
tf2 = box(s, 1.0, 5.2, 11.3, 1.6)
para(tf2, "Eyad Magdy  —  MSA University", 20, WHITE, before=6)
para(tf2, "CS401 — Network & Information Security", 16, RGBColor(0xB8,0xC4,0xD6), before=4)
para(tf2, "Lesson: encryption gives confidentiality, not authenticity.", 16,
     RGBColor(0xFF,0xD1,0x6A), before=12, italic=True)

# ---- Slide 2: the problem -------------------------------------------------
s = prs.slides.add_slide(BLANK); bg(s, WHITE); header(s, "The Problem: “Encrypted” ≠ “Secure”", 2)
tf = box(s, 0.7, 1.7, 7.2, 5.2)
para(tf, "Encryption hides message content (confidentiality).", 20, NAVY, bullet=True, before=10)
para(tf, "It does NOT, by itself, prove who sent a message, or that it", 20, NAVY, bullet=True, before=10)
para(tf, "    wasn’t replaced in transit (authenticity + integrity).", 20, NAVY, before=2)
para(tf, "These are independent security goals.", 20, NAVY, bullet=True, before=10)
para(tf, "Our system deliberately sends the AES key in the clear —", 20, RED, bullet=True, before=10)
para(tf, "    modelling a real-world key-distribution failure.", 20, RED, before=2)
para(tf, "Result: an on-path attacker reads AND forges messages.", 20, RED, bullet=True, before=10)
chip(s, 8.5, 2.2, 4.0, 1.0, "Confidentiality ✓\n(AES-GCM)", GREEN)
chip(s, 8.5, 3.6, 4.0, 1.0, "Authenticity ✗\n(no signatures)", RED)
chip(s, 8.5, 5.0, 4.0, 1.2, "The gap this\nproject exploits", NAVY, RGBColor(0xFF,0xD1,0x6A))

# ---- Slide 3: architecture ------------------------------------------------
s = prs.slides.add_slide(BLANK); bg(s, WHITE); header(s, "System Architecture", 3)
chip(s, 0.8, 2.3, 3.2, 1.3, "SENDER\nrecord → encrypt", BLUE)
chip(s, 9.3, 2.3, 3.2, 1.3, "RECEIVER\ndecrypt → play", BLUE)
chip(s, 5.05, 4.7, 3.2, 1.3, "MITM (attacker)\nARP spoof", RED)
# arrows
a = s.shapes.add_connector(2, Inches(4.0), Inches(2.95), Inches(9.3), Inches(2.95))
a.line.color.rgb = GREY; a.line.width = Pt(2.25)
tf = box(s, 4.2, 2.45, 5.0, 0.5); para(tf, "AES-256-GCM over TCP :12347", 14, GREY, align=PP_ALIGN.CENTER)
a2 = s.shapes.add_connector(2, Inches(6.65), Inches(3.1), Inches(6.65), Inches(4.7))
a2.line.color.rgb = RED; a2.line.width = Pt(2.25)
tf = box(s, 0.7, 6.0, 12.0, 1.3)
para(tf, "Wire format (58-byte header): magic · version · cipher-id · 32-byte KEY (in the clear!) · 12-byte nonce · length · ciphertext · 16-byte GCM tag.",
     16, NAVY, bullet=True)
para(tf, "Three laptops on one isolated Wi-Fi LAN.", 16, NAVY, bullet=True, before=6)

# ---- Slide 4: cryptography models -----------------------------------------
s = prs.slides.add_slide(BLANK); bg(s, WHITE); header(s, "Cryptography Models", 4)
chip(s, 0.7, 1.8, 5.8, 0.7, "AES-256-GCM  —  strong AEAD", GREEN, size=16)
tf = box(s, 0.9, 2.7, 5.6, 4.2)
para(tf, "128-bit blocks, 256-bit key, 14 rounds.", 17, NAVY, bullet=True)
para(tf, "Counter mode → confidentiality.", 17, NAVY, bullet=True, before=8)
para(tf, "128-bit Galois tag → integrity.", 17, NAVY, bullet=True, before=8)
para(tf, "Secure only if key is secret & nonce unique.", 17, NAVY, bullet=True, before=8)
para(tf, "2²⁵⁶ keys → brute force infeasible.", 17, GREEN, bullet=True, before=8)
chip(s, 6.9, 1.8, 5.8, 0.7, "DES-56  —  weak (for contrast)", RED, size=16)
tf = box(s, 7.1, 2.7, 5.5, 4.2)
para(tf, "Only 56 effective key bits.", 17, NAVY, bullet=True)
para(tf, "2⁵⁶ keys ≈ 7.2×10¹⁶.", 17, NAVY, bullet=True, before=8)
para(tf, "EFF “Deep Crack” broke it in 56 h (1998).", 17, NAVY, bullet=True, before=8)
para(tf, "Sender can pick DES to show brute force works.", 17, RED, bullet=True, before=8)
para(tf, "Missing model: sender authentication (signatures).", 17, RGBColor(0xB8,0x6A,0x00), bullet=True, before=8)

# ---- Slide 5: becoming the MITM -------------------------------------------
s = prs.slides.add_slide(BLANK); bg(s, WHITE); header(s, "Becoming the Man-in-the-Middle (ARP Spoofing)", 5)
tf = box(s, 0.7, 1.7, 12.0, 5.4)
para(tf, "ARP has no authentication → the attacker sends forged ARP replies.", 19, NAVY, bullet=True, before=6)
para(tf, "Tells the sender “I am the receiver” and the receiver “I am the sender”.", 19, NAVY, bullet=True, before=8)
para(tf, "KEY SETTING: arp.spoof.internal true  → poisons client-to-client LAN", 19, RED, bullet=True, before=8)
para(tf, "    traffic, not just gateway/internet traffic (this project’s case).", 19, RED, before=2)
para(tf, "ip_forward + iptables REDIRECT feed the stream into the proxy;", 19, NAVY, bullet=True, before=8)
para(tf, "    the proxy recovers the real destination (SO_ORIGINAL_DST).", 19, NAVY, before=2)
para(tf, "Finding: Wi-Fi client isolation (phone hotspots, many routers) blocks", 19, GREEN, bullet=True, before=8)
para(tf, "    ARP spoofing — a real network-layer mitigation [8].", 19, GREEN, before=2)

# ---- Slide 6: passive + active --------------------------------------------
s = prs.slides.add_slide(BLANK); bg(s, WHITE); header(s, "Passive & Active Attacks", 6)
chip(s, 0.7, 1.8, 5.8, 0.7, "PASSIVE — break confidentiality", BLUE, size=16)
tf = box(s, 0.9, 2.7, 5.6, 4.0)
para(tf, "Proxy reads the in-clear key from the header.", 17, NAVY, bullet=True)
para(tf, "Decrypts every message with AES-GCM.", 17, NAVY, bullet=True, before=8)
para(tf, "Receiver still gets the original → undetectable.", 17, NAVY, bullet=True, before=8)
chip(s, 6.9, 1.8, 5.8, 0.7, "ACTIVE — break authenticity", RED, size=16)
tf = box(s, 7.1, 2.7, 5.5, 4.0)
para(tf, "Attacker cuts the channel (receiver gets nothing).", 17, NAVY, bullet=True)
para(tf, "Builds a fake message (typed text or a recording),", 17, NAVY, bullet=True, before=8)
para(tf, "    cloned into the sender’s voice.", 17, NAVY, before=2)
para(tf, "Re-encrypts with the SAME stolen key → valid tag.", 17, NAVY, bullet=True, before=8)
para(tf, "Receiver verifies & accepts the forgery as genuine.", 17, RED, bullet=True, before=8)

# ---- Slide 7: results -----------------------------------------------------
s = prs.slides.add_slide(BLANK); bg(s, WHITE); header(s, "Experimental Results", 7)
tf = box(s, 0.7, 1.7, 12.0, 5.4)
para(tf, "End-to-end attack succeeded on the 3-laptop testbed.", 20, GREEN, bullet=True, before=6)
para(tf, "ARP poison confirmed: receiver’s IP resolved to the attacker’s MAC.", 19, NAVY, bullet=True, before=8)
para(tf, "Passive: AES-256 key recovered from every header; audio decrypted cleanly.", 19, NAVY, bullet=True, before=8)
para(tf, "Active: forged re-encrypted message accepted by the receiver — no warning.", 19, NAVY, bullet=True, before=8)
para(tf, "Cipher comparison: DES key brute-forced in seconds (→ 56 h full DES);", 19, NAVY, bullet=True, before=8)
para(tf, "    AES-256 brute force infeasible (2²⁵⁶). AES “breaks” only on weak passwords.", 19, NAVY, before=2)
para(tf, "18+ unit/integration tests pass (crypto, protocol, proxy passive/active).", 19, NAVY, bullet=True, before=8)

# ---- Slide 8: lesson & countermeasures ------------------------------------
s = prs.slides.add_slide(BLANK); bg(s, NAVY); bar(s, BLUE, 0.25)
tf = box(s, 0.7, 0.6, 12.0, 1.0)
para(tf, "The Lesson & Countermeasures", 32, WHITE, bold=True)
tf = box(s, 0.7, 1.9, 12.0, 5.2)
para(tf, "AES-256-GCM was NEVER broken — the system failed because the key", 20, RGBColor(0xFF,0xD1,0x6A), bullet=True, before=6)
para(tf, "    leaked and nothing authenticated the sender.", 20, RGBColor(0xFF,0xD1,0x6A), before=2)
para(tf, "Fix 1 — Secure key management: never send the key in the clear;", 20, WHITE, bullet=True, before=12)
para(tf, "    use authenticated key-exchange (e.g., ephemeral Diffie-Hellman).", 20, WHITE, before=2)
para(tf, "Fix 2 — Digital signatures (RSA/ECDSA): sender signs, receiver verifies;", 20, WHITE, bullet=True, before=10)
para(tf, "    a stolen symmetric key cannot forge a signature → forgery detected.", 20, WHITE, before=2)
para(tf, "Fix 3 — Network defences: dynamic ARP inspection, DHCP snooping,", 20, WHITE, bullet=True, before=10)
para(tf, "    client isolation, D-ARP detection, recent MitM-ARP mitigation [2], [8].", 20, WHITE, before=2)
para(tf, "Confidentiality and authenticity are independent — you need BOTH.", 20, RGBColor(0x9F,0xC0,0xFF), bullet=True, before=12, italic=True)

# ---- Slide 9: references ---------------------------------------------------
s = prs.slides.add_slide(BLANK); bg(s, WHITE); header(s, "Key References", 9)
refs = [
    ("[1]", "D. Plummer, “An Ethernet Address Resolution Protocol,” RFC 826, IETF, 1982."),
    ("[2]", "A. M. Morsy and D. Nashat, “D-ARP: An Efficient Scheme to Detect and Prevent ARP Spoofing,” IEEE Access, vol. 10, pp. 49142–49153, 2022."),
    ("[3]", "NIST, “Advanced Encryption Standard (AES),” FIPS PUB 197, 2001."),
    ("[4]", "M. Dworkin, “Recommendation for Block Cipher Modes of Operation: GCM and GMAC,” NIST SP 800-38D, 2007."),
    ("[5]", "D. McGrew and J. Viega, “The Security and Performance of the Galois/Counter Mode (GCM),” INDOCRYPT, LNCS 3348, pp. 343–355, 2004."),
    ("[6]", "Electronic Frontier Foundation, Cracking DES. O’Reilly, 1998."),
    ("[7]", "R. Hranický et al., “Experimental Evaluation of Password Recovery in Encrypted Documents,” Proc. ICISSP, SciTePress, 2016."),
    ("[8]", "S. Oei, Y. Suyanto, and R. Pulungan, “A Comprehensive Approach for Detecting and Handling MitM-ARP Spoofing Attacks,” IEEE Access, vol. 13, pp. 115503–115519, 2025."),
]
tf = box(s, 0.7, 1.6, 12.0, 5.6)
for i, (num, text) in enumerate(refs):
    color = GREEN if num == "[8]" else NAVY
    bold = num == "[8]"
    para(tf, f"{num}  {text}", 12, color, bold=bold, before=7)

prs.save(os.path.join(os.path.dirname(os.path.abspath(__file__)), "CS401_MITM_Slides.pptx"))
print("wrote CS401_MITM_Slides.pptx  —", len(prs.slides.__iter__.__self__._sldIdLst), "slides")
