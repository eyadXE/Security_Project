# Live voice MITM (real-time streaming)

This is the **live** version of the attack: the sender streams the microphone
continuously, the audio is **encrypted** so it sounds like **noise** until the
receiver "decrypts the channel", and the man-in-the-middle can listen in and
inject a **pre-made cloned voice** in real time.

These are **native terminal apps** (not the browser dashboard) because real-time
microphone streaming needs direct audio access.

## Setup (each laptop, one time)
```bash
# Linux:
sudo apt install -y libportaudio2
python3 -m pip install --user --break-system-packages sounddevice numpy soundfile pycryptodome
# Windows (PowerShell):
pip install sounddevice numpy soundfile pycryptodome
```
Copy the whole `live/` folder **plus** the project's `crypto_core.py` (one level up)
to each machine — the scripts import `crypto_core` from the parent folder.

---

## A. Normal call (no attacker) — shows "noise until you decrypt"
**Receiver:**
```bash
python3 live_receiver.py --port 12348
```
**Sender:**
```bash
python3 live_sender.py --to <RECEIVER_IP> --port 12348
```
Speak. The receiver first plays **static (the raw ciphertext)**. Press **ENTER**
on the receiver to **decrypt the channel** → you now hear the clear voice. Press
ENTER again to toggle back to noise.

*(Add `--cipher des` on the sender to stream with the weak cipher instead.)*

---

## B. With the man-in-the-middle
Put the MITM in the path (either real **ARP spoofing** as in the dashboard, with
the sender streaming to the receiver's IP on port 12348; **or** simply point the
sender at the MITM's IP). Then:

**Receiver** (as above):
```bash
python3 live_receiver.py --port 12348
```
**MITM** (this attacker laptop):
```bash
python3 live_mitm.py --receiver <RECEIVER_IP> --listen 12348 --receiver-port 12348 \
                     --clone cloned.wav
```
**Sender:**
```bash
python3 live_sender.py --to <RECEIVER_IP or MITM_IP> --port 12348
```

At the MITM, press (letter then **ENTER**):
- **`d`** — toggle eavesdrop: the MITM also hears **noise → clear voice** (it stole
  the key from the handshake).
- **`a`** — toggle the **active attack**: it stops relaying the real voice and
  streams the **pre-made clone** to the receiver instead, re-encrypted with the
  stolen key. The receiver (once decrypting) hears the fabricated message live.

### The cloned voice must be made *before* the attack
Generate it once in the dashboard — **③ Clone voice** (type text → sender's voice,
or record → convert) — download/save the result as `cloned.wav`, and pass it with
`--clone cloned.wav`. Because the model ran beforehand, the fake voice streams out
instantly with no delay.

---

## What this demonstrates
- **Encryption = noise:** ciphertext played as audio is unintelligible; only the
  key turns it into speech. Confidentiality is visible (audible) and real.
- **Key in the clear = total break:** the MITM reads the key from the handshake,
  so it hears everything (passive) and can forge a live stream (active).
- **No authenticity:** the receiver cannot tell the sender's real voice from the
  attacker's cloned stream — both decrypt cleanly. The fix is sender
  authentication (digital signatures), as in the written report.
