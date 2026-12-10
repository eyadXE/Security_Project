# Live voice MITM — real-time streaming (with GUI)

The **live** version of the attack: the sender streams the microphone
continuously, the audio is **encrypted** so it sounds like **noise** until the
receiver "decrypts the channel", and the man-in-the-middle can eavesdrop and
inject a **pre-made cloned voice** in real time.

Each role has a **GUI** (Streamlit). The audio itself (mic/speaker) is native, so
the browser is just the control panel + live meter. There are also terminal
versions (`live_sender.py` / `live_receiver.py` / `live_mitm.py`) if you prefer.

## Setup (each laptop, one time)
```bash
# Linux:
sudo apt install -y libportaudio2
python3 -m pip install --user --break-system-packages -r requirements.txt
# Windows (PowerShell):
pip install -r requirements.txt
```
Copy the whole `live/` folder **and** the project's `crypto_core.py` (one level up)
to each machine.

> ⚠️ Run with the **system Python**, not a venv — the audio libraries live in your
> user site. `run.sh` / `run.bat` handle that for you.

---

## Run the GUIs

| Laptop | Command | Opens |
|---|---|---|
| **Receiver** | `./run.sh receiver` (or `run.bat receiver`) | http://localhost:8601 |
| **Sender** | `./run.sh sender` | http://localhost:8601 |
| **MITM** | `./run.sh mitm` | http://localhost:8601 |

(Each opens its own browser tab on its own laptop. Open them at **localhost** so
the mic is allowed.)

### A. Normal call (no attacker)
1. **Receiver GUI** → set the port (12348) → **▶ Start listening**. You'll see a red
   **"🔒 ENCRYPTED — this is NOISE"** bar.
2. **Sender GUI** → Receiver IP = the receiver's IP, port 12348 → **▶ Start speaking**.
3. On the receiver, click **🔓 Decrypted** → the static turns into clear voice. Toggle
   back and forth to show encryption at work.

### B. With the man-in-the-middle
**Order matters: listener → redirect → fresh sender connection.**
1. **Receiver** → **▶ Start listening**.
2. **MITM GUI** → in **① Get in the middle** pick the real receiver, choose
   **Passive** or **Active**, then press **▶ Start intercepting** at the top.
   The listener must be up **before** the sender connects, or the redirected
   connection is reset (WinError 10054) and nothing is intercepted.
3. Put the MITM in the path — real **ARP spoofing** (sender streams to the
   receiver's IP; the dashboard's §D commands / `spoof.sh` redirect it to you),
   **or** simply set the sender's target to the **MITM's IP** (Direct mode).
4. **Sender** → start speaking. In ARP mode, **⏹ Stop → ▶ Start** the sender
   after the redirect is live so a fresh connection hits it.

The MITM and receiver now keep listening after a stream ends, so restarting the
sender reconnects without restarting the other apps. Changing the sender's
target/port/cipher stops its previous connection first — one sender stream is
kept, so the receiver never hears a direct sender and a MITM relay at the same time.
The MITM laptop is also excluded from the sender/receiver pickers, and the engine
refuses to relay to its own listen port, so the channel can never loop to itself.

### ② Passive — listen & decrypt
- The MITM relays the sender's real stream to the receiver unchanged.
- Locally you hear **noise** (the raw ciphertext) until you press **🔓 Decrypt**;
  then the same live stream becomes clear speech. The receiver is unaffected.
- This is the eavesdropping demonstration: the key was stolen in the clear, so
  encryption alone did not stop the attacker.

### ③ Active — clone & inject
1. Load a clone: the **default sample** (`samples/example_voice.wav`) is loaded
   automatically; you can also upload/record a WAV, or generate one with XTTS.
2. Press **✂️ Cut + stream cloned voice** — one action: the real voice is
   suppressed and the clone is sent over the **same relay connection** the sender
   already uses. The sender stays connected and keeps sending; the receiver hears
   only the clone (never two senders at once).
3. Press **▶ Start streaming (real voice)** at any time to bring the genuine
   stream back. The channel is never closed, so the sender does not need to restart.

### The clone is made *before* the attack
Generate it once in the main dashboard — **③ Clone voice** (type text → sender's
voice, or record → convert) — save the WAV, and upload it in the MITM GUI. Because
the model ran beforehand, the fake voice streams out instantly.

---

## What it demonstrates
- **Encryption = noise:** ciphertext played as audio is unintelligible; only the
  key makes it speech. Confidentiality is audible and real.
- **Key in the clear = total break:** the MITM reads the key from the handshake, so
  it hears everything (passive) and forges a live stream (active).
- **No authenticity:** the receiver can't tell the real voice from the cloned
  stream — both decrypt cleanly. Fix: sender authentication (digital signatures).

## Files
- `gui_sender.py` / `gui_receiver.py` / `gui_mitm.py` — the GUIs.
- `live_engine.py` — threaded audio-streaming engines behind the GUIs.
- `stream_proto.py` — handshake + per-frame framing/crypto + WAV→PCM helpers.
- `live_sender.py` / `live_receiver.py` / `live_mitm.py` — terminal equivalents.
