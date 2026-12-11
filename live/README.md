# Live voice MITM — real-time streaming (with GUI)

The **live** version of the attack: the sender streams the microphone
continuously, the audio is **encrypted** so it sounds like **noise** until the
receiver "decrypts the channel", and the man-in-the-middle can eavesdrop and
replace the voice in real time.

In **Active** mode the MITM cuts the real sender automatically as soon as it
intercepts the stream. Press **Start voice** and speak into the MITM laptop's
microphone: each chunk is converted into the sender's timbre (OpenVoice v2 /
FreeVC) and sent over the **same relay connection** the real voice used. The
receiver hears the MITM's words in the sender's voice. A pre-made clone remains
as a fallback if the model is unavailable.

Each role has a **Streamlit GUI**. Audio is opened natively by the process, so
the browser is only the control panel and level meter.

## Setup (each laptop, one time)

```bash
# Linux audio library
sudo apt install -y libportaudio2

# From the project root:
uv sync
# or: python3 -m pip install --user --break-system-packages -r live/requirements.txt
```

Copy the whole `live/` folder **and** the project's `crypto_core.py` (one level
up) to each machine. `live/samples/example_voice.wav` and `live/wordlist.txt`
are included, so the folder is self-contained.

The MITM needs a **microphone** in addition to its speakers/headphones. The
receiver must be in **🔓 Decrypted** mode; otherwise it plays ciphertext as noise.

### Optional: live voice conversion (MITM only)

Voice conversion is optional — without it the GUI still runs and can stream a
pre-made clone, and live mode falls back to the **raw MITM microphone**.

On the target Ubuntu laptop with an NVIDIA **GTX 1050 Ti** (Pascal, `sm_61`),
install the **CUDA 11.8** PyTorch build first:

```bash
uv pip install torch==2.6.0 torchaudio==2.6.0 \
  --index-url https://download.pytorch.org/whl/cu118
uv pip install -r live/requirements-voice.txt
```

Do **not** use torch 2.8+/cu128 or CUDA 13 builds; they drop Pascal support.
The first **Start voice** (or **Load model now**) downloads OpenVoice v2 and
builds its cache — allow internet access and several minutes. The speaker cache
lives in the system temp folder (`cs401_live_voice`); the uploaded reference is
written to `live/_voice_reference.wav` (git-ignored).

Optional benchmark (no GUI, confirms CUDA and estimates RTF):

```bash
uv run python live/voice_live.py --benchmark \
  --reference live/samples/example_voice.wav \
  --source live/samples/example_voice.wav \
  --out live/_benchmark.wav
```

## Run the GUIs

| Laptop | Command | Opens |
|---|---|---|
| **Receiver** | `./run.sh receiver` (or `run.bat receiver`) | http://localhost:8601 |
| **Sender** | `./run.sh sender` | http://localhost:8601 |
| **MITM** | `./run.sh mitm` | http://localhost:8601 |

Pass an optional port after the role, e.g. `./run.sh mitm 8602`, to run two
roles on one laptop. Open the GUI at **localhost** so the browser can access the
mic.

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
   You can also type the sender/receiver IPs manually if the scan is blocked.
   The listener must be up **before** the sender connects, or the redirected
   connection is reset and nothing is intercepted.
3. Put the MITM in the path — real **ARP spoofing** (sender streams to the
   receiver's IP; the dashboard's §D commands / `spoof.sh` redirect it to you),
   **or** simply set the sender's target to the **MITM's IP** (Direct mode).
4. **Sender** → start speaking. In ARP mode, **⏹ Stop → ▶ Start** the sender
   after the redirect is live so a fresh connection hits it.

In **Active** mode the MITM cuts the real voice immediately after the sender
connects. In **Passive** mode the receiver keeps hearing the real sender. The
GUI's **Apply this mode to the current call** button switches modes mid-call.

The MITM and receiver keep listening after a stream ends, so restarting the
sender reconnects without restarting the other apps. Changing the sender's
target/port/cipher stops its previous connection first. The MITM laptop is
excluded from the sender/receiver pickers, and the engine refuses to relay to
its own listen port.

### ② Passive — listen & decrypt
- Relays the sender's real stream unchanged; locally you can decrypt it after
  stealing the key.
- The receiver is unaffected and still hears the real sender.

### ③ Active — live voice (primary demo)

1. Reference voice: the bundled `live/samples/example_voice.wav` is selected by
   default. Upload a better sender recording, or press **Use the bundled sample**.
2. Press **Load model now** before the demonstration if you want the first
   conversion to be fast. Start voice also loads it automatically.
3. Press **🎙️ Start voice (live → sender tone)**. The real sender is already cut
   (Active mode) and the receiver now hears your microphone converted into the
   sender's timbre.
4. Press **⏹ Stop voice (silence)** to mute the MITM, or **▶ Restore real
   sender** to relay the genuine voice again. The sender never disconnected.

Latency: the converter needs at least one **1.4 s** chunk plus model inference,
so expect a short delay (roughly 1.5–3 s on the GTX 1050 Ti; measure with the
benchmark). Use **headphones** on the MITM laptop; local playback of the real
sender is muted by default during live voice. The optional **Monitor the real
sender** checkbox will play it locally (feedback risk with speakers).

### Pre-made clone — fallback

The expander in Phase ③ keeps the old, instant path: load/upload a WAV (or use
the sample) and press **✂️ Cut + stream clone**. This is useful when the voice
model is not installed; it sends a recording made **before** the attack. Live
voice takes priority and stops the clone when started.

Generate a clone in the main dashboard — **③ Clone voice** (text → sender's
voice, or record → convert) — save the WAV, and upload it here.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Receiver hears nothing after Start voice | Wait for model load; check the MITM mic is allowed and not muted. |
| “Raw mic fallback” warning | Voice model missing/broken. Install the cu118 torch pin and `requirements-voice.txt`. |
| `torch.cuda.is_available()` is False | Wrong torch build; reinstall the cu118 wheel, then reboot. |
| Receiver hears noise | Set the receiver to **🔓 Decrypted**. |
| Relay failed / connection reset | Receiver listener must be up first; Stop→Start sender to make a fresh connection. |
| Audio device busy | Close other apps using the mic/speakers; `libportaudio2` must be installed on Linux. |

## What it demonstrates
- **Encryption = noise:** ciphertext played as audio is unintelligible; only the
  key makes it speech. Confidentiality is audible and real.
- **Key in the clear = total break:** the MITM reads the key from the handshake,
  so it hears everything (passive) and forges a live stream (active).
- **No authenticity:** the receiver can't tell the real voice from the converted
  voice — both decrypt cleanly. Fix: sender authentication (digital signatures).

## Files
- `gui_sender.py` / `gui_receiver.py` / `gui_mitm.py` — the GUIs.
- `voice_live.py` — chunked Coqui/OpenVoice conversion, reference caching, CLI benchmark.
- `live_engine.py` — threaded audio engines, Active auto-cut, live relay, clone injection.
- `stream_proto.py` — handshake + per-frame framing/crypto + WAV↔PCM helpers.
- `requirements-voice.txt` — optional conversion dependencies (install torch cu118 first).
- `samples/example_voice.wav` — default sender reference voice.
- `live_sender.py` / `live_receiver.py` / `live_mitm.py` — terminal equivalents
  (the terminal MITM supports clone injection; live voice is GUI-only).
