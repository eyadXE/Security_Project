# CS401 Project — Secure Voice Transmission & Man-in-the-Middle Attack

**Course:** Computer Security (CS401), MSA University — Fall 2026
**Scenario:** A sender records a voice message, encrypts it with **AES**, and sends it
over a WiFi network to a receiver. A **man-in-the-middle (MITM)** on the same network
intercepts the traffic, decrypts it, uses an **AI voice-cloning model (XTTS-v2)** to
fabricate a new message in the sender's voice, re-encrypts it with the stolen key, and
forwards it to the receiver — who plays it believing it is genuine.

---

## 1. The three devices

| Role | Device | OS | Hardware | What it runs |
|------|--------|----|----|--------------|
| **Sender** | You | Windows or Mac | mic | `peer.py` (GUI): record → encrypt → send |
| **MITM** | Partner | Ubuntu | GTX 1050 Ti | WiFi/ARP tools + `mitm_proxy.py` + XTTS-v2 (GPU) |
| **Receiver** | Participant | Windows or Mac | speakers | `peer.py` (GUI): receive → decrypt → play |

The Sender/Receiver app is one program (`peer.py`) that can **both send and receive**
(full-duplex), satisfying the rubric's "two directions" requirement. The attack targets
the Sender → Receiver direction.

---

## 2. Architecture

```
        ┌──────────────── Mobile Hotspot (WPA2) ────────────────┐
        │   client-to-client MUST be allowed (not isolated)      │
        └───────┬─────────────────┬──────────────────┬──────────┘
                │                 │                  │
          ┌─────▼─────┐     ┌─────▼──────┐     ┌─────▼─────┐
          │  SENDER   │     │    MITM     │     │ RECEIVER  │
          │ (Win/Mac) │     │  (Ubuntu)   │     │ (Win/Mac) │
          │  peer.py  │     │  bettercap  │     │  peer.py  │
          │           │     │ mitm_proxy  │     │           │
          │           │     │ XTTS (GPU)  │     │           │
          └───────────┘     └─────────────┘     └───────────┘

Normal path:   Sender ───────── TCP:12347 ─────────▶ Receiver
After attack:  Sender ─▶ (ARP-poisoned) ─▶ MITM proxy ─▶ Receiver
                                   │
                        decrypt → clone voice → re-encrypt
```

**Why the attack works:** the Sender sends the AES key in the message header (in the
clear). ARP spoofing routes the traffic through the MITM, who reads the key and controls
everything. This is the deliberate vulnerability the project demonstrates.

---

## 3. Wire protocol (`protocol.py`)

A fixed binary header followed by the encrypted audio. The MITM parses this to steal the
key and rebuild the message.

```
HEADER (57 bytes, all sent in the clear):
  magic        4 bytes   b"VOIC"
  version      1 byte    0x01
  aes_key     32 bytes   AES-256 key          ← the vulnerability
  nonce       12 bytes   AES-GCM nonce
  payload_len  8 bytes   big-endian uint64

PAYLOAD:
  ciphertext  payload_len bytes   AES-GCM(audio_wav)
  tag         16 bytes            GCM authentication tag
```

**Audio format:** WAV, PCM 16-bit, mono, 16 kHz (XTTS-friendly, ~2 MB per minute).

---

## 4. Repository structure

```
Project/
├── crypto_core.py           # AES-GCM encrypt/decrypt + key/nonce gen  (SHARED)
├── protocol.py              # pack/unpack the wire header              (SHARED)
├── peer.py                  # Sender/Receiver GUI (Tkinter)            (Win/Mac)
├── mitm/
│   ├── mitm_proxy.py        # transparent proxy: passive + active attack
│   ├── voice_clone.py       # XTTS-v2 wrapper (GPU)
│   └── attack_setup.sh      # bettercap + iptables one-shot helper
├── tests/
│   ├── test_crypto_core.py  # ≥5 unit tests
│   └── test_integration.py  # full send→receive over loopback
├── docker/
│   ├── Dockerfile.mitm      # CUDA + torch + XTTS + proxy
│   └── compose.yaml
├── requirements-peer.txt    # pycryptodome, sounddevice, soundfile, numpy
├── requirements-mitm.txt    # pycryptodome, coqui-tts, torch, scapy
└── PROJECT_PLAN.md          # this file
```

`crypto_core.py` and `protocol.py` are shared by every device — the MITM uses the exact
same crypto to re-encrypt its fake message.

---

## 5. What each device implements

### 5.1 Sender / Receiver — `peer.py` (Windows/Mac)
- **GUI (Tkinter):** Record button, Stop, Send (enter receiver IP), plus a Receive panel
  showing incoming messages and a Play button.
- **Record:** `sounddevice` captures ≥60 s of mic audio → `soundfile` writes WAV.
- **Encrypt:** `crypto_core.encrypt(wav_bytes)` → AES-GCM, returns key+nonce+ciphertext+tag.
- **Send:** build header with `protocol.pack()`, open TCP to `receiver_ip:12347`, `sendall`.
- **Receive (background thread):** listen on `0.0.0.0:12347`, read header, decrypt, play
  with `sounddevice`.
- Both devices run the **same** program → full-duplex / two directions.

### 5.2 MITM — Ubuntu (built-in WiFi, no adapter needed)

**Host tools (apt — run on the host, not in Docker):**
- `bettercap` — ARP spoofing to get in the middle (works on built-in WiFi, no monitor mode).
- `aircrack-ng` — the WiFi-password-crack demonstration (crack is CPU-only, no adapter).
- `iptables`, `dsniff`, `net-tools`.

**Python (in Docker, GPU):**
- `mitm_proxy.py` — listens on `:8888`, receives the redirected TCP stream, parses the
  header (**steals the key**), decrypts the audio.
  - **Passive mode:** save + play the real audio, forward it unchanged → eavesdropping.
  - **Active mode:** send real audio to `voice_clone`, get a fake message in the sender's
    voice, re-encrypt with the stolen key, forward to the real receiver.
- `voice_clone.py` — XTTS-v2 on the GPU: reference clip (the intercepted voice) + fake
  text → WAV in the sender's voice. ~6–30 s of reference is enough; your 1-minute clip is
  plenty.

---

## 6. Containerization strategy (honest version)

**Important:** Docker Desktop on **Windows/Mac cannot pass through the microphone or
speakers** (it runs inside a VM). So you **cannot** containerize the Sender/Receiver GUI
on those machines. Containers are used **only on the Ubuntu MITM box**, where GPU and raw
networking are needed and no audio device is required.

### 6.1 Sender / Receiver (Windows/Mac) — ship as an executable
Package `peer.py` into a single double-click file with **PyInstaller** (no Python install
needed on the participant's laptop):

```bash
pip install pyinstaller -r requirements-peer.txt
pyinstaller --onefile --windowed --name SecureVoice peer.py
# → dist/SecureVoice.exe   (Windows)
# → dist/SecureVoice.app   (Mac — build this ON a Mac)
```
> Build the Windows `.exe` on Windows and the Mac `.app` on a Mac — PyInstaller does not
> cross-compile. Fallback for anyone with Python: `pip install -r requirements-peer.txt`
> then `python peer.py`.

### 6.2 MITM (Ubuntu) — Docker for the GPU + proxy

`docker/Dockerfile.mitm`:
```dockerfile
FROM pytorch/pytorch:2.3.1-cuda11.8-cudnn8-runtime
RUN apt-get update && apt-get install -y ffmpeg libsndfile1 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements-mitm.txt .
RUN pip install --no-cache-dir -r requirements-mitm.txt
COPY crypto_core.py protocol.py ./
COPY mitm/ ./mitm/
CMD ["python", "mitm/mitm_proxy.py"]
```

`docker/compose.yaml`:
```yaml
services:
  mitm:
    build: { context: .., dockerfile: docker/Dockerfile.mitm }
    network_mode: host          # see the LAN directly
    cap_add: [NET_ADMIN, NET_RAW]
    deploy:
      resources:
        reservations:
          devices: [{ driver: nvidia, count: 1, capabilities: [gpu] }]
    volumes: [ "./loot:/app/loot" ]   # captured + fake audio lands here
```

Run with:
```bash
# one-time: install NVIDIA Container Toolkit so Docker sees the GPU
sudo apt install -y nvidia-container-toolkit && sudo systemctl restart docker
docker compose -f docker/compose.yaml up --build
```
> `bettercap`, `aircrack-ng`, and `iptables` run **on the host**, not in the container —
> network manipulation is cleaner there. The container only runs the proxy + XTTS.
> If GPU-in-Docker is troublesome, run the proxy directly on the host in a Python 3.11
> venv instead (`pip install -r requirements-mitm.txt`).

---

## 7. Installation summary

| Device | Install |
|--------|---------|
| Sender (Win/Mac) | Copy `SecureVoice.exe`/`.app` and double-click. (Or venv + `python peer.py`.) |
| Receiver (Win/Mac) | Same executable. |
| MITM (Ubuntu) | `sudo apt install bettercap aircrack-ng dsniff iptables net-tools` on host; `docker compose up` for the proxy+XTTS. |

---

## 8. ⚠️ Mobile-hotspot prerequisite (do this FIRST)

Phone hotspots often **isolate clients** from each other. If yours does, the Sender can't
reach the Receiver at all and the whole project fails — the attack is not the issue.

**10-second test:** connect the Sender and Receiver to the hotspot, find their IPs
(`ipconfig` on Windows / `ip a` on Mac-Linux), and ping across:
```bash
ping <receiver-ip>     # run from the sender
```
- **Reply received** → client-to-client is allowed → everything (app + ARP spoof) works. ✅
- **No reply / timeout** → the hotspot isolates clients. Switch to a **home WiFi router**
  or make the **Ubuntu laptop itself the hotspot** (`nmcli device wifi hotspot ifname
  wlan0 ssid DemoNet password weakpass123`), where you control isolation. ❌

Keep the hotspot password a **weak dictionary word** (e.g. in `rockyou.txt`) so the
cracking demo succeeds.

---

## 9. 🎬 Demo walkthrough (runbook)

### Phase 0 — Setup (before the audience)
1. Turn on the hotspot (weak WPA2 password). Connect all three laptops.
2. Run the **ping test** (§8). Record each device's IP.
3. Start the Receiver app; start the Sender app.
4. On the MITM, `docker compose up` (proxy + XTTS ready).

### Phase 1 — WiFi break-in demo (rubric: active hacking)
The crack itself needs no adapter. Capture a handshake with the built-in card if it
supports monitor mode; otherwise crack a pre-captured `.cap`.
```bash
# optional capture (if built-in monitor mode works):
sudo airmon-ng start wlan0
sudo airodump-ng -c <ch> --bssid <AP_MAC> -w cap wlan0mon   # have a device reconnect
# crack (no adapter needed):
aircrack-ng cap-01.cap -w /usr/share/wordlists/rockyou.txt
```
→ reveals the weak hotspot password = "attacker gained network access."

### Phase 2 — Get in the middle (ARP spoofing, built-in WiFi)
```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A PREROUTING -p tcp --dport 12347 -j REDIRECT --to-port 8888
sudo bettercap -iface wlan0 -eval \
  "set arp.spoof.targets <sender-ip>,<receiver-ip>; arp.spoof on; net.sniff on"
```
(`mitm/attack_setup.sh` will wrap these three commands.)

### Phase 3 — Passive attack (rubric: passive hacking)
- Proxy starts in **passive** mode.
- Sender records ≥1 min → Send.
- MITM console prints `captured AES key`, decrypts, saves + plays `loot/real.wav`.
- Receiver still receives the genuine message.
- **Shows:** full eavesdropping — attacker hears the private message.

### Phase 4 — Active attack (rubric: active hacking, the headline)
- Switch proxy to **active** mode (toggle / flag).
- Sender sends a real message.
- MITM: decrypt → XTTS clones the sender's voice saying attacker-chosen text →
  re-encrypt with the stolen key → forward.
- Receiver decrypts and plays a **fabricated message in the sender's voice**, believing
  it is real.
- **Shows:** complete impersonation — integrity and authenticity destroyed.

### Phase 5 — The lesson (for slides + paper)
Once the symmetric key is stolen, AES still keeps the data *confidential from outsiders*
but provides **no proof of who sent it**. The fix (future work): **RSA digital
signatures** / per-sender identity keys, so a stolen AES key can't forge the sender —
the receiver would detect the MITM's message as unsigned/invalid.

---

## 10. Rubric mapping

| Rubric item | Covered by |
|-------------|-----------|
| Cryptography model | AES-GCM in `crypto_core.py` |
| GUI | `peer.py` (Tkinter) |
| Unit tests (≥5 cases) | `tests/test_crypto_core.py` |
| Integration test | `tests/test_integration.py` (send→receive loopback) |
| User acceptance test, 3 laptops, ≥1 min voice, two directions | full-duplex `peer.py` on the hotspot |
| Passive hacking | Phase 3 (sniff + decrypt + save) |
| Active hacking | Phase 4 (voice clone + re-encrypt + forward) |
| IEEE paper + slides | written from this plan + demo results |

---

## 11. Build order (what we code next)

1. `crypto_core.py` + `tests/test_crypto_core.py`  ← **start here** (foundation, no hardware)
2. `protocol.py`
3. `peer.py` (GUI, record/send/receive/play) + `tests/test_integration.py`
4. `mitm/voice_clone.py` (XTTS wrapper)
5. `mitm/mitm_proxy.py` + `mitm/attack_setup.sh`
6. `docker/` files + PyInstaller packaging
7. IEEE paper + slides from the results
```

