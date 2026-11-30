# MITM laptop (the attacker — Ubuntu)

Runs the attack console: scan + brute-force the WiFi password, get in the middle
(ARP spoofing), then capture / decrypt / clone / forge-and-resend the voice traffic.

## Setup (one time)
```bash
# attacker network tools (for the real get-in-the-middle step)
sudo apt install -y bettercap tcpdump
```
Python deps install automatically on first run.

## Run
```bash
./run.sh
```
Opens the console at **http://localhost:8501**.

## The 4 phases (tabs)
- **⓪ Network access** — Scan → **🚀 Start brute-force**: tries `wordlist.txt` until it
  finds the password (**`eyadmg8910`**), then really logs in with `nmcli`.
  Change the password by editing `wordlist.txt` **and** `TARGET_PASSWORD` at the top of
  `mitm_dashboard.py`.
- **① Get in the middle** — **🔎 Scan the network**, pick the sender & receiver, then run
  the three shown commands (ip_forward + iptables + bettercap) in a terminal, as root.
- **② Decrypt** — shows the stolen AES key and a **before/after** view: the raw
  AES-GCM **ciphertext** (unreadable, not playable) next to the **decrypted audio**
  (playable). Both are downloadable (`.bin` and `.wav`) for your report.
- **③ Clone voice** — optional XTTS clone (plays a placeholder tone unless XTTS is
  installed; see below).
- **④ Forge & resend** — send a replacement (clone / your recording / a WAV) to the real
  receiver using the stolen key.

## Prerequisite before spoofing
All three laptops must reach each other — run a ping test (sender → receiver) first.
If the network isolates clients (common on phone hotspots), use a normal router or the
Ubuntu laptop's own hotspot.

## Optional: real voice cloning (Phase ③)
The console works without it (placeholder tone). For the real cloned voice on the GPU:
```bash
./run.sh --clone        # installs XTTS-v2 deps, then launches
# or manually:
python3 -m pip install --user --break-system-packages -r requirements-clone.txt
```
Notes:
- Run the console with **system `python3`** (which has PyTorch installed), not a
  venv without torch — otherwise Phase ③ falls back to the placeholder tone.
- First synthesis downloads the ~1.8 GB model (one time).
- The module auto-selects the device: if your GPU is too old for the installed
  PyTorch build (e.g. a GTX 1050 Ti / sm_61), it runs on **CPU** automatically
  (~30 s per clip). Audio is decoded via `soundfile`, so no FFmpeg is required.
