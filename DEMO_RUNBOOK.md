# DEMO_RUNBOOK — day-of checklist (3-laptop live run)

Companion to `PROJECT_PLAN.md §9`. That file explains *why*; this file is the
*do-this-in-order* checklist for the actual presentation. Keep it open on the MITM
laptop during the demo.

Roles: **S** = Sender (Win/Mac), **R** = Receiver (Win/Mac), **M** = MITM (Ubuntu + GPU).

---

## 0. The 2-minute smoke test (run on EACH laptop the night before)

Before trusting any hardware, prove the software chain works on a single machine:

```bash
uv run python smoke_test.py        # or: python smoke_test.py
```

Expect `ALL LOOPBACK CHECKS PASSED` and exit code 0. It runs the whole
Sender→MITM→Receiver pipeline on loopback (passive **and** active, with an XTTS
stub) — so if this passes, any demo-day failure is a *network* problem, not a code
problem. Also run the unit/integration suite once: `uv run pytest -v` → 18 passed.

> Verified on the dev machine 2026-11-28: 18/18 tests pass, smoke_test passes
> (passive delivers the real audio, active delivers the forged audio and the
> receiver's GCM check still passes), Streamlit boots, `attack_setup.sh` is LF-only
> and `bash -n`-clean.

---

## 1. Pre-flight (before the audience) — ~10 min

1. **Hotspot up**, weak WPA2 password (a `rockyou.txt` word). Connect S, R, M.
2. **CLIENT-TO-CLIENT TEST (do this FIRST — the #1 thing that kills the demo):**
   find each IP (`ipconfig` / `ip a`), then from S: `ping <R-ip>`.
   - Reply → good, continue.
   - Timeout → hotspot isolates clients. Switch to a home router, or make the
     **Ubuntu laptop itself the hotspot**:
     `nmcli device wifi hotspot ifname wlan0 ssid DemoNet password weakpass123`.
3. **Write the three IPs on the board:** `S=___  R=___  M=___` (used in every command below).
4. **Start the peer apps** (S and R):
   ```bash
   streamlit run peer_app.py           # or the Docker command in PROJECT_PLAN §6
   ```
   Open `http://localhost:8501` on each. Confirm each sidebar shows its own LAN IP.
5. **Baseline sanity (no attacker yet):** on S, record a short clip, set receiver =
   `<R-ip>`, Send → R clicks Refresh and hears it. This proves the plain path works
   *before* you insert the MITM. (If this fails, it's networking, not the attack.)
6. On **M**, have the proxy ready (Docker `compose up`, or a venv with
   `requirements-mitm.txt`). First XTTS run downloads ~1.8 GB — **do this before the
   audience**, not live.

---

## 2. Phase 1 — WiFi break-in (rubric: active hacking)

Crack is CPU-only, no special adapter needed — crack a pre-captured handshake:
```bash
aircrack-ng cap-01.cap -w /usr/share/wordlists/rockyou.txt
```
→ reveals the weak hotspot password = "attacker gained network access."
(If your built-in card does monitor mode, you can capture live first with
`airmon-ng` / `airodump-ng` — see PROJECT_PLAN §9 Phase 1.)

---

## 3. Phase 2 — Get in the middle (ARP spoof + redirect), on M

```bash
sudo ./mitm/attack_setup.sh wlan0 <S-ip> <R-ip>        # iface sender receiver
# (wraps: ip_forward=1 + iptables REDIRECT :12347 -> :8888 + bettercap arp.spoof)
```
Leave it running (it holds the ARP poison). Ctrl+C at the end restores the network
(the script's cleanup trap removes the iptables rule and turns forwarding off).

Confirm it's working: on M, `sudo tcpdump -i wlan0 host <S-ip> and port 12347` should
show the sender's packets passing through.

---

## 4. Phase 3 — Passive attack (rubric: passive hacking)

On M, start the proxy in **passive** mode:
```bash
python mitm/mitm_proxy.py --target-host <R-ip> --listen-port 8888 \
       --target-port 12347 --mode passive
```
- S records **≥1 minute** and Sends.
- M console prints `key read from header:` + `decrypted N bytes`, and saves
  `captures/real_*.wav` — **play it** so the audience hears the private message.
- R still receives the **genuine** message.
- **Point made:** key-in-the-clear ⇒ total eavesdropping.

---

## 5. Phase 4 — Active attack (rubric: active hacking — the headline)

Stop the passive proxy, start it in **active** mode with your chosen fake sentence:
```bash
python mitm/mitm_proxy.py --target-host <R-ip> --listen-port 8888 \
       --target-port 12347 --mode active \
       --fake-text "Transfer the money to account 12345 right now."
```
- S sends a real message.
- M: decrypt → XTTS clones S's voice saying your `--fake-text` → re-encrypt with the
  **stolen key** → forward. Saves `captures/substitute_*.wav`.
- R decrypts a perfectly valid message and plays a sentence **S never said**.
- **Point made:** with the key, GCM's integrity check is worthless against the
  attacker — confidentiality ≠ authenticity.

For Arabic narration, `voice_clone.synthesize(..., language="ar")` (the CLI uses the
default `en`; edit `_build_active_transform` if you want `ar` on the command line).

---

## 6. Phase 5 — The lesson (say this out loud, it's the grade)

Once the symmetric key is stolen, AES still hides the data from outsiders but proves
**nothing** about *who* sent it. Fix / future work: per-sender **RSA/ECDSA identity
keys** — the sender signs each message with its private key; the receiver verifies
with the public key. A MITM with the stolen AES key still can't forge a signature,
so the active attack would be detected.

---

## 7. Troubleshooting (fast lookup during the demo)

| Symptom | Cause / fix |
|---|---|
| S can't reach R at all | Hotspot isolates clients → home router or Ubuntu-as-hotspot (§1.2). |
| Baseline send works, but attack doesn't intercept | ARP spoof not active, or wrong `<S-ip>`/`<R-ip>` → re-check `attack_setup.sh` args; `tcpdump` to confirm packets pass through M. |
| Proxy prints nothing when S sends | iptables REDIRECT missing/wrong port → confirm rule `:12347→:8888`; confirm `ip_forward=1`. |
| `address already in use` on the proxy | A previous proxy/receiver still bound → kill it, or wait a few seconds (sockets use SO_REUSEADDR but a lingering process still holds the port). |
| XTTS errors / stalls on first run | Model still downloading (~1.8 GB) — pre-download before the audience; needs torch (Docker/GPU box). |
| Receiver UI doesn't show new message | Streamlit doesn't auto-refresh from the background thread → click **Refresh** (known, acceptable). |
| `attack_setup.sh: bad interpreter` on Ubuntu | CRLF line endings → `sed -i 's/\r$//' mitm/attack_setup.sh` (`.gitattributes` should keep it LF). |
| GPU-in-Docker trouble | Run the proxy on the host in a Python 3.11 venv with `requirements-mitm.txt` (CPU works, just slower). |

---

## 8. After the demo

- `captures/` holds the intercepted + forged audio — **gitignored, never commit it.**
- On M, Ctrl+C `attack_setup.sh` to restore the network (removes iptables rule,
  `ip_forward=0`), then stop the proxy and bettercap.
