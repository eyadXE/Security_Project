# CS401 — Three-laptop setup guide

This project runs on **three laptops on one WiFi network**. Each laptop uses one of
the three folders in this repo. Each folder is **self-contained** — copy just that
folder to its laptop (USB stick or `git clone`), nothing else needed.

| Laptop | Folder | OS | What it does |
|--------|--------|----|--------------|
| **Sender** (victim) | [`sender/`](sender/) | Windows / Mac / Linux | records → encrypts → sends a voice message |
| **Receiver** (victim) | [`receiver/`](receiver/) | Windows / Mac / Linux | receives → decrypts → plays it |
| **MITM** (attacker) | [`MITM/`](MITM/) | Ubuntu | cracks WiFi, gets in the middle, intercepts & forges |

Each folder has its own `README.md` with its specific steps. Short version below.

---

## 0. Before anything — the network check (do this first!)
Connect all three laptops to the **same WiFi**. The attack only works if the laptops
can reach each other directly. Test it: on the sender, ping the receiver's IP.
- **Reply** → good, continue.
- **Timeout** → the WiFi isolates clients (common on phone hotspots). Use a normal
  home router, or make the Ubuntu laptop its own hotspot.

Find a laptop's IP: Windows `ipconfig`, Mac/Linux `ip a` (or read it from the app's
sidebar once it's running).

---

## 1. Sender & Receiver laptops (the easy ones)

1. Install **Python 3.10+** (Windows: tick *"Add Python to PATH"*).
2. Copy the `sender/` (or `receiver/`) folder over.
3. Run it:
   - **Windows:** double-click **`run.bat`**
   - **Mac/Linux:** `./run.sh`
4. The browser opens **http://localhost:8501**.

- **Receiver:** note the IP shown in its sidebar (*"Listening on …:12347"*), give it to
  the sender. Watch the **📥 Received messages** tab (click Refresh).
- **Sender:** in **🎤 Send a message**, set **Receiver IP** = the receiver's IP,
  **port = 12347**, record, and **Encrypt & Send**.

That's the whole setup for the two victim laptops.

---

## 2. MITM laptop (Ubuntu attacker)

```bash
sudo apt install -y bettercap tcpdump      # one time
cd MITM && ./run.sh                          # opens http://localhost:8501
```

Then work through the tabs:

1. **⓪ Network access** — Scan, pick the target WiFi, **Start brute-force** → it finds
   the planted password `eyadmg8910` and logs in.
2. **① Get in the middle** — **Scan the network**, pick which device is the **sender**
   and which is the **receiver**, then run the three commands it shows (ip_forward,
   iptables redirect, bettercap ARP spoof) in a terminal as root. Leave bettercap running.
3. Have the sender send a message → it appears in **② Decrypt** (stolen key + real audio).
4. **③ Clone voice** (optional) and **④ Forge & resend** → the receiver gets a fake
   message that still decrypts cleanly.

---

## 3. The lesson (for the paper/slides)
Because the AES key is sent in the clear, stealing it gives the attacker full control:
AES still provides **confidentiality** but not **authenticity**. The fix (future work)
is per-sender **digital signatures** (RSA/ECDSA): a stolen symmetric key can't forge a
signature, so the receiver would detect the forged message.

---

## Notes
- The brute-force in ⓪ is a **visualized** dictionary attack over `wordlist.txt` (it
  reliably finds the password you set), followed by a **real** `nmcli` login. The
  interception, decryption, and forging in ①–④ are fully real.
- `captures/` holds intercepted/forged audio — it is gitignored; never commit it.
