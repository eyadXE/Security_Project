# HANDOFF — context for continuing this project on another machine

If you are a Claude session picking this project up fresh: read this file, then
`CODE_EXPLAINED.md` (deep per-file walkthrough) and `PROJECT_PLAN.md` (plan, demo
runbook, rubric mapping). That gives you the full context — the prior session's
chat history and memory do NOT transfer between machines, these files are the
source of truth.

## What this project is
CS401 (MSA University) security coursework. Three laptops on one WiFi hotspot:
a **Sender** records a voice message, encrypts it with **AES-256-GCM**, and sends
it over TCP to a **Receiver**. A **Man-in-the-Middle** on the network uses ARP
spoofing to intercept it. Because the AES key is sent in the clear in the message
header, the MITM can decrypt it (passive) and replace the audio with an XTTS-v2
**cloned voice**, re-encrypt with the stolen key, and forward it (active). This is
authorized coursework on an owned/isolated network with a consenting participant;
the framing is defensive (lesson: encryption gives confidentiality, not
authenticity — fix is digital signatures).

## Status — ALL CODE DONE, 18 tests passing
```
crypto_core.py        AES-256-GCM                    done (8 unit tests)
protocol.py           57-byte wire header            done (5 tests)
netcore.py            send + background Receiver      done (3 integration tests)
peer_app.py           Streamlit sender/receiver UI    done
mitm/mitm_proxy.py    intercept / passive / active    done (2 tests)
mitm/voice_clone.py   XTTS-v2 synthesis (Ubuntu GPU)  done
mitm/attack_setup.sh  ARP spoof + iptables            done
docker/               Dockerfile.peer/.mitm/compose   done (peer image built OK)
tests/                18 tests                         all pass: `uv run pytest -v`
```

## Confirmed decisions
- Algorithm: AES-256-GCM (matches course Chapter 06 slides; GCM is our addition
  beyond the single-block cipher the slides cover).
- Transport: raw TCP port 12347, record-then-send a WAV file (not live streaming),
  full-duplex peers.
- MITM machine: Ubuntu + GTX 1050 Ti. No monitor-mode WiFi adapter available, so
  interception is ARP spoofing (bettercap) on the built-in card; WiFi-password
  crack demo via aircrack-ng on a weak hotspot password (can crack a pre-captured
  handshake — no adapter needed for the crack itself).
- Hotspot: mobile hotspot MUST allow client-to-client (test with a ping between
  sender and receiver first; if isolated, use a home router or the Ubuntu laptop's
  own hotspot).
- UI: Streamlit (browser handles mic/speakers → containerizes on Win/Mac too).

## How to run
- Tests: `uv run pytest -v` (or `pip install pycryptodome pytest && python -m pytest`).
- Peer: `uv run streamlit run peer_app.py` → open http://localhost:8501.
- MITM proxy (Ubuntu): see `mitm/mitm_proxy.py` header and `PROJECT_PLAN.md` §9.
  Docker build needs no GPU toolkit; running on CPU works (omit `--gpus all`),
  GPU just speeds XTTS up.

## What remains (NOT code)
1. IEEE conference paper (rubric: 2 marks) — abstract, intro, AES math model from
   the Chapter 06 slides, architecture, MITM method, tests/results, conclusion +
   future work (digital signatures). Need author names + language (English?).
2. PowerPoint, 5–10 slides (2 marks).
3. Run-time: the WiFi-handshake-crack demo + the live 3-laptop run with a ~1-min
   voice message, in both the passive and active scenarios.

## Important gotchas
- `attack_setup.sh` must keep LF line endings (`.gitattributes` enforces this) or
  the shebang breaks on Ubuntu.
- XTTS first run downloads ~1.8 GB and needs Python with torch (Ubuntu/Docker);
  `voice_clone.py` imports torch lazily so the rest runs fine without it.
- Captured audio is written to `captures/` (gitignored — never commit intercepts).
