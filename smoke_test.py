"""
smoke_test.py -- loopback dry-run of the full SENDER -> MITM -> RECEIVER pipeline
on ONE machine, before the live 3-laptop demo.

Run:  uv run python smoke_test.py   (or: python smoke_test.py)

It simulates the iptables REDIRECT by pointing the sender at the proxy's port, so
it exercises the entire software chain (crypto + protocol + sockets + the MITM
passive/active logic) with NO WiFi / ARP / XTTS. Active mode uses a stub transform
in place of XTTS, so a mismatch here means a code/env problem, not a demo-day one.
Exit code 0 = whole pipeline healthy.
"""
import os, sys, time, tempfile

# Run from anywhere: resolve the project root relative to this file.
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

import netcore
from mitm.mitm_proxy import MitmProxy

LOOT = tempfile.mkdtemp(prefix="dryrun_loot_")

def banner(t): print("\n" + "=" * 60 + f"\n{t}\n" + "=" * 60)

# A recognisable fake 1-min-ish payload so we can prove substitution worked.
REAL_AUDIO = b"REAL-AUDIO-FROM-SENDER:" + os.urandom(200_000)      # ~200 KB
FAKE_AUDIO = b"CLONED-VOICE-FROM-ATTACKER:" + os.urandom(200_000)  # stub XTTS output

def run(mode, receiver_port, proxy_port):
    banner(f"SCENARIO: {mode.upper()}")
    rx = netcore.Receiver(port=receiver_port)
    rx.start()

    transform = (lambda real: FAKE_AUDIO) if mode == "active" else None
    proxy = MitmProxy(listen_port=proxy_port, target_host="127.0.0.1",
                      target_port=receiver_port, mode=mode,
                      transform=transform, loot_dir=LOOT)
    proxy.start()
    time.sleep(0.3)

    # Sender aims at the PROXY (this is what the iptables redirect achieves).
    key = netcore.send_message("127.0.0.1", proxy_port, REAL_AUDIO)
    print(f"[sender] sent {len(REAL_AUDIO):,} bytes, key={key.hex()[:16]}...")
    time.sleep(0.6)

    # --- verify MITM side ---
    intercepts = proxy.get_intercepts()
    assert len(intercepts) == 1, f"proxy captured {len(intercepts)} msgs"
    ic = intercepts[0]
    assert ic.key == key, "proxy did NOT recover the real AES key"
    assert ic.real_audio == REAL_AUDIO, "proxy did NOT decrypt the real audio"
    print(f"[check] proxy stole the key + decrypted the real audio  ✓")

    # --- verify RECEIVER side ---
    msgs = rx.get_messages()
    assert len(msgs) == 1, f"receiver got {len(msgs)} msgs"
    got = msgs[0].audio
    if mode == "passive":
        assert got == REAL_AUDIO, "passive should deliver the REAL audio"
        print(f"[check] receiver got the REAL message (eavesdrop only)  ✓")
    else:
        assert got == FAKE_AUDIO, "active should deliver the FAKE audio"
        assert got != REAL_AUDIO
        print(f"[check] receiver got the FORGED message, decrypts clean  ✓")
        print(f"        (received starts: {got[:27]!r})")

    proxy.stop(); rx.stop(); time.sleep(0.2)

if __name__ == "__main__":  # guard so pytest can import this file without running it
    run("passive", receiver_port=12347, proxy_port=8888)
    run("active", receiver_port=12349, proxy_port=8890)
    banner("ALL LOOPBACK CHECKS PASSED")
    print(f"loot written to: {LOOT}")
    print(sorted(os.listdir(LOOT)))
