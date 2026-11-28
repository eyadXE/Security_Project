"""
test_mitm_proxy.py
==================

Tests the MITM relay engine over loopback: Sender -> proxy -> Receiver.
No Ubuntu, no ARP spoofing, no XTTS -- the audio-substitution step is a stub.
This verifies the engine's logic (key capture, decrypt, re-encrypt, relay)
independently of the network positioning and the voice synthesis.

Run with:  uv run pytest -v
"""

import time

import netcore
from mitm import mitm_proxy


def _wait(getter, count=1, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if len(getter()) >= count:
            return
        time.sleep(0.02)


# ---------------------------------------------------------------------------
# PASSIVE: the receiver must still get the ORIGINAL audio, and the proxy must
# have captured the key and the decrypted audio.
# ---------------------------------------------------------------------------
def test_passive_relays_original_and_captures(tmp_path):
    victim = netcore.Receiver(port=0)
    victim.start()
    proxy = mitm_proxy.MitmProxy(
        listen_port=0,
        target_host="127.0.0.1",
        target_port=victim.port,
        mode="passive",
        loot_dir=str(tmp_path),
    )
    proxy.start()
    try:
        original = b"the genuine voice message"
        netcore.send_message("127.0.0.1", proxy.listen_port, original)

        _wait(victim.get_messages, 1)
        _wait(proxy.get_intercepts, 1)

        # the victim received the unchanged original
        assert victim.get_messages()[0].audio == original
        # the proxy captured the key and the real audio
        cap = proxy.get_intercepts()[0]
        assert len(cap.key) == 32
        assert cap.real_audio == original
        assert cap.forwarded_audio == original
    finally:
        proxy.stop()
        victim.stop()


# ---------------------------------------------------------------------------
# ACTIVE: the receiver must get the SUBSTITUTE audio (re-encrypted with the same
# key), while the proxy still captured the real original.
# ---------------------------------------------------------------------------
def test_active_substitutes_audio(tmp_path):
    victim = netcore.Receiver(port=0)
    victim.start()

    def fake_transform(real_audio: bytes) -> bytes:
        return b"SUBSTITUTE CLIP (pretend this is the cloned voice)"

    proxy = mitm_proxy.MitmProxy(
        listen_port=0,
        target_host="127.0.0.1",
        target_port=victim.port,
        mode="active",
        transform=fake_transform,
        loot_dir=str(tmp_path),
    )
    proxy.start()
    try:
        original = b"the genuine voice message"
        netcore.send_message("127.0.0.1", proxy.listen_port, original)

        _wait(victim.get_messages, 1)
        _wait(proxy.get_intercepts, 1)

        # the victim decrypted and received the SUBSTITUTE, not the original
        received = victim.get_messages()[0].audio
        assert received == b"SUBSTITUTE CLIP (pretend this is the cloned voice)"
        assert received != original

        # but the proxy still observed the real original
        cap = proxy.get_intercepts()[0]
        assert cap.real_audio == original
        assert cap.forwarded_audio == received
    finally:
        proxy.stop()
        victim.stop()
