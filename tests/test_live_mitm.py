"""
Integration tests for the LIVE man-in-the-middle engine (live/live_engine.py).

These run the real MITM over loopback TCP sockets — a real sender socket streams
encrypted frames into the MITM, which relays onward to a real receiver socket —
and assert the three things the attack must do:

  1. steal the key from the clear handshake,
  2. PASSIVE: relay the genuine audio unchanged to the receiver,
  3. ACTIVE: inject the cloned voice and suppress the real one.

Audio hardware is irrelevant here: the engine's local playback is best-effort,
so these pass on a box with no sound device (as CI / the dev box has none).
"""
import os
import socket
import sys
import threading
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LIVE = os.path.join(ROOT, "live")
for p in (ROOT, LIVE):
    if p not in sys.path:
        sys.path.insert(0, p)

pytest.importorskip("numpy")
import crypto_core                      # noqa: E402
import stream_proto as sp              # noqa: E402
import live_engine                     # noqa: E402
from live_engine import MitmEngine, ReceiverEngine     # noqa: E402

BLOCK_BYTES = sp.BLOCK * 2 * sp.CHANNELS   # bytes in one int16 mono frame


# --- helpers ---------------------------------------------------------------
def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait(pred, timeout=5.0, step=0.02):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(step)
    return pred()


class FakeReceiver:
    """A real TCP receiver that reads the handshake + frames and decrypts them."""

    def __init__(self, port):
        self.port = port
        self.frames = []        # decrypted PCM frames, in order
        self.key = None
        self.cipher = None
        self.running = True
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", port))
        self._srv.listen(1)
        self._srv.settimeout(5.0)
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self):
        while self.running:
            try:
                conn, _ = self._srv.accept()
            except Exception:
                return
            hs = sp.read_handshake(conn)
            if not hs:
                conn.close()
                continue
            self.key, self.cipher = hs["key"], hs["cipher"]
            while self.running:
                fr = sp.read_frame(conn)
                if fr is None:
                    break
                nonce, tag, ct = fr
                try:
                    self.frames.append(sp.decrypt_frame(self.key, nonce, tag, ct, self.cipher))
                except Exception:
                    self.frames.append(ct)
            conn.close()

    def stop(self):
        self.running = False
        try:
            self._srv.close()
        except Exception:
            pass


def _open_sender(host, port, key, cipher):
    s = socket.create_connection((host, port), timeout=5)
    sp.send_handshake(s, key, cipher)
    return s


# --- tests -----------------------------------------------------------------
def test_mitm_steals_key_and_relays_real_voice_passively():
    rport, lport = _free_port(), _free_port()
    recv = FakeReceiver(rport)
    eng = MitmEngine("127.0.0.1", lport, rport)
    try:
        eng.start()
        assert _wait(lambda: eng.state == "waiting for sender stream", 3), eng.error

        key = crypto_core.generate_key(crypto_core.CIPHER_AES)
        frames = [bytes([i]) * BLOCK_BYTES for i in range(1, 6)]   # 5 distinct frames

        s = _open_sender("127.0.0.1", lport, key, crypto_core.CIPHER_AES)
        # MITM should connect onward and steal the key
        assert _wait(lambda: eng.stolen_key == key.hex(), 3), eng.error
        assert eng.cipher_name == "AES-256-GCM"
        assert _wait(lambda: eng.relay_ok, 3), f"relay never established: {eng.error}"

        for f in frames:
            sp.send_frame(s, key, f, crypto_core.CIPHER_AES)
        assert _wait(lambda: len(recv.frames) >= len(frames), 5), \
            f"receiver got {len(recv.frames)}/{len(frames)} frames"
        s.close()

        # the receiver decrypted EXACTLY the sender's audio (passive = unchanged)
        assert recv.frames[:len(frames)] == frames
        assert eng.frames_seen >= len(frames)
    finally:
        eng.stop()
        recv.stop()


def test_mitm_active_injects_clone_and_suppresses_real_voice():
    rport, lport = _free_port(), _free_port()
    recv = FakeReceiver(rport)
    eng = MitmEngine("127.0.0.1", lport, rport)
    try:
        clone_pcm = b"\x7f\x10" * sp.BLOCK          # one distinctive frame of PCM
        eng._clone_frames = sp.pcm_to_frames(clone_pcm)
        eng.active = True
        eng.start()
        assert _wait(lambda: eng.state == "waiting for sender stream", 3), eng.error

        key = crypto_core.generate_key(crypto_core.CIPHER_AES)
        real_frame = b"\xAA" * BLOCK_BYTES

        s = _open_sender("127.0.0.1", lport, key, crypto_core.CIPHER_AES)
        assert _wait(lambda: eng.relay_ok, 3), eng.error
        for _ in range(3):
            sp.send_frame(s, key, real_frame, crypto_core.CIPHER_AES)

        # the clone streamer should push clone frames to the receiver
        assert _wait(lambda: len(recv.frames) >= 2, 4), "no injected frames reached receiver"
        s.close()

        # every frame the receiver got is the CLONE, never the real voice
        assert all(f == eng._clone_frames[0] for f in recv.frames), \
            "receiver heard something other than the clone"
        assert real_frame not in recv.frames, "the real voice leaked through in active mode"
    finally:
        eng.stop()
        recv.stop()


def test_mitm_cut_then_inject_then_restore_is_explicit():
    """The operator flow: relay real voice → CUT → send clone → RESTORE real voice."""
    rport, lport = _free_port(), _free_port()
    recv = FakeReceiver(rport)
    eng = MitmEngine("127.0.0.1", lport, rport)
    try:
        clone_pcm = b"\x7f\x10" * sp.BLOCK
        eng._clone_frames = sp.pcm_to_frames(clone_pcm)
        eng.start()
        assert _wait(lambda: eng.state == "waiting for sender stream", 3), eng.error

        key = crypto_core.generate_key(crypto_core.CIPHER_AES)
        real_1 = b"\xAA" * BLOCK_BYTES
        s = _open_sender("127.0.0.1", lport, key, crypto_core.CIPHER_AES)
        assert _wait(lambda: eng.relay_ok, 3), eng.error

        # PASSIVE: the real frame is relayed unchanged
        sp.send_frame(s, key, real_1, crypto_core.CIPHER_AES)
        assert _wait(lambda: real_1 in recv.frames, 4), "passive relay did not deliver"

        # CUT: further real frames are held back (receiver hears silence)
        eng.cut_channel()
        seen = len(recv.frames)
        sp.send_frame(s, key, b"\xBB" * BLOCK_BYTES, crypto_core.CIPHER_AES)
        time.sleep(0.4)
        assert len(recv.frames) == seen, "a real frame leaked through after the cut"

        # INJECT: the clone starts flowing instead
        eng.start_injection()
        assert _wait(lambda: len(recv.frames) > seen, 4), "clone injection produced nothing"
        clone_frames = set(eng._clone_frames)
        assert all(f in clone_frames for f in recv.frames[seen:]), \
            "receiver heard something other than the clone while injecting"

        # RESTORE: the real voice is relayed again
        eng.restore_channel()
        time.sleep(0.2)
        marker = len(recv.frames)
        real_2 = b"\xCC" * BLOCK_BYTES
        sp.send_frame(s, key, real_2, crypto_core.CIPHER_AES)
        assert _wait(lambda: real_2 in recv.frames[marker:], 4), \
            "restore did not bring the real voice back"
        assert not eng.cut and not eng.injecting
    finally:
        eng.stop()
        recv.stop()


def test_mitm_without_handshake_reports_error_not_crash():
    """A bare TCP connection (no LIVE handshake) must be handled gracefully."""
    rport, lport = _free_port(), _free_port()
    recv = FakeReceiver(rport)
    eng = MitmEngine("127.0.0.1", lport, rport)
    try:
        eng.start()
        assert _wait(lambda: eng.state == "waiting for sender stream", 3)
        junk = socket.create_connection(("127.0.0.1", lport), timeout=5)
        junk.sendall(b"GET / HTTP/1.0\r\n\r\n")   # not a LIVE handshake
        time.sleep(0.5)
        junk.close()
        # engine must not have stolen a (bogus) key and must still be alive/stoppable
        assert eng.stolen_key == ""
    finally:
        eng.stop()
        recv.stop()


def test_receiver_keeps_receiving_without_speaker(monkeypatch):
    """A laptop with no audio output must not drop the sender (WinError 10054)."""
    port = _free_port()
    eng = ReceiverEngine(port)

    def no_speaker():
        raise RuntimeError("no output device")

    monkeypatch.setattr(eng, "_make_output", no_speaker)
    try:
        eng.start()
        assert _wait(lambda: eng.state == "waiting for sender", 3), eng.error
        key = crypto_core.generate_key(crypto_core.CIPHER_AES)
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        sp.send_handshake(s, key, crypto_core.CIPHER_AES)
        assert _wait(lambda: eng.state == "receiving", 3), eng.error
        assert _wait(lambda: not eng.audio_ok, 2)
        frame = b"\x10\x20" * sp.BLOCK
        for _ in range(3):
            sp.send_frame(s, key, frame, crypto_core.CIPHER_AES)
            time.sleep(0.05)
        assert eng.running and eng.state == "receiving"
        assert "speaker" in eng.error.lower()
        s.close()
    finally:
        eng.stop()


def test_receiver_keeps_listening_for_reconnects(monkeypatch):
    port = _free_port()
    eng = ReceiverEngine(port)

    def no_speaker():
        raise RuntimeError("no output device")

    monkeypatch.setattr(eng, "_make_output", no_speaker)
    try:
        eng.start()
        assert _wait(lambda: eng.state == "waiting for sender", 3), eng.error
        k1 = crypto_core.generate_key(crypto_core.CIPHER_AES)
        s1 = socket.create_connection(("127.0.0.1", port), timeout=5)
        sp.send_handshake(s1, k1, crypto_core.CIPHER_AES)
        assert _wait(lambda: eng.state == "receiving", 3), eng.error
        s1.close()
        assert _wait(lambda: eng.state == "waiting for sender", 3), eng.error
        k2 = crypto_core.generate_key(crypto_core.CIPHER_DES)
        s2 = socket.create_connection(("127.0.0.1", port), timeout=5)
        sp.send_handshake(s2, k2, crypto_core.CIPHER_DES)
        assert _wait(lambda: eng.cipher == crypto_core.CIPHER_DES, 3), eng.error
        assert eng.running
        s2.close()
    finally:
        eng.stop()


def test_mitm_accepts_sender_reconnect_after_stop_start():
    rport, lport = _free_port(), _free_port()
    recv = FakeReceiver(rport)
    eng = MitmEngine("127.0.0.1", lport, rport)
    try:
        eng.start()
        assert _wait(lambda: eng.state == "waiting for sender stream", 3), eng.error
        k1 = crypto_core.generate_key(crypto_core.CIPHER_AES)
        s1 = _open_sender("127.0.0.1", lport, k1, crypto_core.CIPHER_AES)
        assert _wait(lambda: eng.stolen_key == k1.hex(), 3), eng.error
        s1.close()
        assert _wait(lambda: eng.state == "waiting for sender stream", 3), eng.error

        k2 = crypto_core.generate_key(crypto_core.CIPHER_AES)
        s2 = _open_sender("127.0.0.1", lport, k2, crypto_core.CIPHER_AES)
        assert _wait(lambda: eng.stolen_key == k2.hex(), 3), eng.error
        assert _wait(lambda: eng.relay_ok, 3), eng.error
        frame = b"\x33" * BLOCK_BYTES
        sp.send_frame(s2, k2, frame, crypto_core.CIPHER_AES)
        assert _wait(lambda: frame in recv.frames, 4), "second stream was not relayed"
        s2.close()
    finally:
        eng.stop()
        recv.stop()


def test_mitm_keeps_reading_sender_when_receiver_is_slow(monkeypatch):
    """A blocked relay socket must never stop the MITM from reading the sender.

    This is the 'when choosing active the sender cannot send' failure: if the
    forwarding send blocks, the victim's mic callback stalls. The relay thread
    now owns that send so the read loop keeps consuming frames.
    """
    rport, lport = _free_port(), _free_port()
    recv = FakeReceiver(rport)
    eng = MitmEngine("127.0.0.1", lport, rport)
    orig_send = sp.send_raw_frame

    def slow_send(sock, *args, **kwargs):
        time.sleep(2.0)
        return orig_send(sock, *args, **kwargs)

    monkeypatch.setattr(sp, "send_raw_frame", slow_send)
    try:
        eng.start()
        assert _wait(lambda: eng.state == "waiting for sender stream", 3), eng.error
        key = crypto_core.generate_key(crypto_core.CIPHER_AES)
        s = _open_sender("127.0.0.1", lport, key, crypto_core.CIPHER_AES)
        assert _wait(lambda: eng.relay_ok, 3), eng.error

        for _ in range(6):
            sp.send_frame(s, key, b"\x44" * BLOCK_BYTES, crypto_core.CIPHER_AES)
        assert _wait(lambda: eng.frames_seen >= 6, 1.5), \
            f"MITM stopped reading while the relay was blocked ({eng.frames_seen} frames)"
        assert eng.running
        s.close()
    finally:
        eng.stop()
        recv.stop()


def test_mitm_refuses_to_relay_to_its_own_listener():
    """A receiver left at this MITM's own listen port must not create a loop.

    This was the default before a receiver was picked: the MITM forwarded to
    itself, accepted its own connection as a second 'sender', and relayed again.
    """
    lport = _free_port()
    eng = MitmEngine("127.0.0.1", lport, lport)
    try:
        eng.start()
        assert _wait(lambda: eng.state == "waiting for sender stream", 3), eng.error
        key = crypto_core.generate_key(crypto_core.CIPHER_AES)
        s = _open_sender("127.0.0.1", lport, key, crypto_core.CIPHER_AES)
        assert _wait(lambda: "own listener" in eng.error.lower(), 3), eng.error
        assert not eng.relay_ok

        # The sender stays connected and its stream is still read.
        sp.send_frame(s, key, b"\x55" * BLOCK_BYTES, crypto_core.CIPHER_AES)
        assert _wait(lambda: eng.frames_seen >= 1, 2), "sender stream was not read"
        s.close()
    finally:
        eng.stop()


def test_original_dst_none_on_direct_connection_and_own_ips():
    """SO_ORIGINAL_DST returns None for a non-redirected socket (falls back to the
    configured receiver), and our own-IP guard includes loopback."""
    assert "127.0.0.1" in live_engine._own_ips()
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0)); srv.listen(1)
    port = srv.getsockname()[1]
    c = socket.create_connection(("127.0.0.1", port), timeout=2)
    conn, _ = srv.accept()
    try:
        # on a normal (non-REDIRECTed) connection this is either None or our own
        # address — either way the engine keeps the configured receiver.
        od = live_engine._original_dst(conn)
        assert od is None or od[0] in live_engine._own_ips()
    finally:
        c.close(); conn.close(); srv.close()


def test_active_mode_auto_cuts_then_live_voice_then_restore():
    """Active mode: silence immediately after interception, live PCM replaces it."""
    rport, lport = _free_port(), _free_port()
    recv = FakeReceiver(rport)
    eng = MitmEngine("127.0.0.1", lport, rport)
    try:
        eng.set_mode("active")
        eng.start()
        assert _wait(lambda: eng.state == "waiting for sender stream", 3), eng.error

        key = crypto_core.generate_key(crypto_core.CIPHER_AES)
        s = _open_sender("127.0.0.1", lport, key, crypto_core.CIPHER_AES)
        assert _wait(lambda: eng.relay_ok, 3), eng.error
        assert eng.cut, "active mode did not auto-cut the real sender"

        real = b"\x11" * BLOCK_BYTES
        for _ in range(3):
            sp.send_frame(s, key, real, crypto_core.CIPHER_AES)
        assert _wait(lambda: eng.frames_seen >= 3, 3)
        time.sleep(0.5)
        assert real not in recv.frames, "real voice leaked after active auto-cut"

        live_pcm = b"\x22\x33" * sp.BLOCK
        eng.live_active = True
        eng.push_live_pcm(live_pcm)
        assert _wait(lambda: live_pcm in recv.frames, 4), \
            "live PCM never reached the receiver"
        assert eng.live_frames >= 1

        eng.live_active = False
        eng.restore_channel()
        marker = len(recv.frames)
        restored = b"\x44" * BLOCK_BYTES
        sp.send_frame(s, key, restored, crypto_core.CIPHER_AES)
        assert _wait(lambda: restored in recv.frames[marker:], 4), \
            "restore did not bring the real sender back"
        s.close()
    finally:
        eng.stop()
        recv.stop()


def test_original_dst_target_is_used_without_overwriting_configured_receiver(monkeypatch):
    """REDIRECT auto-detection must not clobber the receiver picked in the GUI."""
    configured_port, detected_port, lport = _free_port(), _free_port(), _free_port()
    configured = FakeReceiver(configured_port)
    detected = FakeReceiver(detected_port)
    eng = MitmEngine("127.0.0.1", lport, configured_port)
    monkeypatch.setattr(live_engine, "_own_ips", lambda: set())
    monkeypatch.setattr(live_engine, "_original_dst",
                        lambda conn: ("127.0.0.1", detected_port))
    try:
        eng.start()
        assert _wait(lambda: eng.state == "waiting for sender stream", 3), eng.error
        key = crypto_core.generate_key(crypto_core.CIPHER_AES)
        s = _open_sender("127.0.0.1", lport, key, crypto_core.CIPHER_AES)
        assert _wait(lambda: eng.relay_ok, 3), eng.error
        frame = b"\x77" * BLOCK_BYTES
        sp.send_frame(s, key, frame, crypto_core.CIPHER_AES)
        assert _wait(lambda: frame in detected.frames, 4), \
            "auto-detected receiver did not receive the relay"
        assert eng.receiver_ip == "127.0.0.1"
        assert eng.receiver_port == configured_port
        assert eng.detected_receiver == ("127.0.0.1", detected_port)
        assert frame not in configured.frames
        s.close()
    finally:
        eng.stop()
        configured.stop()
        detected.stop()


def test_mitm_stop_start_accepts_a_fresh_stream():
    rport, lport = _free_port(), _free_port()
    recv = FakeReceiver(rport)
    eng = MitmEngine("127.0.0.1", lport, rport)
    try:
        eng.start()
        assert _wait(lambda: eng.state == "waiting for sender stream", 3), eng.error
        eng.stop()
        eng.start()
        assert _wait(lambda: eng.state == "waiting for sender stream", 3), eng.error
        key = crypto_core.generate_key(crypto_core.CIPHER_AES)
        s = _open_sender("127.0.0.1", lport, key, crypto_core.CIPHER_AES)
        assert _wait(lambda: eng.relay_ok, 3), eng.error
        frame = b"\x66" * BLOCK_BYTES
        sp.send_frame(s, key, frame, crypto_core.CIPHER_AES)
        assert _wait(lambda: frame in recv.frames, 4), "fresh stream was not relayed"
        s.close()
    finally:
        eng.stop()
        recv.stop()
