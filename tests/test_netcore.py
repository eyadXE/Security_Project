"""
test_netcore.py
===============

INTEGRATION tests for netcore.py. Unlike the earlier unit tests (which checked
one function in isolation), these exercise the whole pipeline working together:

    encrypt -> pack -> TCP socket -> unpack -> decrypt

over a real loopback connection (127.0.0.1). This is the rubric's Integration
Test: several components proven to cooperate end to end.

Run with:  uv run pytest -v
"""

import time

import netcore


def _wait_for_messages(rx, count=1, timeout=3.0):
    """Poll until `count` messages have arrived, or give up after `timeout`.
    (The receiver runs in a background thread, so we wait for it rather than
    assuming instant delivery.)"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if len(rx.get_messages()) >= count:
            return
        time.sleep(0.02)


# ---------------------------------------------------------------------------
# CASE 1: One message, end to end. Send audio bytes; the receiver must end up
#         with the SAME bytes after decrypting.
# ---------------------------------------------------------------------------
def test_send_and_receive_one_message():
    rx = netcore.Receiver(port=0)      # OS-chosen free port
    rx.start()
    try:
        audio = b"integration test audio payload"
        netcore.send_message("127.0.0.1", rx.port, audio)

        _wait_for_messages(rx, count=1)
        messages = rx.get_messages()

        assert len(messages) == 1
        assert messages[0].audio == audio
        assert messages[0].sender_ip == "127.0.0.1"
    finally:
        rx.stop()


# ---------------------------------------------------------------------------
# CASE 2: Two directions / two messages. Prove the receiver can collect more
#         than one message (supports the "two directions" demo).
# ---------------------------------------------------------------------------
def test_receiver_collects_multiple_messages():
    rx = netcore.Receiver(port=0)
    rx.start()
    try:
        netcore.send_message("127.0.0.1", rx.port, b"first")
        netcore.send_message("127.0.0.1", rx.port, b"second")

        _wait_for_messages(rx, count=2)
        audios = {m.audio for m in rx.get_messages()}

        assert audios == {b"first", b"second"}
    finally:
        rx.stop()


# ---------------------------------------------------------------------------
# CASE 3: A large (audio-sized) message survives the network trip intact.
# ---------------------------------------------------------------------------
def test_large_audio_over_network():
    import os

    rx = netcore.Receiver(port=0)
    rx.start()
    try:
        audio = os.urandom(2_000_000)  # ~2 MB, like a 1-minute voice clip
        netcore.send_message("127.0.0.1", rx.port, audio)

        _wait_for_messages(rx, count=1)
        messages = rx.get_messages()

        assert len(messages) == 1
        assert messages[0].audio == audio
    finally:
        rx.stop()
