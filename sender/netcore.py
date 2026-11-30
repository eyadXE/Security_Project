"""
netcore.py
==========

Layer 1 of the peer: the pure networking logic, with NO user interface. It does
two things:

  * send_message(...)  -- encrypt an audio clip and send it to another peer.
  * Receiver(...)      -- a background listener that accepts incoming messages,
                          decrypts them, and stores them in a list.

Keeping this separate from the Streamlit UI means we can test the real
send/receive over the network (on 127.0.0.1) without needing a browser or a
microphone. The Streamlit app (peer_app.py) will just call into this.
"""

import socket
import threading
import time
from dataclasses import dataclass

import crypto_core
import protocol

DEFAULT_PORT = 12347  # the TCP port both peers agree on (from PROJECT_PLAN.md)


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------
def send_message(host: str, port: int, audio_bytes: bytes, key: bytes | None = None,
                 cipher: int = crypto_core.CIPHER_AES) -> bytes:
    """Encrypt `audio_bytes` and send it to the peer at (host, port).

    Steps (this is the whole Sender pipeline in 4 lines):
      1. make/reuse a key for the chosen cipher
      2. encrypt the audio            -> crypto_core.encrypt
      3. pack it into wire bytes      -> protocol.pack
      4. open a TCP connection and send everything

    `cipher` is crypto_core.CIPHER_AES (default) or CIPHER_DES (the weak one).
    Returns the key that was used (handy for logging/demos).
    """
    if key is None:
        key = crypto_core.generate_key(cipher)

    nonce, ciphertext, tag = crypto_core.encrypt(audio_bytes, key, cipher)
    wire = protocol.pack(key, nonce, ciphertext, tag, cipher)

    # create_connection handles DNS + connect; the `with` closes it for us.
    with socket.create_connection((host, port), timeout=10) as sock:
        sock.sendall(wire)

    return key


# ---------------------------------------------------------------------------
# Receiving
# ---------------------------------------------------------------------------
@dataclass
class ReceivedMessage:
    """One decrypted message that arrived from a peer."""
    audio: bytes       # the decrypted audio bytes (ready to play)
    sender_ip: str     # the IP it came from
    timestamp: float   # when it arrived (seconds since epoch)


class Receiver:
    """A background TCP server that listens for incoming encrypted messages,
    decrypts them, and keeps them in a list.

    Usage:
        rx = Receiver(port=12347)
        rx.start()                 # returns immediately; listens in a thread
        ...                        # messages arrive over time
        rx.get_messages()          # -> list[ReceivedMessage]
        rx.stop()
    """

    def __init__(self, port: int = DEFAULT_PORT, host: str = "0.0.0.0"):
        self.host = host
        self.port = port
        self._messages: list[ReceivedMessage] = []
        self._errors: list[str] = []
        self._lock = threading.Lock()   # protects the two lists across threads
        self._server_sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._running = False

    def start(self) -> None:
        """Bind the socket and start accepting connections in a background thread."""
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # SO_REUSEADDR lets us restart quickly without "address already in use".
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.host, self.port))
        # If we asked for port 0, the OS picked one -- read back the real number.
        self.port = self._server_sock.getsockname()[1]
        self._server_sock.listen(5)

        self._running = True
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        """Runs in the background: accept one connection at a time, handle it."""
        while self._running:
            try:
                conn, addr = self._server_sock.accept()
            except OSError:
                break  # socket was closed by stop(); leave the loop
            try:
                self._handle(conn, addr)
            except Exception as exc:  # a bad/foreign connection must not crash us
                with self._lock:
                    self._errors.append(f"{addr}: {exc}")
            finally:
                conn.close()

    def _handle(self, conn: socket.socket, addr) -> None:
        """Read one full message, decrypt it, and store the audio."""
        key, nonce, ciphertext, tag, cipher = protocol.read_message(conn)
        audio = crypto_core.decrypt(key, nonce, ciphertext, tag, cipher)  # raises if tampered
        with self._lock:
            self._messages.append(ReceivedMessage(audio, addr[0], time.time()))

    def get_messages(self) -> list[ReceivedMessage]:
        """Return a snapshot copy of everything received so far."""
        with self._lock:
            return list(self._messages)

    def get_errors(self) -> list[str]:
        with self._lock:
            return list(self._errors)

    def stop(self) -> None:
        """Stop listening and close the socket."""
        self._running = False
        if self._server_sock:
            self._server_sock.close()


# ---------------------------------------------------------------------------
# Self-demo:  run `uv run python netcore.py`
# Starts a receiver, sends it a message over loopback, prints what arrived.
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    rx = Receiver(port=0)   # port 0 = let the OS choose a free port
    rx.start()
    print(f"Receiver listening on 127.0.0.1:{rx.port}")

    fake_audio = b"pretend this is a 1-minute WAV file"
    used_key = send_message("127.0.0.1", rx.port, fake_audio)
    print("Sent a message, key used:", used_key.hex()[:16], "...")

    # Give the background thread a moment to receive it.
    time.sleep(0.3)

    for msg in rx.get_messages():
        print(f"Received from {msg.sender_ip}: {msg.audio!r}")
        print("Matches what we sent?", msg.audio == fake_audio)

    rx.stop()
