"""
live_engine.py  —  threaded audio-streaming engines behind the live GUIs.

Audio I/O is native (sounddevice → the laptop's mic/speaker). Each engine runs
its socket work in a background thread, exposes simple flags the GUI toggles
(decrypt, cut, injecting) and live status (level, state, stolen key). The
Streamlit GUIs just read/flip these — they never touch audio directly.
"""
import math
import queue
import socket
import struct
import threading
import time

import numpy as np

import stream_proto as sp
import crypto_core

try:
    import sounddevice as sd
    SD_OK = True
    SD_ERR = ""
except Exception as _e:  # pragma: no cover
    SD_OK = False
    SD_ERR = str(_e)

SO_ORIGINAL_DST = 80   # Linux: recover the pre-REDIRECT destination of a socket


def _own_ips():
    """Set of IPs that belong to this machine (so we never relay to ourselves)."""
    ips = {"127.0.0.1", "0.0.0.0", "::1", ""}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ips.add(info[4][0])
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80)); ips.add(s.getsockname()[0]); s.close()
    except Exception:
        pass
    return ips


def _original_dst(conn):
    """The (ip, port) the client originally targeted before an iptables REDIRECT,
    or None if unavailable (a direct connection, or not Linux/NAT)."""
    try:
        data = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port = struct.unpack("!H", data[2:4])[0]
        ip = socket.inet_ntoa(data[4:8])
        return ip, port
    except Exception:
        return None


def _rms_level(pcm_bytes):
    if not pcm_bytes:
        return 0.0
    a = np.frombuffer(pcm_bytes, dtype="<i2").astype(np.float32) / 32768.0
    if a.size == 0:
        return 0.0
    rms = float(np.sqrt(np.mean(a * a)))
    # map to 0..1 with a little headroom
    return max(0.0, min(1.0, rms * 4.0))


def _peer_closed_message(target, port):
    return (f"the peer at {target}:{port} accepted the connection and then closed it. "
            f"Start the Receiver (or MITM) BEFORE the sender, use the LIVE stream port "
            f"(default 12348 — not the web UI's 8601), and check the receiver's status "
            f"line for its own error")


def _quiet_close(sock):
    """Close a socket and unblock any thread stuck in send()/recv() on it."""
    if sock is None:
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except Exception:
        pass
    try:
        sock.close()
    except Exception:
        pass


def _make_server(port, retries=8, delay=0.5):
    """Bind a listening socket, retrying briefly so a just-released port (or a
    previous session still shutting down) doesn't cause 'Address already in use'.

    Deliberately no SO_REUSEPORT: two live listeners on the same port would split
    incoming connections between them (two receivers/two MITMs), which is not what
    this demo wants.
    """
    last = None
    for _ in range(retries):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("0.0.0.0", port)); srv.listen(1); srv.settimeout(1.0)
            return srv
        except OSError as exc:
            last = exc
            try:
                srv.close()
            except Exception:
                pass
            time.sleep(delay)
    raise last


class _Base:
    def __init__(self):
        self.running = False
        self.level = 0.0
        self.state = "idle"
        self.error = ""
        self._thread = None
        self._srv = None

    def start(self):
        if self.running:
            return
        self.running = True
        self.error = ""
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self.running = False
        srv = self._srv            # unblock accept() and free the port immediately
        if srv is not None:
            try:
                srv.close()
            except Exception:
                pass
            self._srv = None
        # Wait briefly for the worker to leave its read loop. Without this, an
        # immediate Stop → Start could let the OLD thread's `finally` set
        # running=False after the NEW thread has already started.
        t = self._thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=3.0)

    def _run(self):
        raise NotImplementedError


# ---------------------------------------------------------------------------
class SenderEngine(_Base):
    def __init__(self, target, port, cipher=crypto_core.CIPHER_AES):
        super().__init__()
        self.target = target
        self.port = int(port)
        self.cipher = cipher
        self.key = crypto_core.generate_key(cipher)
        self._sock = None

    def stop(self):
        """Close the data socket too, so a hidden old stream cannot survive a
        target change / Stop and keep feeding the receiver from a stale sender."""
        self.running = False
        _quiet_close(self._sock)
        self._sock = None
        super().stop()

    def _run(self):
        try:
            self.state = "connecting"
            sock = socket.create_connection((self.target, self.port), timeout=10)
            self._sock = sock
            sp.send_handshake(sock, self.key, self.cipher)
            self.state = "streaming"

            def cb(indata, frames, t, status):
                if not self.running:
                    raise sd.CallbackStop
                pcm = indata.reshape(-1).astype("<i2").tobytes()
                self.level = _rms_level(pcm)
                try:
                    sp.send_frame(sock, self.key, pcm, self.cipher)
                except Exception as exc:
                    if self.running:      # a user-requested Stop must not look like an error
                        self.error = (_peer_closed_message(self.target, self.port)
                                      if isinstance(exc, ConnectionResetError) else str(exc))
                    raise sd.CallbackStop

            with sd.InputStream(samplerate=sp.SAMPLE_RATE, channels=sp.CHANNELS,
                                dtype=sp.DTYPE, blocksize=sp.BLOCK, callback=cb):
                while self.running:
                    time.sleep(0.1)
            try:
                sp.end_stream(sock)
            except Exception:
                pass
            _quiet_close(sock)
        except ConnectionRefusedError:
            if self.running:
                self.error = (f"nothing is listening at {self.target}:{self.port} — "
                              f"start the Receiver (or MITM) FIRST, then the sender")
        except ConnectionResetError:
            if self.running:
                self.error = _peer_closed_message(self.target, self.port)
        except OSError as exc:
            import errno as _errno
            if not self.running:
                pass
            elif exc.errno in (_errno.EHOSTUNREACH, _errno.ENETUNREACH):
                self.error = (f"no route to {self.target} — this is a NETWORK problem, not the "
                              f"app. Check both laptops are on the same Wi-Fi and that "
                              f"{self.target} is the receiver's CURRENT IP (`hostname -I`). If "
                              f"you were ARP-spoofing, the cache is stale: on this laptop run "
                              f"`sudo ip neigh flush all`, or toggle Wi-Fi off/on. Confirm with "
                              f"`ping {self.target}` before retrying.")
            elif isinstance(exc, socket.timeout) or exc.errno == _errno.ETIMEDOUT:
                self.error = (f"timed out reaching {self.target}:{self.port} — the MITM may be "
                              f"spoofing but not forwarding (ip_forward / FORWARD rule), or the "
                              f"receiver app isn't started.")
            else:
                self.error = f"could not reach {self.target}:{self.port} ({exc})"
        except Exception as exc:
            if self.running:
                self.error = str(exc)
        finally:
            _quiet_close(self._sock)
            self._sock = None
            self.state = "stopped"
            self.running = False
            self.level = 0.0


# ---------------------------------------------------------------------------
class _PlaybackMixin:
    def _make_output(self):
        self._q = queue.Queue(maxsize=50)

        def out_cb(outdata, frames, t, status):
            try:
                pcm = self._q.get_nowait()
            except queue.Empty:
                pcm = b"\x00" * (frames * 2 * sp.CHANNELS)
            arr = np.frombuffer(pcm, dtype="<i2")
            need = frames * sp.CHANNELS
            if len(arr) < need:
                arr = np.concatenate([arr, np.zeros(need - len(arr), dtype="<i2")])
            outdata[:] = arr[:need].reshape(-1, sp.CHANNELS)

        return sd.OutputStream(samplerate=sp.SAMPLE_RATE, channels=sp.CHANNELS,
                               dtype=sp.DTYPE, blocksize=sp.BLOCK, callback=out_cb)

    def _play(self, pcm):
        self.level = _rms_level(pcm)      # level metering works even with no speaker
        q = getattr(self, "_q", None)
        if q is None:
            return
        try:
            q.put_nowait(pcm)
        except queue.Full:
            pass


class ReceiverEngine(_Base, _PlaybackMixin):
    def __init__(self, port):
        super().__init__()
        self.port = int(port)
        self.decrypt = False
        self.sender_ip = ""
        self.cipher_name = ""
        self.audio_ok = True
        self._key = None
        self._conn = None

    def stop(self):
        conn = self._conn
        if conn is not None:
            _quiet_close(conn)
            self._conn = None
        super().stop()

    def _run(self):
        try:
            srv = self._srv = _make_server(self.port)
            while self.running:
                self.state = "waiting for sender"
                conn = None
                while self.running and conn is None:
                    try:
                        conn, addr = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break           # socket closed by stop()
                if conn is None:
                    break
                self._conn = conn
                try:
                    self._handle(conn, addr)
                except Exception as exc:
                    if self.running:
                        self.error = str(exc)
                finally:
                    self._conn = None
                    _quiet_close(conn)
                    self.sender_ip = ""
                    self.cipher_name = ""
                    self._key = None
                    self.level = 0.0
        except Exception as exc:
            if self.running:
                self.error = str(exc)
        finally:
            if self._srv is not None:
                try:
                    self._srv.close()
                except Exception:
                    pass
                self._srv = None
            self.state = "stopped"; self.running = False; self.level = 0.0

    def _handle(self, conn, addr):
        hs = sp.read_handshake(conn)
        if not hs:
            return
        self.error = ""
        self._key = hs["key"]; self.cipher = hs["cipher"]
        self.sender_ip = addr[0]
        self.cipher_name = crypto_core.CIPHER_NAMES.get(hs["cipher"], "?")
        self.state = "receiving"
        self.audio_ok = True
        out = None
        try:
            out = self._make_output(); out.start()
        except Exception as exc:
            self.audio_ok = False
            self.error = (f"no local speaker ({exc}) — still receiving and decrypting, "
                          f"but you won't hear it on this laptop")
        try:
            while self.running:
                frame = sp.read_frame(conn)
                if frame is None:
                    break
                nonce, tag, ct = frame
                if self.decrypt:
                    try:
                        pcm = sp.decrypt_frame(self._key, nonce, tag, ct, hs["cipher"])
                    except Exception:
                        pcm = ct
                else:
                    pcm = ct
                self._play(pcm)
        finally:
            if out is not None:
                try:
                    out.stop(); out.close()
                except Exception:
                    pass


# ---------------------------------------------------------------------------
class MitmEngine(_Base, _PlaybackMixin):
    """Intercept the live stream, eavesdrop, relay and/or replace the voice.

    Two explicit switches decide what the *receiver* hears:

      * ``cut``       — when True the sender's real frames are NOT relayed
      * ``injecting`` — when True the pre-loaded clone is streamed instead

    Passive operation is the default (``cut=False, injecting=False``): the real
    stream is relayed unchanged while the MITM decrypts it locally. The GUI cuts
    first, then starts injection, so the operator can pause on silence or restore
    the genuine voice at any moment.
    """

    def __init__(self, receiver_ip, listen=12348, receiver_port=12348, clone_path=None):
        super().__init__()
        self.receiver_ip = receiver_ip
        self.listen = int(listen)
        self.receiver_port = int(receiver_port)
        self.clone_path = clone_path
        self.mode = "passive"             # UI choice: "passive" | "active" (informational)
        self.decrypt = False              # eavesdrop: play clear instead of noise
        self.cut = False                  # stop relaying the sender's real voice
        self.injecting = False            # stream the clone in the sender's place
        self.stolen_key = ""
        self.cipher_name = ""
        self.sender_ip = ""
        self.relay_target = ""
        self.relay_ok = False
        self.audio_ok = True
        self.frames_seen = 0
        self.frames_relayed = 0
        self.frames_injected = 0
        self._clone_frames = None
        self._send_lock = threading.Lock()
        self._conn = None
        self._fwd = None

    # --- operator controls (called by the GUI) -----------------------------
    def set_mode(self, mode):
        """Remember the chosen passive/active mode. This does NOT cut anything."""
        if mode is None:
            return self.mode
        self.mode = "active" if str(mode).strip().lower().startswith("a") else "passive"
        return self.mode

    def cut_channel(self):
        """Cut the real voice: stop relaying the sender to the receiver."""
        self.cut = True
        self.injecting = False

    def restore_channel(self):
        """Heal the channel: relay the sender's real voice again (passive)."""
        self.cut = False
        self.injecting = False

    def start_injection(self):
        """Cut the channel and stream the loaded clone in the sender's place."""
        if not self._clone_frames:
            raise RuntimeError("no cloned voice loaded — upload, record or load the sample first")
        self.cut = True
        self.injecting = True

    def stop_injection(self):
        """Stop the clone but keep the channel cut (receiver hears silence)."""
        self.injecting = False

    @property
    def active(self):
        """Compatibility shortcut: True when the clone is replacing the sender."""
        return self.cut and self.injecting

    @active.setter
    def active(self, value):
        """Legacy setter: active=True cuts + injects, active=False restores relay."""
        if value:
            self.cut = True
            self.injecting = True
        else:
            self.cut = False
            self.injecting = False

    def stop(self):
        """Stop the engine and unblock a thread stuck reading the socket."""
        self.cut = False
        self.injecting = False
        # close the data sockets FIRST so the worker exits its blocking read,
        # then let the base class close the listener and join the thread.
        _quiet_close(self._conn)
        _quiet_close(self._fwd)
        self._conn = None
        self._fwd = None
        super().stop()

    # --- clone -------------------------------------------------------------
    def load_clone(self, path):
        frames = sp.pcm_to_frames(sp.wav_to_pcm16_mono(path))
        self._clone_frames = frames
        self.clone_path = path
        self.frames_injected = 0
        return len(frames)

    # --- engine thread -----------------------------------------------------
    def _run(self):
        try:
            self.frames_seen = 0
            self.frames_relayed = 0
            self.frames_injected = 0
            if self.clone_path and self._clone_frames is None:
                try:
                    self.load_clone(self.clone_path)
                except Exception as exc:
                    self.error = f"clone load: {exc}"
            srv = self._srv = _make_server(self.listen)
            while self.running:
                self.state = "waiting for sender stream"
                self.stolen_key = ""
                self.cipher_name = ""
                self.sender_ip = ""
                self.relay_target = ""
                self.relay_ok = False
                conn = None
                while self.running and conn is None:
                    try:
                        conn, addr = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break           # socket closed by stop()
                if conn is None:
                    break
                self._conn = conn
                try:
                    self._handle(conn, addr)
                except Exception as exc:
                    if self.running:
                        self.error = str(exc)
                finally:
                    self._conn = None
                    self._fwd = None
                    try:
                        conn.close()
                    except Exception:
                        pass
        except Exception as exc:
            if self.running:
                self.error = str(exc)
        finally:
            _quiet_close(self._conn)
            _quiet_close(self._fwd)
            self._conn = self._fwd = None
            if self._srv is not None:
                try:
                    self._srv.close()
                except Exception:
                    pass
                self._srv = None
            self.state = "stopped"
            self.running = False
            self.level = 0.0

    def _handle(self, conn, addr):
        self.sender_ip = addr[0]

        # If iptables REDIRECT brought this connection here, recover the REAL
        # destination the sender aimed at and relay there automatically — the
        # user then doesn't even have to pick the receiver by hand. Ignore it
        # if it points back at us (a direct connection) to avoid a loop.
        od = _original_dst(conn)
        if od and od[0] not in _own_ips() and not (od[1] == self.listen
                                                   and od[0] in _own_ips()):
            self.receiver_ip, self.receiver_port = od[0], od[1]

        hs = sp.read_handshake(conn)
        if not hs:
            self.error = "sender connected but sent no valid handshake"
            return
        self.error = ""
        key, cipher = hs["key"], hs["cipher"]
        self.stolen_key = key.hex()
        self.cipher_name = crypto_core.CIPHER_NAMES.get(cipher, "?")
        self.state = "intercepting"

        # connect onward to the real receiver (so the victim still works)
        self.relay_target = f"{self.receiver_ip}:{self.receiver_port}"
        fwd = None
        if not self.receiver_ip:
            self.error = ("no receiver selected — pick the RECEIVER device in Phase ①. "
                          "The sender stays connected, but there is nowhere to relay.")
        elif (self.receiver_ip in _own_ips()
              and self.receiver_port == self.listen):
            # Relay target == our own listener: this would accept our forwarded
            # connection as a second "sender" and loop forever.
            self.error = (f"the receiver is set to this MITM's own listener "
                          f"({self.relay_target}) — pick the real receiver device in "
                          f"Phase ①; relaying to yourself would loop.")
        else:
            try:
                fwd = socket.create_connection((self.receiver_ip, self.receiver_port),
                                               timeout=10)
                sp.send_handshake(fwd, key, cipher, hs["rate"], hs["channels"])
                self._fwd = fwd
                self.relay_ok = True
            except Exception as exc:
                self.error = (f"intercepted OK, but relay to {self.relay_target} failed "
                              f"({exc}) — the receiver won't hear audio; pick the real "
                              f"receiver in Phase ①")
                fwd = None

        # local playback is BEST-EFFORT: a MITM laptop with no working speaker
        # must still intercept and relay. Never let audio kill the attack.
        out = None
        try:
            out = self._make_output(); out.start(); self.audio_ok = True
        except Exception:
            self.audio_ok = False

        # clone streamer thread (paced to real time). It only writes while the
        # operator has BOTH cut the real voice and pressed "start clone".
        clone_stop = threading.Event()

        def clone_streamer():
            idx = 0
            dt = sp.BLOCK / sp.SAMPLE_RATE
            next_send = time.monotonic()
            while self.running and not clone_stop.is_set():
                frames = self._clone_frames
                if self.injecting and self.cut and fwd is not None and frames:
                    try:
                        with self._send_lock:
                            sp.send_frame(fwd, key, frames[idx % len(frames)], cipher)
                        self.frames_injected += 1
                    except Exception:
                        pass
                    idx += 1
                    next_send += dt
                    time.sleep(max(0.0, next_send - time.monotonic()))
                else:
                    idx = 0
                    next_send = time.monotonic()
                    time.sleep(0.05)

        clone_thread = threading.Thread(target=clone_streamer, daemon=True)
        clone_thread.start()

        # Relay through a tiny queue + its own thread. If the receiver is slow,
        # absent or stops reading, the blocking SEND happens here — never in the
        # loop that reads the sender. The victim's mic must keep flowing.
        relay_q = queue.Queue(maxsize=8)
        relay_stop = threading.Event()
        relay_thread = None

        def relay_worker():
            while self.running and not relay_stop.is_set():
                try:
                    item = relay_q.get(timeout=0.2)
                except queue.Empty:
                    continue
                if item is None:
                    break
                if relay_stop.is_set() or self.cut or fwd is None:
                    continue
                nonce, tag, ct = item
                try:
                    with self._send_lock:
                        sp.send_raw_frame(fwd, nonce, tag, ct)
                    self.frames_relayed += 1
                except Exception as exc:
                    if self.running and not relay_stop.is_set():
                        self.error = f"relay dropped: {exc}"

        if fwd is not None:
            relay_thread = threading.Thread(target=relay_worker, daemon=True)
            relay_thread.start()

        try:
            while self.running:
                frame = sp.read_frame(conn)
                if frame is None:
                    break
                self.frames_seen += 1
                nonce, tag, ct = frame
                if self.decrypt:
                    try:
                        pcm = sp.decrypt_frame(key, nonce, tag, ct, cipher)
                    except Exception:
                        pcm = ct
                else:
                    pcm = ct
                self._play(pcm)
                # PASSIVE: queue the real frame for the relay thread. ACTIVE/CUT:
                # the clone thread owns the forward socket, so nothing real leaks.
                if fwd is not None and relay_thread is not None and not self.cut:
                    try:
                        relay_q.put_nowait((nonce, tag, ct))
                    except queue.Full:
                        pass
        finally:
            clone_stop.set()
            relay_stop.set()
            try:
                relay_q.put_nowait(None)
            except queue.Full:
                pass
            # Closing the forward socket also unblocks a relay/clone send that is
            # stuck on a slow receiver, so the sender loop can exit promptly.
            _quiet_close(fwd)
            try:
                clone_thread.join(timeout=1.0)
            except Exception:
                pass
            if relay_thread is not None:
                try:
                    relay_thread.join(timeout=1.0)
                except Exception:
                    pass
            if out is not None:
                try:
                    out.stop(); out.close()
                except Exception:
                    pass
