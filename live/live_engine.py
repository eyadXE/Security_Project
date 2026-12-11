"""
live_engine.py  —  threaded audio-streaming engines behind the live GUIs.

Audio I/O is native (sounddevice → the laptop's mic/speaker). Each engine runs
its socket work in a background thread, exposes simple flags the GUI toggles
(decrypt, cut, injecting) and live status (level, state, stolen key). The
Streamlit GUIs just read/flip these — they never touch audio directly.
"""
import math
import os
import queue
import socket
import struct
import threading
import time

import numpy as np

import stream_proto as sp
import crypto_core
import voice_live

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

    def _is_current_thread(self):
        return self._thread is threading.current_thread()

    def _finish(self):
        if self._is_current_thread():
            self.state = "stopped"
            self.running = False
            self.level = 0.0

    def stop(self):
        self.running = False
        srv = self._srv            # unblock accept() and free the port immediately
        if srv is not None:
            try:
                srv.close()
            except Exception:
                pass
            self._srv = None
        t = self._thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=5.0)
        if t is not None and not t.is_alive():
            self._thread = None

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
        sock = None
        try:
            self.state = "connecting"
            sock = socket.create_connection((self.target, self.port), timeout=10)
            self._sock = sock
            sp.send_handshake(sock, self.key, self.cipher)
            self.state = "streaming"
            this_sock = sock

            def cb(indata, frames, t, status):
                if not self.running or self._sock is not this_sock:
                    raise sd.CallbackStop
                pcm = indata.reshape(-1).astype("<i2").tobytes()
                self.level = _rms_level(pcm)
                try:
                    sp.send_frame(sock, self.key, pcm, self.cipher)
                except Exception as exc:
                    if self.running and self._sock is this_sock:
                        self.error = (_peer_closed_message(self.target, self.port)
                                      if isinstance(exc, ConnectionResetError) else str(exc))
                    raise sd.CallbackStop

            with sd.InputStream(samplerate=sp.SAMPLE_RATE, channels=sp.CHANNELS,
                                dtype=sp.DTYPE, blocksize=sp.BLOCK, callback=cb):
                while self.running and self._sock is this_sock:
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
            _quiet_close(sock)
            if self._sock is sock:
                self._sock = None
            self._finish()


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
        srv = None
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
                    if self._conn is conn:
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
            if srv is not None and self._srv is srv:
                try:
                    srv.close()
                except Exception:
                    pass
                self._srv = None
            self._finish()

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
        self.detected_receiver = None
        self.relay_ok = False
        self.audio_ok = True
        self.frames_seen = 0
        self.frames_relayed = 0
        self.frames_injected = 0
        self.live_active = False
        self.live_loading = False
        self.live_raw = False
        self.live_error = ""
        self.live_model = ""
        self.live_device = ""
        self.live_rtf = 0.0
        self.live_latency_ms = 0
        self.live_dropped = 0
        self.live_frames = 0
        self.live_chunks = 0
        self.live_level = 0.0
        self.monitor_live = False
        self.reference_path = ""
        self.voice_ready = False
        self.voice_loading = False
        self.voice_model = ""
        self.voice_device = ""
        self.voice_error = ""
        self._clone_frames = None
        self._send_lock = threading.Lock()
        self._conn = None
        self._fwd = None
        self._live_q = queue.Queue(maxsize=4)
        self._live_stop = threading.Event()
        self._live_thread = None
        self._live_input = None
        self._live_gen = 0
        self._live_ctrl_lock = threading.RLock()
        self._voice_prep_token = 0

    # --- operator controls (called by the GUI) -----------------------------
    def set_mode(self, mode):
        """Record passive/active. Active mode cuts automatically on interception."""
        if mode is None:
            return self.mode
        self.mode = "active" if str(mode).strip().lower().startswith("a") else "passive"
        return self.mode

    def cut_channel(self):
        """Cut the real voice and stop any replacement (receiver hears silence)."""
        self.stop_live_voice()
        self.cut = True
        self.injecting = False

    def restore_channel(self):
        """Stop any replacement and relay the sender's real voice again."""
        self.stop_live_voice()
        self.cut = False
        self.injecting = False

    def start_injection(self):
        """Cut the channel and stream the loaded clone in the sender's place."""
        if not self._clone_frames:
            raise RuntimeError("no cloned voice loaded — upload, record or load the sample first")
        self.stop_live_voice()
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

    # --- live microphone voice conversion ----------------------------------
    def set_reference(self, reference_path):
        """Switch the sender reference and cancel any model load for the old one."""
        raw = str(reference_path or "")
        if not raw:
            raise RuntimeError("choose a sender reference WAV first")
        path = os.path.abspath(raw)
        if not os.path.isfile(path):
            raise RuntimeError(f"reference WAV not found: {path}")
        with self._live_ctrl_lock:
            self._voice_prep_token += 1
            self.reference_path = path
            self.voice_ready = False
            self.voice_loading = False
            self.voice_error = ""
        return path

    def prepare_voice_model(self, reference_path):
        """Load the conversion model in the background, before the demo."""
        path = os.path.abspath(str(reference_path))
        if not os.path.exists(path):
            raise RuntimeError(f"reference WAV not found: {path}")
        with self._live_ctrl_lock:
            if self.voice_loading:
                return
            if self.voice_ready and self.reference_path == path:
                return
            self.reference_path = path
            self.voice_ready = False
            self.voice_error = ""
            self.voice_loading = True
            self._voice_prep_token += 1
            token = self._voice_prep_token

        def worker():
            try:
                st = voice_live.load_converter(path)
                with self._live_ctrl_lock:
                    if token != self._voice_prep_token:
                        return
                    self.voice_ready = True
                    self.voice_model = st["model"]
                    self.voice_device = st["device"]
            except Exception as exc:
                with self._live_ctrl_lock:
                    if token == self._voice_prep_token:
                        self.voice_error = str(exc)
            finally:
                with self._live_ctrl_lock:
                    if token == self._voice_prep_token:
                        self.voice_loading = False

        threading.Thread(target=worker, daemon=True).start()

    def start_live_voice(self, reference_path=None):
        """Speak into this laptop's mic and send the converted voice to the receiver."""
        if not self.running or not self.stolen_key or not self.relay_ok:
            raise RuntimeError("interception is not ready — wait for the stolen key and relay")
        raw_path = reference_path or self.reference_path
        if not raw_path:
            raise RuntimeError("choose a sender reference WAV first")
        path = os.path.abspath(str(raw_path))
        if not os.path.isfile(path):
            raise RuntimeError("choose a sender reference WAV first")
        with self._live_ctrl_lock:
            if self.live_active:
                return
            self._stop_live_locked(join=True)
            same_reference = self.voice_ready and self.reference_path == path
            self.injecting = False
            self.cut = True
            self.reference_path = path
            self.live_active = True
            self.live_loading = not same_reference
            self.live_raw = False
            self.live_error = ""
            self.live_rtf = 0.0
            self.live_latency_ms = 0
            self.live_dropped = 0
            self.live_frames = 0
            self.live_chunks = 0
            self.live_level = 0.0
            self._drain_live_queue()
            self._live_stop = threading.Event()
            self._live_gen += 1
            gen = self._live_gen
            self._live_thread = threading.Thread(
                target=self._live_worker, args=(path, gen), daemon=True)
            self._live_thread.start()

    def _live_worker(self, reference_path, gen):
        stop = self._live_stop

        def still():
            return (self.running and self.live_active
                    and self._live_gen == gen and not stop.is_set())

        use_model = False
        self.live_loading = True
        try:
            if not SD_OK:
                raise RuntimeError(f"sounddevice unavailable: {SD_ERR}")
            if not voice_live.available():
                raise RuntimeError("PyTorch/coqui-tts not installed — see README")
            st = voice_live.load_converter(reference_path)
            if not still():
                return
            self.voice_ready = True
            self.voice_model = st["model"]
            self.voice_device = st["device"]
            self.live_model = st["model"]
            self.live_device = st["device"]
            self.voice_error = ""
            self.live_raw = False
            self.live_error = ""
            use_model = True
        except Exception as exc:
            if not still():
                return
            self.voice_error = str(exc)
            self.live_raw = True
            self.live_error = ("voice conversion unavailable — sending RAW mic audio. "
                               + str(exc))
        finally:
            self.live_loading = False

        if not still():
            return

        mic_q = queue.Queue(maxsize=30)

        def mic_cb(indata, frames, t, status):
            if not still():
                raise sd.CallbackStop
            pcm = indata.reshape(-1).astype("<i2").tobytes()
            self.live_level = _rms_level(pcm)
            try:
                mic_q.put_nowait(pcm)
            except queue.Full:
                pass

        inp = None
        try:
            inp = sd.InputStream(samplerate=sp.SAMPLE_RATE, channels=sp.CHANNELS,
                                 dtype=sp.DTYPE, blocksize=sp.BLOCK, callback=mic_cb)
            self._live_input = inp
            inp.start()

            if not use_model:
                while still():
                    try:
                        pcm = mic_q.get(timeout=0.1)
                    except queue.Empty:
                        continue
                    self._emit_live(pcm, gen)
            else:
                chunk_bytes = int(voice_live.CHUNK_SECONDS * sp.SAMPLE_RATE * 2)
                overlap_bytes = int(voice_live.OVERLAP_SECONDS * sp.SAMPLE_RATE * 2)
                step = max(1, chunk_bytes - overlap_bytes)
                buf = bytearray()
                first = True
                while still():
                    try:
                        pcm = mic_q.get(timeout=0.1)
                    except queue.Empty:
                        continue
                    buf.extend(pcm)
                    while len(buf) >= chunk_bytes and still():
                        chunk = bytes(buf[:chunk_bytes])
                        del buf[:step]
                        if voice_live.rms_level(chunk) < 0.004:
                            out = b"\x00" * (chunk_bytes if first else step)
                        else:
                            t0 = time.perf_counter()
                            out = voice_live.convert_pcm(chunk, reference_path)
                            elapsed = time.perf_counter() - t0
                            self.live_rtf = elapsed / max(1e-6, voice_live.CHUNK_SECONDS)
                            self.live_latency_ms = int(
                                (voice_live.CHUNK_SECONDS + elapsed) * 1000)
                            if not first:
                                drop = int(len(out) * overlap_bytes
                                           / max(1, chunk_bytes))
                                out = out[drop:]
                            out = voice_live.fade_edges(out)
                        if not still():
                            return
                        self._emit_live(out, gen)
                        self.live_chunks += 1
                        first = False
                    if len(buf) > chunk_bytes * 3:
                        buf = buf[-chunk_bytes:]
                        self.live_dropped += 1
        except Exception as exc:
            if still():
                self.live_error = f"microphone/conversion stopped: {exc}"
                self.live_active = False
        finally:
            if inp is not None:
                try:
                    inp.stop()
                    inp.close()
                except Exception:
                    pass
            with self._live_ctrl_lock:
                if self._live_input is inp:
                    self._live_input = None
                if self._live_gen == gen:
                    self.live_active = False
                    self.live_loading = False
                    self.live_level = 0.0

    def _emit_live(self, pcm, gen=None):
        if not pcm:
            return
        if gen is not None and gen != self._live_gen:
            return
        try:
            self._live_q.put_nowait(pcm)
        except queue.Full:
            try:
                self._live_q.get_nowait()
                self._live_q.put_nowait(pcm)
            except Exception:
                pass
            self.live_dropped += 1

    def push_live_pcm(self, pcm):
        """Queue PCM from a custom mic source/tests; the relay thread paces it."""
        self._emit_live(pcm)

    def _drain_live_queue(self):
        while True:
            try:
                self._live_q.get_nowait()
            except queue.Empty:
                return

    def _stop_live_locked(self, join=True):
        self.live_active = False
        self.live_loading = False
        self.live_level = 0.0
        self._live_gen += 1
        self._live_stop.set()
        inp = self._live_input
        if inp is not None:
            try:
                inp.stop()
            except Exception:
                pass
            try:
                inp.close()
            except Exception:
                pass
        t = self._live_thread
        if join and t is not None and t is not threading.current_thread():
            t.join(timeout=3.0)
        if self._live_thread is t:
            self._live_thread = None
        if self._live_input is inp:
            self._live_input = None
        self._drain_live_queue()

    def stop_live_voice(self):
        """Stop the live voice but keep the receiver cut (silence)."""
        with self._live_ctrl_lock:
            self._stop_live_locked(join=True)

    def stop(self):
        """Stop the engine and unblock a thread stuck reading the socket."""
        with self._live_ctrl_lock:
            self._stop_live_locked(join=False)
        self.cut = False
        self.injecting = False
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
        srv = None
        try:
            self.frames_seen = 0
            self.frames_relayed = 0
            self.frames_injected = 0
            if self.clone_path and self._clone_frames is None:
                try:
                    self.load_clone(self.clone_path)
                except Exception as exc:
                    self.error = f"clone load: {exc}"
            srv = _make_server(self.listen)
            self._srv = srv
            while self.running:
                self.state = "waiting for sender stream"
                self.stolen_key = ""
                self.cipher_name = ""
                self.sender_ip = ""
                self.relay_target = ""
                self.detected_receiver = None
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
                    self.stop_live_voice()
                    if self._conn is conn:
                        self._conn = None
                    if self._is_current_thread():
                        self._fwd = None
                    _quiet_close(conn)
        except Exception as exc:
            if self.running:
                self.error = str(exc)
        finally:
            if srv is not None and self._srv is srv:
                try:
                    srv.close()
                except Exception:
                    pass
                self._srv = None
            self._finish()

    def _handle(self, conn, addr):
        self.sender_ip = addr[0]
        self.stop_live_voice()

        # If iptables REDIRECT brought this connection here, relay to the REAL
        # destination without overwriting the target chosen in the GUI.
        relay_ip, relay_port = self.receiver_ip, self.receiver_port
        od = _original_dst(conn)
        if od and od[0] not in _own_ips():
            self.detected_receiver = (od[0], od[1])
            relay_ip, relay_port = od
        else:
            self.detected_receiver = None

        hs = sp.read_handshake(conn)
        if not hs:
            self.error = "sender connected but sent no valid handshake"
            return
        self.error = ""
        key, cipher = hs["key"], hs["cipher"]
        self.stolen_key = key.hex()
        self.cipher_name = crypto_core.CIPHER_NAMES.get(cipher, "?")
        self.state = "intercepting"

        if self.mode == "active":
            self.cut = True
        elif not self.injecting:
            self.cut = False

        # connect onward to the real receiver (so the victim still works)
        self.relay_target = f"{relay_ip}:{relay_port}"
        fwd = None
        if not relay_ip:
            self.error = ("no receiver selected — pick the RECEIVER device in Phase ①. "
                          "The sender stays connected, but there is nowhere to relay.")
        elif relay_ip in _own_ips() and relay_port == self.listen:
            # Relay target == our own listener: this would accept our forwarded
            # connection as a second "sender" and loop forever.
            self.error = (f"the receiver is set to this MITM's own listener "
                          f"({self.relay_target}) — pick the real receiver device in "
                          f"Phase ①; relaying to yourself would loop.")
        else:
            try:
                fwd = socket.create_connection((relay_ip, relay_port), timeout=10)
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

        live_stop = threading.Event()
        live_thread = None

        def live_streamer():
            pending = bytearray()
            frame_bytes = sp.BLOCK * 2 * sp.CHANNELS
            dt = sp.BLOCK / sp.SAMPLE_RATE
            next_send = time.monotonic()
            while self.running and not live_stop.is_set():
                if not (self.live_active and self.cut and fwd is not None):
                    pending.clear()
                    next_send = time.monotonic()
                    time.sleep(0.03)
                    continue
                if not pending:
                    try:
                        pending.extend(self._live_q.get(timeout=0.1))
                    except queue.Empty:
                        next_send = time.monotonic()
                        continue
                if not (self.live_active and self.cut and fwd is not None):
                    continue
                frame = bytes(pending[:frame_bytes])
                del pending[:frame_bytes]
                if len(frame) < frame_bytes:
                    frame += b"\x00" * (frame_bytes - len(frame))
                try:
                    with self._send_lock:
                        sp.send_frame(fwd, key, frame, cipher)
                    self.live_frames += 1
                except Exception:
                    pending.clear()
                    continue
                next_send += dt
                time.sleep(max(0.0, next_send - time.monotonic()))

        if fwd is not None:
            live_thread = threading.Thread(target=live_streamer, daemon=True)
            live_thread.start()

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
                if self.live_active and not self.monitor_live:
                    self.level = _rms_level(pcm)
                else:
                    self._play(pcm)
                # PASSIVE: queue the real frame for the relay thread. CUT/ACTIVE:
                # the clone/live thread owns the forward socket, so nothing real leaks.
                if fwd is not None and relay_thread is not None and not self.cut:
                    try:
                        relay_q.put_nowait((nonce, tag, ct))
                    except queue.Full:
                        pass
        finally:
            self.stop_live_voice()
            clone_stop.set()
            relay_stop.set()
            live_stop.set()
            try:
                relay_q.put_nowait(None)
            except queue.Full:
                pass
            # Closing the forward socket also unblocks a relay/clone/live send that
            # is stuck on a slow receiver, so the sender loop can exit promptly.
            _quiet_close(fwd)
            try:
                clone_thread.join(timeout=1.0)
            except Exception:
                pass
            if live_thread is not None:
                try:
                    live_thread.join(timeout=1.0)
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
