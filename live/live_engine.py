"""
live_engine.py  —  threaded audio-streaming engines behind the live GUIs.

Audio I/O is native (sounddevice → the laptop's mic/speaker). Each engine runs
its socket work in a background thread, exposes simple flags the GUI toggles
(decrypt, active) and live status (level, state, stolen key). The Streamlit GUIs
just read/flip these — they never touch audio directly.
"""
import math
import queue
import socket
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


def _rms_level(pcm_bytes):
    if not pcm_bytes:
        return 0.0
    a = np.frombuffer(pcm_bytes, dtype="<i2").astype(np.float32) / 32768.0
    if a.size == 0:
        return 0.0
    rms = float(np.sqrt(np.mean(a * a)))
    # map to 0..1 with a little headroom
    return max(0.0, min(1.0, rms * 4.0))


class _Base:
    def __init__(self):
        self.running = False
        self.level = 0.0
        self.state = "idle"
        self.error = ""
        self._thread = None

    def start(self):
        if self.running:
            return
        self.running = True
        self.error = ""
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self.running = False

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

    def _run(self):
        try:
            self.state = "connecting"
            sock = socket.create_connection((self.target, self.port), timeout=10)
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
                    self.error = str(exc)
                    raise sd.CallbackStop

            with sd.InputStream(samplerate=sp.SAMPLE_RATE, channels=sp.CHANNELS,
                                dtype=sp.DTYPE, blocksize=sp.BLOCK, callback=cb):
                while self.running:
                    time.sleep(0.1)
            sp.end_stream(sock); sock.close()
        except ConnectionRefusedError:
            self.error = (f"nothing is listening at {self.target}:{self.port} — "
                          f"start the Receiver (or MITM) FIRST, then the sender")
        except (socket.timeout, OSError) as exc:
            self.error = f"could not reach {self.target}:{self.port} ({exc})"
        except Exception as exc:
            self.error = str(exc)
        finally:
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
        self.level = _rms_level(pcm)
        try:
            self._q.put_nowait(pcm)
        except queue.Full:
            pass


class ReceiverEngine(_Base, _PlaybackMixin):
    def __init__(self, port):
        super().__init__()
        self.port = int(port)
        self.decrypt = False
        self.sender_ip = ""
        self.cipher_name = ""
        self._key = None

    def _run(self):
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("0.0.0.0", self.port)); srv.listen(1); srv.settimeout(1.0)
            self.state = "waiting for sender"
            conn = None
            while self.running and conn is None:
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
            if conn is None:
                return
            hs = sp.read_handshake(conn)
            if not hs:
                return
            self._key = hs["key"]; self.cipher = hs["cipher"]
            self.sender_ip = addr[0]
            self.cipher_name = crypto_core.CIPHER_NAMES.get(hs["cipher"], "?")
            self.state = "receiving"
            out = self._make_output(); out.start()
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
            out.stop(); out.close(); conn.close(); srv.close()
        except Exception as exc:
            self.error = str(exc)
        finally:
            self.state = "stopped"; self.running = False; self.level = 0.0


class MitmEngine(_Base, _PlaybackMixin):
    def __init__(self, receiver_ip, listen=12348, receiver_port=12348, clone_path=None):
        super().__init__()
        self.receiver_ip = receiver_ip
        self.listen = int(listen)
        self.receiver_port = int(receiver_port)
        self.clone_path = clone_path
        self.decrypt = False
        self.active = False
        self.stolen_key = ""
        self.cipher_name = ""
        self.sender_ip = ""
        self._clone_frames = None

    def load_clone(self, path):
        self._clone_frames = sp.pcm_to_frames(sp.wav_to_pcm16_mono(path))
        self.clone_path = path
        return len(self._clone_frames)

    def _run(self):
        try:
            if self.clone_path and self._clone_frames is None:
                try:
                    self.load_clone(self.clone_path)
                except Exception as exc:
                    self.error = f"clone load: {exc}"
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("0.0.0.0", self.listen)); srv.listen(1); srv.settimeout(1.0)
            self.state = "waiting for sender stream"
            conn = None
            while self.running and conn is None:
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
            if conn is None:
                return
            hs = sp.read_handshake(conn)
            if not hs:
                return
            key, cipher = hs["key"], hs["cipher"]
            self.stolen_key = key.hex()
            self.cipher_name = crypto_core.CIPHER_NAMES.get(cipher, "?")
            self.sender_ip = addr[0]
            self.state = "intercepting"
            try:
                fwd = socket.create_connection((self.receiver_ip, self.receiver_port), timeout=10)
                sp.send_handshake(fwd, key, cipher, hs["rate"], hs["channels"])
            except Exception as exc:
                self.error = f"relay: {exc}"; fwd = None
            out = self._make_output(); out.start()

            # clone streamer thread (paced)
            def clone_streamer():
                idx = 0; dt = sp.BLOCK / sp.SAMPLE_RATE
                while self.running:
                    if self.active and fwd is not None and self._clone_frames:
                        try:
                            sp.send_frame(fwd, key, self._clone_frames[idx % len(self._clone_frames)], cipher)
                        except Exception:
                            pass
                        idx += 1; time.sleep(dt)
                    else:
                        idx = 0; time.sleep(0.05)
            threading.Thread(target=clone_streamer, daemon=True).start()

            while self.running:
                frame = sp.read_frame(conn)
                if frame is None:
                    break
                nonce, tag, ct = frame
                if self.decrypt:
                    try:
                        pcm = sp.decrypt_frame(key, nonce, tag, ct, cipher)
                    except Exception:
                        pcm = ct
                else:
                    pcm = ct
                self._play(pcm)
                if fwd is not None and not self.active:
                    try:
                        sp.send_raw_frame(fwd, nonce, tag, ct)
                    except Exception as exc:
                        self.error = f"relay: {exc}"
            out.stop(); out.close(); conn.close(); srv.close()
            if fwd is not None:
                sp.end_stream(fwd); fwd.close()
        except Exception as exc:
            self.error = str(exc)
        finally:
            self.state = "stopped"; self.running = False; self.level = 0.0
