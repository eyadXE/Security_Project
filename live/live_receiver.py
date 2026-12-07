#!/usr/bin/env python3
"""
live_receiver.py  —  receive the live encrypted voice stream and play it.

Usage:
    python3 live_receiver.py [--port 12348]

It starts by playing the raw CIPHERTEXT, which sounds like NOISE. Press ENTER to
"decrypt the channel": from then on it decrypts each frame and you hear clear
speech. Press ENTER again to toggle back to noise. Ctrl+C to quit.
"""
import argparse
import queue
import socket
import threading

import numpy as np
import sounddevice as sd

import stream_proto as sp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=12348)
    args = ap.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", args.port))
    srv.listen(1)
    print(f"[receiver] listening on 0.0.0.0:{args.port} — waiting for the sender…")
    conn, addr = srv.accept()
    hs = sp.read_handshake(conn)
    if not hs:
        print("[receiver] no handshake; exiting.")
        return
    import crypto_core
    cname = crypto_core.CIPHER_NAMES.get(hs["cipher"], "?")
    print(f"[receiver] stream from {addr[0]} ({cname}).")
    print("[receiver] 🔊 playing the CHANNEL — it is NOISE until you decrypt.")
    print("[receiver] >>> press ENTER to decrypt the channel (toggle) <<<")

    state = {"decrypt": False}

    def toggle():
        while True:
            try:
                input()
            except EOFError:
                return
            state["decrypt"] = not state["decrypt"]
            print(f"[receiver] channel is now: "
                  f"{'🔓 DECRYPTED (clear voice)' if state['decrypt'] else '🔒 encrypted (noise)'}")
    threading.Thread(target=toggle, daemon=True).start()

    q = queue.Queue(maxsize=50)

    def out_callback(outdata, frames, time_info, status):
        try:
            pcm = q.get_nowait()
        except queue.Empty:
            pcm = b"\x00" * (frames * 2 * sp.CHANNELS)
        arr = np.frombuffer(pcm, dtype="<i2")
        need = frames * sp.CHANNELS
        if len(arr) < need:
            arr = np.concatenate([arr, np.zeros(need - len(arr), dtype="<i2")])
        outdata[:] = arr[:need].reshape(-1, sp.CHANNELS)

    stream = sd.OutputStream(samplerate=sp.SAMPLE_RATE, channels=sp.CHANNELS,
                             dtype=sp.DTYPE, blocksize=sp.BLOCK, callback=out_callback)
    stream.start()
    try:
        while True:
            frame = sp.read_frame(conn)
            if frame is None:
                print("[receiver] stream ended.")
                break
            nonce, tag, ct = frame
            if state["decrypt"]:
                try:
                    pcm = sp.decrypt_frame(hs["key"], nonce, tag, ct, hs["cipher"])
                except Exception:
                    pcm = ct            # verification failed → fall back to noise
            else:
                pcm = ct                # raw ciphertext = noise
            try:
                q.put_nowait(pcm)
            except queue.Full:
                pass
    except KeyboardInterrupt:
        pass
    finally:
        stream.stop(); stream.close(); conn.close(); srv.close()


if __name__ == "__main__":
    main()
