#!/usr/bin/env python3
"""
live_sender.py  —  stream your microphone, live, AES-GCM encrypted.

Usage:
    python3 live_sender.py --to <RECEIVER_OR_MITM_IP> [--port 12348]
                           [--cipher aes|des]

Speak into the mic; each ~128 ms block is encrypted and streamed. The key is
sent once in the clear in the handshake (the deliberate weakness). Ctrl+C stops.
"""
import argparse
import socket
import sys

import numpy as np
import sounddevice as sd

import stream_proto as sp
import crypto_core


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--to", required=True, help="receiver (or MITM) IP")
    ap.add_argument("--port", type=int, default=12348)
    ap.add_argument("--cipher", choices=["aes", "des"], default="aes")
    args = ap.parse_args()
    cipher = crypto_core.CIPHER_DES if args.cipher == "des" else crypto_core.CIPHER_AES

    key = crypto_core.generate_key(cipher)
    print(f"[sender] connecting to {args.to}:{args.port} …")
    sock = socket.create_connection((args.to, args.port), timeout=10)
    sp.send_handshake(sock, key, cipher)
    print(f"[sender] streaming {crypto_core.CIPHER_NAMES[cipher]} — key (in the clear!) "
          f"= {key.hex()[:16]}…")
    print("[sender] 🎤 speak now. Ctrl+C to stop.")

    def callback(indata, frames, time_info, status):
        if status:
            print(f"[sender] {status}", file=sys.stderr)
        pcm = indata.reshape(-1).astype("<i2").tobytes()
        try:
            sp.send_frame(sock, key, pcm, cipher)
        except Exception as exc:
            print(f"[sender] send failed: {exc}")
            raise sd.CallbackStop

    try:
        with sd.InputStream(samplerate=sp.SAMPLE_RATE, channels=sp.CHANNELS,
                            dtype=sp.DTYPE, blocksize=sp.BLOCK, callback=callback):
            while True:
                sd.sleep(200)
    except KeyboardInterrupt:
        print("\n[sender] stopping.")
    finally:
        sp.end_stream(sock)
        sock.close()


if __name__ == "__main__":
    main()
