#!/usr/bin/env python3
"""Live Receiver GUI — hears NOISE until you decrypt the channel, then clear voice.

Run:  streamlit run gui_receiver.py
"""
import os
import sys
import threading
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, _ROOT):          # live/ (siblings) + repo root (crypto_core)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import streamlit as st

from live_engine import ReceiverEngine, SD_OK, SD_ERR
from gui_common import inject_css, level_bar, pill

st.set_page_config(page_title="Live Receiver", page_icon="🔊", layout="centered")
inject_css()
st.title("🔊 Live Receiver")
st.caption("The voice arrives encrypted — it plays as **noise** until you decrypt the channel.")

if not SD_OK:
    st.error(f"Audio engine unavailable: {SD_ERR}\n\nInstall: `pip install sounddevice` "
             "(Linux also `sudo apt install -y libportaudio2`).")
    st.stop()

port = st.number_input("Listen port", min_value=1024, max_value=65535, value=12348, step=1)


@st.cache_resource
def _engine_slot():
    """ONE receiver engine per process; changing the port stops the old listener."""
    return {"engine": None, "port": None, "lock": threading.Lock()}


def get_engine(p):
    slot = _engine_slot()
    p = int(p)
    with slot["lock"]:
        e = slot["engine"]
        if e is None or slot["port"] != p:
            if e is not None:
                e.stop()
            e = ReceiverEngine(p)
            slot["engine"] = e
            slot["port"] = p
        return e


eng = get_engine(int(port))

st.caption("One listener is kept. Changing the port stops the old one, so two receiver "
           "windows can never split the sender's connection.")

c1, c2, c3 = st.columns(3)
if c1.button("▶ Start listening", type="primary", use_container_width=True):
    eng.start()
if c2.button("⏹ Stop", use_container_width=True):
    eng.stop()
if c3.button(("🔒 Encrypted (noise)" if not eng.decrypt else "🔓 Decrypted (clear)"),
             use_container_width=True):
    eng.decrypt = not eng.decrypt
    st.rerun()

st.divider()


@st.fragment(run_every=0.25)
def live_view():
    e = get_engine(int(port))
    running = e.running
    if e.decrypt:
        pill("🔓 CHANNEL DECRYPTED — clear voice", "#39ff14")
        color = "#39ff14"
    else:
        pill("🔒 ENCRYPTED — this is NOISE", "#ff5a5a", "#ffffff")
        color = "#ff5a5a"
    st.write("")
    level_bar(e.level if running else 0.0, color)
    if not e.audio_ok:
        st.warning("No local speaker available — the stream is still received and decrypted, "
                   "but this laptop won't play it.")
    st.caption(f"State: **{e.state}**"
               + (f" · receiving from `{e.sender_ip}` (the MITM when intercepted)"
                  f" · {e.cipher_name}" if e.sender_ip else "")
               + (f" · ⚠️ {e.error}" if e.error else ""))
    st.caption("Press **🔓 Decrypted** above to turn the static into clear speech.")


live_view()
