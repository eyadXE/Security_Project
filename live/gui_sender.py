#!/usr/bin/env python3
"""Live Sender GUI — streams your mic, encrypted, in real time.

Run:  streamlit run gui_sender.py
"""
import os
import sys
import threading
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, _ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import streamlit as st

import crypto_core
from live_engine import SenderEngine, SD_OK, SD_ERR
from gui_common import inject_css, level_bar, pill

st.set_page_config(page_title="Live Sender", page_icon="🎤", layout="centered")
inject_css()
st.title("🎤 Live Sender")
st.caption("Streams your microphone as encrypted audio frames in real time.")

if not SD_OK:
    st.error(f"Audio engine unavailable: {SD_ERR}\n\nInstall: `pip install sounddevice` "
             "(Linux also `sudo apt install -y libportaudio2`).")
    st.stop()

col = st.columns([3, 2])
target = col[0].text_input("Receiver (or MITM) IP", value="127.0.0.1")
port = col[1].number_input("Port", min_value=1024, max_value=65535, value=12348, step=1)
cipher_label = st.radio("Encryption", ["AES-256-GCM (strong)", "DES-56 (weak, from the article)"],
                        horizontal=True)
cipher = crypto_core.CIPHER_DES if cipher_label.startswith("DES") else crypto_core.CIPHER_AES


@st.cache_resource
def _engine_slot():
    """ONE sender engine per process, no matter how many tabs/inputs exist.

    Streamlit caches arguments separately, so the old `get_engine(target, port,
    cipher)` could leave the previous stream running (invisibly) after the user
    changed the target — two sender connections, one of them direct to the
    receiver. Here a config change stops the old engine first.
    """
    return {"engine": None, "key": None, "lock": threading.Lock()}


def get_engine(t, p, c):
    slot = _engine_slot()
    key = (t, int(p), c)
    with slot["lock"]:
        e = slot["engine"]
        if e is None or slot["key"] != key:
            if e is not None:
                e.stop()
            e = SenderEngine(t, int(p), c)
            slot["engine"] = e
            slot["key"] = key
        return e


eng = get_engine(target, int(port), cipher)

st.caption("One sender connection is kept. Changing the target, port or cipher stops "
           "the previous stream, so the receiver can never hear two senders at once.")

st.info("⚠️ **Start the Receiver (or the MITM) first** — the sender connects to it. "
        "If you see *connection refused*, the listener isn't running yet.")

c1, c2 = st.columns(2)
if c1.button("▶ Start speaking", type="primary", use_container_width=True):
    eng.start()
if c2.button("⏹ Stop", use_container_width=True):
    eng.stop()

st.divider()


@st.fragment(run_every=0.25)
def live_view():
    e = get_engine(target, int(port), cipher)
    if e.running and e.state == "streaming":
        pill("🎙️ LIVE — streaming your voice (encrypted)", "#39ff14")
    elif e.running:
        pill(f"… {e.state}", "#ffcc33")
    else:
        pill("idle", "#6b7785", "#ffffff")
    st.write("")
    level_bar(e.level if e.running else 0.0, "#39ff14")
    st.caption(f"State: **{e.state}** · key (in the clear!) `{e.key.hex()[:16]}…`"
               + (f" · ⚠️ {e.error}" if e.error else ""))
    st.caption("The key is sent in the clear in the handshake — that is the weakness the "
               "MITM exploits.")


live_view()
