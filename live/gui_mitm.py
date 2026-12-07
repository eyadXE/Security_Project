#!/usr/bin/env python3
"""Live MITM GUI — intercept the stream, eavesdrop, and inject a cloned voice.

Run:  streamlit run gui_mitm.py
"""
import os
import sys
_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, _ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import streamlit as st

from live_engine import MitmEngine, SD_OK, SD_ERR
from gui_common import inject_css, level_bar, pill

st.set_page_config(page_title="Live MITM", page_icon="🕵️", layout="centered")
inject_css()
st.title("🕵️ Live Man-in-the-Middle")
st.caption("Steal the key from the handshake, eavesdrop (noise → clear), and inject a "
           "pre-made cloned voice to the receiver — live.")

if not SD_OK:
    st.error(f"Audio engine unavailable: {SD_ERR}\n\nInstall: `pip install sounddevice` "
             "(Linux also `sudo apt install -y libportaudio2`).")
    st.stop()

c = st.columns(3)
receiver_ip = c[0].text_input("Real receiver IP", value="127.0.0.1")
listen = c[1].number_input("Listen port (sender→us)", min_value=1024, max_value=65535,
                           value=12348, step=1)
recv_port = c[2].number_input("Receiver port", min_value=1024, max_value=65535,
                              value=12348, step=1)


@st.cache_resource
def get_engine(rip, lp, rp):
    return MitmEngine(rip, lp, rp)


eng = get_engine(receiver_ip, int(listen), int(recv_port))

st.markdown("**Pre-made cloned voice** (for the active attack — generate it in the dashboard "
            "③ Clone, then upload the WAV here):")
up = st.file_uploader("cloned voice WAV", type=["wav"])
if up is not None:
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_clone.wav")
    with open(path, "wb") as f:
        f.write(up.getvalue())
    try:
        n = eng.load_clone(path)
        st.success(f"Clone loaded: {n} frames ready to stream.")
    except Exception as exc:
        st.error(f"Could not load clone: {exc}")

st.divider()
c1, c2 = st.columns(2)
if c1.button("▶ Start intercepting", type="primary", use_container_width=True):
    eng.start()
if c2.button("⏹ Stop", use_container_width=True):
    eng.stop()

c3, c4 = st.columns(2)
if c3.button(("🔒 Eavesdrop: noise" if not eng.decrypt else "🔓 Eavesdrop: clear"),
             use_container_width=True):
    eng.decrypt = not eng.decrypt
    st.rerun()
if c4.button(("😈 Active attack: OFF" if not eng.active else "🗣️ Active attack: ON (sending clone)"),
             use_container_width=True, type=("secondary" if not eng.active else "primary")):
    if eng._clone_frames is None:
        st.warning("Upload a cloned WAV first.")
    else:
        eng.active = not eng.active
        st.rerun()

st.divider()


@st.fragment(run_every=0.25)
def live_view():
    e = get_engine(receiver_ip, int(listen), int(recv_port))
    if e.active:
        pill("🗣️ ACTIVE — streaming the CLONE to the receiver", "#ff5a5a", "#ffffff")
    elif e.running and e.stolen_key:
        pill("🕵️ INTERCEPTING — relaying the real voice", "#39ff14")
    elif e.running:
        pill(f"… {e.state}", "#ffcc33")
    else:
        pill("idle", "#6b7785", "#ffffff")
    st.write("")
    st.caption("What YOU hear (eavesdrop): " +
               ("🔓 clear voice" if e.decrypt else "🔒 noise"))
    level_bar(e.level if e.running else 0.0, "#39ff14" if e.decrypt else "#ff5a5a")
    if e.stolen_key:
        st.markdown(f"<div class='mono'>🔑 stolen key: {e.stolen_key}</div>",
                    unsafe_allow_html=True)
    st.caption(f"State: **{e.state}**"
               + (f" · sender `{e.sender_ip}` · {e.cipher_name}" if e.sender_ip else "")
               + (f" · ⚠️ {e.error}" if e.error else ""))


live_view()
