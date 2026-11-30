"""
peer_app.py
===========

Layer 2: the Streamlit web UI for a peer (Sender AND Receiver in one app).
It is a THIN layer -- all the real work lives in netcore.py (which we already
tested). This file just:

  * records your voice in the browser      (st.audio_input)
  * sends it encrypted                     (netcore.send_message)
  * shows messages that arrived            (Receiver.get_messages)
  * plays them back in the browser         (st.audio)

How to run it:
    uv run streamlit run peer_app.py
Then open http://localhost:8501 in your browser.
(Use localhost, NOT the LAN IP -- browsers only allow mic access on localhost.)

The one tricky Streamlit idea
-----------------------------
Streamlit re-runs this whole script top-to-bottom on every click. If we created
a new Receiver each run, it would try to re-bind the port and lose old messages.
So we wrap it in @st.cache_resource: Streamlit creates the Receiver ONCE and
hands back the same object on every rerun. The background listener keeps running
the whole time, quietly collecting messages.
"""

import os
import socket
import time

import streamlit as st

import crypto_core
import netcore

# Default listen port; overridable via env so two instances can run on one machine
# (e.g. a sender and a receiver side by side for a local demo).
DEFAULT_PORT = int(os.environ.get("PEER_LISTEN_PORT", netcore.DEFAULT_PORT))  # 12347


# ---------------------------------------------------------------------------
# The shared, long-lived Receiver. Created once per port, reused across reruns.
# ---------------------------------------------------------------------------
@st.cache_resource
def get_receiver(port: int) -> netcore.Receiver:
    rx = netcore.Receiver(port=port)
    rx.start()
    return rx


def detect_my_ip() -> str:
    """Best-effort: find this laptop's IP on the local network (for sharing)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))   # no packet is actually sent; picks the NIC
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


# ---------------------------------------------------------------------------
# Page setup + the always-on receiver
# ---------------------------------------------------------------------------
st.set_page_config(page_title="SecureVoice", page_icon="🔒")
st.title("🔒 SecureVoice — AES-256 Voice Messaging")

st.sidebar.header("⚙️ This device")
listen_port = st.sidebar.number_input(
    "My listening port", min_value=1024, max_value=65535, value=DEFAULT_PORT, step=1
)
rx = get_receiver(int(listen_port))
st.sidebar.success(f"Listening on\n{detect_my_ip()}:{rx.port}")
st.sidebar.caption("Give this IP + port to the person who wants to send to you.")

# Two tabs: one to send, one to read what arrived.
tab_send, tab_recv = st.tabs(["🎤 Send a message", "📥 Received messages"])


# ---------------------------------------------------------------------------
# SEND tab
# ---------------------------------------------------------------------------
with tab_send:
    st.subheader("Record and send")

    col1, col2 = st.columns(2)
    receiver_ip = col1.text_input("Receiver IP", value="127.0.0.1")
    receiver_port = col2.number_input(
        "Receiver port", min_value=1024, max_value=65535, value=DEFAULT_PORT, step=1
    )

    cipher_label = st.radio(
        "Encryption technique",
        ["AES-256-GCM (strong, modern)", "DES-56 (the weak cipher from the article)"],
        help="AES-256 is unbreakable by brute force. DES uses a 56-bit key — the "
             "article's example of encryption that is easy to break by brute force.")
    cipher_id = crypto_core.CIPHER_DES if cipher_label.startswith("DES") else crypto_core.CIPHER_AES

    source = st.radio("Message source", ["🎤 Record", "📁 Upload a WAV file"],
                      horizontal=True)
    audio_bytes = None
    if source == "🎤 Record":
        st.caption("🎙️ Recording needs the microphone, which browsers only allow on "
                   "**http://localhost:8501** (or HTTPS). If you opened this page via the "
                   "LAN IP and recording errors out, use **Upload a WAV** instead.")
        audio = st.audio_input("Record your voice message (aim for ~1 minute)")
        if audio is not None:
            audio_bytes = audio.getvalue()
    else:
        up = st.file_uploader("Upload a WAV file to send", type=["wav"])
        if up is not None:
            audio_bytes = up.getvalue()

    if audio_bytes:
        st.audio(audio_bytes, format="audio/wav")  # let the user preview it
        st.caption(f"{len(audio_bytes):,} bytes ready to send")

        if st.button("🔐 Encrypt & Send", type="primary"):
            try:
                key = netcore.send_message(receiver_ip, int(receiver_port), audio_bytes,
                                           cipher=cipher_id)
                st.success(
                    f"Sent {len(audio_bytes):,} bytes to {receiver_ip}:{int(receiver_port)} "
                    f"using {crypto_core.CIPHER_NAMES[cipher_id]}."
                )
                st.caption(f"Key used (first 16 hex): {key.hex()[:16]}…")
            except Exception as exc:
                st.error(f"Could not send: {exc}")


# ---------------------------------------------------------------------------
# RECEIVED tab
# ---------------------------------------------------------------------------
with tab_recv:
    st.subheader("Incoming messages")

    if st.button("🔄 Refresh"):
        st.rerun()

    messages = rx.get_messages()
    st.write(f"**{len(messages)}** message(s) received so far.")

    # Show newest first.
    for i, msg in enumerate(reversed(messages)):
        when = time.strftime("%H:%M:%S", time.localtime(msg.timestamp))
        st.markdown(f"**Message {len(messages) - i}** — from `{msg.sender_ip}` at {when}")
        st.audio(msg.audio, format="audio/wav")
        st.divider()

    errors = rx.get_errors()
    if errors:
        with st.expander(f"⚠️ {len(errors)} connection error(s)"):
            for e in errors:
                st.text(e)
