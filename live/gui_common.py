"""Shared bits for the live-voice Streamlit GUIs."""
import streamlit as st


def inject_css():
    # Note: we do NOT override the page background/text colour — that respects
    # the user's Streamlit theme so text is always readable. We only style the
    # self-contained components (level bar, pills, mono box).
    st.markdown("""
      <style>
      .lvl-wrap{background:#121821;border:1px solid #1f2a36;border-radius:10px;
                height:34px;overflow:hidden;position:relative;}
      .lvl-bar{height:100%;transition:width .12s linear;}
      .pill{display:inline-block;padding:6px 14px;border-radius:20px;font-weight:700;
            font-family:monospace;font-size:14px;}
      .mono{font-family:'DejaVu Sans Mono',monospace;color:#cfe3ff;font-size:12px;
            word-break:break-all;background:#0b0f14;border:1px solid #1f2a36;
            border-radius:8px;padding:8px 10px;}
      </style>""", unsafe_allow_html=True)


def level_bar(level: float, color: str):
    pct = int(max(0.0, min(1.0, level)) * 100)
    st.markdown(
        f"<div class='lvl-wrap'><div class='lvl-bar' "
        f"style='width:{pct}%;background:{color};'></div></div>",
        unsafe_allow_html=True)


def pill(text: str, bg: str, fg: str = "#0b0f14"):
    st.markdown(f"<span class='pill' style='background:{bg};color:{fg};'>{text}</span>",
                unsafe_allow_html=True)
