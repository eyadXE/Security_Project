#!/usr/bin/env bash
# One-command setup + launch. Needs Python 3.10+ installed.
cd "$(dirname "$0")"
python3 -m pip install --quiet -r requirements.txt
echo "Opening the app at http://localhost:8501 ..."
exec python3 -m streamlit run peer_app.py
