#!/usr/bin/env bash
# Setup + launch the MITM attack console. Run on the Ubuntu laptop.
cd "$(dirname "$0")"
python3 -m pip install --quiet -r requirements.txt
echo "Opening the MITM console at http://localhost:8501 ..."
exec python3 -m streamlit run mitm_dashboard.py
