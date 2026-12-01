#!/usr/bin/env bash
# Setup + launch the MITM attack console. Run on the Ubuntu laptop.
cd "$(dirname "$0")"

# IMPORTANT: use the SYSTEM python3, not an activated virtualenv. A venv disables
# the user-site packages (~/.local), which is where PyTorch / Coqui-TTS / pyttsx3
# live — so launching from inside a venv is exactly what makes voice cloning show
# "no torch". Forcing /usr/bin/python3 + clearing VIRTUAL_ENV fixes that.
unset VIRTUAL_ENV
PY=/usr/bin/python3
command -v "$PY" >/dev/null 2>&1 || PY=python3

PIP="$PY -m pip install --user --break-system-packages --quiet"
$PIP -r requirements.txt || echo "(dep install skipped/failed — continuing)"

# Optional: real voice cloning (XTTS + FreeVC). Only installs if you ask:
#   ./run.sh --clone
if [ "$1" = "--clone" ]; then
  echo "Installing voice-cloning deps (XTTS / FreeVC / pyttsx3)…"
  $PIP -r requirements-clone.txt
fi

echo "Opening the MITM console at http://localhost:8501 ..."
exec $PY -m streamlit run mitm_dashboard.py