#!/usr/bin/env bash
# Setup + launch the MITM attack console. Run on the Ubuntu laptop.
cd "$(dirname "$0")"

# Install Python deps. Modern Ubuntu marks the system Python "externally managed"
# (PEP 668), so we install into the user site with --break-system-packages. This
# only adds packages for your user; it does not touch system files.
PIP="python3 -m pip install --user --break-system-packages --quiet"
$PIP -r requirements.txt || echo "(dep install skipped/failed — continuing)"

# Optional: real voice cloning (Phase 3). Only installs if you ask for it:
#   ./run.sh --clone
if [ "$1" = "--clone" ]; then
  echo "Installing voice-cloning deps (XTTS-v2)…"
  $PIP -r requirements-clone.txt
fi

echo "Opening the MITM console at http://localhost:8501 ..."
exec python3 -m streamlit run mitm_dashboard.py