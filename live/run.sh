#!/usr/bin/env bash
# Launch a live-voice GUI.  Usage:  ./run.sh sender|receiver|mitm  [port]
cd "$(dirname "$0")"
role="${1:-receiver}"; port="${2:-8601}"
case "$role" in
  sender)   app=gui_sender.py ;;
  receiver) app=gui_receiver.py ;;
  mitm)     app=gui_mitm.py ;;
  *) echo "usage: ./run.sh sender|receiver|mitm [port]"; exit 1 ;;
esac

echo "Opening the $role GUI at http://localhost:$port ..."
# Prefer uv (the live deps are in the uv project); fall back to system python3.
if command -v uv >/dev/null 2>&1; then
  exec uv run streamlit run "$app" --server.port "$port"
else
  unset VIRTUAL_ENV
  PY=/usr/bin/python3; command -v "$PY" >/dev/null 2>&1 || PY=python3
  $PY -m pip install --user --break-system-packages --quiet -r requirements.txt 2>/dev/null || true
  exec $PY -m streamlit run "$app" --server.port "$port"
fi
