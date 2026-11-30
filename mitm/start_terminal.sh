#!/usr/bin/env bash
# Serves a REAL terminal in the browser (port 7681) so you never leave the
# MITM dashboard. One-time install:  sudo apt install -y ttyd
# Then run this, and open the dashboard's "🖥️ Terminal" tab.
set -e
exec ttyd -p 7681 -W -t fontSize=14 -t 'theme={"background":"#0b0f14","foreground":"#39ff14"}' bash
