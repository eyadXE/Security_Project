"""
mitm/term_exec.py
=================

Tiny process/terminal execution engine for the MITM dashboard (CS401, authorized
lab use only). Two jobs:

  * run_once()  -- run a short command to completion and return its output
                   (nmcli, aircrack-ng, iptables add/del, sysctl, nmcli connect).
  * start_bg()  -- launch a long-running command (bettercap, airodump-ng) in the
                   background and stream its output into a rolling buffer so the UI
                   can show a live "terminal" pane; stop_bg() kills it.

Privileged commands are prefixed with `sudo -n` (non-interactive). Without the
scoped sudoers rule that fails fast with a clear message instead of hanging.

NOTE on stopping sudo-launched processes: a non-root UI cannot signal a root
child directly, so stop_bg() also runs `sudo -n pkill -f <binary>`, which is the
mechanism that actually stops bettercap/airodump.
"""

import os
import signal
import subprocess
import threading
import time
from collections import deque


class ProcHandle:
    def __init__(self, name: str):
        self.name = name
        self.proc: subprocess.Popen | None = None
        self.cmd = ""
        self.started: float | None = None
        self._lines: deque[str] = deque(maxlen=1000)
        self._lock = threading.Lock()

    def add(self, line: str):
        with self._lock:
            self._lines.append(line)

    def snapshot(self) -> list[str]:
        with self._lock:
            return list(self._lines)


class TerminalExec:
    """Holds background process handles. One instance, shared across reruns."""

    def __init__(self):
        self.handles: dict[str, ProcHandle] = {}

    # -- short commands ----------------------------------------------------
    def run_once(self, argv: list[str], use_sudo: bool = False,
                 timeout: int = 600, input_text: str | None = None):
        full = (["sudo", "-n"] if use_sudo else []) + argv
        try:
            p = subprocess.run(full, capture_output=True, text=True,
                               timeout=timeout, input=input_text)
            out = (p.stdout or "") + (p.stderr or "")
            return p.returncode, out
        except FileNotFoundError:
            return 127, f"command not found: {argv[0]}"
        except subprocess.TimeoutExpired:
            return 124, f"timed out after {timeout}s"
        except Exception as exc:  # noqa: BLE001
            return 1, str(exc)

    # -- long-running commands --------------------------------------------
    def start_bg(self, name: str, argv: list[str], use_sudo: bool = False) -> ProcHandle:
        self.stop_bg(name)
        h = ProcHandle(name)
        full = (["sudo", "-n"] if use_sudo else []) + argv
        h.cmd = " ".join(full)
        try:
            h.proc = subprocess.Popen(
                full, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, start_new_session=True)
        except FileNotFoundError:
            h.add(f"[error] command not found: {argv[0]}")
            self.handles[name] = h
            return h
        h.started = time.time()
        h.add(f"$ {h.cmd}")

        def reader():
            try:
                for line in h.proc.stdout:  # type: ignore[union-attr]
                    h.add(line.rstrip("\n"))
            except Exception as exc:  # noqa: BLE001
                h.add(f"[reader error] {exc}")
            try:
                rc = h.proc.wait()  # type: ignore[union-attr]
            except Exception:
                rc = h.proc.poll()  # type: ignore[union-attr]
            h.add(f"[process exited rc={rc}]")

        threading.Thread(target=reader, daemon=True).start()
        self.handles[name] = h
        return h

    def is_running(self, name: str) -> bool:
        h = self.handles.get(name)
        return bool(h and h.proc and h.proc.poll() is None)

    def stop_bg(self, name: str, binary: str | None = None, use_sudo: bool = True):
        h = self.handles.get(name)
        if h and h.proc and h.proc.poll() is None:
            try:
                os.killpg(os.getpgid(h.proc.pid), signal.SIGTERM)
            except Exception:
                try:
                    h.proc.terminate()
                except Exception:
                    pass
        if binary:  # the reliable path for root children launched via sudo
            self.run_once(["pkill", "-f", binary], use_sudo=use_sudo, timeout=10)

    def lines(self, name: str) -> list[str]:
        h = self.handles.get(name)
        return h.snapshot() if h else []

    def status(self, name: str) -> str:
        h = self.handles.get(name)
        if not h or not h.proc:
            return "idle"
        rc = h.proc.poll()
        return "running" if rc is None else f"exited ({rc})"
