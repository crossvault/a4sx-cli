"""#2463 (herdr restore), end to end against a REAL herdr (>= 0.9.5): two cells in an isolated herdr server (its own
HOME, config and sockets: never the person's herdr), one of them moved with `herdr pane move` and started with
IS_SANDBOX=1. a4sx's own registration code (_herdr_restore_tick, from this checkout) registers both; the server is
stopped and started; herdr must re-run each cell's a4sx command, in the pane where it is NOW, with its flags and
its session, and only the IS_SANDBOX cell with IS_SANDBOX.

Nothing real runs: `claude` is a stand-in herdr detects as the agent, and `a4sx` is a stub that records what herdr
re-ran. Skipped where no herdr >= 0.9.5 is installed."""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name, rel):
    return load_python_module(ROOT / rel, name, cache=False)


amdx = _load("amdx_herdr_e2e_2463", "cli/amdx.py")


def _herdr():
    for c in (shutil.which("herdr"), os.path.expanduser("~/.local/bin/herdr")):
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            try:
                out = subprocess.run([c, "--version"], capture_output=True, text=True, timeout=10).stdout
            except (OSError, subprocess.TimeoutExpired):
                continue
            m = re.search(r"(\d+)\.(\d+)\.(\d+)", out)
            if m and tuple(map(int, m.groups())) >= (0, 9, 5):
                return c
    return None


HERDR = _herdr()

STAND_IN_CLAUDE = """#!/bin/bash
name=${1:-unknown}
echo "start name=$name pane=${HERDR_PANE_ID:-none}" >> "$MARKS/claude-$name.log"
while :; do read -r -t 600 _x || true; done
"""
STUB_A4SX = """#!/bin/bash
name=unknown; prev=""
for t in "$@"; do [ "$prev" = "--cell" ] && name=$t; prev=$t; done
printf '%s\\n' "{\\"pane\\": \\"${HERDR_PANE_ID:-}\\", \\"sandbox\\": \\"${IS_SANDBOX:-}\\", \\"argv\\": \\"$*\\"}" >> "$MARKS/restored-$name.log"
exec "$(dirname "$0")/claude" "$name"
"""


@pytest.fixture
def iso():
    """An isolated herdr world under a short /tmp dir (unix socket paths cap at 107 bytes)."""
    base = pathlib.Path(tempfile.mkdtemp(prefix="hr", dir="/tmp"))
    home, binp, marks, run = base / "h", base / "b", base / "m", base / "r"
    for d in (home / ".config" / "herdr", home / ".local" / "state", home / ".local" / "share", home / ".cache",
              binp, marks, run):
        d.mkdir(parents=True)
    run.chmod(0o700)
    (home / ".config" / "herdr" / "config.toml").write_text("")
    for name, body in (("claude", STAND_IN_CLAUDE), ("a4sx", STUB_A4SX)):
        (binp / name).write_text(body)
        (binp / name).chmod(0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith("HERDR_") and k not in ("IS_SANDBOX", "TMUX")}
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"), XDG_STATE_HOME=str(home / ".local" / "state"),
               XDG_DATA_HOME=str(home / ".local" / "share"), XDG_CACHE_HOME=str(home / ".cache"),
               XDG_RUNTIME_DIR=str(run), HERDR_CONFIG_PATH=str(home / ".config" / "herdr" / "config.toml"),
               PATH=f"{binp}:{os.path.dirname(HERDR)}:/usr/local/bin:/usr/bin:/bin", MARKS=str(marks))
    servers = []

    def h(*args, check=True):
        r = subprocess.run([HERDR, *args], env=env, capture_output=True, text=True, timeout=30)
        if check:
            assert r.returncode == 0, (args, r.stderr[-400:])
        return r

    def start():
        p = subprocess.Popen([HERDR, "server"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        servers.append(p)
        t0 = time.monotonic()
        while time.monotonic() - t0 < 20:
            if h("pane", "list", check=False).returncode == 0:
                return p
            time.sleep(0.2)
        raise AssertionError("the isolated herdr server did not come up")

    def stop():
        h("server", "stop", check=False)
        for p in servers:
            try:
                p.wait(15)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(5)
        servers.clear()

    w = type("Iso", (), {})()
    w.env, w.marks, w.h, w.start, w.stop = env, marks, h, start, stop
    w.sock = str(home / ".config" / "herdr" / "herdr.sock")
    yield w
    stop()
    shutil.rmtree(base, ignore_errors=True)


def _panes(w):
    return {p["pane_id"]: p for p in json.loads(w.h("pane", "list").stdout)["result"]["panes"]}


def _wait(pred, budget=20.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < budget:
        v = pred()
        if v:
            return v
        time.sleep(0.2)
    return pred()


def _register(w, monkeypatch, name, sid, launch_pane, sandbox):
    """a4sx's own registration, as a cell launched in `launch_pane` (its HERDR_PANE_ID, never updated by herdr)."""
    for k in ("HERDR_ENV", "HERDR_PANE_ID", "HERDR_SOCKET_PATH", "HERDR_BIN_PATH", "IS_SANDBOX"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HERDR_ENV", "1")
    monkeypatch.setenv("HERDR_PANE_ID", launch_pane)
    monkeypatch.setenv("HERDR_SOCKET_PATH", w.sock)
    monkeypatch.setenv("HERDR_BIN_PATH", HERDR)
    if sandbox:
        monkeypatch.setenv("IS_SANDBOX", "1")
    info = {}
    tick = amdx._herdr_restore_tick({"sid": sid}, name, ["launch", "--cell", name, "--mesh-reduced-isolation",
                                                         "--auto-allow-ipc-messages"], info=info)
    assert _wait(lambda: (tick(), info.get("restore") == "registered")[1], 15), info
    return info


@pytest.mark.skipif(HERDR is None, reason="no herdr >= 0.9.5 installed")
def test_two_cells_come_back_after_a_herdr_restart_one_moved_one_with_is_sandbox(iso, monkeypatch):
    w = iso
    w.start()
    w.h("workspace", "create", "--label", "one", "--no-focus")
    w.h("workspace", "create", "--label", "two", "--no-focus")
    assert set(_panes(w)) == {"w1:p1", "w2:p1"}
    w.h("pane", "run", "w1:p1", "claude alpha")
    w.h("pane", "run", "w2:p1", "claude lab")
    assert _wait(lambda: all(p.get("agent") == "claude" for p in _panes(w).values()))
    w.h("pane", "move", "w2:p1", "--tab", "w1:t1", "--split", "right", "--target-pane", "w1:p1")
    moved = [pid for pid in _panes(w) if pid != "w1:p1"]
    assert len(moved) == 1 and moved[0] != "w2:p1"   # a new id; the pane's own HERDR_PANE_ID still says w2:p1

    alpha = _register(w, monkeypatch, "alpha", "11111111-2222-4333-8444-555566667777", "w1:p1", sandbox=False)
    lab = _register(w, monkeypatch, "lab", "0f6b2c1e-1111-4222-8333-944455556603", "w2:p1", sandbox=True)
    assert alpha["pane"] == "w1:p1" and lab["pane"] == moved[0]   # registered (and diagnosed) where it is NOW

    w.stop()
    w.start()

    def restored():
        out = {}
        for name in ("alpha", "lab"):
            f = w.marks / f"restored-{name}.log"
            if f.exists() and f.read_text().strip():
                out[name] = json.loads(f.read_text().strip().splitlines()[-1])
        return out if len(out) == 2 else None
    got = _wait(restored, 25)
    assert got, "herdr did not re-run both cells' commands"
    assert got["alpha"]["pane"] == "w1:p1" and got["alpha"]["sandbox"] == ""
    assert got["alpha"]["argv"] == ("launch --cell alpha --mesh-reduced-isolation --auto-allow-ipc-messages "
                                    "-- --resume 11111111-2222-4333-8444-555566667777")
    assert got["lab"]["pane"] == moved[0] and got["lab"]["sandbox"] == "1"
    assert got["lab"]["argv"] == ("launch --cell lab --mesh-reduced-isolation --auto-allow-ipc-messages "
                                  "-- --resume 0f6b2c1e-1111-4222-8333-944455556603")
