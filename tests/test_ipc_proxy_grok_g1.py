"""Grok cells (experimental), g1, the ipc-proxy's side: the cell's harness is the live Grok TUI found in its
GROK_HOME's active_sessions.json (a list of {session_id, pid, pid_start, cwd, opened_at}, as Grok Build 1.0.92 writes
it; the review, 11-27), so the cell is online while it runs. Delivery into it comes with g3: until then a message is
dropped with a reason, never put anywhere else."""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import sys
import weakref

import pytest

from tests.test_ipc_proxy_delivery_2130 import ipc
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test

#: the longest socket name the proxy makes in its runtime folder (as in #2508)
LONGEST_SOCK = os.path.join("cc-socks", "4194304-deadbeef.sock")

SID = "01a21988-1234-4abc-8def-0123456789ab"


def _start(pid):
    """Grok's pid_start: /proc stat field 22, as a number."""
    return int(ipc.proc_stat(pid)[19])


def _grok_proxy(pid=None):
    d = pathlib.Path(a4t_tmp.short_tmp())
    assert len(os.path.join(str(d / "run"), LONGEST_SOCK)) < 100
    for sub in ("cfg", "run", "state"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    home = d / "grok"
    home.mkdir(mode=0o700)
    aid = ipc.ensure_identity(str(d / "state" / "identity.json"), "gcell", None)["aid"]
    (d / "cfg" / ipc.OVERLAY_MARKER).write_text(aid)
    (d / "run" / ipc.HRUN_MARKER).write_text("")
    p = ipc.Proxy({"proxy_id": "p-gcell", "agent": "gcell", "state_dir": str(d / "state"), "config_dir": str(d / "cfg"),
                   "runtime_dir": str(d / "run"), "links": [], "flows": [], "harness": "grok", "grok_home": str(home),
                   "grok_bin": "/usr/bin/true", "harness_pid": pid or os.getpid()})
    weakref.finalize(p, shutil.rmtree, str(d), True)
    return p, home


def _sessions(home, entries):
    (home / "active_sessions.json").write_text(json.dumps(entries))


pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the start check reads /proc")


def test_the_live_tui_is_the_cells_harness():
    p, home = _grok_proxy()
    assert p.harness() is None                                     # no file yet: not online
    me = os.getpid()
    _sessions(home, [{"session_id": SID, "pid": me, "pid_start": _start(me), "cwd": "/w",
                      "opened_at": "2026-11-27T11:07:00.000000000Z"}])
    r = p.harness()
    assert r == {"pid": me, "procStart": ipc.proc_start(me), "sessionId": SID, "harness": "grok", "name": "gcell",
                 "grokHome": str(home), "cwd": "/w", "status": "idle"}
    assert p.harnesses() == [r]


def test_a_stale_or_another_tuis_entry_is_not(tmp_path):
    p, home = _grok_proxy()
    me = os.getpid()
    for entries in ([{"session_id": SID, "pid": me, "pid_start": _start(me) + 1, "cwd": "/w"}],   # a reused pid
                    [{"session_id": SID, "pid": 1, "pid_start": _start(1), "cwd": "/w"}],         # another TUI
                    [{"session_id": "not-a-uuid", "pid": me, "pid_start": _start(me)}],
                    [{"pid": me}], [], {"session_id": SID}, "x"):
        _sessions(home, entries)
        assert p.harness() is None, entries
    _sessions(home, [{"session_id": SID, "pid": 1, "pid_start": _start(1)},
                     {"session_id": SID, "pid": me, "pid_start": _start(me)}])
    assert p.harness()["pid"] == me                                # ours among several


def test_a_file_that_isnt_a_plain_one_of_ours_is_not_read(tmp_path):
    p, home = _grok_proxy()
    me = os.getpid()
    real = tmp_path / "elsewhere.json"
    real.write_text(json.dumps([{"session_id": SID, "pid": me, "pid_start": _start(me)}]))
    os.symlink(real, home / "active_sessions.json")
    assert p.harness() is None
    os.unlink(home / "active_sessions.json")
    (home / "active_sessions.json").write_text(" " * (ipc.Proxy.GROK_SESSIONS_MAX + 1))
    assert p.harness() is None
    os.unlink(home / "active_sessions.json")
    os.mkfifo(home / "active_sessions.json")                       # never blocks the proxy
    assert p.harness() is None


@pytest.mark.parametrize("extra,want", [
    (["--harness-kind", "vim"], "--harness-kind takes grok, codex, browser, agy, claude-stream, opencode or claude-attach"),
    (["--harness-kind", "grok"], "needs --grok-home and --grok-bin, both absolute"),
    (["--harness-kind", "grok", "--grok-home", "rel", "--grok-bin", "/usr/bin/true"], "both absolute"),
    (["--harness-kind", "grok", "--grok-home", "/nonexistent-grok-home", "--grok-bin", "/usr/bin/true"], "isn't there"),
])
def test_the_run_flags_are_checked(tmp_path, extra, want, capsys):
    base = ["--agent", "gcell", "--island", "isl", "--harness-pid", str(os.getpid()), "--config-dir", str(tmp_path),
            "--runtime-dir", str(tmp_path)]
    with pytest.raises(SystemExit):
        ipc.main_run(base + extra)
    assert want in capsys.readouterr().err


def test_a_grok_home_others_can_open_is_refused(tmp_path, capsys):
    home = tmp_path / "g"
    home.mkdir(mode=0o755)
    os.chmod(home, 0o755)
    with pytest.raises(SystemExit):
        ipc.main_run(["--agent", "gcell", "--island", "isl", "--harness-pid", "1", "--config-dir", str(tmp_path),
                      "--runtime-dir", str(tmp_path), "--harness-kind", "grok", "--grok-home", str(home),
                      "--grok-bin", "/usr/bin/true"])
    assert "must be a private folder of yours (0700)" in capsys.readouterr().err
