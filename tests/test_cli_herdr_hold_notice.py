"""herdr parity (2), 11-21 matrix row 4: when Claude Code in a cell holds a mesh message for its person (the proxy's
`harness_hold` event in proxy.log) and the cell's herdr pane isn't in view, the launcher tells the person through
herdr (`herdr notification show … --sound request`): at most one notification per HERDR_HOLD_EVERY_S, holds in
between counted into it; nothing when the pane is on screen; the sender's name only, never the text; a4sx only
sends to herdr, from outside the cell."""
from __future__ import annotations

import json
import os
import stat
import sys
import time

import pytest

from tests.test_cli_mesh_registry import amdx  # noqa: F401

FAKE = """#!{py}
import json, os, sys
with open(os.environ["HERDR_FAKE_LOG"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
view = json.load(open(os.environ["HERDR_FAKE_VIEW"]))
if sys.argv[1:3] == ["pane", "get"]:
    print(json.dumps({{"id": "x", "result": {{"pane": {{"pane_id": sys.argv[3], "focused": view["pane"],
                                                        "tab_id": "w1:t1", "workspace_id": "w1"}}}}}}))
elif sys.argv[1:3] == ["workspace", "list"]:
    print(json.dumps({{"id": "x", "result": {{"workspaces": [{{"workspace_id": "w1", "focused": view["ws"],
                                                              "active_tab_id": view["tab"]}}]}}}}))
sys.exit(0)
"""


@pytest.fixture
def herdr(tmp_path, monkeypatch):
    b = tmp_path / "fakebin"
    b.mkdir()
    exe = b / "herdr"
    exe.write_text(FAKE.format(py=sys.executable))
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    log, view = tmp_path / "herdr.log", tmp_path / "view.json"
    monkeypatch.setenv("PATH", f"{b}{os.pathsep}{os.environ.get('PATH', '')}")
    # HERDR_FAKE_*: herdr gets a helper's env plus HERDR_* only (#2950), so the fake's own settings are HERDR_*
    monkeypatch.setenv("HERDR_FAKE_LOG", str(log))
    monkeypatch.setenv("HERDR_FAKE_VIEW", str(view))
    monkeypatch.setenv("HERDR_ENV", "1")
    monkeypatch.setenv("HERDR_PANE_ID", "w1:p2")
    monkeypatch.delenv("HERDR_BIN_PATH", raising=False)

    def set_view(pane, ws=True, tab="w1:t1"):
        view.write_text(json.dumps({"pane": pane, "ws": ws, "tab": tab}))

    def notes():
        calls = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
        return [c for c in calls if c[:2] == ["notification", "show"]]
    set_view(False)
    return set_view, notes


def _hold(path, sender="alice", mid="m1"):
    with open(path, "a") as f:
        f.write(json.dumps({"t": time.time(), "proxy": "p", "ev": "harness_hold", "msg_id": mid,
                            "from_name": sender, "cause": "setting"}) + "\n")


def _run(tick, budget=5.0):
    end = time.monotonic() + budget
    while time.monotonic() < end:
        tick()
        job = tick.hold_state["job"]
        if job is not None and not job.is_alive() and not tick.hold_state["n"]:
            return
        time.sleep(0.02)


def test_a_held_message_is_told_through_herdr_when_the_pane_isnt_in_view(tmp_path, herdr):
    set_view, notes = herdr
    log = tmp_path / "proxy.log"
    log.write_text(json.dumps({"ev": "harness_hold", "from_name": "old"}) + "\n")   # before this launch: not told
    tick = amdx._herdr_hold_watch(str(log), "reviewer")
    tick()
    assert tick.hold_state["n"] == 0
    _hold(log, "alice")
    _run(tick)
    (n,) = notes()
    assert n[:3] == ["notification", "show", "a4sx: a message waits in «reviewer»"]
    assert n[3:] == ["--body", "«alice» sent a message that waits for your approval in the herdr pane w1:p2. Approve "
                     "or decline it there.", "--sound", "request"]


@pytest.mark.parametrize("view", [(True, True, "w1:t1")])
def test_nothing_when_the_pane_is_on_screen(tmp_path, herdr, view):
    set_view, notes = herdr
    set_view(*view)
    log = tmp_path / "proxy.log"
    log.write_text("")
    tick = amdx._herdr_hold_watch(str(log), "reviewer")
    _hold(log)
    _run(tick)
    assert notes() == []


@pytest.mark.parametrize("view", [(True, False, "w1:t1"), (True, True, "w1:t9"), (False, True, "w1:t1")])
def test_another_workspace_tab_or_pane_in_front_is_not_in_view(tmp_path, herdr, view):
    set_view, notes = herdr
    set_view(*view)
    log = tmp_path / "proxy.log"
    log.write_text("")
    tick = amdx._herdr_hold_watch(str(log), "reviewer")
    _hold(log)
    _run(tick)
    assert len(notes()) == 1


def test_holds_in_a_burst_are_one_notification_then_counted(tmp_path, herdr, monkeypatch):
    set_view, notes = herdr
    log = tmp_path / "proxy.log"
    log.write_text("")
    tick = amdx._herdr_hold_watch(str(log), "reviewer")
    for i in range(3):
        _hold(log, "alice", f"m{i}")
    _run(tick)
    _hold(log, "bob", "m9")
    _hold(log, "carol", "m10")
    tick()
    assert len(notes()) == 1 and tick.hold_state["n"] == 2              # within HERDR_HOLD_EVERY_S: counted, not sent
    tick.hold_state["next"] = 0.0
    _run(tick)
    last = notes()[-1]
    assert last[4] == ("2 messages wait for your approval in the herdr pane w1:p2 (the last from «carol»). Approve "
                       "or decline them there.")
    assert notes()[0][4].startswith("3 messages wait")


def test_a_rotated_log_is_read_from_its_start_and_odd_lines_are_skipped(tmp_path, herdr):
    set_view, notes = herdr
    log = tmp_path / "proxy.log"
    log.write_text("x" * 5000 + "\n")
    tick = amdx._herdr_hold_watch(str(log), "reviewer")
    os.replace(log, str(log) + ".1")
    log.write_text('{"ev": "harness_hold", broken\n' + "not json\n")
    _hold(log, "al\x1b[2Jice")
    _run(tick)
    (n,) = notes()
    assert "\x1b" not in n[4] and "«al" in n[4]


def test_outside_herdr_and_on_windows_there_is_no_watch(tmp_path, monkeypatch, herdr):
    monkeypatch.delenv("HERDR_ENV")
    nxt = object()
    assert amdx._herdr_hold_watch(str(tmp_path / "proxy.log"), "reviewer", nxt) is nxt
    monkeypatch.setenv("HERDR_ENV", "1")
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    assert amdx._herdr_hold_watch(str(tmp_path / "proxy.log"), "reviewer", None) is None
