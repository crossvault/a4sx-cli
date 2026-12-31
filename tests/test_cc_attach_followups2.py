"""Follow-ups of 2026-12-18 (fix/store-python-followups):

1. Windows: an orphaned `cc-plugin watch` ends too: a waitable handle on its parent (OpenProcess SYNCHRONIZE |
   PROCESS_QUERY_LIMITED_INFORMATION), checked against the parent's start, WaitForSingleObject(h, 0) each tick; no
   handle (or another process behind the pid): it runs on as before (fail open).
2. With the watch's stop line now only "Details: a4sx_mesh status" (§41.I.2), the `status` tool and `cell diagnose`
   still say it without the proxy: from its state file (none: not running) and its log.
Windows calls are faked."""
from __future__ import annotations

import os
import pathlib

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cca_fu2", cache=False)
IID = "ins_" + "a" * 32


# ---- 1. Windows: the orphaned watch --------------------------------------------------------------------------------
@pytest.fixture
def winparent(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx.os, "getppid", lambda: 4321)
    facts = {"start": "133500000000000000"}
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: dict(facts) if pid == 4321 else None)
    closed = []
    monkeypatch.setattr(amdx, "_pf_win_handle_close", lambda h: closed.append(h))
    return facts, closed


def test_windows_the_watch_ends_when_its_parent_does(winparent, monkeypatch):
    waits = iter([False, False, True])
    monkeypatch.setattr(amdx, "_pf_win_open_sync", lambda pid: "H" if pid == 4321 else None)
    monkeypatch.setattr(amdx, "_pf_win_wait0", lambda h: h == "H" and next(waits, True))
    monkeypatch.setattr(amdx, "_cca_host", lambda: (1, "1"))
    monkeypatch.setattr(amdx, "_cca_live", lambda pid, start: True)
    monkeypatch.setattr(amdx, "_cca_binding", lambda host: None)   # unbound: the case that leaked
    monkeypatch.setattr(amdx, "CCA_POLL_S", 0.01)
    assert amdx._cca_watch_main() == 0


def test_windows_no_handle_fails_open(winparent, monkeypatch):
    monkeypatch.setattr(amdx, "_pf_win_open_sync", lambda pid: None)
    monkeypatch.setattr(amdx, "_pf_win_wait0", lambda h: pytest.fail("waited on nothing"))
    assert amdx._cca_parent_gone_fn()() is False


def test_windows_another_process_behind_the_pid_fails_open(winparent, monkeypatch):
    facts, closed = winparent
    starts = iter(["1", "2"])
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"start": next(starts)})   # it changed while opening
    monkeypatch.setattr(amdx, "_pf_win_open_sync", lambda pid: "H")
    monkeypatch.setattr(amdx, "_pf_win_wait0", lambda h: pytest.fail("waited on a stranger"))
    assert amdx._cca_parent_gone_fn()() is False and closed == ["H"]


def test_windows_a_failing_wait_never_ends_the_watch(winparent, monkeypatch):
    monkeypatch.setattr(amdx, "_pf_win_open_sync", lambda pid: "H")
    monkeypatch.setattr(amdx, "_pf_win_wait0", lambda h: (_ for _ in ()).throw(OSError("x")))
    assert amdx._cca_parent_gone_fn()() is False


def test_posix_still_by_the_parent_pid(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    ppid = [10]
    monkeypatch.setattr(amdx.os, "getppid", lambda: ppid[0])
    gone = amdx._cca_parent_gone_fn()
    assert gone() is False
    ppid[0] = 1
    assert gone() is True


# ---- 2. the stop reason without the proxy --------------------------------------------------------------------------
def test_the_status_tool_says_a_stopped_proxy_from_its_state_file_alone(monkeypatch):
    b = {"cell": "erin", "instance_id": IID, "mesh_id": "msh_m1", "mesh_name": "team"}
    monkeypatch.setattr(amdx, "_cca_host", lambda: (1, "1"))
    monkeypatch.setattr(amdx, "_cca_binding", lambda h: b)
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None)   # no live state file: it isn't running
    monkeypatch.setattr(amdx, "_cca_http", lambda *a, **k: pytest.fail("asked a proxy that isn't there"))
    want = (amdx.CCA_TEXT_M_STATUS_DOWN.format(cell="erin", mesh="team") + " It restarts by itself; to restart it "
            "now, run `a4sx cell attach --as erin --json`.")
    assert amdx._cca_tool("status", {}) == (want, False)
    # list_peers keeps the plain down answer (the hint belongs to `status`)
    assert amdx._cca_tool("list_peers", {})[0] == amdx.CCA_TEXT_M_STATUS_DOWN.format(cell="erin", mesh="team")


def test_no_restart_hint_for_a_name_outside_the_cell_name_form(monkeypatch):
    """review nit 4: the hint only for a name of the cell-name form (nothing to quote)."""
    b = {"cell": "odd name", "instance_id": IID, "mesh_id": "msh_m1", "mesh_name": "team"}
    monkeypatch.setattr(amdx, "_cca_host", lambda: (1, "1"))
    monkeypatch.setattr(amdx, "_cca_binding", lambda h: b)
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None)
    monkeypatch.setattr(amdx, "_cca_http", lambda *a, **k: pytest.fail("asked a proxy that isn't there"))
    assert amdx._cca_tool("status", {})[0] == amdx.CCA_TEXT_M_STATUS_DOWN.format(cell="odd name", mesh="team")


def test_the_restart_hint_is_approved():
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8").splitlines()
    i = next(k for k, ln in enumerate(src) if ln.startswith("CCA_TEXT_M_STATUS_RESTART = "))
    assert src[i - 1].startswith("# tester-approved (cell01, 2026-12-18), verbatim — a4sx msg 3f70568d")


@pytest.fixture
def attached(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path / "state"))
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"default": None, "cells": [
        {"name": "erin", "instance_id": IID, "mesh_id": "msh_m1"}]})
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None)
    monkeypatch.setattr(amdx, "_cell_attach_proxy_dir", lambda iid: str(tmp_path / "p"))
    (tmp_path / "p").mkdir()
    pathlib.Path(amdx._ipc_state_dir("erin")).mkdir(parents=True)
    return tmp_path / "p" / amdx.CELL_ATTACH_PROXY_LOG


def test_diagnose_says_why_an_attached_proxy_ended_from_its_log(attached):
    attached.write_text("2026-12-18T09:00:58Z a4sx-proxy-start\n"
                        "Traceback (most recent call last):\n"
                        "PermissionError: [WinError 5] Access is denied: 'dedup.log.1.tmp' -> 'dedup.log'\n")
    doc = amdx._cell_diag_collect("erin")
    lines = amdx._cell_diag_report(doc, None, False)
    assert "reason: PermissionError: [WinError 5] Access is denied: 'dedup.log.1.tmp' -> 'dedup.log'" in lines
    assert f"full log: {attached}" in lines


def test_diagnose_never_says_an_earlier_starts_error(attached):
    """review #3309 S3: only the newest start's lines count (as _cell_diag_mesh_off)."""
    attached.write_text("2026-12-18T09:00:58Z a4sx-proxy-start\n"
                        "PermissionError: an earlier start's\n"
                        "2026-12-18T09:01:02Z a4sx-proxy-start\n")
    assert "proxy_down" not in amdx._cell_diag_collect("erin")


def test_diagnose_skips_a_proxy_stopped_on_purpose(attached, monkeypatch):
    attached.write_text("2026-12-18T09:00:58Z a4sx-proxy-start\nsomething\n")
    monkeypatch.setattr(amdx, "_cell_attach_stopped", lambda iid: True)
    assert "proxy_down" not in amdx._cell_diag_collect("erin")


def test_diagnose_says_nothing_of_a_running_proxy(attached, monkeypatch):
    attached.write_text("PermissionError: old\n")
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: {"pid": 1})
    assert "proxy_down" not in amdx._cell_diag_collect("erin")
    assert os.path.exists(attached)


def test_a_look_for_the_launch_that_fails_leaves_the_watch_running(monkeypatch):
    def fails(_host):
        raise OSError("can't be read")
    monkeypatch.setattr(amdx, "_cca_launch_ctx", fails)
    assert amdx._cca_watch_kept_out((1, "1"), {"cell": "mia"}) is None
