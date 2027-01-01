"""0.59.188, a user's Mac run.

1. a mesh thread that dies on an unexpected exception stops mesh mode with the reason (stderr line a4sx reads + the
   traceback tail), so /v1/status says "stopped" and why (attach, the hook, the watch and MCP then say it);
2. the amdx -> a4sx rename notice never shows under --json;
3. `cell diagnose` prints the proxy's logged reason, a4sx's fix and the traceback tail;
5. (the takeover line: tests/test_cc_attach_hooks_mcp.py, test_b3_the_next_session_takes_…);
6. MCP list_peers / status say why nobody can be messaged: R1 off, R2 not registered, R3 no rule (only on the
   proxy's own reliable rules test), else the old "none".
"""
from __future__ import annotations

import pathlib
import sys
import threading
import types

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_cca_mac", cache=False)
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cca_mac", cache=False)

IID = "ins_" + "a" * 32


# ---- 1. a dead mesh thread is a stopped mesh mode, with why ----------------------------------------------------------
def _mode():
    m = types.SimpleNamespace(stopped=False, started=threading.Event(), stopped_code=None)

    def stop_mode(text=None, code=None, source="proxy"):
        m.stopped, m.stopped_code = True, code
    m.stop_mode, m._ending = stop_mode, lambda: m.stopped
    m.fail_mode = lambda e: ipc.MeshMode.fail_mode(m, e)
    m._guarded = lambda fn: ipc.MeshMode._guarded(m, fn)
    return m


def test_a_dying_listener_thread_stops_mesh_mode_with_the_reason(capsys):
    m = _mode()

    def listeners():   # the Mac: an ssl without TLS 1.3
        raise ValueError("Unsupported protocol version 0x304")
    t = threading.Thread(target=m._guarded(listeners))
    t.start()
    t.join(5)
    assert m.stopped and m.stopped_code == "internal"
    assert m.stopped_why == "ValueError: Unsupported protocol version 0x304"
    err = capsys.readouterr().err.splitlines()
    assert err[0] == ("ipc-proxy: mesh: internal: ValueError: Unsupported protocol version 0x304; mesh mode is off "
                      "(local peers keep working)")
    assert any("raise ValueError" in ln for ln in err[1:]) and all(ln.startswith("ipc-proxy:   ") for ln in err[1:])
    assert amdx._MESH_OFF_RE.match(err[0]).group(1) == "internal: ValueError: Unsupported protocol version 0x304"
    st = ipc.AttachEndpoint.mesh_state(types.SimpleNamespace(proxy=types.SimpleNamespace(
        conf={"mesh": {"mesh_id": "m"}}, mesh=m)))
    assert st == ("stopped", "ValueError: Unsupported protocol version 0x304")


def test_a_half_built_mode_still_ends_stopped(capsys):
    m = _mode()
    m.stop_mode = lambda **k: (_ for _ in ()).throw(RuntimeError("half built"))
    m.fail_mode(KeyError("x"))
    assert m.stopped and m.stopped_code == "internal" and m.stopped_why.startswith("KeyError")


def test_the_bootstrap_and_every_loop_run_guarded():
    import inspect
    assert "self._guarded(self._bootstrap)" in inspect.getsource(ipc.MeshMode.start)
    assert "self._start_part(fn)" in inspect.getsource(ipc.MeshMode._bootstrap)
    assert "self._start_part(self._relay_loop)" in inspect.getsource(ipc.MeshMode._relay_first)
    assert "target=self._guarded(fn, part)" in inspect.getsource(ipc.MeshMode._start_part)


# ---- 2. no rename notice under --json ----------------------------------------------------------------------------
def test_the_rename_notice_never_shows_under_json(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(amdx, "PROG", amdx.LEGACY_CLI_NAME)
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path))
    monkeypatch.setattr(amdx, "_hint_env", lambda k: "")
    monkeypatch.setattr(amdx, "_new_name_installed", lambda: True)
    monkeypatch.setattr(sys, "argv", ["amdx", "cell", "attach", "--json"])
    amdx._rename_notice()
    assert capsys.readouterr() == ("", "") and not (tmp_path / amdx.RENAME_NOTICE_FILE).exists()
    monkeypatch.setattr(sys, "argv", ["amdx", "mesh", "cells"])
    amdx._rename_notice()
    assert "is now `a4sx`" in capsys.readouterr().err   # said on the next run without --json


# ---- 3. cell diagnose: the proxy's reason, the fix, the traceback tail ---------------------------------------------
@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path / "state"))
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"default": None, "cells": []})
    d = pathlib.Path(amdx._ipc_state_dir("erin"))
    d.mkdir(parents=True)
    return d


def test_diagnose_says_the_logged_reason_fix_and_trace(state, monkeypatch):
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    (state / "proxy.log").write_text(
        '{"ev": "start"}\n'
        "ipc-proxy: mesh: openssl: LibreSSL 3.3.6 at /usr/bin/openssl is too old for the mesh; mesh mode is off "
        "(local peers keep working)\n"
        "ipc-proxy: mesh: internal: ValueError: Unsupported protocol version 0x304; mesh mode is off (local peers "
        "keep working)\n"
        "ipc-proxy:   Traceback (most recent call last):\n"
        "ipc-proxy:   ValueError: Unsupported protocol version 0x304\n"
        '{"ev": "x"}\n')
    off = amdx._cell_diag_mesh_off("erin")
    assert off["reason"] == "internal: ValueError: Unsupported protocol version 0x304"
    assert off["trace"] == ["Traceback (most recent call last):", "ValueError: Unsupported protocol version 0x304"]
    doc = amdx._cell_diag_collect("erin")
    lines = amdx._cell_diag_report(doc, None, False)
    assert "reason: internal: ValueError: Unsupported protocol version 0x304" in lines
    assert "  ValueError: Unsupported protocol version 0x304" in lines
    assert not any(amdx.CELL_TEXT_DIAG_FIX["no_mesh"].format(prog=amdx.PROG, cell="erin", mesh="MESH",
                                                              peer="PEER") in ln for ln in lines)


def test_diagnose_gives_a4sxs_fix_for_an_openssl_reason(state, monkeypatch):
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    (state / "proxy.log").write_text("ipc-proxy: mesh: openssl: no openssl found; mesh mode is off (local peers keep "
                                     "working)\n")
    lines = amdx._cell_diag_report(amdx._cell_diag_collect("erin"), None, False)
    assert f"fix: {amdx._mesh_off_fix('openssl: no openssl found')}" in lines


@pytest.mark.parametrize("later", ['{"t": 1, "proxy": "p2", "ev": "start"}',
                                   '{"t": 2, "proxy": "p2", "ev": "mesh_up", "mesh": "msh_x"}',
                                   "2026-12-18T10:00:00Z a4sx-proxy-start"])
def test_diagnose_forgets_a_reason_at_a_later_start(state, later):
    """review S2: the proxy's own start event, its mesh_up event, or a4sx's start mark (written before each start of
    an attached cell's proxy) ends an earlier start's reason."""
    (state / "proxy.log").write_text("ipc-proxy: mesh: openssl: x; mesh mode is off (local peers keep working)\n"
                                     + later + "\n")
    assert amdx._cell_diag_mesh_off("erin") is None


def test_diagnose_keeps_the_reason_of_the_current_start(state):
    (state / "proxy.log").write_text('{"t": 1, "ev": "start"}\n'
                                     "ipc-proxy: mesh: openssl: x; mesh mode is off (local peers keep working)\n")
    assert amdx._cell_diag_mesh_off("erin")["reason"] == "openssl: x"


def test_a_mac_ssl_without_tls13_and_no_runtime_says_the_installer_text(monkeypatch, capsys):
    """The Mac's ValueError (TLS 1.3 unsupported) with no usable a4sx runtime becomes plan A's
    MAC_PYTHON_TLS_FIX, the same as the rest of plan A."""
    monkeypatch.setattr(ipc, "pf_mac", lambda: True)
    monkeypatch.setattr(ipc, "mesh_own_runtime_usable", lambda: False)
    m = _mode()
    try:
        raise ValueError("Unsupported protocol version 0x304")
    except ValueError as e:
        m.fail_mode(e)
    assert m.stopped_why == ipc.MAC_PYTHON_TLS_FIX
    err = capsys.readouterr().err
    assert ipc.MAC_PYTHON_TLS_FIX in err and ipc.MAC_OPENSSL_FIX not in err


def test_a_mac_ssl_without_tls13_with_a_runtime_says_the_openssl_fix(monkeypatch, capsys):
    """review nit: with a usable a4sx runtime the text stays MAC_OPENSSL_FIX."""
    monkeypatch.setattr(ipc, "pf_mac", lambda: True)
    monkeypatch.setattr(ipc, "mesh_own_runtime_usable", lambda: True)
    m = _mode()
    try:
        raise ValueError("Unsupported protocol version 0x304")
    except ValueError as e:
        m.fail_mode(e)
    assert m.stopped_why == ipc.MAC_OPENSSL_FIX
    err = capsys.readouterr().err
    assert ipc.MAC_OPENSSL_FIX in err and ipc.MAC_PYTHON_TLS_FIX not in err


def test_a_mac_runtime_check_that_fails_still_gives_an_approved_text(monkeypatch, capsys):
    def boom():
        raise OSError("no")
    monkeypatch.setattr(ipc, "pf_mac", lambda: True)
    monkeypatch.setattr(ipc, "mesh_own_runtime_usable", boom)
    m = _mode()
    try:
        raise ValueError("Unsupported protocol version 0x304")
    except ValueError as e:
        m.fail_mode(e)
    assert m.stopped_why == ipc.MAC_PYTHON_TLS_FIX


def test_a_stopped_mode_writes_no_second_reason(capsys):
    m = _mode()
    m.stopped = True
    m.fail_mode(KeyError("late"))
    assert capsys.readouterr().err == "" and not hasattr(m, "stopped_why")


# ---- 6. zero-peer reasons ------------------------------------------------------------------------------------------
@pytest.fixture
def mcp(monkeypatch):
    b = {"cell": "erin", "instance_id": IID, "mesh_id": "msh_m1", "mesh_name": "team"}
    monkeypatch.setattr(amdx, "_cca_host", lambda: (1, "1"))
    monkeypatch.setattr(amdx, "_cca_binding", lambda h: b)
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: {"port": 1, "token": "f" * 64})
    ans = {"peers": [], "status": {}}
    monkeypatch.setattr(amdx, "_cca_http", lambda st, m, path, body=None, host=None, timeout=5.0, info=None:
                        (200, {"peers": ans["peers"]}) if path.split("?", 1)[0] == "/v1/peers" else (200, ans["status"]))
    return ans


@pytest.mark.parametrize("status,want", [
    ({"mesh": "stopped", "mesh_why": "LibreSSL"}, "This cell's mesh connection is off on this computer: LibreSSL"),
    ({"mesh": "connecting"}, "This cell isn't registered in «team» yet. Messages wait until it is."),
    ({"mesh": "up", "no_out_rules": True}, "No mesh rule lets «erin» message another cell yet. A mesh admin can "
                                           "change that in the console under Who can message whom."),
    ({"mesh": "up", "no_out_rules": False}, None),
])
def test_list_peers_says_why_nobody_can_be_messaged(mcp, status, want):
    mcp["status"] = status
    assert amdx._cca_tool("list_peers", {}) == (want or amdx.GROK_MESH_TEXT_NONE, False)


def test_list_peers_with_peers_lists_them(mcp):
    mcp["peers"], mcp["status"] = ["bob"], {"mesh": "up", "no_out_rules": True}
    assert amdx._cca_tool("list_peers", {}) == ("bob", False)


def test_status_says_r2_when_only_status_fails(mcp, monkeypatch):
    """/v1/peers answered, /v1/status didn't: never "isn't running" (review nit), and never "running" either: an
    unknown mesh state is R2 (the review A, which supersedes the nit's bound line)."""
    mcp["peers"] = ["bob"]
    real = amdx._cca_http

    def http(st, m, path, body=None, host=None, timeout=5.0, info=None):
        if path == "/v1/status":
            raise OSError("timed out")
        return real(st, m, path, body, host, timeout, info)
    monkeypatch.setattr(amdx, "_cca_http", http)
    assert amdx._cca_tool("status", {}) == (amdx.CCA_TEXT_ZERO_UNREGISTERED.format(mesh="team"), False)


def test_status_adds_r3_only_with_no_peers(mcp):
    mcp["status"] = {"mesh": "up", "no_out_rules": True}
    text, err = amdx._cca_tool("status", {})
    assert not err and text.endswith("\n" + amdx.CCA_TEXT_ZERO_NO_RULE.format(cell="erin"))
    mcp["peers"] = ["bob"]
    assert amdx._cca_tool("status", {})[0] == amdx.CCA_TEXT_M_STATUS_BOUND.format(cell="erin", mesh="team", n=1)


def test_the_proxy_reports_r3_from_its_own_rules_flag():
    ep = types.SimpleNamespace(dir="/nonexistent", iid=IID, count=lambda: 0,
                               proxy=types.SimpleNamespace(conf={"mesh": {"mesh_id": "msh_m1"}}, agent="erin", links={},
                                                           mesh=types.SimpleNamespace(stopped=False, started=None,
                                                                                      no_out_noticed=True)))
    ep.mesh_state = lambda: ipc.AttachEndpoint.mesh_state(ep)
    ep.identity = lambda: {}
    st = ipc.AttachEndpoint.status(ep, True)
    assert st["no_out_rules"] is True and st["mesh"] == "up"


def test_the_batch_6_texts_are_approved():
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8").splitlines()
    for name in ("CCA_TEXT_H_TAKEOVER", "CCA_TEXT_ZERO_OFF", "CCA_TEXT_ZERO_UNREGISTERED", "CCA_TEXT_ZERO_NO_RULE"):
        i = next(k for k, ln in enumerate(src) if ln.startswith(f"{name} = "))
        assert src[i - 1].startswith("# tester-approved (cell01, 2026-12-18), verbatim — a4sx msg d98d8808"), name
    assert amdx.CCA_TEXT_H_TAKEOVER == "This chat is now the a4sx cell «{cell}» in «{mesh}» and receives its messages."
