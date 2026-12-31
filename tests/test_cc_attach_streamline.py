"""0.59.188 streamline: `cell attach` says less and tells Claude one
thing to do.

- `next`: N1 (attached, no watch of this claude process yet, or the proxy not up yet), N2 (a watch of this claude
  process runs: the plugin's or an earlier Monitor, whatever session id it began with), N3 (approve_in_browser); none
  for failed, standalone, denied, expired, nor outside a session;
- approve_in_browser `say`: the link, the code, the machine check, ONE short boundary line; attached `say`: T-ATTACH-DONE;
- attach installs or refreshes the plugin itself (`plugin install claude-code`'s own path), registers it once, rewrites
  stale paths with the current python and a4sx; a failure is a `say` line, never a blocked attach;
- the watch tells the proxy where it runs (plugin | manual): logged once, and in /v1/status as `watch_origin`.
Never a real `claude plugin` here: _cc_plugin_register is stubbed (the cca fixture)."""
from __future__ import annotations

import json
import os
import re
import sys

import pytest

from tests.test_cc_attach_cli import cca, _attach, _attach_dir, _claim_posts, MESH, IID, _store_cell  # noqa: F401
from tests.test_cli_mesh_registry import amdx, host, reg  # noqa: F401
from tests.test_cli_mesh_cell_claim import _claim_server, _approved  # noqa: F401
from tests._servers import Listener


def _status(monkeypatch, cca, answer):
    """The cell's proxy runs and its /v1/status answers `answer`."""
    cca.live[IID] = {"pid": os.getpid(), "port": 1, "token": "f" * 64, "instance_id": IID}
    monkeypatch.setattr(amdx, "_cca_http", lambda st, m, path, body=None, host=None, timeout=5.0, info=None:
                        answer if path == "/v1/status" else (404, None))


def _plugin_rec(reg):
    return json.loads((reg.home / "state" / "a4sx" / "claude-code-plugin" / "a4sx-install.json").read_text())


# ---- next -------------------------------------------------------------------------------------------------------------
def test_n3_for_approve_in_browser(cca, capsys):
    _claim_server(cca.reg, (200, {"status": "pending"}))
    rc, doc, *_ = _attach(capsys, mesh=MESH)
    assert rc == 0 and doc["state"] == "approve_in_browser"
    # the full path; on Windows with forward slashes, which PowerShell, cmd and Git Bash all take without quotes
    py, cli = (p.replace("\\", "/") if amdx.pf_win() else p for p in (sys.executable, os.path.realpath(amdx.__file__)))
    run = " ".join((*(amdx._cell_attach_bare_path(p) for p in (py, "-I", cli)), "cell", "attach", "--json"))
    assert doc["next"] == ("Show the person the `say` lines below word for word. Don't open the link or enter the code "
                           "yourself. Shortly after they approve, a line usually comes into this chat by itself: this "
                           "session now gets messages for the cell. Then tell the person which cell this chat is now, by "
                           "the name in that line. If they decline or it expires, say so and don't start again by "
                           f"yourself. If they say they approved and that line isn't here, run this once: {run}")


@pytest.mark.parametrize("path,shown", [
    ("C:/Users/ada/AppData/Local/Programs/a4sx/a4sx.exe", "C:/Users/ada/AppData/Local/Programs/a4sx/a4sx.exe"),
    ("C:/Users/Ada L/a4sx.exe", '"C:/Users/Ada L/a4sx.exe"'), ("/home/a$b/a4sx", '"/home/a$b/a4sx"')])
def test_n3_quotes_the_path_only_when_it_must(cca, monkeypatch, path, shown):
    monkeypatch.setattr(amdx, "_cca_commands", lambda: {"prefix": f'"{path}" cc-plugin'})
    assert amdx._cell_attach_next_approve().endswith(f"run this once: {shown} cell attach --json")


@pytest.mark.parametrize("path,shown", [
    ("C:/Program Files/Python312/python.exe", "C:/PROGRA~1/Python312/python.exe"),
    ("C:/Users/Ada L/my apps/a4sx.exe", "C:/Users/ADAL~1/MYAPPS~1/a4sx.exe"),
    ("C:/Tom & Co/a4sx.exe", '"C:/Tom & Co/a4sx.exe"'), ("D:/no short/a4sx.exe", '"D:/no short/a4sx.exe"')])
def test_n3_names_the_program_so_that_every_shell_takes_it(cca, monkeypatch, path, shown):
    """PowerShell takes a quoted path for a text: the short name instead, quotes only where that doesn't help (Go:
    TestNextApproveBarePath)."""
    names = {"C:/Program Files": "PROGRA~1", "C:/Users/Ada L": "ADAL~1", "C:/Users/ADAL~1/my apps": "MYAPPS~1",
             "C:/Tom & Co": "TOM&CO~1"}
    monkeypatch.setattr(amdx, "_cca_commands", lambda: {"prefix": f'"{path}" -I "C:/x/a4sx.py" cc-plugin'})
    with monkeypatch.context() as m:
        m.setattr(amdx, "pf_win", lambda: True)
        m.setattr(amdx, "_win_short_name", lambda p: names.get(p, ""))
        line = amdx._cell_attach_next_approve()
    assert line.endswith(f"run this once: {shown} -I C:/x/a4sx.py cell attach --json")


@pytest.mark.skipif(not amdx.pf_win(), reason="Windows only")
def test_a_short_name_leads_to_the_same_folder():
    s = amdx._win_short_name("C:/Program Files")
    assert s == "" or os.path.samefile("C:/" + s, "C:/Program Files")
    assert amdx._win_short_name("C:/not there at all") == ""


def test_n3_without_the_plugins_commands(cca, capsys, monkeypatch):
    """No command can be built (as `day0_watch_command` is null then): the plain line stays."""
    monkeypatch.setattr(amdx, "_cca_commands", lambda: (_ for _ in ()).throw(OSError("no path")))
    assert amdx._cell_attach_next_approve() == amdx.CCA_TEXT_NEXT_APPROVE


def test_n1_when_the_proxy_isnt_up_yet(cca, capsys):
    _store_cell("reviewer", iid=IID)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["proxy"] == "starting"
    assert doc["next"] == amdx.CCA_TEXT_NEXT_WATCH.format(cmd=amdx._cca_commands()["watch"])
    assert doc["next"].endswith(": " + amdx._cca_commands()["watch"]) and "timeout_ms 1800000" in doc["next"]


@pytest.mark.parametrize("mesh", ["up", "connecting"])   # review B1: also while the mesh still connects
def test_n2_when_a_watch_of_this_claude_process_runs(cca, capsys, monkeypatch, mesh):
    """The proxy's host check says watching (a plugin watch that began with another or a day0 session
    id counts, tests/test_cc_attach_proxy.py proves that side): N2, never a second Monitor."""
    _store_cell("reviewer", iid=IID)
    _status(monkeypatch, cca, (200, {"watching": True, "watch_origin": "plugin", "mesh": mesh}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["next"] == "Nothing more to do: messages from other cells arrive in this chat."
    assert doc["proxy"] == ("running" if mesh == "up" else "starting")
    assert "day0_watch_command" not in doc
    assert doc["say"] == [amdx.CELL_ATTACH_TEXT_DONE.format(cell="reviewer", mesh=doc["mesh_name"] or MESH)]


def test_no_next_for_failed_standalone_and_outside_a_session(cca, capsys, monkeypatch):
    _store_cell("reviewer", iid=IID)
    _status(monkeypatch, cca, (200, {"mesh": "stopped", "mesh_why": "x", "watching": False}))
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and doc["state"] == "failed" and "next" not in doc
    p = amdx._mesh_standalone_key_path("loner")
    amdx._mesh_store_key(p, "ge_read_" + "l" * 52, {"v": 1, "scopes": ["mesh:join"], "meshes": [], "cells": [IID],
                                                    "name": "loner", "instance_id": IID, "standalone": True},
                         amdx._state_home())
    rc, doc, *_ = _attach(capsys, agent_as="loner")
    assert rc == 1 and "next" not in doc
    _status(monkeypatch, cca, (200, {"mesh": "up", "watching": False}))
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")   # the person's terminal: no Claude to instruct
    assert rc == 0 and doc["state"] == "attached" and "next" not in doc


# ---- attach installs the plugin --------------------------------------------------------------------------------------
def test_attach_installs_the_plugin_and_registers_it_once(cca, capsys):
    _store_cell("reviewer", iid=IID)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["plugin"] == "installed" and len(cca.registered) == 1
    rec = _plugin_rec(cca.reg)
    assert rec["registered"] is True and rec["python"] == amdx._cca_commands()["python"]
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and len(cca.registered) == 1                           # identical paths: nothing to do again


def test_stale_paths_are_rewritten_with_the_current_ones(cca, capsys):
    """A plugin installed from another folder (a test build) gets this python and this a4sx."""
    _store_cell("reviewer", iid=IID)
    _attach(capsys, agent_as="reviewer")
    m = cca.reg.home / "state" / "a4sx" / "claude-code-plugin"
    rec = _plugin_rec(cca.reg)
    rec["cli"] = "/tmp/zzz_build-188/amdx.py"
    (m / "a4sx-install.json").write_text(json.dumps(rec))
    hooks = m / "a4sx-mesh" / "hooks" / "hooks.json"
    hooks.write_text(hooks.read_text().replace(amdx._cca_commands()["cli"], "/tmp/zzz_build-188/amdx.py"))
    assert amdx._cc_plugin_status() == "stale"
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    assert rc == 0 and doc["plugin"] == "installed" and len(cca.registered) == 2
    assert _plugin_rec(cca.reg)["cli"] == amdx._cca_commands()["cli"]
    assert "zzz_build-188" not in hooks.read_text() and amdx._cca_commands()["cli"] in hooks.read_text()
    assert cca.registered[1][1] is True                                    # a re-install: the marketplace is updated


@pytest.mark.parametrize("answer,text", [((False, None), "no_claude"), ((False, "exit code 1"), "failed")])
def test_a_plugin_failure_is_a_say_line_and_never_blocks(cca, capsys, monkeypatch, answer, text):
    _store_cell("reviewer", iid=IID)
    monkeypatch.setattr(amdx, "_cc_plugin_register", lambda m, reinstall, budget=None: answer)
    rc, doc, *_ = _attach(capsys, agent_as="reviewer")
    shown = amdx._cc_plugin_shown()
    line = (amdx.CC_PLUGIN_TEXT_NO_CLAUDE.format(dir=shown) if text == "no_claude"
            else amdx.CC_PLUGIN_TEXT_CLAUDE_FAILED.format(dir=shown, why="exit code 1"))
    assert rc == 0 and doc["state"] == "attached" and doc["say"][-1] == line
    assert doc["say"][0] == amdx.CELL_ATTACH_TEXT_DONE.format(cell="reviewer", mesh=doc["mesh_name"] or MESH)
    assert _plugin_rec(cca.reg).get("registered") is None                  # tried again next time


def test_no_plugin_install_outside_a_session(cca, capsys, monkeypatch):
    _store_cell("reviewer", iid=IID)
    amdx._cca_bind("the-session", {"name": "reviewer", "instance_id": IID, "mesh_id": MESH}, "/w")
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    _attach(capsys, agent_as="reviewer")
    assert cca.registered == [] and not (cca.reg.home / "state" / "a4sx" / "claude-code-plugin").exists()


def test_plugin_install_stays_its_own_command(cca, capsys):
    import types
    assert amdx.cmd_plugin_install(types.SimpleNamespace(harness="claude-code", rest=[], source=None, url=None)) == 0
    out = capsys.readouterr().out
    assert out == f"{amdx.PROG}: " + amdx.CC_PLUGIN_TEXT_INSTALLED.format(dir=amdx._cc_plugin_shown(),
                                                                         prog=amdx.PROG) + "\n"
    assert len(cca.registered) == 1


# ---- the watch's origin ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("env,want", [({"CLAUDE_PLUGIN_ROOT": "/p"}, "plugin"), ({}, "manual")])
def test_the_watch_names_its_origin(monkeypatch, env, want):
    import threading
    srv = Listener()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got = []

    def serve():
        c, _ = srv.accept()
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += c.recv(4096)
        got.append(buf.decode())
        c.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    monkeypatch.delenv("CLAUDE_PLUGIN_ROOT", raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    code, s, _ = amdx._cca_watch_open({"port": srv.getsockname()[1], "token": "f" * 64}, (300, "1000"))
    s.close()
    srv.close()
    assert code == 200 and f"X-A4sx-Watch-Origin: {want}\r\n" in got[0]
