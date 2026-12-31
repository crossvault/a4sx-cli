"""#2309 F3 (CLI 0.59.18): `a4sx login` asks before it stores a first sign-in where cells run with reduced isolation.

A cell whose start didn't accept the host's sign-ins ends its mesh mode once one is stored (spec §8.8 tier (c)).
With a terminal, login names those cells and asks; no stores nothing. Without a terminal, or with --yes, it doesn't
ask and prints the same line after storing. Nothing accepts the sign-in for the cells. `cell diagnose` and
`mesh cells --json` show such a running cell as "running, off the mesh: restart to accept the new sign-in".
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pathlib

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
MID = "msh_" + "f" * 32
LINE1 = "1 cell runs here (reviewer). Its mesh mode stops until you restart it and accept this sign-in."
LINE2 = "2 cells run here (reviewer, writer). Their mesh mode stops until you restart them and accept this sign-in."


@pytest.fixture()
def amdx(monkeypatch):
    m = load_python_module(ROOT / "cli" / "amdx.py", "amdx_login_f3", cache=False)
    log = []
    m._t = {"log": log, "names": ["reviewer"], "stored": False, "tty": True, "answer": "n", "asked": 0}
    monkeypatch.setattr(m, "_login_cells_that_stop", lambda: list(m._t["names"]))
    monkeypatch.setattr(m, "_login_signin_stored", lambda: m._t["stored"])

    def http(method, base, path, **k):
        log.append(("http", path))
        return 200, {"id": "usr_x"}
    monkeypatch.setattr(m, "_http", http)
    monkeypatch.setattr(m, "_save_session", lambda tok: log.append(("save", None)))
    monkeypatch.setattr(m, "_save_lib", lambda d: None)
    monkeypatch.setattr(m, "_login_tty", lambda: m._t["tty"])

    def ask(prompt=""):
        m._t["asked"] += 1
        log.append(("ask", prompt))
        if m._t["answer"] is EOFError:
            raise EOFError
        return m._t["answer"]
    monkeypatch.setattr("builtins.input", ask)
    return m


def _login(m, **kw):
    a = argparse.Namespace(base="lib.example", token="tok-x", provider=None, no_browser=True, yes=False)
    for k, v in kw.items():
        setattr(a, k, v)
    return m.cmd_login(a)


def test_a_terminal_asks_first_and_no_stores_nothing(amdx, capsys):
    with pytest.raises(SystemExit) as e:
        _login(amdx)
    err = capsys.readouterr().err
    assert LINE1 + "\nGo on? [y/N] " in err and ("ask", "") in amdx._t["log"]   # the question on stderr too
    assert "login cancelled: nothing was stored, so that cell stays on the mesh" in str(e.value)
    assert "restart it (`a4sx launch --cell <name>`) and accept the sign-in its start lists" in str(e.value)
    assert all(k != "save" for k, _ in amdx._t["log"]) and all(k != "http" for k, _ in amdx._t["log"])


@pytest.mark.parametrize("answer", ["", "no", EOFError])
def test_enter_no_and_end_of_input_answer_no(amdx, answer):
    amdx._t["answer"] = answer
    with pytest.raises(SystemExit):
        _login(amdx)
    assert all(k != "save" for k, _ in amdx._t["log"])


def test_yes_stores_and_says_nothing_more(amdx, capsys):
    amdx._t["answer"] = "y"
    amdx._t["names"] = ["reviewer", "writer"]
    assert _login(amdx) == 0
    err = capsys.readouterr().err
    assert err.count(LINE2) == 1 and "note:" not in err      # asked once, no second line after storing
    assert [k for k, _ in amdx._t["log"]] == ["ask", "http", "save"]


def test_a_cell_that_started_while_signing_in_is_named_after_storing(amdx, capsys):
    amdx._t["answer"] = "y"
    calls = iter([["reviewer"], ["reviewer", "writer"]])
    amdx._login_cells_that_stop = lambda: next(calls)
    assert _login(amdx) == 0
    assert "note: " + LINE2 in capsys.readouterr().err


@pytest.mark.parametrize("how", ["no_tty", "yes"])
def test_without_a_terminal_or_with_yes_it_prints_the_line_after_storing(amdx, capsys, how):
    if how == "no_tty":
        amdx._t["tty"] = False
        assert _login(amdx) == 0
    else:
        assert _login(amdx, yes=True) == 0
    assert amdx._t["asked"] == 0
    assert "a4sx: note: " + LINE1 in capsys.readouterr().err
    assert [k for k, _ in amdx._t["log"]] == ["http", "save"]   # the line follows the store


def test_already_signed_in_or_no_such_cell_neither_asks_nor_says(amdx, capsys):
    amdx._t["stored"] = True
    assert _login(amdx) == 0
    amdx._t["stored"], amdx._t["names"] = False, []
    assert _login(amdx) == 0
    assert amdx._t["asked"] == 0 and "cell" not in capsys.readouterr().err


def test_nothing_accepts_the_sign_in_for_the_cells(amdx):
    """The security rule: login never writes a cell's consent or the proxy's keep-signins; only a restart asks."""
    src = (ROOT / "cli" / "amdx.py").read_text()
    body = src[src.index("def _login_ask_cells("):src.index("def cmd_login(")]
    for word in ("keep_signins", "keep-signins", "_cell_consent", "consent"):
        assert word not in body.replace("didn't accept", "")


def test_the_signin_files_match_the_proxy_credential_check(amdx, tmp_path, monkeypatch):
    m = importlib.util.module_from_spec(importlib.util.spec_from_file_location("amdx_f3_files", ROOT / "cli" / "amdx.py"))
    m.__spec__.loader.exec_module(m)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(m, "SESSION_FILE", str(tmp_path / "none" / "session"))
    monkeypatch.setattr(m, "APIKEY_FILE", str(tmp_path / "none" / "apikey"))
    assert m._login_signin_stored() is False
    (tmp_path / "agent-mdx").mkdir()
    (tmp_path / "agent-mdx" / "apikey").write_text("x")
    assert m._login_signin_stored() is True


def test_diagnose_shows_the_cell_running_off_the_mesh_and_the_restart(amdx):
    doc = {"v": 1, "agent": "reviewer", "cli": amdx.__version__, "at": "2026-11-22T10:00:00Z",
           "launch": {"cell": "reviewer", "mesh_id": MID, "tier": "reduced"}, "rules": None, "errors": [],
           "meshes": [{"mesh_id": MID, "instance_id": "ins_" + "a" * 32, "traffic": "open",
                       "publish": {"published": True, "mesh_stopped": "credential_store"}, "peers": [],
                       "other_sessions": 0, "deliveries": []}]}
    text = "\n".join(amdx._cell_diag_report(doc, None, False))
    assert "  state: running, off the mesh: restart to accept the new sign-in" in text
    assert "quit this cell and start it again in a terminal: `a4sx launch --cell reviewer`" in text
    doc["meshes"][0]["publish"] = {"published": True}
    assert "off the mesh" not in "\n".join(amdx._cell_diag_report(doc, None, False))
    # the snapshot keeps the code (the redaction lets a fixed code through)
    assert amdx._cell_diag_publish({"mesh_stopped": "credential_store"}) == {"mesh_stopped": "credential_store"}


def test_cells_json_carries_the_state_text(amdx, monkeypatch):
    monkeypatch.setattr(amdx, "_cell_mesh_stopped", lambda c: "credential_store" if c["name"] == "r" else None)
    lst = {"default": None, "cells": [
        {"name": n, "mesh_id": MID, "mesh_name": "lab", "instance_id": f"ins_{n}", "base": None, "duplicate": False,
         "created": None} for n in ("r", "w", "s")]}
    running = [{"instance_id": "ins_r", "launcher_pid": 7}, {"instance_id": "ins_w", "launcher_pid": 8}]
    r, w, s = (c["local"] for c in amdx._mesh_cells_doc(lst, None, running)["cells"])
    assert r["state"] == "running" and r["mesh_stopped"] == "credential_store"
    assert r["state_text"] == "running, off the mesh: restart to accept the new sign-in"
    assert w["state"] == "running" and "state_text" not in w and "mesh_stopped" not in w
    assert s["state"] == "stored" and "state_text" not in s
    assert amdx._cell_off_mesh_text("stopped") == "running, off the mesh: restart it to bring it back"


def test_cells_json_says_a_deployed_cell_needs_a_signin(amdx, monkeypatch, tmp_path):
    """`cell deploy`: with its Claude sign-in expired the proxy runs on, so "running" alone hid it."""
    monkeypatch.setattr(amdx, "_cell_mesh_stopped", lambda c: None)
    monkeypatch.setattr(amdx, "_deploy_cell_dir", lambda target, name: str(tmp_path / name))
    states = {"exp": "signin_expired", "need": "needs_signin", "ok": "running", "other": "signin_expired", "prof": "signin_expired",
              "win": "signin_expired", "att": "signin_expired"}
    for n, st in states.items():
        (tmp_path / n).mkdir()
        (tmp_path / n / "cell.json").write_text(json.dumps({
            "instance_id": f"ins_{'x' if n == 'other' else n}", "model_access": "p" if n == "prof" else "host-signin"}))
        (tmp_path / n / "status.json").write_text(json.dumps({"state": st, "text": "a private path"}))
    lst = {"default": None, "cells": [
        {"name": n, "mesh_id": MID, "mesh_name": "lab", "instance_id": f"ins_{n}", "base": None, "duplicate": False,
         "created": None} for n in (*states, "none")]}
    gone = "its Claude sign-in has expired or was revoked"
    want = {"exp": gone, "need": "waiting for its Claude sign-in"}
    # in a window or an attached chat the cell works with that program's own sign-in; a profile cell has none
    running = [{"instance_id": f"ins_{n}", "launcher_pid": 7 if n == "win" else None, "attached": n == "att"}
               for n in states]
    for rows, want in ((running, want), ([], {**want, "win": gone, "att": gone})):
        cells = amdx._mesh_cells_doc(lst, None, rows)["cells"]
        assert {c["name"]: c["local"]["state_text"] for c in cells if "state_text" in c["local"]} == want


@pytest.mark.parametrize("access,detail,runs,said", [
    ("host-signin", "limited", True, True), ("host-signin", "limited", False, False),
    ("host-signin", "model_access", True, False), ("p", "limited", True, False)])
def test_cells_json_says_a_deployed_cell_is_at_its_plans_limit(amdx, monkeypatch, tmp_path, access, detail, runs, said):
    """Only while its proxy runs (else the record can be older than the reset), and never on a launch profile."""
    monkeypatch.setattr(amdx, "_deploy_cell_dir", lambda target, name: str(tmp_path / name))
    (tmp_path / "c").mkdir()
    (tmp_path / "c" / "cell.json").write_text(json.dumps({"instance_id": "ins_c", "model_access": access}))
    (tmp_path / "c" / "status.json").write_text(json.dumps({"state": "stopped", "detail": detail, "text": "a path"}))
    here = [{"instance_id": "ins_c", "launcher_pid": None, "attached": False}] if runs else []
    got = amdx._cell_deploy_held_text({"name": "c", "instance_id": "ins_c"}, here)
    assert got == ("its Claude plan's limit is used up" if said else None)


@pytest.mark.parametrize("status,start,row,said", [
    ("waiting", None, {}, True), ("busy", None, {}, False), ("idle", None, {}, False),
    ("waiting", "1", {}, False), ("waiting", None, {"attached": True}, False),
    ("waiting", None, {"launcher_pid": None}, False)])
def test_cells_json_says_a_window_cell_waits_for_its_person(amdx, monkeypatch, tmp_path, status, start, row, said):
    """Claude Code's own word in the record of the process that runs now; never what it waits for."""
    monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path))
    monkeypatch.setattr(amdx, "_cell_mesh_stopped", lambda c: None)
    me = os.getpid()
    d = tmp_path / "a4sx" / "harness" / "c" / "claude" / "sessions"
    d.mkdir(parents=True)
    (d / f"{me}.json").write_text(json.dumps({"pid": me, "procStart": start or str(amdx._proc_facts(me)["start"]),
                                              "status": status, "waitingFor": "SECRETTEXT"}))
    lst = {"default": None, "cells": [{"name": "c", "mesh_id": MID, "mesh_name": "lab", "instance_id": "ins_c",
                                       "base": None, "duplicate": False, "created": None}]}
    doc = amdx._mesh_cells_doc(lst, None, [
        {"instance_id": "ins_c", "launcher_pid": 7, "harness_pid": me, "attached": False, **row}])
    assert doc["cells"][0]["local"].get("state_text") == ("waiting for your answer in its window" if said else None)
    assert "SECRETTEXT" not in json.dumps(doc)


@pytest.mark.parametrize("code,state,fix", [
    ("cell_moved", "the cell moved to another computer", "this cell runs on another computer now"),
    ("client_update_required", "the mesh needs a newer a4sx", "`a4sx update`")])
def test_no_restart_where_it_would_not_help(amdx, code, state, fix):
    """A restart takes a moved cell back from the other computer, and an old a4sx only fails again."""
    doc = {"agent": "reviewer", "launch": {"cell": "reviewer", "mesh_id": MID}, "meshes": [
        {"mesh_id": MID, "publish": {"published": True, "mesh_stopped": code}}]}
    text = "\n".join(amdx._cell_diag_report(doc, None, False))
    assert f"  state: running, off the mesh: {state}" in text and fix in text
    assert "quit this cell and start it again" not in text and "restart it" not in text


def test_a_cell_already_off_the_mesh_is_not_named(monkeypatch):
    m = load_python_module(ROOT / "cli" / "amdx.py", "amdx_login_f3_off", cache=False)
    rows = [{"name": "on", "instance_id": "ins_on", "proxy_pid": 1}, {"name": "off", "instance_id": "ins_off",
                                                                      "proxy_pid": 2}]
    monkeypatch.setattr(m, "_mesh_running_cells", lambda *a, **k: rows)
    monkeypatch.setattr(m, "_proc_facts", lambda pid: {"argv": ["p", "--mesh-tier", "reduced"]})
    monkeypatch.setattr(m, "_mesh_stored_cells", lambda: [{"name": n, "instance_id": f"ins_{n}", "mesh_id": MID}
                                                          for n in ("on", "off")])
    monkeypatch.setattr(m, "_cell_mesh_stopped", lambda c: "credential_store" if c["name"] == "off" else None)
    assert m._login_cells_that_stop() == ["on"]
    monkeypatch.setattr(m, "_mesh_stored_cells", lambda: 1 / 0)   # can't be told: named
    assert m._login_cells_that_stop() == ["on", "off"]
