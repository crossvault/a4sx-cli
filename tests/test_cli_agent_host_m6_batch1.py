"""Regression tests for M6 Pile A Batch 1 (#2219, #2208, #2301 C1/C2/C4)."""
import argparse
import json
import os
import pathlib
import stat
import subprocess
import sys
import threading
import time
import pytest

from cli import amdx


@pytest.fixture
def _ahp_state(tmp_path, monkeypatch):
    state = tmp_path / "state"
    cfg = tmp_path / "cfg"
    home = tmp_path / "home"
    for d in (state, cfg, home):
        d.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("APPDATA", str(cfg))
    monkeypatch.setenv("LOCALAPPDATA", str(state))
    return {"state": state, "cfg": cfg, "home": home}


# ============================================================================
# #2219 — Persistent agent-host connection token + `a4sx agent-host token --rotate`
# ============================================================================

def test_2219_token_persists_across_restarts_and_rotates_on_bad_perms(_ahp_state):
    tok1 = amdx._agent_host_token_store()
    p = pathlib.Path(amdx._agent_host_token_path())
    assert p.exists()
    if os.name != "nt":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert not tok1.reused

    # Second start reuses the exact same token without rewriting it
    tok2 = amdx._agent_host_token_store()
    assert tok2.token() == tok1.token() and tok2.reused

    # Loose permissions (0644) trigger automatic rotation to a fresh 0600 token (POSIX mode bits)
    if os.name != "nt":
        p.chmod(0o644)
        tok3 = amdx._agent_host_token_store()
        assert tok3.token() != tok1.token() and not tok3.reused
        assert stat.S_IMODE(p.stat().st_mode) == 0o600

    # Corrupt/short content triggers automatic rotation
    p.write_text("short\n")
    if os.name != "nt":
        p.chmod(0o600)
    tok4 = amdx._agent_host_token_store()
    assert tok4.token() != "short" and len(tok4.token()) >= 43 and not tok4.reused

    # Explicit rotate=True always rotates
    tok5 = amdx._agent_host_token_store(rotate=True)
    assert tok5.token() != tok4.token() and not tok5.reused


def test_2219_cli_token_subcommand_rotate_and_status_age(_ahp_state, monkeypatch, capsys):
    # Set up a fake VS Code settings.json so token --rotate updates it
    user_dir = _ahp_state["cfg"] / "Code" / "User"
    user_dir.mkdir(parents=True, exist_ok=True)
    settings = user_dir / "settings.json"
    settings.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(amdx, "_vscode_settings_path",
                        lambda fl: str(settings) if fl == "stable" else str(_ahp_state["cfg"] / f"missing-{fl}" / "settings.json"))
    monkeypatch.setattr(amdx, "_agent_host_running", lambda strict=False: None)
    monkeypatch.setattr(amdx, "_agent_host_cells", lambda: [])

    # Initial token
    t1 = amdx._agent_host_token_store()
    amdx._agent_host_private_write(amdx.AGENT_HOST_VSCODE_FILE, {
        "host": "127.0.0.1", "port": 8765, "editors": ["stable"], "pending": True,
    })

    # `agent-host token` (without --rotate) reports age and NEVER prints the token
    assert amdx.cmd_agent_host_token(argparse.Namespace(rotate=False, json=False)) == 0
    out = capsys.readouterr().out
    assert "connection token: created" in out and t1.token() not in out

    # `agent-host status --json` includes token_created_at and token_age_s (never the token)
    assert amdx.cmd_agent_host_status(argparse.Namespace(json=True)) == 0
    st_out = capsys.readouterr().out
    assert t1.token() not in st_out
    st_doc = json.loads(st_out)
    assert isinstance(st_doc["token_created_at"], str) and isinstance(st_doc["token_age_s"], int)

    # `agent-host status` (text) shows token age
    assert amdx.cmd_agent_host_status(argparse.Namespace(json=False)) == 0
    assert "connection token: created" in capsys.readouterr().out

    # `agent-host token --rotate` rotates token, updates VS Code settings.json, never prints token
    assert amdx.cmd_agent_host_token(argparse.Namespace(rotate=True, json=False)) == 0
    rot_out = capsys.readouterr().out
    t2_val = pathlib.Path(amdx._agent_host_token_path()).read_text("utf-8").strip()
    assert t2_val != t1.token()
    assert t2_val not in rot_out and t1.token() not in rot_out
    assert amdx.AGENT_HOST_TEXT_TOKEN_ROTATED_VSCODE in rot_out
    assert t2_val in settings.read_text("utf-8")

    # `agent-host token --rotate --json` works and never prints the token
    assert amdx.cmd_agent_host_token(argparse.Namespace(rotate=True, json=True)) == 0
    rot_json = capsys.readouterr().out
    t3_val = pathlib.Path(amdx._agent_host_token_path()).read_text("utf-8").strip()
    assert t3_val != t2_val and t3_val not in rot_json
    doc = json.loads(rot_json)
    assert doc["rotated"] is True and doc["vscode"] == ["VS Code"] and doc["host_running"] is False


# ============================================================================
# #2208 — Agent-host phase 4 & #2220 review follow-ups
# ============================================================================

def test_2208_ahp_started_by_uses_pf_start_matches_for_procStartFt(monkeypatch):
    # FILETIME (< 3e17) vs .NET ticks (> 3e17) encoding mismatch: pf_start_matches treats as match
    monkeypatch.setattr(amdx, "_mesh_proc_start", lambda pid: "133800000000000000")
    assert amdx._ahp_started_by(1234, 0.0, {"procStartFt": "638700000000000000"}) is True
    # Same encoding, different values -> mismatch
    assert amdx._ahp_started_by(1234, 0.0, {"procStartFt": "133900000000000000"}) is False
    # Exact match on procStart
    assert amdx._ahp_started_by(1234, 0.0, {"procStart": "133800000000000000"}) is True


def test_2208_no_job_win_plain_variant_does_not_name_mesh_cell_stop():
    msg = amdx.AGENT_HOST_TEXT_NO_JOB_WIN_PLAIN.format(name="work", why="access denied")
    assert "mesh cell stop" not in msg and "plain session" in msg and "Task Manager" in msg


def test_2208_move_holds_is_noop_while_host_stopping(_ahp_state):
    host = amdx._AhpHost(amdx._agent_host_token_store(), {"launch_flags": []}, str(_ahp_state["home"]),
                         lambda t: None, cells=lambda: [])
    cell = amdx._AhpCell(host, {"name": "alpha", "instance_id": "ins_a", "mesh_id": "msh_1"}, "ahp-session:/c1")
    other = amdx._AhpCell(host, {"name": "alpha", "instance_id": "ins_a", "mesh_id": "msh_1"}, "ahp-session:/c2")
    cell.members = [cell, other]
    other.members = [cell, other]
    other.ready = True
    cell.holds["h1"] = {"id": "h1", "request": {"id": "h1"}}
    shown = []
    other._show_hold = lambda h: shown.append(h)

    host.stopping = True
    cell.move_holds()
    assert shown == [] and "h1" in cell.holds


def test_2208_createSession_and_subscribe_refused_while_stopping(_ahp_state):
    host = amdx._AhpHost(amdx._agent_host_token_store(), {"launch_flags": []}, str(_ahp_state["home"]),
                         lambda t: None, cells=lambda: [])
    host.stopping = True
    conn = argparse.Namespace(subs=set())
    with pytest.raises(amdx._AhpError) as e1:
        host.m_createSession(conn, {"channel": "ahp-session:/s1", "config": {}})
    assert e1.value.code == -32003 and "stopped" in str(e1.value).lower()

    with pytest.raises(amdx._AhpError) as e2:
        host.m_subscribe(conn, {"channel": "ahp-session:/s1"})
    assert e2.value.code == -32003 and "stopped" in str(e2.value).lower()


def test_2208_pid_is_ours_matches_descendant_process():
    # Spawn a child python process and verify _ahp_pid_is_ours matches child against parent
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
    try:
        fake_parent = argparse.Namespace(proc=argparse.Namespace(pid=os.getpid()))
        assert amdx._ahp_pid_is_ours(proc.pid, fake_parent) is True
        fake_other = argparse.Namespace(proc=argparse.Namespace(pid=99999999))
        assert amdx._ahp_pid_is_ours(proc.pid, fake_other) is False
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_2208_cell_last_lookup_failure_and_outside_folder_notify_first_turn(_ahp_state, tmp_path, monkeypatch):
    cell = {"name": "alpha", "instance_id": "ins_alpha", "mesh_id": "msh_1"}
    host = amdx._AhpHost(amdx._agent_host_token_store(), {"launch_flags": []}, str(_ahp_state["home"]),
                         lambda t: None, cells=lambda: [cell])

    # 1. Lookup raises exception -> first turn gets a notice instead of silent new conversation
    monkeypatch.setattr(host, "_cell_last", lambda c: (_ for _ in ()).throw(OSError("permission denied")))
    pre = host._cell_last_lookup({"cell": "ins_alpha"})
    c_out, note = host._with_last(cell, pre)
    assert "resume" not in c_out and note is not None and "permission denied" in note

    # 2. Recorded folder is inside a hidden folder -> refused and noted in first turn
    hidden = _ahp_state["home"] / ".secret-proj"
    hidden.mkdir(parents=True)
    monkeypatch.setattr(host, "_cell_last", lambda c: {"sid": "12345678-aaaa", "cwd": str(hidden), "title": "t"})
    pre2 = host._cell_last_lookup({"cell": "ins_alpha"})
    c_out2, note2 = host._with_last(cell, pre2)
    assert "resume" not in c_out2 and note2 is not None and "outside" in note2


def test_2208_claim_timeout_after_landed_says_stored(_ahp_state, monkeypatch):
    host = amdx._AhpHost(amdx._agent_host_token_store(), {"launch_flags": []}, str(_ahp_state["home"]),
                         lambda t: None, cells=lambda: [])
    c = amdx._AhpCell(host, {"kind": "claim", "mesh_id": "msh_1", "mesh_name": "testmesh", "label": "New cell…"},
                      "ahp-session:/cl-to")
    host.by_uri[c.uri] = c
    c.claim = True
    c.claimed = ("silver-fox", "ins_silverfox")
    c._kill = lambda: None
    monkeypatch.setattr(amdx, "AHP_CLAIM_TIMEOUT_S", 120.0)
    c._start_timeout()
    assert c.name == "silver-fox"
    assert "silver-fox" in c.session["title"]
    assert "was stored" in (c.ended or "") and "nothing was stored" not in (c.ended or "")


# ============================================================================
# #2301 — CLI items C1 (last_session), C2 (elsewhere / --mine), C4 (429 retry_after_s)
# ============================================================================

def test_2301_c1_and_c2_mesh_cells_json_last_session_and_elsewhere(_ahp_state, tmp_path, monkeypatch):
    work = tmp_path / "work"
    work.mkdir()
    amdx._cell_last_put("alpha", "ins_alpha", "sid-abc12345", str(work))
    lst = {
        "default": "ins_alpha",
        "cells": [{
            "name": "alpha", "instance_id": "ins_alpha", "mesh_id": "msh_1", "mesh_name": "main",
            "path": None, "duplicate": False, "needs_approval": False, "created": "2026-11-20T00:00:00Z",
            "base": None,
        }],
    }
    srv = {
        "base": "a4sx.example",
        "complete": True,
        "standalone": False,
        "policies": {},
        "acl": {},
        "cards": {},
        "rows": {
            "ins_alpha": {"instance_id": "ins_alpha", "name": "alpha", "mesh_id": "msh_1", "mesh_name": "main",
                          "status": "active"},
            "ins_remote": {"instance_id": "ins_remote", "name": "beta-win", "mesh_id": "msh_1", "mesh_name": "main",
                           "status": "active", "online": True, "last_seen": "2026-11-21T10:00:00Z", "os": "windows"},
            "ins_revoked": {"instance_id": "ins_revoked", "name": "old", "mesh_id": "msh_1", "status": "revoked"},
        },
    }
    doc = amdx._mesh_cells_doc(lst, srv, [])
    # C1: last_session {id, cwd}
    assert doc["cells"][0]["last_session"] == {"id": "sid-abc12345", "cwd": str(work)}
    # C2: elsewhere lists signed-in account's cells on other computers (excluding local & revoked)
    assert len(doc["elsewhere"]) == 1
    e = doc["elsewhere"][0]
    assert e["name"] == "beta-win" and e["instance_id"] == "ins_remote" and e["running"] is True
    assert e["os"] == "windows" and e["last_seen"] == "2026-11-21T10:00:00Z"


def test_2301_c4_429_rate_limited_includes_retry_after_s_in_text_and_json(capsys):
    r = {"error": {"code": "rate_limited", "message": "Too many requests. Try again in a little while.",
                   "details": {"retry_after_s": 42}}}
    ref = amdx._json_server_refusal("listing cells", "a4sx.example", 429, r)
    assert ref.code == "rate_limited" and ref.retry_after_s == 42
    assert "Try again in 42 s." in ref.message

    rc = amdx._json_run(lambda _a: (_ for _ in ()).throw(ref), argparse.Namespace())
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["error"]["code"] == "rate_limited"
    assert out["error"]["retry_after_s"] == 42
    assert "Try again in 42 s." in out["error"]["message"]
