"""V27-5: red-before-green tests for enhanced Python `a4sx doctor` pre-flight summary."""
from __future__ import annotations

import argparse
import email.utils
import json
import os
from pathlib import Path

import pytest

from tests._builders import load_python_module

REPO = Path(__file__).resolve().parents[1]
amdx = load_python_module(REPO / "cli" / "amdx.py", "amdx_v27_5_doctor")


def _setup_doctor_env(monkeypatch, tmp_path: Path):
    cfg = tmp_path / "cfg"
    state = tmp_path / "state"
    home = tmp_path / "home"
    cfg.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_cfg"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg_state"))
    monkeypatch.delenv("A4SX_SESSION", raising=False)
    monkeypatch.delenv("AGENT_MDX_SESSION", raising=False)
    monkeypatch.delenv("A4SX_BASE", raising=False)
    monkeypatch.delenv("AGENT_MDX_BASE", raising=False)
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "_a4sx_tree_roots", lambda: [str(cfg), str(state)])
    monkeypatch.setattr(amdx, "_a4sx_tree_problems", lambda r: [])
    monkeypatch.setattr(amdx, "_ipc_win_source_finding", lambda **k: None)
    monkeypatch.setattr(amdx, "_doctor_state_dir", lambda: str(state))
    monkeypatch.setattr(amdx, "_doctor_which", lambda name: None)
    monkeypatch.setattr(amdx, "_doctor_pid_alive", lambda pid: False)
    return cfg, state, home


def _by_name(doc: dict, name: str) -> dict:
    for c in doc["checks"]:
        if c["name"] == name:
            return c
    raise AssertionError(f"missing check {name!r} in {doc['checks']!r}")


def test_doctor_preflight_all_healthy_json_and_human(monkeypatch, capsys, tmp_path):
    cfg, _, _ = _setup_doctor_env(monkeypatch, tmp_path)
    (cfg / "config.json").write_text('{"ipc": {"island": "isl1"}}\n', encoding="utf-8")
    sess = cfg / "session"
    sess.write_text("secret-token-value\n", encoding="utf-8")
    os.chmod(sess, 0o600)
    monkeypatch.setattr(amdx, "_doctor_which", lambda name: "/usr/bin/claude" if name == "claude" else None)

    now_ts = 1798286400.0  # 2026-12-26T12:00:00Z
    date_hdr = email.utils.formatdate(now_ts, usegmt=True)
    monkeypatch.setattr(amdx, "_doctor_now", lambda: now_ts)
    monkeypatch.setattr(
        amdx,
        "_doctor_probe_server",
        lambda base, timeout=1.5: (200, {"ok": True, "version": "0.870.0"}, date_hdr, None),
    )
    monkeypatch.setattr(
        amdx,
        "_http",
        lambda method, base, path, token=None, timeout=1.5, **kw: (200, {"email": "alice@example.com"}),
    )

    rc = amdx.cmd_doctor(argparse.Namespace(fix_permissions=False, path=None, json=True))
    out = capsys.readouterr().out
    assert rc == 0
    assert "secret-token-value" not in out
    doc = json.loads(out)
    assert doc["ok"] is True
    assert doc["read_only"] is True
    assert doc["counts"]["fail"] == 0
    assert doc["counts"]["ok"] == 7
    for name in ("server", "signin", "permissions", "config", "locks", "harnesses", "clock"):
        assert _by_name(doc, name)["status"] == "ok"

    rc = amdx.cmd_doctor(argparse.Namespace(fix_permissions=False, path=None, json=False))
    out = capsys.readouterr().out
    assert rc == 0
    assert "secret-token-value" not in out
    assert "private to you" in out
    assert "claude-code" in out
    assert f"a4sx: {amdx._python_facts_line()}\n" in out


def test_doctor_preflight_issues_and_read_only(monkeypatch, capsys, tmp_path):
    cfg, state, _ = _setup_doctor_env(monkeypatch, tmp_path)
    bad_cfg = cfg / "config.json"
    bad_cfg.write_text("{not-json\n", encoding="utf-8")
    stale_pid = state / "agent-host.pid"
    stale_pid.write_text("999999\n", encoding="utf-8")

    now_ts = 1798286400.0
    skewed_hdr = email.utils.formatdate(now_ts + 600.0, usegmt=True)
    monkeypatch.setattr(amdx, "_doctor_now", lambda: now_ts)
    monkeypatch.setattr(
        amdx,
        "_doctor_probe_server",
        lambda base, timeout=1.5: (200, {"ok": True}, skewed_hdr, None),
    )

    rc = amdx.cmd_doctor(argparse.Namespace(fix_permissions=False, path=None, json=True))
    out = capsys.readouterr().out
    assert rc == 1
    doc = json.loads(out)
    assert doc["ok"] is False
    assert doc["read_only"] is True
    assert _by_name(doc, "config")["status"] == "fail"
    assert _by_name(doc, "config")["fix"]
    assert _by_name(doc, "clock")["status"] == "fail"
    assert _by_name(doc, "clock")["fix"]
    assert _by_name(doc, "locks")["status"] == "warn"
    assert _by_name(doc, "locks")["fix"]
    assert _by_name(doc, "signin")["status"] == "warn"
    assert _by_name(doc, "harnesses")["status"] == "warn"

    # Read-only guarantee
    assert bad_cfg.read_text(encoding="utf-8") == "{not-json\n"
    assert stale_pid.exists()


def test_doctor_preflight_server_unreachable(monkeypatch, capsys, tmp_path):
    _setup_doctor_env(monkeypatch, tmp_path)
    monkeypatch.setattr(
        amdx,
        "_doctor_probe_server",
        lambda base, timeout=1.5: (0, None, None, "connection refused"),
    )
    rc = amdx.cmd_doctor(argparse.Namespace(fix_permissions=False, path=None, json=True))
    doc = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert _by_name(doc, "server")["status"] == "warn"
    assert _by_name(doc, "server")["fix"]
    assert _by_name(doc, "clock")["status"] == "skip"
