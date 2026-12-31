"""Regression test for #2128 item 3: --settings / --setting-sources refusal keeps --local-login in the restart hint."""
from __future__ import annotations

from tests.test_cli_mesh_registry import amdx, host, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import _launch, _launch_ns  # noqa: F401


def _prep(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    monkeypatch.setattr(amdx, "_launch_cell_proxy_ok", lambda: None)
    monkeypatch.setattr(amdx, "_a4sx_state_access_check", lambda: None)
    monkeypatch.setattr(amdx, "_cell_reduced_check", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_claude_resolve", lambda _cfg: ("/usr/bin/claude", None))
    monkeypatch.setattr(amdx, "_claude_version", lambda _c: amdx.IPC_MIN_CLAUDE)
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    monkeypatch.chdir(work)


def test_settings_override_refusal_keeps_local_login_in_restart_hint(host, tmp_path, monkeypatch):
    _prep(monkeypatch, tmp_path)
    ns = _launch_ns(tmp_path, cell="-", local_login=True, mesh_reduced_isolation=False,
                    passthrough=["--settings", "/tmp/foo.json"])
    msg = str(_launch(ns))
    assert "refusing --settings" in msg
    assert "launch --cell - --local-login" in msg


def test_setting_sources_override_refusal_keeps_local_login_in_restart_hint(host, tmp_path, monkeypatch):
    _prep(monkeypatch, tmp_path)
    ns = _launch_ns(tmp_path, cell="-", local_login=True, mesh_reduced_isolation=False,
                    passthrough=["--setting-sources=user"])
    msg = str(_launch(ns))
    assert "refusing --setting-sources" in msg
    assert "launch --cell - --local-login" in msg
