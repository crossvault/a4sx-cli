"""#2808: permission_bypass for non-Claude harnesses (Grok, Codex, OpenCode, unknown) comes from each
harness's own overlay and flags — never from Claude Code flags or .claude/settings.json."""
from __future__ import annotations

import json
import pytest

from cli import amdx


def test_grok_permission_bypass_from_own_config_and_flags(tmp_path, monkeypatch):
    # A .claude/settings.json with bypassPermissions in cwd MUST NOT leak into Grok
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}))

    ghome = tmp_path / "grok_home"
    ghome.mkdir()
    # Default ask mode written by a4sx -> permission_bypass=False
    (ghome / "config.toml").write_text(amdx._grok_config_toml(auto_send=False), encoding="utf-8")
    m = amdx._ipc_launch_mode([], None, False, "grok", pre={"grok_home": str(ghome), "grok_auto_send": False})
    assert m == {"permission_bypass": False, "auto_allow_ipc": True}

    # grok_auto_send=True (omits ask mode -> Grok starts in auto-review) -> permission_bypass=True
    (ghome / "config.toml").write_text(amdx._grok_config_toml(auto_send=True), encoding="utf-8")
    m_auto = amdx._ipc_launch_mode([], None, False, "grok", pre={"grok_home": str(ghome), "grok_auto_send": True})
    assert m_auto == {"permission_bypass": True, "auto_allow_ipc": True}

    # Explicit bypass flag or non-ask permission_mode -> permission_bypass=True
    (ghome / "config.toml").write_text(amdx._grok_config_toml(auto_send=False), encoding="utf-8")
    for argv in (["--yolo"], ["--always-approve"], ["--permission-mode", "auto-review"], ["--approval-mode=always-approve"]):
        assert amdx._ipc_launch_mode(argv, None, True, "grok", pre={"grok_home": str(ghome)})["permission_bypass"] is True

    # Missing/unreadable config.toml in grok_home -> fail closed (permission_bypass=True)
    (ghome / "config.toml").unlink()
    assert amdx._ipc_launch_mode([], None, True, "grok", pre={"grok_home": str(ghome)})["permission_bypass"] is True


def test_codex_permission_bypass_from_own_config_and_flags(tmp_path, monkeypatch):
    # A .claude/settings.json with bypassPermissions in cwd MUST NOT leak into Codex
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}))

    chome = tmp_path / "codex_home"
    chome.mkdir()
    (chome / "config.toml").write_text('approval_policy = "on-request"\n', encoding="utf-8")
    assert amdx._ipc_launch_mode([], None, False, "codex", pre={"codex_home": str(chome)}) == {
        "permission_bypass": False, "auto_allow_ipc": True,
    }

    for argv in (["--dangerously-bypass-approvals-and-sandbox"], ["--full-auto"], ["-a", "never"], ["--ask-for-approval=never"]):
        assert amdx._ipc_launch_mode(argv, None, True, "codex", pre={"codex_home": str(chome)})["permission_bypass"] is True

    (chome / "config.toml").write_text('approval_policy = "never"\n', encoding="utf-8")
    assert amdx._ipc_launch_mode([], None, True, "codex", pre={"codex_home": str(chome)})["permission_bypass"] is True


def test_opencode_and_unknown_harness_never_overclaim_oversight():
    assert amdx._ipc_launch_mode([], None, False, amdx.OPENCODE_HARNESS) == {
        "permission_bypass": True, "auto_allow_ipc": True,
    }
    assert amdx._ipc_launch_mode([], None, True, "some-future-harness") == {
        "permission_bypass": True, "auto_allow_ipc": False,
    }


def test_grok_and_codex_config_toml_bom_single_quotes_and_non_utf8(tmp_path):
    # UTF-8 BOM (Windows Notepad / PowerShell default) on line 1 must not hide approval_policy="never"
    # or break permission_mode="ask", and non-UTF-8 bytes (e.g. PowerShell UTF-16LE) must fail closed
    # instead of raising UnicodeDecodeError.
    chome = tmp_path / "codex_home"
    chome.mkdir()
    (chome / "config.toml").write_bytes(b'\xef\xbb\xbfapproval_policy = "never"\r\n')
    assert amdx._ipc_launch_mode([], None, True, "codex", pre={"codex_home": str(chome)})["permission_bypass"] is True

    (chome / "config.toml").write_bytes(b"approval_policy = 'never'\r\n")
    assert amdx._ipc_launch_mode([], None, True, "codex", pre={"codex_home": str(chome)})["permission_bypass"] is True

    (chome / "config.toml").write_bytes(b"\xff\xfe" + 'approval_policy = "on-request"\r\n'.encode("utf-16-le"))
    assert amdx._ipc_launch_mode([], None, True, "codex", pre={"codex_home": str(chome)})["permission_bypass"] is True

    ghome = tmp_path / "grok_home"
    ghome.mkdir()
    (ghome / "config.toml").write_bytes(b'\xef\xbb\xbfpermission_mode = "ask"\r\n')
    assert amdx._ipc_launch_mode([], None, False, "grok", pre={"grok_home": str(ghome)})["permission_bypass"] is False

    (ghome / "config.toml").write_bytes(b"permission_mode = 'ask'\r\n")
    assert amdx._ipc_launch_mode([], None, False, "grok", pre={"grok_home": str(ghome)})["permission_bypass"] is False

    (ghome / "config.toml").write_bytes(b"\xff\xfe" + 'permission_mode = "ask"\r\n'.encode("utf-16-le"))
    assert amdx._ipc_launch_mode([], None, True, "grok", pre={"grok_home": str(ghome)})["permission_bypass"] is True
