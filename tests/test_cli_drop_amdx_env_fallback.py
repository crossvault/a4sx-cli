"""Tests for retiring AMDX_* fallback reads while keeping AMDX_* child-env stripping."""
from __future__ import annotations

from tests._builders import load_python_module
import pathlib
import sys
import types
import webbrowser

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
CLI = REPO / "cli" / "amdx.py"

amdx = load_python_module(CLI, "amdx_drop_env_fallback", cache=False)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for prefix in ("A4SX_", "AMDX_"):
        for suffix in (
            "DEFAULT_HEADERS",
            "DEFAULT_MODEL",
            "FLEET_ROUTER_HOSTS",
            "UPLOAD_TIMEOUT_S",
            "HINTS",
            "NO_BROWSER",
        ):
            monkeypatch.delenv(prefix + suffix, raising=False)
    for k in ("SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT"):
        monkeypatch.delenv(k, raising=False)


def test_hint_env_constants_use_a4sx_only():
    assert amdx.HINT_ENV_PREFIXES == ("A4SX_",)
    assert amdx.ENV_DEFAULT_HEADERS == "A4SX_DEFAULT_HEADERS"
    assert amdx.ENV_DEFAULT_MODEL == "A4SX_DEFAULT_MODEL"
    assert amdx.ENV_FLEET_ROUTER_HOSTS == "A4SX_FLEET_ROUTER_HOSTS"
    assert amdx.HINTS_ENV == "A4SX_HINTS"


def test_removed_amdx_vars_are_not_read_and_a4sx_vars_still_work(monkeypatch):
    # 1. DEFAULT_HEADERS
    monkeypatch.setenv("AMDX_DEFAULT_HEADERS", '{"X-Fleet-Operator": "legacy"}')
    assert amdx._client_defaults()["headers"] == {}
    monkeypatch.setenv("A4SX_DEFAULT_HEADERS", '{"X-Fleet-Operator": "modern"}')
    assert amdx._client_defaults()["headers"] == {"X-Fleet-Operator": "modern"}

    # 2. DEFAULT_MODEL
    monkeypatch.setenv("AMDX_DEFAULT_MODEL", "legacy-model")
    assert amdx._client_defaults()["model"] == ""
    monkeypatch.setenv("A4SX_DEFAULT_MODEL", "modern-model")
    assert amdx._client_defaults()["model"] == "modern-model"

    # 3. FLEET_ROUTER_HOSTS
    monkeypatch.setenv("AMDX_FLEET_ROUTER_HOSTS", "legacy-router.internal")
    assert amdx._is_internal_fleet_router("http://legacy-router.internal:9000") is False
    monkeypatch.setenv("A4SX_FLEET_ROUTER_HOSTS", "modern-router.internal")
    assert amdx._is_internal_fleet_router("http://modern-router.internal:9000") is True
    assert amdx._is_internal_fleet_router("http://legacy-router.internal:9000") is False

    # 4. UPLOAD_TIMEOUT_S
    monkeypatch.setenv("AMDX_UPLOAD_TIMEOUT_S", "777")
    assert amdx._upload_timeout(1) == 120
    monkeypatch.setenv("A4SX_UPLOAD_TIMEOUT_S", "777")
    assert amdx._upload_timeout(1) == 777

    # 5. HINTS
    monkeypatch.setattr(amdx.sys.stderr, "isatty", lambda: True, raising=False)
    monkeypatch.setenv("AMDX_HINTS", "0")
    assert amdx._hints_on() is True
    monkeypatch.setenv("A4SX_HINTS", "0")
    assert amdx._hints_on() is False

    # 6. NO_BROWSER (simulate non-WSL graphical Linux desktop so a browser IS available -> None)
    monkeypatch.setattr(amdx.sys, "platform", "darwin")
    monkeypatch.setattr(webbrowser, "get", lambda: types.SimpleNamespace(name="firefox"))
    monkeypatch.setenv("AMDX_NO_BROWSER", "1")
    assert amdx._no_browser_reason() is None
    monkeypatch.setenv("A4SX_NO_BROWSER", "1")
    assert amdx._no_browser_reason() == "A4SX_NO_BROWSER is set"


def test_amdx_vars_still_stripped_from_child_environments():
    assert "AMDX_" in amdx.ENV_STRIP_LEGACY_PREFIXES
    assert "AMDX_" in amdx.NOTIFY_CMD_ENV_DROP
    assert "AMDX_" in amdx.CSTREAM_ENV_DROP
    assert "AMDX_" in amdx.GROK_ENV_NEVER

    parent = {
        "PATH": "/usr/bin",
        "AMDX_DEFAULT_HEADERS": "Authorization: Bearer secret",
        "AMDX_DEFAULT_MODEL": "secret-model",
        "AMDX_FLEET_ROUTER_HOSTS": "internal.example",
        "AMDX_UPLOAD_TIMEOUT_S": "300",
        "AMDX_HINTS": "0",
        "AMDX_NO_BROWSER": "1",
        "AMDX_CONFIG": "/tmp/legacy",
        "amdx_lower": "case-insensitive-leak",
    }
    cleaned = amdx._env_drop_legacy(parent)
    assert cleaned == {"PATH": "/usr/bin"}
    assert not any(k.upper().startswith("AMDX_") for k in cleaned)


def test_cli_source_and_help_have_no_amdx_reads_or_help_mentions(monkeypatch, capsys):
    src = CLI.read_text(encoding="utf-8")
    amdx_lines = [ln.strip() for ln in src.splitlines() if "AMDX_" in ln]
    # Only child-env strip constants (ENV_STRIP_LEGACY_PREFIXES, NOTIFY_CMD_ENV_DROP) and comments remain.
    assert any('ENV_STRIP_LEGACY_PREFIXES = ENV_RETIRED_PREFIXES + ("AMDX_",)' in ln for ln in amdx_lines)
    assert any(ln.startswith("NOTIFY_CMD_ENV_DROP = ") and '"AMDX_"' in ln for ln in amdx_lines)
    allowed_prefixes = ("#", "ENV_STRIP_LEGACY_PREFIXES", "NOTIFY_CMD_ENV_DROP")
    for ln in amdx_lines:
        assert ln.startswith(allowed_prefixes), f"unexpected AMDX_ line: {ln}"

    # Snapshot CFG_DIR and _CFG_PATHS so in-process amdx.main() calls leave zero global leaks.
    monkeypatch.setattr(amdx, "CFG_DIR", amdx.CFG_DIR)
    for cfg_name in amdx._CFG_PATHS:
        monkeypatch.setattr(amdx, cfg_name, getattr(amdx, cfg_name))

    for subcmd in ("profile", "launch"):
        capsys.readouterr()
        monkeypatch.setattr(amdx.sys, "argv", [amdx.PROG, subcmd, "--help"])
        with pytest.raises(SystemExit) as exc:
            amdx.main()
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "AMDX_" not in out, f"{subcmd} --help still mentions AMDX_"
        assert "A4SX_DEFAULT_MODEL" in out

    hint = amdx._fleet_header_hint("http://127.0.0.1:8078", {})
    assert hint is not None and "A4SX_DEFAULT_HEADERS" in hint and "AMDX_" not in hint
