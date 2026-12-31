"""Independent legacy-prefix leak audit for agy and codex child environments.

Exercises the REAL env builders down to captured `subprocess.Popen` / `subprocess.run` environments with a hostile
caller environment carrying:
  POLARIS_API_KEY, POLARIS_SESSION, POLARIS_UPSTREAM_KEY, POLARIS_CONFIG, AGENT_MDX_CONFIG, AMDX_CONFIG

Asserts NONE of those keys (and NONE of their values) reaches ANY child across:
  1. Both agy drivers (`_AgyDriver`, `_AgyOwnDriver`) — default and via `--agy-env` (`extra`), plus `_agy_flag_refusals`
  2. The ACP MCP server specs (`_AcpDriver.mcp_servers`) and live `_AcpHost` `session/new` frame + inherited MCP env
  3. The agy cell setups (`_agy_cell_setup` router/gemini, `_agy_own_cell_setup`) and runners (`_agy_cell_run`,
     `_agy_cell_run_own`) down to captured `Popen` env (both chained from setup and directly with hostile `os.environ`)
  4. Codex's launch (`_codex_child_env`, `_codex_launch` -> `app-server` + `TUI`, `_codex_version`, `--codex-env` check)
     and Codex cell runner (`_codex_cell_run` -> `app-server` + `TUI` + `_codex_cell_config_toml` MCP env), plus
     `_mesh_harness_env_scrub` (which scrubs `child_env` and `proxy_env` in `_ipc_launch_locked`).

100% in-process: zero real `agy`, zero real `codex`, zero network.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tomllib
import types

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test


LEGACY_HOSTILE_VARS: dict[str, str] = {
    "POLARIS_API_KEY": "sentinel-polaris-api-key-9911",
    "POLARIS_SESSION": "sentinel-polaris-session-9912",
    "POLARIS_UPSTREAM_KEY": "sentinel-polaris-upstream-9913",
    "POLARIS_CONFIG": "sentinel-polaris-config-9914",
    "AGENT_MDX_CONFIG": "sentinel-agent-mdx-config-9915",
    "AMDX_CONFIG": "sentinel-amdx-config-9916",
}

LEGACY_CRED_VARS: tuple[str, ...] = (
    "POLARIS_API_KEY",
    "POLARIS_SESSION",
    "POLARIS_UPSTREAM_KEY",
)

BENIGN_CALLER_BASE: dict[str, str] = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "LANG": "C.UTF-8",
    "TERM": "xterm-256color",
    "USER": "celluser",
    "SHELL": "/bin/sh",
}


def _hostile_caller_env(**extra: str) -> dict[str, str]:
    out = dict(BENIGN_CALLER_BASE)
    out.update(LEGACY_HOSTILE_VARS)
    out.update(extra)
    return out


def _assert_no_legacy_leak(captured_env: dict[str, str], label: str) -> None:
    leaked_keys = sorted(k for k in LEGACY_HOSTILE_VARS if k in captured_env)
    leaked_vals = sorted(
        f"{hk}->{ck}"
        for hk, hv in LEGACY_HOSTILE_VARS.items()
        for ck, cv in captured_env.items()
        if isinstance(cv, str) and hv in cv
    )
    assert not leaked_keys and not leaked_vals, (
        f"{label}: legacy vars leaked into child env: keys={leaked_keys} values={leaked_vals}"
    )


def _short_tmp() -> pathlib.Path:
    """Short `/tmp/lpl_*` dir so Unix socket paths stay well below 107 bytes."""
    p = pathlib.Path(a4t_tmp.short_tmp())
    p.chmod(0o700)
    return p


def _make_valid_own_home(base: pathlib.Path) -> pathlib.Path:
    """Minimal fake `own-signin` home passing `_agy_own_home_check` metadata checks (0700 home, 0600 token)."""
    home = base / "ownhome"
    app_dir = home / ".gemini" / amdx.AGY_OWN_APP_DATA_DIR
    app_dir.mkdir(parents=True, mode=0o700)
    home.chmod(0o700)
    (home / ".gemini").chmod(0o700)
    app_dir.chmod(0o700)
    tok = app_dir / amdx.AGY_OWN_TOKEN_FILE
    tok.write_text("{}", encoding="utf-8")
    tok.chmod(0o600)
    return home


class _FakeAcpProc:
    """In-process fake `agy acp` process that records stdin JSON-RPC frames and answers handshake."""

    def __init__(self, argv: list[str], env: dict[str, str], *, answer_handshake: bool = False):
        self.argv = list(argv)
        self.env = dict(env)
        self.pid = 424242
        self.returncode: int | None = 0
        self.written_frames: list[dict] = []
        self._stdout_r, self._stdout_w = os.pipe()
        self.stdout = os.fdopen(self._stdout_r, "rb", buffering=0)
        self._out_w = os.fdopen(self._stdout_w, "wb", buffering=0)
        self._answer_handshake = answer_handshake
        self.stdin = self

    def write(self, data: bytes) -> int:
        for line in data.splitlines():
            if not line.strip():
                continue
            msg = json.loads(line.decode("utf-8"))
            self.written_frames.append(msg)
            if self._answer_handshake and "id" in msg:
                rid = msg["id"]
                meth = msg.get("method")
                if meth == "initialize":
                    resp = {
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {
                            "protocolVersion": 1,
                            "agentInfo": {"name": "Antigravity ACP Server", "version": "1.5.23"},
                            "authMethods": [
                                {"id": "oauth-personal", "name": "Google"},
                                {"id": "gemini-api-key", "name": "Gemini API key"},
                            ],
                        },
                    }
                elif meth == "authenticate":
                    resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
                elif meth == "session/new":
                    resp = {"jsonrpc": "2.0", "id": rid, "result": {"sessionId": "sess-test-1"}}
                else:
                    resp = {"jsonrpc": "2.0", "id": rid, "result": {}}
                self._out_w.write((json.dumps(resp) + "\n").encode("utf-8"))
                self._out_w.flush()
        return len(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        try:
            self._out_w.close()
        except OSError:
            pass

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout=None) -> int:
        self.close()
        return 0


class _FakeCodexProc:
    """In-process fake `codex` child (`app-server` or `--remote` TUI) capturing argv & env."""

    def __init__(self, argv: list[str], env: dict[str, str]):
        self.argv = list(argv)
        self.env = dict(env)
        self.pid = 515151
        self.returncode: int | None = 0

    def poll(self) -> int | None:
        return None if "app-server" in self.argv else 0

    def wait(self, timeout=None) -> int:
        return 0


@pytest.fixture(autouse=True)
def _reset_launch_globals(monkeypatch):
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_DONE", {})
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_VER", {})
    monkeypatch.setattr(amdx, "_AGY_PREFLIGHT_DONE", {})
    monkeypatch.setattr(amdx, "_CODEX_CELL", [False])
    monkeypatch.setattr(amdx, "_AGY_CELL", [False])
    monkeypatch.setattr(amdx, "_AGY_OWN", [None])


# =================================================================================================================
# 1. Both agy drivers (`_AgyDriver`, `_AgyOwnDriver`) & `--agy-env` flag refusals
# =================================================================================================================

def test_agy_driver_and_own_driver_strip_legacy_vars_default(tmp_path):
    caller = _hostile_caller_env()
    home = str(tmp_path / "agy-home")
    logs = str(tmp_path / "agy-logs")

    drv_env = amdx._AgyDriver().child_env(caller, home, "proxy-sec", "up-key", extra=(), port=41234)
    assert drv_env["PATH"] == BENIGN_CALLER_BASE["PATH"]
    _assert_no_legacy_leak(drv_env, "_AgyDriver.child_env(extra=())")

    own_env = amdx._AgyOwnDriver(logs).child_env(caller, home, extra=())
    assert own_env["PATH"] == BENIGN_CALLER_BASE["PATH"]
    _assert_no_legacy_leak(own_env, "_AgyOwnDriver.child_env(extra=())")


def test_agy_driver_and_own_driver_block_legacy_vars_even_via_extra(tmp_path):
    caller = _hostile_caller_env()
    home = str(tmp_path / "agy-home")
    logs = str(tmp_path / "agy-logs")
    hostile_extra = tuple(LEGACY_HOSTILE_VARS)

    drv_env = amdx._AgyDriver().child_env(caller, home, "proxy-sec", "up-key", extra=hostile_extra, port=41234)
    _assert_no_legacy_leak(drv_env, "_AgyDriver.child_env(extra=LEGACY_HOSTILE_VARS)")

    own_env = amdx._AgyOwnDriver(logs).child_env(caller, home, extra=hostile_extra)
    _assert_no_legacy_leak(own_env, "_AgyOwnDriver.child_env(extra=LEGACY_HOSTILE_VARS)")


@pytest.mark.parametrize("var", sorted(LEGACY_HOSTILE_VARS))
def test_agy_flag_refusals_reject_every_legacy_var_in_agy_env(monkeypatch, var):
    monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)
    monkeypatch.setattr(amdx, "_AGY_CELL", [True])
    a = argparse.Namespace(
        harness=amdx.AGY_HARNESS,
        cell="cell-a",
        new_cell=False,
        agy_auth=None,
        agy_signin_home=None,
        agy_approve=None,
        agy_workdir=None,
        agy_env=[var],
        upstream=None,
        router_tenant=None,
        model=None,
        reasoning_proxy=None,
        join=None,
        env=None,
        session=None,
        from_compact=False,
        passthrough=[],
        local_login=False,
    )
    with pytest.raises(SystemExit) as exc_info:
        amdx._agy_flag_refusals(a)
    assert var in str(exc_info.value), f"expected refusal naming {var!r}, got: {exc_info.value!r}"


# =================================================================================================================
# 2. ACP MCP servers (`_AcpDriver.mcp_servers` + live `_AcpHost` `session/new` frame & inherited MCP env)
# =================================================================================================================

def test_acp_mcp_servers_spec_carries_no_legacy_vars(monkeypatch, tmp_path):
    for k, v in LEGACY_HOSTILE_VARS.items():
        monkeypatch.setenv(k, v)

    logs = str(tmp_path / "agy-logs")
    mcp_in = {
        "python": "/usr/bin/python3",
        "cli": "/opt/a4sx/amdx.py",
        "cfg": str(tmp_path / "cfg"),
        "run": str(tmp_path / "run"),
        "name": "agy-cell-1",
        "notices": str(tmp_path / "notices"),
    }
    for drv, label in ((amdx._AgyDriver(), "_AgyDriver"), (amdx._AgyOwnDriver(logs), "_AgyOwnDriver")):
        servers = drv.mcp_servers(mcp_in)
        assert len(servers) == 1
        mcp_env = {e["name"]: e["value"] for e in servers[0]["env"]}
        _assert_no_legacy_leak(mcp_env, f"{label}.mcp_servers")


def test_acp_host_handshake_and_mcp_effective_env_leak_no_legacy_vars(monkeypatch, tmp_path):
    home = str(tmp_path / "agy-home")
    mcp_in = {
        "python": "/usr/bin/python3",
        "cli": "/opt/a4sx/amdx.py",
        "cfg": str(tmp_path / "cfg"),
        "run": str(tmp_path / "run"),
        "name": "agy-cell-1",
        "notices": str(tmp_path / "notices"),
    }
    drv = amdx._AgyDriver()
    child_env = drv.child_env(
        _hostile_caller_env(), home, "proxy-sec", "up-key", extra=tuple(LEGACY_HOSTILE_VARS), port=41235
    )
    servers = drv.mcp_servers(mcp_in)
    captured: list[_FakeAcpProc] = []

    def fake_popen(argv, **kw):
        proc = _FakeAcpProc(argv, kw.get("env") or {}, answer_handshake=True)
        captured.append(proc)
        return proc

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    host = amdx._AcpHost(drv, "/usr/bin/agy", child_env, home, str(tmp_path / "s"), servers, out=io.StringIO())
    host.start()
    try:
        host.handshake(str(tmp_path))
    finally:
        captured[0].close()
        if host.reader_thread is not None:
            host.reader_thread.join(timeout=2)

    assert len(captured) == 1
    _assert_no_legacy_leak(captured[0].env, "_AcpHost.start -> agy acp Popen env")
    snew = next(f for f in captured[0].written_frames if f.get("method") == "session/new")
    sent_servers = snew["params"]["mcpServers"]
    assert len(sent_servers) == 1
    mcp_overlay = {e["name"]: e["value"] for e in sent_servers[0]["env"]}
    # An MCP server spawned by `agy acp` inherits agy's Popen env merged with `mcpServers[].env`.
    effective_mcp_env = {**captured[0].env, **mcp_overlay}
    _assert_no_legacy_leak(effective_mcp_env, "ACP MCP server effective inherited+overlay env")


# =================================================================================================================
# 3. Agy cell setups (`_agy_cell_setup`, `_agy_own_cell_setup`) & runs (`_agy_cell_run`, `_agy_cell_run_own`)
# =================================================================================================================

class _StopAfterCapture(RuntimeError):
    """Sentinel raised by fake Popen right after recording the exact child env."""


@pytest.mark.parametrize("route", ["router", "gemini"])
def test_agy_cell_setup_and_run_default_chained_to_captured_popen_env(env, monkeypatch, route):
    base = _short_tmp()
    try:
        overlay = str(base / "cfg")
        hrun = str(base / "run")
        os.makedirs(overlay, mode=0o700)
        os.makedirs(hrun, mode=0o700)
        monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)

        pre = {
            "agy_route": route,
            "agy_bin": "/usr/bin/agy",
            "agy_model": "gemini-2.5-pro",
            "agy_upstream": "https://generativelanguage.googleapis.com",
            "agy_key_ref": "env:GEMINI_KEY",
            "agy_key_src": "A4SX_AGY_KEY_REF",
            "agy_env": (),
        }
        setup_env = amdx._agy_cell_setup(
            pre, f"agy-{route}", overlay, hrun, _hostile_caller_env(), 42311, "proxy-sec", "up-key"
        )
        _assert_no_legacy_leak(setup_env, f"_agy_cell_setup(route={route}, agy_env=())")

        monkeypatch.setattr(sys, "argv", ["a4sx", amdx.AGY_CELL_RUN_CMD])
        monkeypatch.setattr(amdx, "_agy_proxy_received", lambda port, sec, timeout=1.0: {"received": 0, "calls": 0})
        monkeypatch.setattr(amdx, "_agy_subreaper", lambda: False)

        captured: list[dict[str, str]] = []

        def fake_popen(argv, **kw):
            captured.append(dict(kw.get("env") or {}))
            raise _StopAfterCapture("captured")

        monkeypatch.setattr(subprocess, "Popen", fake_popen)
        monkeypatch.setattr(os, "environ", dict(setup_env))
        with pytest.raises(_StopAfterCapture):
            amdx._agy_cell_run()
        assert len(captured) == 1
        _assert_no_legacy_leak(captured[0], f"_agy_cell_setup(route={route}) -> _agy_cell_run Popen env")
    finally:
        shutil.rmtree(base, ignore_errors=True)


@pytest.mark.parametrize("route", ["router", "gemini"])
def test_agy_cell_setup_blocks_legacy_vars_even_with_hostile_agy_env(env, monkeypatch, route):
    base = _short_tmp()
    try:
        overlay = str(base / "cfg")
        hrun = str(base / "run")
        os.makedirs(overlay, mode=0o700)
        os.makedirs(hrun, mode=0o700)
        monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)

        pre = {
            "agy_route": route,
            "agy_bin": "/usr/bin/agy",
            "agy_model": "gemini-2.5-pro",
            "agy_upstream": "https://generativelanguage.googleapis.com",
            "agy_key_ref": "env:GEMINI_KEY",
            "agy_key_src": "A4SX_AGY_KEY_REF",
            "agy_env": tuple(LEGACY_HOSTILE_VARS),
        }
        setup_env = amdx._agy_cell_setup(
            pre, f"agy-{route}-ex", overlay, hrun, _hostile_caller_env(), 42312, "proxy-sec", "up-key"
        )
        _assert_no_legacy_leak(setup_env, f"_agy_cell_setup(route={route}, agy_env=LEGACY_HOSTILE_VARS)")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_agy_own_cell_setup_and_run_own_default_chained_to_captured_popen_env(env, monkeypatch):
    base = _short_tmp()
    try:
        overlay = str(base / "cfg")
        hrun = str(base / "run")
        logs = str(base / "logs")
        os.makedirs(overlay, mode=0o700)
        os.makedirs(hrun, mode=0o700)
        os.makedirs(logs, mode=0o700)
        own_home = _make_valid_own_home(base)
        monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)

        pre = {
            "agy_route": "own",
            "agy_bin": "/usr/bin/agy",
            "agy_own_home": str(own_home),
            "agy_own_logs": logs,
            "agy_env": (),
        }
        setup_env = amdx._agy_own_cell_setup(pre, "agy-own-1", overlay, hrun, _hostile_caller_env())
        _assert_no_legacy_leak(setup_env, "_agy_own_cell_setup(agy_env=())")

        monkeypatch.setattr(sys, "argv", ["a4sx", amdx.AGY_CELL_RUN_CMD, amdx.AGY_OWN_RUN_FLAG])
        monkeypatch.setattr(amdx, "_agy_subreaper", lambda: False)

        captured: list[dict[str, str]] = []

        def fake_popen(argv, **kw):
            captured.append(dict(kw.get("env") or {}))
            raise _StopAfterCapture("captured")

        monkeypatch.setattr(subprocess, "Popen", fake_popen)
        monkeypatch.setattr(os, "environ", dict(setup_env))
        with pytest.raises(_StopAfterCapture):
            amdx._agy_cell_run()
        assert len(captured) == 1
        _assert_no_legacy_leak(captured[0], "_agy_own_cell_setup -> _agy_cell_run_own Popen env")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_agy_own_cell_setup_blocks_legacy_vars_even_with_hostile_agy_env(env, monkeypatch):
    base = _short_tmp()
    try:
        overlay = str(base / "cfg")
        hrun = str(base / "run")
        logs = str(base / "logs")
        os.makedirs(overlay, mode=0o700)
        os.makedirs(hrun, mode=0o700)
        os.makedirs(logs, mode=0o700)
        own_home = _make_valid_own_home(base)
        monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)

        pre = {
            "agy_route": "own",
            "agy_bin": "/usr/bin/agy",
            "agy_own_home": str(own_home),
            "agy_own_logs": logs,
            "agy_env": tuple(LEGACY_HOSTILE_VARS),
        }
        setup_env = amdx._agy_own_cell_setup(pre, "agy-own-ex", overlay, hrun, _hostile_caller_env())
        _assert_no_legacy_leak(setup_env, "_agy_own_cell_setup(agy_env=LEGACY_HOSTILE_VARS)")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_agy_cell_run_direct_hostile_env_does_not_leak_to_popen(env, monkeypatch):
    """Defense-in-depth: even if hostile legacy vars exist in `_agy_cell_run`'s own `os.environ`, they must not
    reach `agy acp`'s captured `Popen` env."""
    base = _short_tmp()
    try:
        home = base / "home"
        sock_dir = base / "sdir"
        home.mkdir(mode=0o700)
        sock_dir.mkdir(mode=0o700)
        monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)
        monkeypatch.setattr(amdx, "_agy_proxy_received", lambda port, sec, timeout=1.0: {"received": 0, "calls": 0})
        monkeypatch.setattr(amdx, "_agy_subreaper", lambda: False)
        monkeypatch.setattr(sys, "argv", ["a4sx", amdx.AGY_CELL_RUN_CMD])

        runner_env = _hostile_caller_env(
            HOME=str(home),
            **{
                amdx.AGY_CELL_ENV_BIN: "/usr/bin/agy",
                amdx.AGY_CELL_ENV_SOCK: str(sock_dir / "s"),
                amdx.AGY_CELL_ENV_MCP: "[]",
                amdx.AGY_CELL_ENV_ROUTE: "router",
                amdx.AGY_BASE_ENV: "http://127.0.0.1:43211",
                amdx.AGY_KEY_ENV: "proxy-secret",
            },
        )
        captured: list[dict[str, str]] = []

        def fake_popen(argv, **kw):
            captured.append(dict(kw.get("env") or {}))
            raise _StopAfterCapture("captured")

        monkeypatch.setattr(subprocess, "Popen", fake_popen)
        monkeypatch.setattr(os, "environ", runner_env)
        with pytest.raises(_StopAfterCapture):
            amdx._agy_cell_run()
        assert len(captured) == 1
        _assert_no_legacy_leak(captured[0], "_agy_cell_run (direct hostile os.environ) -> Popen env")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_agy_cell_run_own_direct_hostile_env_does_not_leak_to_popen(env, monkeypatch):
    """Defense-in-depth: even if hostile legacy vars exist in `_agy_cell_run_own`'s `os.environ`, they must not
    reach `agy acp`'s captured `Popen` env."""
    base = _short_tmp()
    try:
        home = base / "home"
        logs = base / "logs"
        sock_dir = base / "sdir"
        home.mkdir(mode=0o700)
        logs.mkdir(mode=0o700)
        sock_dir.mkdir(mode=0o700)
        monkeypatch.setattr(amdx, "_agy_platform_ok", lambda: True)
        monkeypatch.setattr(amdx, "_agy_subreaper", lambda: False)

        runner_env = _hostile_caller_env(
            HOME=str(home),
            **{
                amdx.AGY_CELL_ENV_BIN: "/usr/bin/agy",
                amdx.AGY_CELL_ENV_SOCK: str(sock_dir / "s"),
                amdx.AGY_CELL_ENV_MCP: "[]",
                amdx.AGY_CELL_ENV_ROUTE: "own",
                amdx.AGY_CELL_ENV_LOGS: str(logs),
            },
        )
        captured: list[dict[str, str]] = []

        def fake_popen(argv, **kw):
            captured.append(dict(kw.get("env") or {}))
            raise _StopAfterCapture("captured")

        monkeypatch.setattr(subprocess, "Popen", fake_popen)
        monkeypatch.setattr(os, "environ", runner_env)
        with pytest.raises(_StopAfterCapture):
            amdx._agy_cell_run_own("/usr/bin/agy", str(sock_dir / "s"), str(home), [], str(logs))
        assert len(captured) == 1
        _assert_no_legacy_leak(captured[0], "_agy_cell_run_own (direct hostile os.environ) -> Popen env")
    finally:
        shutil.rmtree(base, ignore_errors=True)


# =================================================================================================================
# 4. Codex launch, children (`app-server`, `TUI`, MCP server), `_codex_cell_run`, `_codex_version`, and scrub
# =================================================================================================================

def test_codex_child_env_strips_legacy_vars_non_cell_and_cell_allow(tmp_path):
    caller = _hostile_caller_env()
    home = str(tmp_path / "codex-home")

    non_cell = amdx._codex_child_env(caller, "up-key", home, allow=None)
    assert non_cell["PATH"] == BENIGN_CALLER_BASE["PATH"]
    _assert_no_legacy_leak(non_cell, "_codex_child_env(allow=None)")

    cell_default = amdx._codex_child_env(caller, "up-key", home, allow=())
    assert cell_default["PATH"] == BENIGN_CALLER_BASE["PATH"]
    _assert_no_legacy_leak(cell_default, "_codex_child_env(allow=())")

    cell_hostile_allow = amdx._codex_child_env(caller, "up-key", home, allow=tuple(LEGACY_HOSTILE_VARS))
    _assert_no_legacy_leak(cell_hostile_allow, "_codex_child_env(allow=LEGACY_HOSTILE_VARS)")


@pytest.mark.parametrize("var", sorted(LEGACY_HOSTILE_VARS))
def test_codex_env_flag_never_list_rejects_every_legacy_var(var):
    assert amdx._grok_env_never(var), f"_grok_env_never({var!r}) must be True (blocks --codex-env {var})"


def test_codex_launch_non_cell_captures_app_server_and_tui_popen_envs(env, monkeypatch):
    base = _short_tmp()
    try:
        overlay = base / "ov"
        sdir = base / "sd"
        overlay.mkdir(mode=0o700)
        sdir.mkdir(mode=0o700)
        monkeypatch.setattr(amdx, "_codex_overlay", lambda: str(overlay))
        monkeypatch.setattr(amdx, "_codex_sock_dir", lambda: str(sdir))
        monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_VER", {"/usr/bin/codex": (0, 172, 0)})
        monkeypatch.setattr(amdx, "_codex_stop_group", lambda srv: None)
        monkeypatch.setattr(amdx, "_pf_supervisor_signals", lambda proc: None)
        monkeypatch.setattr(amdx, "_wait_harness", lambda proc: 0)
        monkeypatch.setattr(amdx, "_codex_app_login", lambda s, k, w: True)   # #2716: over the socket
        monkeypatch.setattr(amdx, "_codex_log_scrub", lambda h, k, w: True)

        spawned: list[tuple[list[str], dict[str, str]]] = []

        def fake_popen(argv, **kw):
            cenv = dict(kw.get("env") or {})
            spawned.append((list(argv), cenv))
            if "app-server" in argv:
                (sdir / "s").write_text("", encoding="utf-8")
            return _FakeCodexProc(argv, cenv)

        monkeypatch.setattr(subprocess, "Popen", fake_popen)
        rc = amdx._codex_launch(
            "/usr/bin/codex", _hostile_caller_env(), port=4242, secret="proxy-sec", upstream_key="up-k", model="gpt-5"
        )
        assert rc == 0
        assert len(spawned) == 2
        app_argv, app_env = spawned[0]
        tui_argv, tui_env = spawned[1]
        assert "app-server" in app_argv and "--remote" in tui_argv
        _assert_no_legacy_leak(app_env, "_codex_launch (non-cell) -> codex app-server Popen env")
        _assert_no_legacy_leak(tui_env, "_codex_launch (non-cell) -> codex TUI Popen env")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_codex_cell_run_captures_app_server_tui_and_mcp_effective_envs(env, monkeypatch):
    base = _short_tmp()
    try:
        home = base / "cxhome"
        sdir = base / "cxsd"
        home.mkdir(mode=0o700)
        sdir.mkdir(mode=0o700)
        sock = sdir / "s"
        mcp = {
            "python": "/usr/bin/python3",
            "cli": "/opt/a4sx/amdx.py",
            "cfg": str(base / "cfg"),
            "run": str(base / "run"),
            "name": "cx-cell-1",
            "notices": str(base / "notices"),
        }
        toml_text = amdx._codex_cell_config_toml(4242, "gpt-5", mcp)
        parsed_toml = tomllib.loads(toml_text)
        mcp_toml_env = dict(parsed_toml["mcp_servers"][amdx.GROK_MESH_MCP_NAME]["env"])
        _assert_no_legacy_leak(mcp_toml_env, "_codex_cell_config_toml MCP env")

        monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_VER", {"/usr/bin/codex": (0, 172, 0)})
        monkeypatch.setattr(amdx, "_codex_stop_group", lambda srv: None)
        monkeypatch.setattr(amdx, "_pf_supervisor_signals", lambda proc: None)
        monkeypatch.setattr(amdx, "_wait_harness", lambda proc: 0)
        monkeypatch.setattr(amdx, "_codex_app_login", lambda s, k, w: True)   # #2716: over the socket
        monkeypatch.setattr(amdx, "_codex_log_scrub", lambda h, k, w: True)
        amdx._codex_key_file_put(str(sdir / "k"), "proxy-sec")

        runner_env = _hostile_caller_env(
            CODEX_HOME=str(home),
            A4SX_HARNESS="1",
            **{
                amdx.CODEX_CELL_ENV_BIN: "/usr/bin/codex",
                amdx.CODEX_CELL_ENV_SOCK: str(sock),
                amdx.CODEX_CELL_ENV_KEYFILE: str(sdir / "k"),
                amdx.MESH_SESSION_ENV: "1",
            },
        )
        spawned: list[tuple[list[str], dict[str, str]]] = []

        def fake_popen(argv, **kw):
            cenv = dict(kw.get("env") or {})
            spawned.append((list(argv), cenv))
            if "app-server" in argv:
                sock.write_text("", encoding="utf-8")
            return _FakeCodexProc(argv, cenv)

        monkeypatch.setattr(subprocess, "Popen", fake_popen)
        monkeypatch.setattr(os, "environ", runner_env)
        rc = amdx._codex_cell_run()
        assert rc == 0
        assert len(spawned) == 2
        app_argv, app_env = spawned[0]
        tui_argv, tui_env = spawned[1]
        assert "app-server" in app_argv and "--remote" in tui_argv
        _assert_no_legacy_leak(app_env, "_codex_cell_run -> codex app-server Popen env")
        _assert_no_legacy_leak(tui_env, "_codex_cell_run -> codex TUI Popen env")
        # Effective env inherited by Codex's MCP server (`app-server` env merged with `[mcp_servers.a4sx_mesh.env]`).
        _assert_no_legacy_leak({**app_env, **mcp_toml_env}, "_codex_cell_run -> Codex MCP child effective env")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_codex_version_probe_does_not_leak_legacy_vars(monkeypatch):
    captured: list[dict[str, str]] = []
    caller = _hostile_caller_env()
    monkeypatch.setattr(os, "environ", dict(caller))

    def fake_run(argv, **kw):
        # env=None inherits os.environ verbatim
        effective = dict(os.environ) if kw.get("env") is None else dict(kw["env"])
        captured.append(effective)
        return types.SimpleNamespace(returncode=0, stdout="codex-cli 0.172.0\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    ver = amdx._codex_version("/usr/bin/codex")
    assert ver == (0, 172, 0)
    assert len(captured) == 1
    _assert_no_legacy_leak(captured[0], "_codex_version subprocess.run env")


def test_mesh_harness_env_scrub_removes_polaris_credentials():
    scrubbed = _hostile_caller_env()
    amdx._mesh_harness_env_scrub(scrubbed)
    leaked = [k for k in LEGACY_CRED_VARS if k in scrubbed]
    assert not leaked, f"_mesh_harness_env_scrub left legacy credential vars: {leaked}"
