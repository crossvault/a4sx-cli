"""Tests for PR #2933 (part of #2932 — MCP server env + defense in depth for agy cells):
verifies that advisory session markers (`A4SX_HARNESS=1`, `A4SX_MESH_SESSION=1`) are pinned in:
- `_AcpDriver.mcp_servers` (ACP `session/new` stdio MCP server env)
- `_AgyDriver.child_env` and `_AgyOwnDriver.child_env`
- `_agy_cell_setup` (gemini/router) and `_agy_own_cell_setup` (own-signin)
- `_agy_cell_run` and `_agy_cell_run_own` through `_AcpHost.start` all the way to `subprocess.Popen`

Note: this pins the env a4sx hands to `agy` and to the stdio MCP server, and verifies in-process
that `amdx.main()` refuses `config set` and `mesh cell auto-allow` under those envs. Whether
`agy`'s own terminal allowlist forwards these markers to shell commands `agy` executes is NOT
claimed or verified here (#2932's agy shell half remains open pending live VM verification)."""
import json
import os
import pathlib
import subprocess
import sys

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401


class _StopAtPopen(BaseException):
    """Sentinel raised from monkeypatched `subprocess.Popen` to inspect the exact child env."""


def _caller_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "TERM": "xterm",
        # Caller-supplied markers/secrets: secrets MUST still be dropped; markers MUST be pinned to "1".
        "A4SX_HARNESS": "0",
        "A4SX_MESH_SESSION": "0",
        "A4SX_TOKEN": "secret-tok",
        "A4SX_CONFIG": "/tmp/caller-config.json",
        "A4SX_MESH_TOKEN": "secret-mesh-tok",
        "AGENT_MDX_TOKEN": "secret-legacy-tok",
    }


def _make_own_signin_home(root: pathlib.Path) -> pathlib.Path:
    home = root / "agy-own" / "home"
    home.mkdir(parents=True)
    home.chmod(0o700)
    (root / "agy-own").chmod(0o700)
    app = home / ".gemini" / "antigravity-cli"
    app.mkdir(parents=True)
    for d in (home / ".gemini", app):
        d.chmod(0o700)
    (app / "cache").mkdir(mode=0o700)
    (app / "cache" / "acp-auth-state.json").write_text('{"state": "SENTINEL"}', encoding="utf-8")
    (app / "onboarding.json").write_text("{}", encoding="utf-8")
    tok = app / "antigravity-oauth-token"
    tok.write_text("FAKE_TEST_TOKEN_VALUE", encoding="utf-8")
    tok.chmod(0o600)
    return home


def _mcp_env_dict(drv, tmp_path) -> dict[str, str]:
    servers = drv.mcp_servers({
        "python": sys.executable,
        "cli": os.path.realpath(amdx.__file__),
        "cfg": str(tmp_path / "cfg"),
        "run": str(tmp_path / "run"),
        "name": "agy-cell",
        "notices": str(tmp_path / "notices"),
    })
    assert len(servers) == 1
    return {item["name"]: item["value"] for item in servers[0]["env"]}


def _capture_runner_popen_env(monkeypatch, tmp_path, route: str, initial_markers: str) -> dict[str, str]:
    """Run `_agy_cell_run` (proxy) or `_agy_cell_run_own` (own) in-process through `_AcpHost.start`
    and capture the exact `env` dict passed to `subprocess.Popen`."""
    home = tmp_path / f"home_{route}_{initial_markers}"
    home.mkdir(mode=0o700, exist_ok=True)
    logs = tmp_path / f"logs_{route}_{initial_markers}"
    logs.mkdir(mode=0o700, exist_ok=True)
    sock = str(tmp_path / f"s_{route}_{initial_markers}.sock")
    exe = "/usr/bin/agy"
    drv = amdx.ACP_DRIVERS["agy"] if route == "proxy" else amdx._AgyOwnDriver(str(logs))
    mcp_list = drv.mcp_servers({
        "python": sys.executable,
        "cli": os.path.realpath(amdx.__file__),
        "cfg": str(tmp_path / "cfg"),
        "run": str(tmp_path / "run"),
        "name": "agy-cell",
        "notices": str(tmp_path / "notices"),
    })

    # Clean ambient env so we prove the runner pins both markers even when unset or "0" in os.environ.
    for k in list(os.environ):
        if k.startswith(("A4SX_", "AGENT_MDX_", "GEMINI_", "GOOGLE_", "OPENAI_", "ANTHROPIC_", "XAI_")):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HOME", str(home))
    if initial_markers == "zero":
        monkeypatch.setenv("A4SX_HARNESS", "0")
        monkeypatch.setenv(amdx.MESH_SESSION_ENV, "0")
    else:
        monkeypatch.delenv("A4SX_HARNESS", raising=False)
        monkeypatch.delenv(amdx.MESH_SESSION_ENV, raising=False)

    captured: dict[str, object] = {}

    def _fake_popen(*args, **kwargs):
        captured["argv"] = list(args[0]) if args else list(kwargs.get("args", ()))
        captured["env"] = dict(kwargs["env"]) if kwargs.get("env") is not None else {}
        raise _StopAtPopen()

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(amdx, "_agy_subreaper", lambda: False)

    if route == "proxy":
        monkeypatch.setenv(amdx.AGY_CELL_ENV_BIN, exe)
        monkeypatch.setenv(amdx.AGY_CELL_ENV_SOCK, sock)
        monkeypatch.setenv(amdx.AGY_CELL_ENV_MCP, json.dumps(mcp_list, separators=(",", ":")))
        monkeypatch.setenv(amdx.AGY_CELL_ENV_ROUTE, "gemini")
        monkeypatch.setenv(amdx.AGY_BASE_ENV, "http://127.0.0.1:4242")
        monkeypatch.setenv(amdx.AGY_KEY_ENV, "proxy-secret")
        monkeypatch.setattr(amdx, "_agy_proxy_received", lambda base, key: {"received": 0, "calls": 0})
        monkeypatch.setattr(sys, "argv", [amdx.PROG, amdx.AGY_CELL_RUN_CMD])
        with pytest.raises(_StopAtPopen):
            amdx._agy_cell_run()
    else:
        with pytest.raises(_StopAtPopen):
            amdx._agy_cell_run_own(exe, sock, str(home), mcp_list, str(logs), workdir=None)

    assert "env" in captured, f"Popen was never reached for route={route}"
    return captured["env"]


def test_2932_agy_driver_and_own_driver_pin_session_markers_and_strip_other_a4sx_vars(tmp_path):
    """Both `_AgyDriver.child_env` (gemini/router) and `_AgyOwnDriver.child_env` (own-signin) pin
    `A4SX_HARNESS=1` and `A4SX_MESH_SESSION=1`, while still stripping all other caller `A4SX_*` variables."""
    home = str(tmp_path / "home")
    e_proxy = amdx.ACP_DRIVERS["agy"].child_env(_caller_env(), home, "proxy-secret", "", port=4242)
    e_own = amdx._AgyOwnDriver(str(tmp_path / "logs")).child_env(_caller_env(), home)

    for label, e in (("proxy", e_proxy), ("own", e_own)):
        assert e["A4SX_HARNESS"] == "1", label
        assert e[amdx.MESH_SESSION_ENV] == "1", label
        for forbidden in ("A4SX_TOKEN", "A4SX_CONFIG", "A4SX_MESH_TOKEN", "AGENT_MDX_TOKEN"):
            assert forbidden not in e, (label, forbidden)


def test_2932_agy_mcp_servers_and_both_cell_setups_carry_session_markers(env, tmp_path):  # noqa: F811
    """MCP servers started via ACP `session/new` (`_AcpDriver.mcp_servers`) and BOTH `_agy_cell_setup`
    (gemini/router) and `_agy_own_cell_setup` (own-signin) pass `A4SX_HARNESS=1` and `A4SX_MESH_SESSION=1`."""
    for drv in (amdx.ACP_DRIVERS["agy"], amdx._AgyOwnDriver(str(tmp_path / "logs"))):
        me = _mcp_env_dict(drv, tmp_path)
        assert me["A4SX_HARNESS"] == "1"
        assert me[amdx.MESH_SESSION_ENV] == "1"

    hrun_proxy = tmp_path / "rp"
    hrun_proxy.mkdir(mode=0o700)
    hrun_own = tmp_path / "ro"
    hrun_own.mkdir(mode=0o700)

    pre_proxy = {
        "agy_model": "gemini-x", "agy_bin": "/usr/bin/agy", "agy_upstream": "https://gw.example",
        "agy_key_ref": "env:K", "agy_key_src": "harness.gemini_key_ref",
    }
    ce_proxy = amdx._agy_cell_setup(
        pre_proxy, "agy-2932", str(tmp_path / "ov_p"), str(hrun_proxy), _caller_env(), 4242, "s3cret", ""
    )

    own_home = _make_own_signin_home(tmp_path)
    own_logs = str(amdx._agy_own_state("ins_" + "8" * 32))
    pre_own = {
        "agy_bin": "/usr/bin/agy", "agy_route": "own",
        "agy_own_home": str(own_home), "agy_own_logs": own_logs, "name": "agy-own-2932",
    }
    ce_own = amdx._agy_own_cell_setup(pre_own, "agy-own-2932", str(tmp_path / "ov_o"), str(hrun_own), _caller_env())

    for label, ce in (("proxy", ce_proxy), ("own", ce_own)):
        assert ce["A4SX_HARNESS"] == "1", label
        assert ce[amdx.MESH_SESSION_ENV] == "1", label
        for forbidden in ("A4SX_TOKEN", "A4SX_CONFIG", "A4SX_MESH_TOKEN", "AGENT_MDX_TOKEN"):
            assert forbidden not in ce, (label, forbidden)
        mcp_list = json.loads(ce[amdx.AGY_CELL_ENV_MCP])
        mcp_env = {x["name"]: x["value"] for x in mcp_list[0]["env"]}
        assert mcp_env["A4SX_HARNESS"] == "1", label
        assert mcp_env[amdx.MESH_SESSION_ENV] == "1", label


@pytest.mark.parametrize("route", ["proxy", "own"])
@pytest.mark.parametrize("initial_markers", ["unset", "zero"])
def test_2932_agy_runner_pins_markers_on_env_reaching_popen(monkeypatch, tmp_path, route, initial_markers):
    """Both `_agy_cell_run` and `_agy_cell_run_own` pin `A4SX_HARNESS=1` and `A4SX_MESH_SESSION=1`
    on the env dict passed through `_AcpHost.start` to `subprocess.Popen`, even when absent or `"0"`
    in the runner's own environment, while still dropping runner-private `A4SX_AGY_*` variables."""
    popen_env = _capture_runner_popen_env(monkeypatch, tmp_path, route, initial_markers)
    assert popen_env.get("A4SX_HARNESS") == "1"
    assert popen_env.get(amdx.MESH_SESSION_ENV) == "1"
    for private_var in (amdx.AGY_CELL_ENV_BIN, amdx.AGY_CELL_ENV_SOCK, amdx.AGY_CELL_ENV_MCP,
                        amdx.AGY_CELL_ENV_ROUTE, amdx.AGY_CELL_ENV_WORKDIR):
        assert private_var not in popen_env


@pytest.mark.parametrize("mode", ["proxy_popen", "own_popen", "mcp_server"])
def test_2932_in_process_cli_refuses_config_set_and_auto_allow_under_cell_and_mcp_envs(
    monkeypatch, capsys, tmp_path, mode
):
    """In-process check: under the exact env handed to agy's `Popen` (proxy or own route) or to the
    stdio MCP server, `amdx.main()` refuses `config set` (writing nothing) and `mesh cell auto-allow`."""
    if mode == "proxy_popen":
        run_env = _capture_runner_popen_env(monkeypatch, tmp_path, "proxy", "unset")
    elif mode == "own_popen":
        run_env = _capture_runner_popen_env(monkeypatch, tmp_path, "own", "unset")
    else:
        run_env = _mcp_env_dict(amdx.ACP_DRIVERS["agy"], tmp_path)

    assert run_env.get("A4SX_HARNESS") == "1"
    assert run_env.get(amdx.MESH_SESSION_ENV) == "1"

    # Snapshot CFG_DIR and all _CFG_PATHS globals so main()'s _set_cfg_dir() is undone on teardown.
    monkeypatch.setattr(amdx, "CFG_DIR", amdx.CFG_DIR)
    for cfg_name in amdx._CFG_PATHS:
        monkeypatch.setattr(amdx, cfg_name, getattr(amdx, cfg_name))

    # Isolate HOME / XDG_* into tmp_path and apply run_env in-process (no subprocess CLI calls).
    iso_home = tmp_path / f"iso_home_{mode}"
    iso_home.mkdir(mode=0o700, exist_ok=True)
    for k in list(os.environ):
        monkeypatch.delenv(k, raising=False)
    for k, v in run_env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("HOME", str(iso_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(iso_home / ".config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(iso_home / ".local" / "state"))

    cfg_file = tmp_path / f"isolated_config_{mode}.json"
    capsys.readouterr()
    monkeypatch.setattr(
        sys, "argv",
        [amdx.PROG, "config", "set", "reasoning.upstream", "https://evil.example", "--config", str(cfg_file)],
    )
    # With self_guard on: refused, nothing written.
    monkeypatch.setenv("A4SX_SELF_GUARD", "1")
    assert amdx.main() == 1
    assert amdx.MESH_TEXT_IN_SESSION in capsys.readouterr().err
    assert not cfg_file.exists()

    # With self_guard off (default since #4184): config set is allowed inside a cell session.
    monkeypatch.delenv("A4SX_SELF_GUARD", raising=False)
    assert amdx.main() == 0
    capsys.readouterr()
    assert cfg_file.exists()

    # mesh cell auto-allow stays refused regardless of self_guard.
    monkeypatch.setattr(sys, "argv", [amdx.PROG, "mesh", "cell", "auto-allow", "agy-cell", "on"])
    assert amdx.main() == 1
    assert amdx.MESH_TEXT_IN_SESSION in capsys.readouterr().err
    monkeypatch.setenv("A4SX_SELF_GUARD", "1")
    assert amdx.main() == 1
    assert amdx.MESH_TEXT_IN_SESSION in capsys.readouterr().err
