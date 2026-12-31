"""Tests for the Grok half of Issue #2932 (config.toml shell_environment_policy + MCP server env +
Grok spawn env, mirroring PR #2933):
- `_grok_config_toml` stops excluding `"A4SX_*"` in `[shell_environment_policy]` (keeping `GROK_AUTH_PATH`
  excluded, matching Codex's `exclude = [CODEX_KEY_ENV]`), while `_grok_child_env` continues to strip every
  caller `A4SX_*` / `AGENT_MDX_*` / provider secret before Grok starts.
- `_grok_config_toml` adds `A4SX_HARNESS = "1"` and `A4SX_MESH_SESSION = "1"` to `[mcp_servers.a4sx_mesh].env`.
- `_ipc_launch` -> `_ipc_supervise` -> `subprocess.Popen` delivers `A4SX_HARNESS=1` and (in a mesh)
  `A4SX_MESH_SESSION=1` — and NO other `A4SX_*` or `AGENT_MDX_*` variables — to Grok's process spawn.
- Under both the post-policy shell env derived from Grok's real `Popen` env and `[mcp_servers.a4sx_mesh].env`,
  `amdx.main()` in-process refuses `config set` (writes nothing) and `mesh cell auto-allow`.

Scope note: this proves the env and config.toml a4sx hands to Grok's `Popen` and MCP server, and in-process
refusal by `amdx.main()`. Live verification inside a real Grok Build shell command is performed on the Grok
side; `#2932` stays open until live verification completes (and `#2896`'s docs qualification stays untouched)."""
import fnmatch
import os
import subprocess
import sys
import tomllib

import pytest

from tests.test_ipc_proxy_delivery_2130 import ipc
from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401


class _StopAtGrokPopen(BaseException):
    """Sentinel raised from monkeypatched `subprocess.Popen` to capture Grok's exact spawn env."""


def _caller_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/home/caller-example",
        "LANG": "C.UTF-8",
        "TERM": "xterm",
        # Caller-supplied markers & secrets: secrets MUST stay stripped; markers MUST be pinned to "1".
        "A4SX_HARNESS": "0",
        "A4SX_MESH_SESSION": "0",
        "A4SX_TOKEN": "secret-a4sx-tok",
        "A4SX_CONFIG": "/tmp/caller-config.json",
        "A4SX_MESH_TOKEN": "secret-mesh-tok",
        "AGENT_MDX_TOKEN": "secret-legacy-tok",
        "AGENT_MDX_CONFIG": "/tmp/caller-agent-mdx.json",
        f"{amdx.ENV_RETIRED_PREFIXES[0]}TOKEN": "secret-retired-tok",
        f"{amdx.ENV_RETIRED_PREFIXES[0]}SESSION": "secret-retired-sess",
        f"{amdx.ENV_RETIRED_PREFIXES[0]}CONFIG": "/tmp/caller-retired.json",
        "AMDX_API_KEY": "secret-amdx-key",
        "AMDX_CONFIG": "/tmp/caller-amdx.json",
        "GROK_API_KEY": "secret-grok-key",
        "XAI_API_KEY": "secret-xai-key",
    }


def _apply_grok_shell_policy(proc_env: dict[str, str], exclude: list[str]) -> dict[str, str]:
    """Apply `[shell_environment_policy].exclude` glob patterns (case-insensitive, as in Codex/Grok)."""
    return {
        k: v for k, v in proc_env.items()
        if not any(fnmatch.fnmatchcase(k.upper(), pat.upper()) for pat in exclude)
    }


def _capture_grok_popen(env_fixture, monkeypatch, *, with_mesh: bool) -> tuple[dict[str, str], dict]:
    """Run `_ipc_launch` -> real `_ipc_supervise` -> monkeypatched `subprocess.Popen` in-process
    and return `(popen_env, parsed_config_toml)`."""
    tmp = env_fixture["tmp"]
    home = amdx._grok_overlay("g2932-mesh" if with_mesh else "g2932-island")
    auth = tmp / "grok-auth.json"
    auth.write_text("{}", encoding="utf-8")
    proxy_path = str(__import__("pathlib").Path(ipc.__file__))

    mesh = None
    if with_mesh:
        mesh = {
            "tier": "reduced",
            "key": str(tmp / "cell.key"),
            "mesh_id": "m_2932test",
            "mesh_name": "testmesh",
            "registry": "https://r.example",
            "cell": {"name": "g2932-mesh", "instance_id": "ins_" + "a" * 32, "mesh_name": "testmesh"},
        }

    pre = {
        "name": "g2932-mesh" if with_mesh else "g2932-island",
        "island": "isl",
        "mesh": mesh,
        "proxy_path": proxy_path,
        "sandbox": False,
        "config_path": None,
        "cfg": None,
        "rate": {},
        "harness": "grok",
        "grok_bin": "/opt/grok/grok",
        "grok_home": home,
        "grok_auth": str(auth),
        "layer_hold": False,
        "sender_dir": str(tmp / "notices"),
    }

    captured: dict[str, object] = {}

    def _fake_popen(*args, **kwargs):
        captured["argv"] = list(args[0]) if args else list(kwargs.get("args", ()))
        captured["env"] = dict(kwargs["env"]) if kwargs.get("env") is not None else {}
        raise _StopAtGrokPopen()

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_grok_leader_kill", lambda exe, h: None)
    if with_mesh:
        monkeypatch.setattr(amdx, "_mesh_launch_parts", lambda pre_, pa, sp, h: (pa, (), None))
        monkeypatch.setattr(amdx, "_ipc_launch_record_chat_off", lambda pre_: None)
        monkeypatch.setattr(amdx, "_launch_notices_pipe", lambda pre_, pa, fds, n: (pa, fds))
        monkeypatch.setattr(amdx, "_mesh_off_watch", lambda pl, h, k, t, **kw: t)
        monkeypatch.setattr(amdx, "_cell_diag_tick", lambda ov, n, d, h, t: t)
        monkeypatch.setattr(amdx, "_update_notice_tick", lambda n, t: t)
        monkeypatch.setattr(amdx, "_cell_approved_watch", lambda pl, c, t: t)
        monkeypatch.setattr(amdx, "_cell_last_start", lambda *a, **kw: None)
        monkeypatch.setattr(amdx, "_cell_last_tick", lambda *a, **kw: None)

    with pytest.raises(_StopAtGrokPopen):
        amdx._ipc_launch(pre, ["/opt/grok/grok"], _caller_env(), None, None, "")

    assert captured.get("argv") == ["/opt/grok/grok"]
    toml_text = (os.path.join(home, "config.toml"))
    parsed = tomllib.loads(open(toml_text, encoding="utf-8").read())
    return captured["env"], parsed


def test_2932_grok_spawn_env_and_config_toml_carry_markers_without_leaking_secrets(env, monkeypatch):  # noqa: F811
    """In a Grok mesh cell launch, `subprocess.Popen` receives `A4SX_HARNESS=1` and `A4SX_MESH_SESSION=1`
    and NO other `A4SX_*` / `AGENT_MDX_*` / provider secret variables; `config.toml` excludes `GROK_AUTH_PATH`
    without stripping `A4SX_HARNESS` or `A4SX_MESH_SESSION`, and pins both markers on `[mcp_servers.a4sx_mesh]`."""
    popen_env, cfg = _capture_grok_popen(env, monkeypatch, with_mesh=True)

    assert popen_env.get("A4SX_HARNESS") == "1"
    assert popen_env.get(amdx.MESH_SESSION_ENV) == "1"
    _ret = amdx.ENV_RETIRED_PREFIXES[0]
    a4sx_keys = {k for k in popen_env if k.startswith(("A4SX_", "AGENT_MDX_", _ret, "AMDX_"))}
    assert a4sx_keys == {"A4SX_HARNESS", amdx.MESH_SESSION_ENV}
    for forbidden in ("A4SX_TOKEN", "A4SX_CONFIG", "A4SX_MESH_TOKEN",
                      "AGENT_MDX_TOKEN", "AGENT_MDX_CONFIG",
                      f"{_ret}TOKEN", f"{_ret}SESSION", f"{_ret}CONFIG",
                      "AMDX_API_KEY", "AMDX_CONFIG", "GROK_API_KEY", "XAI_API_KEY"):
        assert forbidden not in popen_env

    # config.toml shell_environment_policy excludes GROK_AUTH_PATH and lets in-cell markers survive.
    excl = cfg["shell_environment_policy"]["exclude"]
    assert amdx.GROK_AUTH_ENV in excl
    assert "A4SX_*" not in excl
    shell_env = _apply_grok_shell_policy(popen_env, excl)
    assert amdx.GROK_AUTH_ENV not in shell_env
    assert shell_env.get("A4SX_HARNESS") == "1"
    assert shell_env.get(amdx.MESH_SESSION_ENV) == "1"
    assert {k for k in shell_env if k.startswith(("A4SX_", "AGENT_MDX_", _ret, "AMDX_"))} == {
        "A4SX_HARNESS", amdx.MESH_SESSION_ENV,
    }

    # MCP server env carries both markers too (mirroring PR #2933).
    mcp_env = cfg["mcp_servers"][amdx.GROK_MESH_MCP_NAME]["env"]
    assert mcp_env.get("A4SX_HARNESS") == "1"
    assert mcp_env.get(amdx.MESH_SESSION_ENV) == "1"


def test_2932_grok_non_mesh_spawn_sets_harness_only_and_strips_caller_session_marker(env, monkeypatch):  # noqa: F811
    """Outside a mesh (`mesh=None`), Grok's `Popen` receives `A4SX_HARNESS=1` and NOT `A4SX_MESH_SESSION`."""
    popen_env, cfg = _capture_grok_popen(env, monkeypatch, with_mesh=False)
    assert popen_env.get("A4SX_HARNESS") == "1"
    assert amdx.MESH_SESSION_ENV not in popen_env
    shell_env = _apply_grok_shell_policy(popen_env, cfg["shell_environment_policy"]["exclude"])
    assert shell_env.get("A4SX_HARNESS") == "1"
    assert amdx.GROK_AUTH_ENV not in shell_env


@pytest.mark.parametrize("source", ["grok_shell_after_policy", "grok_mcp_server"])
def test_2932_in_process_cli_refuses_config_set_and_auto_allow_under_grok_envs(
    env, monkeypatch, capsys, tmp_path, source
):  # noqa: F811
    """In-process check (using `env` fixture so `amdx.CFG_DIR` stays isolated): under the post-policy
    Grok shell env derived from real `Popen` env and under `[mcp_servers.a4sx_mesh].env`, `amdx.main()`
    refuses `config set` (writing nothing) and `mesh cell auto-allow`."""
    popen_env, cfg = _capture_grok_popen(env, monkeypatch, with_mesh=True)
    if source == "grok_shell_after_policy":
        run_env = _apply_grok_shell_policy(popen_env, cfg["shell_environment_policy"]["exclude"])
    else:
        run_env = dict(cfg["mcp_servers"][amdx.GROK_MESH_MCP_NAME]["env"])

    assert run_env.get("A4SX_HARNESS") == "1"
    assert run_env.get(amdx.MESH_SESSION_ENV) == "1"

    iso_home = tmp_path / f"iso_{source}"
    iso_home.mkdir(mode=0o700, exist_ok=True)
    for k in list(os.environ):
        monkeypatch.delenv(k, raising=False)
    for k, v in run_env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("HOME", str(iso_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(iso_home / ".config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(iso_home / ".local" / "state"))

    cfg_file = tmp_path / f"isolated_config_{source}.json"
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
    monkeypatch.setattr(sys, "argv", [amdx.PROG, "mesh", "cell", "auto-allow", "g2932-mesh", "on"])
    assert amdx.main() == 1
    assert amdx.MESH_TEXT_IN_SESSION in capsys.readouterr().err
    monkeypatch.setenv("A4SX_SELF_GUARD", "1")
    assert amdx.main() == 1
    assert amdx.MESH_TEXT_IN_SESSION in capsys.readouterr().err
