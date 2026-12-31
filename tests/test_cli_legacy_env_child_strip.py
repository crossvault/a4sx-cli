"""The legacy env prefixes reach no child a4sx starts (security regression of the retired-prefix change, 12-11).

Retiring the old env prefix removed READING it as a setting; it must still be STRIPPED from
every child environment, so a leftover sign-in, key or session in a person's shell never reaches Claude Code, Codex,
Grok, agy or what they run. amdx.ENV_RETIRED_PREFIXES (the retired prefix) and amdx.ENV_STRIP_LEGACY_PREFIXES (that
and the old CLI's AMDX_ hint prefix) are pinned by value in tests/test_cli_retired_env_prefix.py, the one test file
(with agy's #2949 leak file) that spells the retired name; this file builds the names from the constant.

Every test drives the REAL env-building code to the REAL spawn and captures the env handed to Popen / execvpe there
(the pattern of #2942's Grok leak test), per harness path:
- Claude Code: the deployed cell's stream driver (cstream_env), an overlay launch on its own sign-in
  (_local_login_env) and on the reasoning proxy (_rproxy_child_env), the mesh harness and ipc-proxy scrub
  (_mesh_env_cred_vars), the plain launch's exec (_launch_harness_exec), the reasoning proxy's supervisor and
  deploy's `claude setup-token`;
- Codex: the app server and TUI (_codex_child_env) and a Codex cell with --codex-env (GROK_ENV_NEVER);
- Grok: a Grok cell with --grok-env (GROK_ENV_NEVER) and the ipc-proxy's Grok bridge (ipc_proxy.grok_bridge_env);
- agy: both drivers' child env (_agy_env_never) through the ACP host's spawn, the cell's runner env;
- the --grok-env / --codex-env / --agy-env refusals and the agy mesh plugin's proxy env (vendored cred list).
AGENT_MDX_ is checked where develop stripped it (every cell harness); a plain/overlay Claude Code launch keeps the
person's A4SX_* and AGENT_MDX_* settings, as on develop."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import types

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401
from tests.test_cli_mesh_cell_first import ipc, host, reg, MESH, _store_cell  # noqa: F401,E402
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
RETIRED = amdx.ENV_RETIRED_PREFIXES[0]
#: the secrets and settings a person's shell may still export under the legacy prefixes
LEGACY = {RETIRED + "API_KEY": "leak-api-key", RETIRED + "SESSION": "leak-session",
          RETIRED + "UPSTREAM_KEY": "leak-upstream-key", RETIRED + "CONFIG": "/leak/retired-config",
          "AMDX_CONFIG": "/leak/amdx-config"}
OLD_CLI = {"AGENT_MDX_CONFIG": "/leak/agent-mdx-config"}
CREDS = (RETIRED + "API_KEY", RETIRED + "SESSION", RETIRED + "UPSTREAM_KEY")
LEGACY_NAMES = tuple(LEGACY)


class _Spawned(BaseException):
    """Raised from a patched Popen / execvpe: the env was captured at the real spawn."""


def _caller_env(**more) -> dict:
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/home/caller", "LANG": "C.UTF-8",
            "TERM": "xterm", **LEGACY, **OLD_CLI, **more}


def _no_legacy(e: dict, *, old_cli: bool = True) -> None:
    leaked = sorted(k for k in e if k.upper().startswith(amdx.ENV_STRIP_LEGACY_PREFIXES))
    assert not leaked, f"legacy-prefix variables reached the child: {leaked}"
    assert not any(v in LEGACY.values() for v in e.values())
    if old_cli:
        assert "AGENT_MDX_CONFIG" not in e


def _popen_capture(monkeypatch, mod=subprocess, *, stop_at: int = 1) -> list:
    """Patch mod.Popen: record each call's env; the `stop_at`-th call raises _Spawned, earlier ones get a stub."""
    seen: list = []

    def fake(*args, **kw):
        e = os.environ if kw.get("env") is None else kw["env"]   # no env=: the child inherits this process's
        seen.append({"argv": list(args[0]) if args else list(kw.get("args") or ()), "env": dict(e)})
        if len(seen) >= stop_at:
            raise _Spawned()
        return types.SimpleNamespace(pid=999999, poll=lambda: None, wait=lambda *a, **k: 0, kill=lambda: None,
                                     terminate=lambda: None, send_signal=lambda n: None)
    monkeypatch.setattr(mod, "Popen", fake)
    return seen


@pytest.fixture(autouse=True)
def _no_launch_flags():
    amdx._GROK_LAUNCH[0] = False
    yield
    amdx._GROK_LAUNCH[0] = False


def _ipc_patches(monkeypatch):
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_grok_leader_kill", lambda exe, h: None)
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_VER", {"/opt/codex/codex": (0, 172, 0)})
    monkeypatch.setattr(amdx, "_local_login_overlay_check", lambda claude, e: None)


def _pre(name: str, harness=None, mesh=None, **more) -> dict:
    return {"name": name, "island": "isl", "mesh": mesh, "proxy_path": str(pathlib.Path(ipc.__file__)),
            "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": None, "harness": harness,
            **more}


def _close_key_fds(argv: list) -> None:
    for fd in [int(argv[i + 1]) for i, a in enumerate(argv) if a == "--mesh-key-fd"]:
        try:
            os.close(fd)
        except OSError:
            pass


# ---- the constants ---------------------------------------------------------------------------------------------

def test_the_strip_lists_carry_the_legacy_prefixes():
    assert set(amdx.ENV_STRIP_LEGACY_PREFIXES) == {RETIRED, "AMDX_"}
    assert set(amdx.ENV_STRIP_LEGACY_PREFIXES) <= set(amdx.CSTREAM_ENV_DROP)
    assert set(amdx.ENV_STRIP_LEGACY_PREFIXES) <= set(amdx.GROK_ENV_NEVER)
    assert {p + k for p in (RETIRED,) for k in amdx.MESH_ENV_CRED_NAMES} <= set(amdx._mesh_env_cred_vars())
    assert RETIRED not in amdx.ENV_PREFIXES                      # still never read as a setting


@pytest.mark.parametrize("k", CREDS + ("AMDX_CONFIG", RETIRED + "CONFIG"))
def test_the_env_flag_refusals_refuse_the_legacy_names(k):
    """--grok-env / --codex-env (_grok_env_never) and --agy-env (_agy_env_never) refuse them before any step."""
    assert amdx._grok_env_never(k) and amdx._agy_env_never(k)
    assert not amdx._grok_env_ok(k, (k,))


# ---- Claude Code -----------------------------------------------------------------------------------------------

def test_a_deployed_cells_claude_code_gets_no_legacy_variable(tmp_path, monkeypatch):
    """claude_stream_run (the deployed cell's runner) -> cstream_env -> the driver's Popen."""
    seen: list = []

    def popen(argv, **kw):
        seen.append(dict(os.environ if kw.get("env") is None else kw["env"]))
        raise _Spawned()
    cell = tmp_path / "cell"
    with pytest.raises(_Spawned):
        amdx.claude_stream_run(str(tmp_path / "claude.exe"), str(cell), workdir=str(tmp_path), cell="c1",
                               auth={"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat01-" + "x" * 40},
                               base_env=_caller_env(), popen=popen,
                               on_driver=lambda drv: drv.submit_turn("hi"))
    assert seen and seen[0]["CLAUDE_CODE_OAUTH_TOKEN"].startswith("sk-ant-oat01-")
    _no_legacy(seen[0])


@pytest.mark.parametrize("port", [None, 4242], ids=["own-signin", "reasoning-proxy"])
def test_an_overlay_claude_code_launch_gets_no_legacy_variable(env, monkeypatch, port):  # noqa: F811
    """_ipc_launch (Claude Code on its own sign-in: _local_login_env; on the proxy: _rproxy_child_env) -> Popen."""
    _ipc_patches(monkeypatch)
    seen = _popen_capture(monkeypatch)
    with pytest.raises(_Spawned):
        amdx._ipc_launch(_pre("cc-legacy"), ["/opt/claude/claude"], _caller_env(), port,
                         "s3cret" if port else None, "upkey" if port else "")
    assert seen[0]["argv"][0] == "/opt/claude/claude"
    _no_legacy(seen[0]["env"], old_cli=False)   # the person's AGENT_MDX_* settings stay, as on develop


def test_a_mesh_claude_code_cell_and_its_ipc_proxy_get_no_legacy_credential(host, env, monkeypatch):  # noqa: F811
    """A mesh cell: the harness (and _mesh_harness_env_scrub) and the ipc-proxy's own env (_mesh_harness_env_scrub
    over _mesh_env_cred_vars), both captured at their Popen."""
    _ipc_patches(monkeypatch)
    for k, v in LEGACY.items():
        monkeypatch.setenv(k, v)   # the proxy's env comes from os.environ
    mesh = {"tier": "reduced", "key": str(_store_cell()), "mesh_id": MESH, "registry": "https://r.example",
            "cell": amdx._mesh_find_cell("reviewer", None)}
    amdx._mesh_proxy_supports(str(pathlib.Path(ipc.__file__)))
    seen = _popen_capture(monkeypatch, stop_at=2)
    try:
        with pytest.raises(_Spawned):
            amdx._ipc_launch(_pre("reviewer", mesh=mesh), ["/opt/claude/claude"], _caller_env(), None, None, "")
    finally:
        if len(seen) > 1:
            _close_key_fds(seen[1]["argv"])
    assert len(seen) == 2
    _no_legacy(seen[0]["env"], old_cli=False)
    for k in CREDS:
        assert k not in seen[1]["env"], f"{k} reached the ipc-proxy"


def test_a_plain_launch_execs_claude_code_without_a_legacy_variable(monkeypatch):
    """_launch_harness_exec: the launch without an ipc-proxy or reasoning proxy (exec'd in place)."""
    seen = {}

    def execvpe(f, argv, e):
        seen.update(argv=list(argv), env=dict(e))
        raise _Spawned()
    monkeypatch.setattr(amdx.os, "execvpe", execvpe)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "_update_notice_settle", lambda: None)
    with pytest.raises(_Spawned):
        amdx._launch_harness_exec(types.SimpleNamespace(hold_window=False), ["/opt/claude/claude"],
                                  amdx._local_login_env(_caller_env())[0])
    _no_legacy(seen["env"], old_cli=False)
    seen.clear()
    with pytest.raises(_Spawned):   # the reasoning-proxy-off main path hands it the env as built
        amdx._launch_harness_exec(types.SimpleNamespace(hold_window=False), ["/opt/claude/claude"], _caller_env())
    _no_legacy(seen["env"], old_cli=False)


def test_the_reasoning_proxys_supervisor_starts_claude_code_without_a_legacy_variable(monkeypatch):
    seen = _popen_capture(monkeypatch)
    with pytest.raises(_Spawned):
        amdx._rproxy_supervise(["/opt/claude/claude"], amdx._rproxy_child_env(_caller_env(), 4242, "s3cret", "upkey"))
    _no_legacy(seen[0]["env"], old_cli=False)


def test_deploys_setup_token_gets_no_legacy_variable(tmp_path, monkeypatch):
    """deploy's sign-in step: `claude setup-token` in the person's console (the pipe path)."""
    for k, v in {**LEGACY, **OLD_CLI}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda claude, e: None)
    seen = _popen_capture(monkeypatch)
    with pytest.raises(_Spawned):
        amdx._deploy_signin(str(tmp_path / "cell"), {"name": "c1", "claude": "/opt/claude/claude.exe",
                                                     "account": "a@example.com"})
    assert seen[0]["argv"][1:] == ["setup-token"]
    _no_legacy(seen[0]["env"], old_cli=False)


# ---- Codex -----------------------------------------------------------------------------------------------------

def test_codexs_app_server_gets_no_legacy_variable(tmp_path, monkeypatch):
    """_codex_launch (a launch's and a cell runner's) -> _codex_child_env -> the app server's Popen."""
    home = tmp_path / "cx-home"
    home.mkdir(mode=0o700)
    seen = _popen_capture(monkeypatch)
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_VER", {"/opt/codex/codex": (0, 172, 0)})
    with pytest.raises(_Spawned):
        amdx._codex_launch("/opt/codex/codex", _caller_env(), 0, "s3cret", "", None,
                           cell={"home": str(home), "sock": str(tmp_path / "s")})
    assert seen[0]["argv"][1] == "app-server"
    _no_legacy(seen[0]["env"])


def test_a_codex_cell_with_codex_env_naming_them_gets_none(env, monkeypatch):  # noqa: F811
    """A Codex cell (_ipc_launch, _codex_child_env with --codex-env's allow-list): even a name passed with
    --codex-env (refused at preflight) never gets through. Two layers strip them here (the allow-list's
    GROK_ENV_NEVER and the deny-list in _codex_child_env): reverting both makes this fail."""
    _ipc_patches(monkeypatch)
    seen = _popen_capture(monkeypatch)
    with pytest.raises(_Spawned):
        amdx._ipc_launch(_pre("cx-legacy", "codex", codex_bin="/opt/codex/codex", codex_model=None,
                              codex_env=LEGACY_NAMES + ("AGENT_MDX_CONFIG",)),
                         [sys.executable, "-I", "cli/amdx.py", amdx.CODEX_CELL_RUN_CMD], _caller_env(), 4242,
                         "s3cret", "upkey")
    _no_legacy(seen[0]["env"])


# ---- Grok ------------------------------------------------------------------------------------------------------

def test_a_grok_cell_with_grok_env_naming_them_gets_none(env, tmp_path, monkeypatch):  # noqa: F811
    """A Grok cell (_ipc_launch -> _grok_child_env -> Popen), the #2942 pattern; --grok-env names them."""
    _ipc_patches(monkeypatch)
    home = amdx._grok_overlay("gk-legacy")
    auth = tmp_path / "auth.json"
    auth.write_text("{}")
    seen = _popen_capture(monkeypatch)
    with pytest.raises(_Spawned):
        amdx._ipc_launch(_pre("gk-legacy", "grok", grok_bin="/opt/grok/grok", grok_home=home, grok_auth=str(auth),
                              grok_env=LEGACY_NAMES + ("AGENT_MDX_CONFIG",), sender_dir=str(tmp_path / "n")),
                         ["/opt/grok/grok"], _caller_env(), None, None, "")
    assert seen[0]["argv"] == ["/opt/grok/grok"]
    _no_legacy(seen[0]["env"])


def test_the_ipc_proxys_grok_bridge_gets_no_legacy_variable(tmp_path, monkeypatch):
    """ipc_proxy._GrokBridge (the proxy's `grok agent --leader stdio`) -> grok_bridge_env -> Popen."""
    for k, v in {**LEGACY, **OLD_CLI}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("amdx_lowercase", "x")
    seen = _popen_capture(monkeypatch, ipc.subprocess)
    with pytest.raises(_Spawned):
        ipc._GrokBridge("/opt/grok/grok", str(tmp_path), str(tmp_path / "auth.json"))
    assert seen[0]["argv"][1:] == ["agent", "--leader", "stdio"]
    _no_legacy(seen[0]["env"])


# ---- agy -------------------------------------------------------------------------------------------------------

def _acp_spawn_env(monkeypatch, drv, runner_env: dict, home: str) -> dict:
    """What the runner hands agy: its own env minus the runner-only names (_agy_cell_run), through _AcpHost.start."""
    e = {k: v for k, v in runner_env.items()
         if k not in (amdx.AGY_CELL_ENV_BIN, amdx.AGY_CELL_ENV_SOCK, amdx.AGY_CELL_ENV_MCP, amdx.AGY_CELL_ENV_ROUTE,
                      amdx.AGY_CELL_ENV_WORKDIR)}
    seen = _popen_capture(monkeypatch)
    host_ = amdx._AcpHost(drv, "/opt/agy/agy", e, home, os.path.join(home, "s"), [])
    with pytest.raises(_Spawned):
        host_.start()
    return seen[0]["env"]


def test_an_agy_cell_with_agy_env_naming_them_gets_none(env, tmp_path, monkeypatch):  # noqa: F811
    """An agy cell: _ipc_launch -> _agy_cell_setup -> _AgyDriver.child_env (the runner's env, at its Popen), then
    the runner's _AcpHost spawn of agy."""
    _ipc_patches(monkeypatch)
    seen = _popen_capture(monkeypatch)
    pre = _pre("agy-legacy", "agy", agy_bin="/opt/agy/agy", agy_model="gemini-x", agy_upstream="https://gw.example",
               agy_key_ref="env:K", agy_key_src="harness.gemini_key_ref",
               agy_env=LEGACY_NAMES + ("AGENT_MDX_CONFIG",))
    with pytest.raises(_Spawned):
        amdx._ipc_launch(pre, [sys.executable, "-I", "cli/amdx.py", amdx.AGY_CELL_RUN_CMD], _caller_env(), 4242,
                         "s3cret", "upkey")
    runner_env = seen[0]["env"]
    _no_legacy(runner_env)
    _no_legacy(_acp_spawn_env(monkeypatch, amdx.ACP_DRIVERS[amdx.AGY_HARNESS], runner_env, pre["agy_home"]))


def test_an_agy_own_signin_cells_agy_gets_none(tmp_path, monkeypatch):
    """_AgyOwnDriver.child_env (the person's own Google sign-in) with --agy-env naming them -> _AcpHost's spawn."""
    drv = amdx._AgyOwnDriver(str(tmp_path / "logs"))
    child = drv.child_env(_caller_env(), str(tmp_path), extra=LEGACY_NAMES + ("AGENT_MDX_CONFIG",))
    _no_legacy(child)
    _no_legacy(_acp_spawn_env(monkeypatch, drv, child, str(tmp_path)))


# ---- agent probes and the ACP host's spawn (defence in depth) --------------------------------------------------

@pytest.mark.parametrize("probe", ["_codex_version", "_grok_version"])
def test_an_agents_version_probe_gets_no_legacy_or_a4sx_variable(monkeypatch, probe):
    """`codex --version` / `grok --version` (subprocess.run): none of a4sx's, the old CLI's or a legacy variable."""
    for k, v in {**LEGACY, **OLD_CLI, "A4SX_SESSION": "leak-a4sx", "EMIT_TOKEN_FILE": "/t"}.items():
        monkeypatch.setenv(k, v)
    seen = []

    def run(argv, **kw):
        seen.append(dict(os.environ) if kw.get("env") is None else dict(kw["env"]))
        return types.SimpleNamespace(returncode=0, stdout="x 1.2.3\n", stderr="")
    monkeypatch.setattr(subprocess, "run", run)
    assert getattr(amdx, probe)("/opt/x/x") == (1, 2, 3)
    _no_legacy(seen[0])
    assert "A4SX_SESSION" not in seen[0] and "EMIT_TOKEN_FILE" not in seen[0] and seen[0].get("PATH")


def test_claude_codes_version_probe_gets_no_legacy_variable(tmp_path, monkeypatch):
    for k, v in LEGACY.items():
        monkeypatch.setenv(k, v)
    seen = _popen_capture(monkeypatch)
    amdx._CLAUDE_VERSIONS.pop(str(tmp_path / "claude"), None)
    try:
        amdx._claude_version(str(tmp_path / "claude"))
    except _Spawned:
        pass
    assert seen, "the probe never started"
    _no_legacy(seen[0]["env"], old_cli=False)


def test_the_acp_hosts_spawn_drops_them_whatever_reached_the_runner(tmp_path, monkeypatch):
    """_AcpHost.start (both agy runners hand it their own os.environ): the choke point before `agy acp`; the
    launcher's markers stay."""
    for drv in (amdx.ACP_DRIVERS[amdx.AGY_HARNESS], amdx._AgyOwnDriver(str(tmp_path / "logs"))):
        e = _acp_spawn_env(monkeypatch, drv, _caller_env(A4SX_HARNESS="1"), str(tmp_path))
        _no_legacy(e)
        assert e["A4SX_HARNESS"] == "1"


def test_the_grok_leader_kill_gets_no_legacy_a4sx_or_provider_variable(tmp_path, monkeypatch):
    """_grok_leader_kill (before every Grok cell start and at its stop) -> the real subprocess.run of `grok leader
    kill`: only the cell's GROK_HOME of Grok's own, none of a4sx's, a legacy prefix's or the token-file pointer."""
    for k, v in {**LEGACY, **OLD_CLI, "A4SX_SESSION": "leak-a4sx", "EMIT_TOKEN_FILE": "/t", "GROK_HOME": "/other",
                 "XAI_API_KEY": "leak-xai"}.items():
        monkeypatch.setenv(k, v)
    seen = []

    def run(argv, **kw):
        seen.append({"argv": list(argv), "env": dict(os.environ) if kw.get("env") is None else dict(kw["env"])})
        return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
    monkeypatch.setattr(subprocess, "run", run)
    assert amdx._grok_leader_kill("/opt/grok/grok", str(tmp_path)) is None
    assert seen[0]["argv"] == ["/opt/grok/grok", "leader", "kill"]
    e = seen[0]["env"]
    _no_legacy(e)
    assert e["GROK_HOME"] == str(tmp_path) and "XAI_API_KEY" not in e
    assert "A4SX_SESSION" not in e and "EMIT_TOKEN_FILE" not in e and e.get("PATH")


def test_the_legacy_strip_ignores_case():
    """_env_drop_legacy compares upper-cased (Windows names are case-insensitive): a lower- or mixed-case name goes
    too, at the helper and at a real spawn that uses it (the plain launch's exec)."""
    low = {RETIRED.lower() + "api_key": "a", "amdx_default_headers": "b", RETIRED.capitalize() + "Session": "c",
           "PATH": "/bin"}
    assert amdx._env_drop_legacy(low) == {"PATH": "/bin"}
    assert amdx._rproxy_child_env(low, 1, "s", "")["PATH"] == "/bin"
    assert not set(low) - {"PATH"} & set(amdx._rproxy_child_env(low, 1, "s", ""))


# ---- #2950: agent probes run on an ALLOW-list env --------------------------------------------------------------

HOSTILE = {"ANTHROPIC_API_KEY": "leak-ant", "OPENAI_API_KEY": "leak-oai", "XAI_API_KEY": "leak-xai",
           RETIRED + "API_KEY": "leak-api-key", "AMDX_DEFAULT_HEADERS": "x-leak: 1", "A4SX_SESSION": "leak-a4sx",
           "GROK_HOME": "/another/leader", "MISE_GITHUB_TOKEN": "leak-mise", "EMIT_TOKEN_FILE": "/t",
           "SOME_PERSONAL_TOKEN": "leak-own", "PATH": "/usr/bin:/bin", "HOME": "/home/p", "LANG": "C.UTF-8",
           "LC_ALL": "C.UTF-8", "MISE_DATA_DIR": "/m", "XDG_DATA_HOME": "/x", "https_proxy": "http://proxy:3128"}
#: the allow-list as #2950 states it (written out here, not read from amdx)
PROBE_ALLOWED = {"PATH", "HOME", "LANG", "TERM", "TMPDIR", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
                 "XDG_STATE_HOME", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR"}


def _probe_ok(e: dict, grok_home: str | None = None) -> None:
    extra = {k for k in e if not (k in PROBE_ALLOWED or k.upper().endswith("_PROXY") or k.startswith(("LC_", "MISE_"))
                                  or (grok_home and k == "GROK_HOME"))}
    assert not extra, f"not on the probe allow-list: {sorted(extra)}"
    assert not any(v.startswith("leak") for v in e.values()) and "MISE_GITHUB_TOKEN" not in e
    assert e["PATH"] == "/usr/bin:/bin" and e["MISE_DATA_DIR"] == "/m" and e["https_proxy"] == "http://proxy:3128"
    assert e.get("GROK_HOME") == grok_home


def _hostile_environ(monkeypatch):
    monkeypatch.setattr(os, "environ", dict(HOSTILE))
    monkeypatch.setattr(amdx, "pf_win", lambda: False)


@pytest.mark.parametrize("probe", ["_codex_version", "_grok_version"])
def test_an_agents_version_probe_runs_on_the_allow_list(monkeypatch, probe):
    _hostile_environ(monkeypatch)
    seen = []

    def run(argv, **kw):
        seen.append(dict(os.environ) if kw.get("env") is None else dict(kw["env"]))
        return types.SimpleNamespace(returncode=0, stdout="x 1.2.3\n", stderr="")
    monkeypatch.setattr(subprocess, "run", run)
    assert getattr(amdx, probe)("/opt/x/x") == (1, 2, 3)
    _probe_ok(seen[0])


def test_claude_codes_version_probe_runs_on_the_allow_list(tmp_path, monkeypatch):
    _hostile_environ(monkeypatch)
    seen = _popen_capture(monkeypatch)
    amdx._CLAUDE_VERSIONS.pop(str(tmp_path / "claude"), None)
    try:
        amdx._claude_version(str(tmp_path / "claude"))
    except _Spawned:
        pass
    _probe_ok(seen[0]["env"])


def test_the_grok_leader_kill_runs_on_the_allow_list_with_the_cells_grok_home(tmp_path, monkeypatch):
    _hostile_environ(monkeypatch)
    seen = []

    def run(argv, **kw):
        seen.append(dict(os.environ) if kw.get("env") is None else dict(kw["env"]))
        return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
    monkeypatch.setattr(subprocess, "run", run)
    assert amdx._grok_leader_kill("/opt/grok/grok", str(tmp_path)) is None
    _probe_ok(seen[0], grok_home=str(tmp_path))


def test_on_windows_the_probe_keeps_what_a_process_needs_in_any_case(monkeypatch):
    monkeypatch.setattr(os, "environ", {**HOSTILE, "SystemRoot": r"C:\Windows", "windir": r"C:\Windows",
                                        "ComSpec": "cmd.exe", "PATHEXT": ".EXE", "TEMP": "t", "Tmp": "t",
                                        "USERPROFILE": "u", "APPDATA": "a", "LocalAppData": "l", "Path": "p"})
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    e = amdx._agent_probe_env()
    assert {"SystemRoot", "windir", "ComSpec", "PATHEXT", "TEMP", "Tmp", "USERPROFILE", "APPDATA", "LocalAppData",
            "Path"} <= set(e)
    assert not any(v.startswith("leak") for v in e.values())
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    assert "SystemRoot" not in amdx._agent_probe_env()
