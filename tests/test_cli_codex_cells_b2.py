"""#2463 b2: Codex as a mesh cell (experimental). A typed `A4SX_EXPERIMENTAL=codex a4sx launch --harness codex --cell`
runs through the cell's own ipc-proxy (`--harness-kind codex`): a hidden runner keeps Codex's app server (the only
process with this launch's reasoning-proxy secret) and the person's TUI, in the cell's own CODEX_HOME, whose
config.toml (written whole at every start) has the model through the reasoning proxy and the a4sx_mesh tools."""
from __future__ import annotations

import os
import sys
import tomllib

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test


@pytest.fixture(autouse=True)
def _fresh_codex_check(monkeypatch):
    """The launch's once-only codex check (#2553) never carries over between tests (the module is shared)."""
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_DONE", {})
    # a cmd_launch here sets the launch's cell flags in place: never left set for the next test (a Grok test's
    # sandbox tier saw a leaked Codex cell; seen on develop too)
    monkeypatch.setattr(amdx, "_CODEX_CELL", [False])
    monkeypatch.setattr(amdx, "_AGY_CELL", [False])

MCP = {"python": "/usr/bin/python3", "cli": "/opt/a4sx/amdx.py", "cfg": "/s/cfg", "run": "/r/run", "name": "cx-one",
       "notices": "/s/state/sender-notices"}


def test_the_cells_config_has_the_model_through_the_proxy_and_the_mesh_tools():
    t = tomllib.loads(amdx._codex_cell_config_toml(4242, "gpt-5-codex", MCP))
    assert t["model"] == "gpt-5-codex" and t["model_provider"] == "a4sx"
    assert t["model_providers"]["a4sx"]["base_url"] == "http://127.0.0.1:4242"
    assert "env_key" not in t["model_providers"]["a4sx"]   # #2716: no variable holds the secret, not even by name
    assert t["model_providers"]["a4sx"]["requires_openai_auth"] is True and t["cli_auth_credentials_store"] == "ephemeral"
    assert t["shell_environment_policy"]["exclude"] == list(amdx.CODEX_ENV_EXCLUDE)
    m = t["mcp_servers"]["a4sx_mesh"]
    assert m["command"] == "/usr/bin/python3" and m["args"] == ["-I", "/opt/a4sx/amdx.py", "grok-mesh-mcp"]
    assert m["enabled"] is True and m["env"] == {"A4SX_MESH_CFG": "/s/cfg", "A4SX_MESH_RUN": "/r/run",
                                                  "A4SX_MESH_CELL": "cx-one",
                                                  "A4SX_MESH_NOTICES": "/s/state/sender-notices"}


def test_a_rewritten_config_never_keeps_what_the_agent_put_there(env, tmp_path):
    home = tmp_path / "h"
    home.mkdir(mode=0o700)
    (home / "config.toml").write_text('[mcp_servers.extra]\ncommand = "/tmp/evil"\n')
    amdx._codex_write_cell_overlay(str(home), amdx._codex_cell_config_toml(1, None, MCP))
    t = tomllib.loads((home / "config.toml").read_text())
    assert set(t["mcp_servers"]) == {"a4sx_mesh"} and oct((home / "config.toml").stat().st_mode & 0o777) == "0o600"


def test_the_runner_gives_the_secret_to_the_app_server_only(monkeypatch, tmp_path):
    got = {}
    monkeypatch.setattr(amdx, "_codex_launch", lambda exe, env, port, secret, up, model, cell=None:
                        got.update(exe=exe, env=env, secret=secret, cell=cell) or 0)
    kfile = tmp_path / "k"
    amdx._codex_key_file_put(str(kfile), "s3cret")   # #2716: a file read once, never an environment
    for k, v in {amdx.CODEX_CELL_ENV_BIN: "/opt/codex/codex", amdx.CODEX_CELL_ENV_SOCK: str(tmp_path / "cx" / "s"),
                 "CODEX_HOME": str(tmp_path / "home"), amdx.CODEX_CELL_ENV_KEYFILE: str(kfile),
                 amdx.CODEX_KEY_ENV: "planted"}.items():
        monkeypatch.setenv(k, v)
    assert amdx._codex_cell_run() == 0
    assert got["exe"] == "/opt/codex/codex" and got["secret"] == "s3cret" and not kfile.exists()
    assert got["cell"] == {"home": str(tmp_path / "home"), "sock": str(tmp_path / "cx" / "s")}
    assert not {amdx.CODEX_KEY_ENV, amdx.CODEX_CELL_ENV_BIN, amdx.CODEX_CELL_ENV_SOCK,
                amdx.CODEX_CELL_ENV_KEYFILE} & set(got["env"])


def test_the_runner_never_takes_the_secret_from_its_environment(monkeypatch, tmp_path, capsys):
    """#2716: the old channel is gone: a secret in A4SX_CODEX_PROXY_KEY alone starts nothing."""
    monkeypatch.setattr(amdx, "_codex_launch", lambda *a, **k: pytest.fail("started"))
    for k, v in {amdx.CODEX_CELL_ENV_BIN: "/opt/codex/codex", amdx.CODEX_CELL_ENV_SOCK: str(tmp_path / "cx" / "s"),
                 "CODEX_HOME": str(tmp_path / "home"), amdx.CODEX_KEY_ENV: "s3cret"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv(amdx.CODEX_CELL_ENV_KEYFILE, raising=False)
    assert amdx._codex_cell_run() == 2


def test_the_runner_started_by_hand_says_who_starts_it(monkeypatch, capsys):
    for k in (amdx.CODEX_CELL_ENV_BIN, amdx.CODEX_CELL_ENV_SOCK, amdx.CODEX_KEY_ENV, amdx.CODEX_CELL_ENV_KEYFILE):
        monkeypatch.delenv(k, raising=False)
    assert amdx._codex_cell_run() == 2 and "launch --harness codex --cell" in capsys.readouterr().err


def test_a_codex_cells_launch_runs_the_runner_under_its_proxy_with_the_codex_harness(env, tmp_path, monkeypatch,
                                                                                     capsys):
    seen = {}

    def supervise(hargv, cenv, proxy_argv, proxy_env, **kw):
        seen.update(hargv=list(hargv), env=dict(cenv), proxy_argv=list(proxy_argv))
        kf = cenv[amdx.CODEX_CELL_ENV_KEYFILE]
        seen["key"] = (open(kf).read(), os.stat(kf).st_mode & 0o777)
        return 0
    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_VER", {"/opt/codex/codex": (0, 172, 0)})
    pre = {"name": "cx-one", "island": "isl", "mesh": None, "proxy_path": str(tmp_path / "ipc_proxy.py"),
           "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": None,
           "harness": "codex", "codex_bin": "/opt/codex/codex", "codex_model": None}
    runner = [sys.executable, "-I", os.path.realpath(amdx.__file__), amdx.CODEX_CELL_RUN_CMD]
    assert amdx._ipc_launch(pre, runner, dict(os.environ), 4242, "s3cret", "upkey") == 0
    assert seen["hargv"] == runner                                        # no Claude Code flags, no settings layer
    pa = seen["proxy_argv"]
    assert pa[pa.index("--harness-kind") + 1] == "codex" and pa[pa.index("--codex-sock") + 1] == pre["codex_sock"]
    e = seen["env"]
    assert e["CODEX_HOME"] == pre["codex_home"] and amdx.CODEX_KEY_ENV not in e
    assert not any("s3cret" in v for v in e.values())   # #2716: in no environment; a 0600 file the runner takes
    assert seen["key"] == ("s3cret", 0o600) and not os.path.lexists(e[amdx.CODEX_CELL_ENV_KEYFILE])
    assert e[amdx.CODEX_CELL_ENV_SOCK] == pre["codex_sock"] and "CLAUDE_CONFIG_DIR" not in e
    assert not any("upkey" in v for v in e.values())                       # the upstream key never
    t = tomllib.loads(open(os.path.join(pre["codex_home"], "config.toml")).read())
    assert t["mcp_servers"]["a4sx_mesh"]["env"]["A4SX_MESH_CELL"] == "cx-one"
    err = capsys.readouterr().err
    assert "starting Codex 0.172.0 (experimental) as the cell «cx-one»" in err and "that router's usage" in err
    # #3004 B1: said at the start, right after the start line
    said = amdx.CODEX_TEXT_KEY_READABLE.format(where="this Codex cell")
    assert said in err and err.index(said) > err.index("starting Codex 0.172.0")
    assert "settings.json" not in err                                     # Claude Code's notes don't apply


def test_a_cell_runners_refusal_code_comes_back_through_the_launch(env, tmp_path, monkeypatch):
    """#2716: the runner's exit code and its word reach cmd_launch, which says the line after the teardown."""
    def supervise(hargv, cenv, proxy_argv, proxy_env, **kw):
        amdx._codex_refused(amdx.CODEX_RC_NO_LOGIN, cenv["CODEX_HOME"], cenv[amdx.CODEX_CELL_ENV_SOCK], True)
        return amdx.CODEX_RC_NO_LOGIN
    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_VER", {"/opt/codex/codex": (0, 172, 0)})
    pre = {"name": "cx-one", "island": "isl", "mesh": None, "proxy_path": str(tmp_path / "ipc_proxy.py"),
           "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": None,
           "harness": "codex", "codex_bin": "/opt/codex/codex", "codex_model": None}
    runner = [sys.executable, "-I", os.path.realpath(amdx.__file__), amdx.CODEX_CELL_RUN_CMD]
    assert amdx._ipc_launch(pre, runner, dict(os.environ), 4242, "s3cret", "upkey") == amdx.CODEX_RC_NO_LOGIN
    assert amdx._codex_cell_refusal(pre["codex_sock"]) == amdx.CODEX_RC_NO_LOGIN and pre["codex_home"]


def test_no_exit_before_the_runner_starts_leaves_the_key_file(env, tmp_path, monkeypatch):
    """#3004 N1: the key file is written inside the try whose finally removes it; a refusal before that writes none."""
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_VER", {"/opt/codex/codex": (0, 172, 0)})

    seen = []

    def recheck(p):   # the --ipc-proxy refusal between the Codex setup and the supervisor: the key isn't written yet
        if pre.get("codex_keyfile"):
            seen.append(os.path.lexists(pre["codex_keyfile"]))
            raise amdx.ConfigError("changed")
    monkeypatch.setattr(amdx, "_ipc_recheck", recheck)
    monkeypatch.setattr(amdx, "_ipc_supervise", lambda *a, **k: pytest.fail("started"))
    pre = {"name": "cx-one", "island": "isl", "mesh": None, "proxy_path": str(tmp_path / "ipc_proxy.py"),
           "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": None,
           "harness": "codex", "codex_bin": "/opt/codex/codex", "codex_model": None}
    runner = [sys.executable, "-I", os.path.realpath(amdx.__file__), amdx.CODEX_CELL_RUN_CMD]
    with pytest.raises(SystemExit):
        amdx._ipc_launch(pre, runner, dict(os.environ), 4242, "s3cret", "upkey")
    assert seen == [False] and not os.path.lexists(pre["codex_keyfile"])


# ---- #2553 review: the runner's real cell path, in-cell markers, Codex checked before the mint, isolation ----------
FAKE_CODEX = r'''#!/usr/bin/env python3
import json, os, socket, sys, time
out = os.environ["FAKE_OUT"]
if sys.argv[1:2] == ["--version"]:
    print("codex-cli 0.172.0"); sys.exit(0)
if sys.argv[1:2] == ["app-server"]:
    path = sys.argv[sys.argv.index("--listen") + 1][len("unix://"):]
    json.dump(dict(os.environ), open(os.path.join(out, "server.json"), "w"))
    s = socket.socket(socket.AF_UNIX); s.bind(path); s.listen(1)
    while True:
        time.sleep(0.2)
if sys.argv[1:2] == ["--remote"]:
    json.dump({"env": dict(os.environ), "sock_ok": os.path.exists(sys.argv[2][len("unix://"):])},
              open(os.path.join(out, "tui.json"), "w"))
    sys.exit(0)
sys.exit(9)
'''


def _write_fake_codex(path, body):
    if sys.platform == "win32":
        path.with_suffix(".py").write_text(body, encoding="utf-8")
        cmd = path.with_suffix(".cmd")
        cmd.write_text(f'@echo off\r\n"{sys.executable}" "%~dpn0.py" %*\r\nexit /b %ERRORLEVEL%\r\n',
                       encoding="utf-8")
        return cmd
    path.write_text(body)
    path.chmod(0o755)
    return path


def test_the_runners_cell_path_end_to_end(tmp_path, monkeypatch):
    """_codex_launch in cell mode with a fake codex: the secret only in the server's env, a4sx's in-cell markers in
    both (B1), a stale socket link from a killed start replaced (S3), the server stopped and its socket gone after."""
    import json as _json
    import subprocess
    exe = _write_fake_codex(tmp_path / "codex", FAKE_CODEX)
    out = tmp_path / "out"
    out.mkdir()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    sdir = a4t_tmp.short_tmp()   # a short socket path
    sock = os.path.join(sdir, "s")
    os.symlink("/nonexistent/old-daemon-socket", sock)   # left by a start that was killed
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "FAKE_OUT": str(out), "A4SX_HARNESS": "1",
           "A4SX_MESH_SESSION": "1", "A4SX_TOKEN": "must-not-reach", "CLAUDE_CONFIG_DIR": "/x"}
    monkeypatch.setattr(amdx, "_pf_supervisor_signals", lambda p: None)
    logins = []
    monkeypatch.setattr(amdx, "_codex_app_login", lambda s, k, w: logins.append((s, k, os.path.exists(out / "tui.json")))
                        or True)
    monkeypatch.setattr(amdx, "_codex_log_scrub", lambda h, k, w: True)   # the fake server keeps no log DB
    try:
        assert amdx._codex_launch(str(exe), env, 0, "s3cret", "", None, cell={"home": str(home), "sock": sock}) == 0
    finally:
        subprocess.run(["pkill", "-f", f"{exe} app-server"], check=False)
    server = _json.load(open(out / "server.json"))
    tui = _json.load(open(out / "tui.json"))
    assert logins == [(sock, "s3cret", False)]           # #2716: over the socket, before the TUI
    assert not any("s3cret" in v for e in (server, tui["env"]) for v in e.values())
    for e in (server, tui["env"]):
        assert e["A4SX_HARNESS"] == "1" and e["A4SX_MESH_SESSION"] == "1"          # B1: a4sx knows it's in a cell
        assert "A4SX_TOKEN" not in e and "CLAUDE_CONFIG_DIR" not in e and e["CODEX_HOME"] == str(home)
    assert tui["sock_ok"] is True                    # the TUI started after the server listened, not on the stale link
    assert not os.path.lexists(sock)                 # cleaned up
    os.rmdir(sdir) if os.path.isdir(sdir) else None


def test_the_cells_config_keeps_a4sxs_markers_visible_to_what_codex_runs():
    t = tomllib.loads(amdx._codex_cell_config_toml(4242, None, MCP, markers=("A4SX_HARNESS", "A4SX_MESH_SESSION")))
    # #2716: every a4sx name out by pattern, the markers put back after it (Codex applies `set` after `exclude`)
    assert t["shell_environment_policy"]["exclude"] == list(amdx.CODEX_ENV_EXCLUDE)
    assert t["shell_environment_policy"]["set"] == {"A4SX_HARNESS": "1", "A4SX_MESH_SESSION": "1"}


def test_a_codex_cells_runner_counts_as_inside_a_cell():
    """B1: a4sx started by the agent (a parent chain through codex-cell-run) knows it runs inside a cell."""
    py, cli = sys.executable, os.path.realpath(amdx.__file__)
    assert amdx._argv_is_a4sx_harness([py, "-I", cli, amdx.CODEX_CELL_RUN_CMD]) is True
    assert amdx._argv_is_a4sx_harness([py, "-I", cli, "launch", "--cell", "x"]) is False
    assert amdx._argv_is_a4sx_harness(["claude", "--settings",
                                       "/s/a4sx/harness/cx/claude/" + amdx.IPC_SETTINGS_FILE]) is True


def test_codex_is_checked_before_the_cells_key_is_minted(monkeypatch):
    """S1: no mint or take-back for a Codex cell that can't run here (no codex, too old, Windows)."""
    monkeypatch.setattr(amdx, "_CODEX_CELL", [True])
    monkeypatch.setattr(amdx, "_codex_experimental", lambda: True)
    monkeypatch.setattr(amdx, "_codex_preflight", lambda: sys.exit("a4sx: not started: Codex isn't installed"))
    a = type("A", (), {"harness": "codex", "cell": "cx-one", "new_cell": False})()
    with pytest.raises(SystemExit, match="Codex isn't installed"):
        amdx._cell_premint_refusals(a)


def test_a_codex_cell_is_reduced_never_sandboxed_with_its_own_consent(monkeypatch):
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", "x")
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    monkeypatch.setattr(amdx, "_CODEX_CELL", [True])
    monkeypatch.setattr(amdx, "_GROK_LAUNCH", [False])
    assert amdx._cell_reduced_why() == amdx.CODEX_TEXT_REDUCED_WHY
    cid = amdx._cell_consent_text_id()
    monkeypatch.setattr(amdx, "_CODEX_CELL", [False])
    assert cid != amdx._cell_consent_text_id()   # a yes for a Claude cell never counts for a Codex start


def test_a_codex_cell_never_gets_the_claude_sandbox_tier(monkeypatch):
    import types
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", "x")
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    mesh = "msh_" + "0123456789abcdef" * 2
    monkeypatch.setattr(amdx, "_CODEX_CELL", [False])
    assert amdx._mesh_select_tier(types.SimpleNamespace(mesh=mesh, harness=None), None)["tier"] == "sandbox"
    monkeypatch.setattr(amdx, "_CODEX_CELL", [True])
    assert amdx._mesh_select_tier(types.SimpleNamespace(mesh=mesh, harness="codex"), None)["tier"] == "reduced"



def test_the_kept_log_is_never_written_through_a_planted_link(tmp_path, monkeypatch):
    """#2553 re-review: the agent can write the cell's home; a link at app-server.log to a file of the person's is
    removed, never truncated through."""
    exe = _write_fake_codex(tmp_path / "codex", FAKE_CODEX)
    out = tmp_path / "out"
    out.mkdir()
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    victim = tmp_path / "bashrc"
    victim.write_text("keep me\n")
    os.symlink(str(victim), str(home / "app-server.log"))
    sdir = a4t_tmp.short_tmp()
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "FAKE_OUT": str(out)}
    monkeypatch.setattr(amdx, "_pf_supervisor_signals", lambda p: None)
    import subprocess
    try:
        amdx._codex_launch(str(exe), env, 0, "s3cret", "", None, cell={"home": str(home), "sock": os.path.join(sdir, "s")})
    finally:
        subprocess.run(["pkill", "-f", f"{exe} app-server"], check=False)
    assert victim.read_text() == "keep me\n" and not (home / "app-server.log").is_symlink()


def test_codex_is_checked_once_per_launch(monkeypatch):
    calls = []
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_DONE", {})
    monkeypatch.setattr(amdx, "_codex_preflight_check", lambda: calls.append(1) or "/opt/codex")
    assert amdx._codex_preflight() == amdx._codex_preflight() == "/opt/codex" and calls == [1]


# ---- 12-01: a Codex cell gets only its working environment (#2561's allow-list), --codex-env passes one more -----
def test_a_codex_cells_environment_carries_no_key_or_token(env, tmp_path, monkeypatch, capsys):
    seen = {}

    def supervise(hargv, cenv, proxy_argv, proxy_env, **kw):
        seen.update(env=dict(cenv))
        return 0
    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_VER", {"/opt/codex/codex": (0, 172, 0)})
    secret = "s3cret-value"
    base = dict(os.environ, GITHUB_TOKEN=secret, AWS_SECRET_ACCESS_KEY=secret, MY_TOOL_HOME="/opt/tool",
                OPENAI_API_KEY=secret, CODEX_API_KEY=secret, MISE_GITHUB_TOKEN=secret, A4SX_TOKEN=secret,
                AMDX_DEFAULT_HEADERS="Authorization: Bearer " + secret, LC_ALL="C", SSL_CERT_FILE="/etc/ca.pem")
    pre = {"name": "cx-one", "island": "isl", "mesh": None, "proxy_path": str(tmp_path / "ipc_proxy.py"),
           "sandbox": False, "config_path": None, "cfg": None, "rate": {}, "auto_allow": None,
           "harness": "codex", "codex_bin": "/opt/codex/codex", "codex_model": None, "codex_env": ("MY_TOOL_HOME",)}
    runner = [sys.executable, "-I", os.path.realpath(amdx.__file__), amdx.CODEX_CELL_RUN_CMD]
    assert amdx._ipc_launch(pre, runner, base, 4242, "the-proxy-secret", "upkey") == 0
    e = seen["env"]
    leaked = {k for k, v in e.items() if secret in v}
    assert not leaked, leaked
    assert e["MY_TOOL_HOME"] == "/opt/tool" and e["LC_ALL"] == "C" and e["SSL_CERT_FILE"] == "/etc/ca.pem"
    assert amdx.CODEX_KEY_ENV not in e and not any("the-proxy-secret" in v for v in e.values())   # #2716
    n = sum(1 for k in base if not amdx._grok_env_ok(k, ("MY_TOOL_HOME",)))
    assert amdx.CODEX_TEXT_ENV_DROPPED.format(n=n) in capsys.readouterr().err


@pytest.mark.parametrize("name", ["OPENAI_API_KEY", "CODEX_API_KEY", "A4SX_TOKEN", "AMDX_DEFAULT_HEADERS",
                                  "ANTHROPIC_API_KEY", "EMIT_TOKEN_FILE", "bad name"])
def test_codex_env_never_passes_a_sign_in(monkeypatch, name):
    import types as _t
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "codex")
    monkeypatch.setattr(amdx, "_codex_preflight", lambda: (_ for _ in ()).throw(AssertionError("went on")))
    monkeypatch.setattr(amdx, "_codex_flag_refusals", lambda a: None)
    a = _t.SimpleNamespace(harness="codex", cell="cx-one", new_cell=False, codex_env=[name], grok_ask_before_send=False,
                           mesh_isolated=False, seed_only=False, set_api_key=None, agent_host_fd=None)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(a)
    assert "--codex-env can't pass" in str(e.value) and "from Codex. Nothing was started." in str(e.value)


def test_the_codex_env_texts_are_the_approved_ones():
    assert amdx.CODEX_TEXT_ENV_DROPPED == ("a4sx passed Codex only its working environment; {n} other variables were "
                                           "not passed (pass one with --codex-env NAME).")
    assert amdx.CODEX_TEXT_ENV_REFUSED == ("not started: --codex-env can't pass {name}: a4sx keeps its own and other "
                                           "agents' sign-ins away from Codex. Nothing was started.")
