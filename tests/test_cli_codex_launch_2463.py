"""#2463 Track 2 b1: `A4SX_EXPERIMENTAL=codex a4sx launch --harness codex` (experimental, not as a cell yet).

a4sx starts `codex app-server` on a socket in a private overlay CODEX_HOME and the TUI as `codex --remote unix://…`.
The model goes through a4sx's reasoning proxy: the overlay's config.toml names the proxy's address and only the NAME
of the variable that holds the proxy's per-launch secret; only the app server gets that variable. No auth.json, ever.
The end-to-end tests use a fake `codex` (records its argv and environment)."""
from __future__ import annotations

import json
import os
import pathlib
import stat
import sys
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name, rel):
    return load_python_module(ROOT / rel, name, cache=False)


amdx = _load("amdx_codex_launch_2463", "cli/amdx.py")
REAL_SUPERVISOR = amdx._pf_supervisor_signals
ipc = _load("ipc_codex_launch_2463", "cli/ipc_proxy.py")

FAKE_CODEX = r"""#!{py}
import json, os, socket, sys, time
log = os.environ.get("FAKE_CODEX_LOG") or "/nonexistent"
# the version probe runs on an allow-list env (#2950, _agent_probe_env): the version comes from a file next to the fake
_vf = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "version")
ver = open(_vf).read().strip() if os.path.exists(_vf) else "0.172.0"
args = sys.argv[1:]
def rec(kind, **extra):
    with open(log, "a") as f:
        f.write(json.dumps({{"kind": kind, "argv": args, "env": dict(os.environ), **extra}}) + "\n")
if args == ["--version"]:
    if ver == "garbage":
        print("codex who knows")
    else:
        print("codex-cli " + ver)
    sys.exit(0)
if args[:2] == ["app-server", "--listen"]:
    rec("server", dirmode=oct(os.lstat(os.path.dirname(args[2][len("unix://"):])).st_mode & 0o777))
    if os.environ.get("FAKE_CODEX_NO_SOCKET"):
        time.sleep(30)
        sys.exit(0)
    path = args[2][len("unix://"):]
    s = socket.socket(socket.AF_UNIX)
    s.bind(path)
    os.chmod(path, 0o600)
    s.listen(1)
    time.sleep(60)   # until terminated
    sys.exit(0)
if args[:1] == ["--remote"]:
    rec("tui")
    sys.exit(int(os.environ.get("FAKE_CODEX_TUI_RC", "0")))
sys.exit(3)
"""


@pytest.fixture(autouse=True)
def _fresh_codex_check(monkeypatch):
    """Each test checks its own codex: the launch's once-only check (#2553) never carries over. The fake servers
    speak no WebSocket: the login over the socket (#2716) is stubbed (tests/test_cli_codex_proxy_key_env_2716.py)."""
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_DONE", {})
    monkeypatch.setattr(amdx, "_codex_app_login", lambda s, k, w: True)
    monkeypatch.setattr(amdx, "_codex_log_scrub", lambda h, k, w: True)   # no log DB in a fake server


def _write_fake_codex(path, body):
    if sys.platform == "win32":
        path.with_suffix(".py").write_text(body, encoding="utf-8")
        cmd = path.with_suffix(".cmd")
        cmd.write_text(f'@echo off\r\n"{sys.executable}" "%~dpn0.py" %*\r\nexit /b %ERRORLEVEL%\r\n',
                       encoding="utf-8")
        return cmd
    path.write_text(body)
    path.chmod(0o700)
    return path


@pytest.fixture
def fake(tmp_path, short_tmp_dir, monkeypatch):
    b = tmp_path / "bin"
    b.mkdir()
    exe = _write_fake_codex(b / "codex", FAKE_CODEX.format(py=sys.executable))
    log = tmp_path / "codex.log"
    monkeypatch.setenv("PATH", f"{b}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setenv("FAKE_CODEX_LOG", str(log))
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(short_tmp_dir))
    monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: str(short_tmp_dir))
    monkeypatch.setattr(amdx, "_pdeath_preexec", lambda: None)
    monkeypatch.setattr(amdx, "_pf_supervisor_signals", lambda child: None)

    def calls():
        return [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
    return types.SimpleNamespace(exe=str(exe), calls=calls, state=state)


# --- the gate ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("val,on", [(None, True), ("", True), ("codex", True), ("foo, CODEX ", True), ("0", False), ("false", False), ("off", False), ("-codex", False)])
def test_the_experimental_gate(monkeypatch, val, on):
    monkeypatch.delenv("A4SX_EXPERIMENTAL", raising=False)
    if val is not None:
        monkeypatch.setenv("A4SX_EXPERIMENTAL", val)
    assert amdx._codex_experimental() is on


def test_without_the_gate_codex_keeps_the_claude_only_refusal():
    assert "has no launcher yet" in amdx._launch_harness_refusal("codex")


# --- preflight -----------------------------------------------------------------------------------------------------

def test_codex_missing_gives_the_install_line(monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(SystemExit) as ei:
        amdx._codex_preflight()
    assert "Codex isn't installed here" in str(ei.value.code) and "npm install -g @openai/codex" in str(ei.value.code)


@pytest.mark.parametrize("ver,ok", [("0.142.4", True), ("0.172.0", True), ("1.0.0", True), ("0.142.3", False),
                                    ("0.99.9", False)])
def test_the_minimum_codex_version(fake, monkeypatch, ver, ok):
    (pathlib.Path(fake.exe).parent / "version").write_text(ver)
    if ok:
        assert amdx._codex_preflight() == fake.exe
    else:
        with pytest.raises(SystemExit) as ei:
            amdx._codex_preflight()
        assert f"Codex {ver} is older than 0.142.4" in str(ei.value.code) and "Nothing was started." in str(ei.value.code)


def test_an_unreadable_version_is_refused(fake, monkeypatch):
    (pathlib.Path(fake.exe).parent / "version").write_text("garbage")
    with pytest.raises(SystemExit) as ei:
        amdx._codex_preflight()
    assert "couldn't read the version" in str(ei.value.code)


def test_the_launchers_minimum_matches_the_proxys():
    assert amdx.CODEX_MIN_VERSION == ipc.CODEX_MIN_VERSION


# --- what Codex is given -------------------------------------------------------------------------------------------

def test_the_config_names_no_key_and_no_variable_holding_one():
    t = amdx._codex_config_toml(41234, "gpt-x")
    assert 'base_url = "http://127.0.0.1:41234"' in t and 'wire_api = "responses"' in t
    assert 'model = "gpt-x"' in t and 'model_provider = "a4sx"' in t
    assert "env_key" not in t and amdx.CODEX_KEY_ENV not in t   # #2716: the login comes over the socket
    assert "model =" not in amdx._codex_config_toml(41234, None)


def test_a4sx_names_are_kept_out_of_codexs_commands_by_pattern_and_the_login_stays_in_memory():
    # Omarchy VM, Codex 0.172.0: shell_snapshots/*.sh in the overlay held the app server's
    # `declare -x A4SX_CODEX_PROXY_KEY=…`; #2716: 0.142.4's exec_command ignores the policy, so the secret is in no
    # environment at all now, and the policy is a second layer
    import tomllib
    cfg = tomllib.loads(amdx._codex_config_toml(41234, None))
    assert set(cfg["shell_environment_policy"]["exclude"]) == {
        f"{p}*" for p in ("A4SX_", "AGENT_MDX_", "AMDX_") + amdx.ENV_RETIRED_PREFIXES}
    assert "set" not in cfg["shell_environment_policy"]   # b1 is no cell: no markers
    assert cfg["model_providers"]["a4sx"]["requires_openai_auth"] is True
    assert cfg["cli_auth_credentials_store"] == "ephemeral" and cfg["forced_login_method"] == "api"


def test_codex_env_has_no_credential(monkeypatch):
    env = {"PATH": "/bin", "ANTHROPIC_AUTH_TOKEN": "x", "OPENAI_API_KEY": "y", "CODEX_HOME": "/home/me/.codex",
           "EMIT_TOKEN_FILE": "/t", "OTHER": "has upstream-key-123 inside", amdx.CODEX_KEY_ENV: "old"}
    child = amdx._codex_child_env(env, "upstream-key-123", "/ov")
    assert child["CODEX_HOME"] == "/ov" and child["PATH"] == "/bin"
    for k in ("ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY", "EMIT_TOKEN_FILE", "OTHER", amdx.CODEX_KEY_ENV):
        assert k not in child
    assert "127.0.0.1" in child["NO_PROXY"]


# --- end to end with a fake codex ----------------------------------------------------------------------------------

def _run(fake, monkeypatch, **envs):
    for k, v in envs.items():
        monkeypatch.setenv(k, v)
    fake.logins = []   # #2716: the login over the socket (the fake server speaks no WebSocket): recorded
    monkeypatch.setattr(amdx, "_codex_app_login", lambda s, k, w: fake.logins.append((s, k)) or True)
    env = dict(os.environ, ANTHROPIC_AUTH_TOKEN="should-not-pass", OPENAI_API_KEY="nope")
    return amdx._codex_launch(fake.exe, env, 45678, "per-launch-secret", "upstream-key", "gpt-x")


def test_the_server_gets_the_secret_and_the_tui_does_not(fake, monkeypatch, capsys):
    assert _run(fake, monkeypatch) == 0
    server = [c for c in fake.calls() if c["kind"] == "server"][0]
    tui = [c for c in fake.calls() if c["kind"] == "tui"][0]
    home = server["env"]["CODEX_HOME"]
    assert not any("per-launch-secret" in v for c in (server, tui) for v in c["env"].values())   # #2716
    assert tui["env"]["CODEX_HOME"] == home
    assert fake.logins == [(server["argv"][2][len("unix://"):], "per-launch-secret")]   # its memory, over the socket
    for c in (server, tui):
        assert "ANTHROPIC_AUTH_TOKEN" not in c["env"] and "OPENAI_API_KEY" not in c["env"]
        assert "upstream-key" not in json.dumps(c["env"])
    sock = server["argv"][2][len("unix://"):]
    assert tui["argv"] == ["--remote", f"unix://{sock}"] and len(sock.encode()) < 100
    assert server["dirmode"] == "0o700"   # the socket's own directory, while the server ran
    err = capsys.readouterr().err
    assert "starting Codex 0.172.0 (experimental)" in err
    assert amdx.CODEX_TEXT_KEY_READABLE.format(where="this Codex session") in err   # #3004 B1


def test_the_overlay_is_private_and_never_holds_a_login(fake, monkeypatch):
    _run(fake, monkeypatch)
    home = [c for c in fake.calls() if c["kind"] == "server"][0]["env"]["CODEX_HOME"]
    assert pathlib.Path(home).is_relative_to(fake.state / "a4sx" / "codex")
    assert stat.S_IMODE(os.lstat(home).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(os.path.join(home, "config.toml")).st_mode) == 0o600
    names = set(os.listdir(home))
    assert "auth.json" not in names                       # neither copied nor linked
    assert not any(os.path.islink(os.path.join(home, n)) for n in names)
    assert "per-launch-secret" not in pathlib.Path(home, "config.toml").read_text()


def test_the_tuis_exit_code_is_the_launchs_and_the_server_is_stopped(fake, monkeypatch):
    assert _run(fake, monkeypatch, FAKE_CODEX_TUI_RC="7") == 7
    # the fake server would sleep 60 s: the launch returned, so it was terminated (no stray process left)
    import subprocess
    out = subprocess.run(["ps", "-eo", "args"], capture_output=True, text=True).stdout
    assert fake.exe + " app-server" not in out


def test_a_server_that_never_comes_up_is_said_and_stopped(fake, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "CODEX_SOCKET_WAIT_S", 1)
    assert _run(fake, monkeypatch, FAKE_CODEX_NO_SOCKET="1") == 1
    assert "app server didn't come up within 1 seconds" in capsys.readouterr().err
    assert not [c for c in fake.calls() if c["kind"] == "tui"]   # no TUI without its server


# --- Claude launches are unchanged ---------------------------------------------------------------------------------

def test_the_socket_and_its_dir_are_gone_after_the_launch(fake, monkeypatch):
    _run(fake, monkeypatch)
    sock = [c for c in fake.calls() if c["kind"] == "server"][0]["argv"][2][len("unix://"):]
    assert not os.path.lexists(sock) and not os.path.lexists(os.path.dirname(sock))


# --- every refusal names the fix (rule) ----------------------------------------------------------------------

@pytest.mark.parametrize("text,fix", [
    ("CODEX_TEXT_NEEDS_PROXY", "Drop --reasoning-proxy=off."),
    ("CODEX_TEXT_NOT_YET", "start again without it."),
    ("CODEX_TEXT_TOO_OLD", "then start again."),
    ("CODEX_TEXT_UNKNOWN_VER", "Check that `{exe} --version` runs, then start again."),
    ("CODEX_TEXT_NO_SOCKET", "look there, then start again."),
])
def test_each_refusal_names_its_fix(text, fix):
    assert fix in getattr(amdx, text)


# --- cmd_launch end to end (review of #2479): refusals before any side effect, defaults, Claude unchanged ----------

from tests.test_cli_default_profile_local_login import plain  # noqa: E402,F401
from tests.test_cli_mesh_registry import amdx as amdx_p  # noqa: E402  (the module `plain` patches)


@pytest.fixture
def cx(plain, monkeypatch):
    """`plain` with A4SX_EXPERIMENTAL=codex, an installed codex (preflight stubbed) and a recorded _codex_launch."""
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "codex")
    monkeypatch.setenv(amdx_p.ENV_PREFIX + "API_KEY", "own-key-1")
    monkeypatch.setattr(amdx_p, "_codex_preflight", lambda: "/opt/codex/bin/codex")
    started = []
    monkeypatch.setattr(amdx_p, "_codex_launch", lambda *a: started.append(a) or 0)
    monkeypatch.setattr(amdx_p, "_ipc_preflight", lambda *a, **k: pytest.fail("the ipc-proxy preflight ran"))
    monkeypatch.setattr(amdx_p, "_root_bypass_refused", lambda *a: pytest.fail("Claude Code's root rule was applied"))
    plain.started = started
    return plain


def _router_calls(p):
    return [c for c in p.calls if "router-token" in c[1]]


def test_the_headline_command_needs_no_proxy_flag(cx):
    assert amdx_p.cmd_launch(cx.ns(harness="codex", upstream="https://up.example")) == 0
    (exe, env, port, secret, key, model), = cx.started
    assert exe == "/opt/codex/bin/codex" and key == "own-key-1" and model is None and secret and port
    assert "argv" not in cx.seen                         # Claude Code was not started


def test_a_b1_launchs_login_refusal_is_said_after_its_proxy_closed(cx, monkeypatch):
    """#2716: the b1 launch says CODEX_TEXT_LOGIN_KEPT only once the reasoning proxy (in this process) is closed."""
    probe = {}

    def launch(exe, env, port, secret, key, model):
        probe["port"] = port
        amdx_p._CODEX_REFUSED[0] = (amdx_p.CODEX_RC_LOGIN_KEPT, "/ov/home")
        return amdx_p.CODEX_RC_LOGIN_KEPT
    monkeypatch.setattr(amdx_p, "_codex_launch", launch)
    lines = []

    class Err:
        def write(self, t):
            if "own log files" in t:
                import socket as _s
                try:
                    _s.create_connection(("127.0.0.1", probe["port"]), timeout=1).close()
                    lines.append("open")
                except OSError:
                    lines.append("closed")
            return len(t)

        def flush(self):
            pass
    monkeypatch.setattr(amdx_p.sys, "stderr", Err())
    assert amdx_p.cmd_launch(cx.ns(harness="codex", upstream="https://up.example")) == 1
    assert lines == ["closed"]


def test_the_model_shown_is_the_one_codex_gets(cx, capsys):
    cx.cfg(default={"model": "claude-opus-x"})
    amdx_p.cmd_launch(cx.ns(harness="codex", upstream="https://up.example", model=None))
    err = capsys.readouterr().err
    assert "model default in" in err and "claude-opus-x" not in err
    assert cx.started[0][5] is None


@pytest.mark.parametrize("kw,text", [
    ({"reasoning_proxy": "off"}, "Drop --reasoning-proxy=off."),
    ({"ipc_proxy": "on"}, "start again without --cell, --new-cell, --join, --mesh and --ipc-proxy"),
    ({"session": "my-base"}, "don't take a saved session (--a4sx-session) yet; start again without it."),
    ({"from_compact": "x"}, "don't take --from-compact yet"),
    ({"passthrough": ["--foo"]}, "don't take extra arguments after -- yet"),
])
def test_each_refusal_comes_before_any_token_and_names_the_fix(cx, kw, text):
    with pytest.raises(SystemExit) as ei:
        amdx_p.cmd_launch(cx.ns(harness="codex", upstream="https://up.example", **kw))
    assert text in str(ei.value.code) and str(ei.value.code).endswith("Nothing was started.")
    assert not cx.started and not _router_calls(cx)


def test_claude_codes_own_sign_in_is_refused_for_codex_with_the_fix(cx):
    with pytest.raises(SystemExit) as ei:            # no base_url, no router: the built-in local-login default
        amdx_p.cmd_launch(cx.ns(harness="codex"))
    msg = str(ei.value.code)
    assert "Codex can't use Claude Code's own sign-in" in msg and "profile --set use_router=true" in msg
    assert "--set harness=claude-code" not in msg and not cx.started


_REAL_ROOT_RULE = amdx_p._root_bypass_refused


def test_a_claude_launch_with_the_codex_gate_set_is_unchanged(cx, monkeypatch):
    applied = []
    monkeypatch.setattr(amdx_p, "_root_bypass_refused", lambda *a: applied.append(1) or _REAL_ROOT_RULE(*a))
    amdx_p.cmd_launch(cx.ns(upstream="https://up.example"))
    assert not cx.started and cx.seen["argv"][0] == "claude" and applied == [1]   # Claude Code's root rule still runs


def test_a_codex_launch_gives_no_push_hint_and_a_claude_launch_does(cx, monkeypatch):
    hints = []
    monkeypatch.setattr(amdx_p, "_hint", lambda *a, **k: hints.append(" ".join(map(str, a))))
    monkeypatch.setattr(amdx_p, "_root_bypass_refused", lambda *a: False)
    amdx_p.cmd_launch(cx.ns(harness="codex", upstream="https://up.example"))
    assert cx.started and not [h for h in hints if "push --latest" in h]
    amdx_p.cmd_launch(cx.ns(upstream="https://up.example"))
    assert [h for h in hints if "push --latest" in h]


@pytest.mark.parametrize("kw", [{"mesh": "msh_0123456789abcdef0123456789abcdef"}, {"ipc_proxy": "on"}])
def test_a_codex_mesh_or_ipc_launch_without_a_cell_is_refused_first_with_the_codex_fix(cx, monkeypatch, kw):
    for f in ("_cell_launch_prechecks", "_mesh_set_nondumpable", "_mesh_preflight"):
        monkeypatch.setattr(amdx_p, f, lambda *a, _f=f, **k: pytest.fail(f"{_f} ran"), raising=False)
    with pytest.raises(SystemExit) as ei:
        amdx_p.cmd_launch(cx.ns(harness="codex", **kw))
    msg = str(ei.value.code)
    assert "Codex doesn't run as a cell, in a mesh or with the ipc-proxy yet" in msg and "--mesh" in msg
    assert "harness=claude-code" not in msg and not cx.calls


@pytest.mark.parametrize("kw", [{"cell": "foo"}, {"new_cell": True}])
def test_b2_a_codex_cell_launch_passes_the_flag_checks(cx, monkeypatch, kw):
    """#2463 b2: --cell / --new-cell (typed --harness codex) go on to the cell's own checks."""
    reached = []
    monkeypatch.setattr(amdx_p, "_cell_launch_prechecks", lambda *a, **k: reached.append(1) or sys.exit("stop"),
                        raising=False)
    with pytest.raises(SystemExit):
        amdx_p.cmd_launch(cx.ns(harness="codex", **kw))
    assert amdx_p._CODEX_CELL[0] is True


@pytest.mark.parametrize("kw,what", [({"cell": "foo", "join": "-"}, "--join"), ({"cell": "foo", "env": ["X=1"]}, "--env")])
def test_b2_a_codex_cell_still_refuses_what_it_doesnt_take_yet(cx, monkeypatch, kw, what):
    with pytest.raises(SystemExit) as ei:
        amdx_p.cmd_launch(cx.ns(harness="codex", **kw))
    assert str(ei.value.code).endswith(amdx_p.CODEX_TEXT_NOT_YET.format(what=what)) and not cx.calls


def _mint_calls(p):
    return [c for c in p.calls if "router-token" in c[1] or "publish-targets" in c[1]]


@pytest.mark.parametrize("ok", [False, True])
def test_preflight_runs_before_the_router_token(cx, monkeypatch, ok):
    cx.answers["/library/profile"] = (200, {"profile": {"use_router": True}})
    monkeypatch.setattr(amdx_p, "_codex_preflight",
                        (lambda: "/opt/codex/bin/codex") if ok else (lambda: sys.exit("a4sx: preflight refused")))
    with pytest.raises(SystemExit) as ei:   # the mint answers 404 here: a launch that got that far stops there
        amdx_p.cmd_launch(cx.ns(harness="codex"))
    if ok:
        assert _mint_calls(cx)          # the setup does reach the mint ...
    else:
        assert str(ei.value.code) == "a4sx: preflight refused" and not _mint_calls(cx)   # ... never before preflight


# --- the server's process group, the socket folder, a4sx's own variables ------------------------------------------

WRAPPER_CODEX = r"""#!{py}
# an npm-style wrapper: the real server is a CHILD that ignores SIGTERM; only a group SIGKILL stops it
import os, signal, subprocess, sys, time
args = sys.argv[1:]
if args == ["--version"]:
    print("codex-cli 0.172.0"); sys.exit(0)
if args[:2] == ["app-server", "--listen"]:
    child = subprocess.Popen([sys.executable, "-c",
        "import signal,socket,sys,time,os;signal.signal(signal.SIGTERM,signal.SIG_IGN);"
        "s=socket.socket(socket.AF_UNIX);s.bind(sys.argv[1]);s.listen(1);"
        "open(sys.argv[2],'w').write(str(os.getpid()));time.sleep(120)", args[2][len("unix://"):],
        os.environ["FAKE_CHILD_PID"]])
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    child.wait(); sys.exit(0)
if args[:1] == ["--remote"]:
    sys.exit(0)
sys.exit(3)
"""


def test_a_wrapped_server_that_ignores_sigterm_is_stopped_with_its_child(fake, monkeypatch, tmp_path):
    exe = _write_fake_codex(tmp_path / "bin" / "codex", WRAPPER_CODEX.format(py=sys.executable))
    pidf = tmp_path / "child.pid"
    monkeypatch.setenv("FAKE_CHILD_PID", str(pidf))
    import time as _t
    t0 = _t.monotonic()
    assert amdx._codex_launch(str(exe), dict(os.environ), 45678, "s3cret", "up", None) == 0
    child = int(pidf.read_text())
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        _t.sleep(0.1)
    else:
        pytest.fail("the server's child outlived the launch")
    assert _t.monotonic() - t0 < 30


def test_a_socket_folder_that_isnt_private_is_refused_in_preflight(fake, monkeypatch):
    monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: "/tmp")   # the /tmp fallback: XDG_RUNTIME_DIR helps
    monkeypatch.setattr(amdx, "_codex_sock_base",
                        lambda: (_ for _ in ()).throw(amdx.ConfigError("refusing /tmp/a4sx-codex-0: owned by uid 7")))
    with pytest.raises(SystemExit) as ei:
        amdx._codex_preflight()
    msg = str(ei.value.code)
    assert "refusing /tmp/a4sx-codex-0: owned by uid 7, so Codex's socket can't be private there" in msg
    assert "Set XDG_RUNTIME_DIR to a private folder of yours" in msg and msg.endswith("Nothing was started.")


def test_an_overlay_folder_that_is_a_link_is_refused_in_preflight(fake, tmp_path):
    (fake.state / "a4sx").mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (fake.state / "a4sx" / "codex").symlink_to(elsewhere)
    with pytest.raises(SystemExit) as ei:
        amdx._codex_preflight()
    assert "not a real directory, so Codex's settings can't be private there" in str(ei.value.code)
    assert not list(elsewhere.iterdir())


def test_a4sx_sign_in_and_settings_variables_never_reach_codex():
    env = {"PATH": "/bin", "A4SX_SESSION": "bearer", "A4SX_API_KEY": "k", "AGENT_MDX_TOKEN": "t",
           "A4SX_EXPERIMENTAL": "codex", "HOME": "/h"}
    child = amdx._codex_child_env(env, "", "/ov")
    assert not [k for k in child if k.startswith(("A4SX_", "AGENT_MDX_"))]
    assert child["HOME"] == "/h"


def test_a_non_ascii_model_name_is_valid_toml():
    import tomllib
    assert tomllib.loads(amdx._codex_config_toml(1, "modèle-😀"))["model"] == "modèle-😀"
    assert tomllib.loads(amdx._codex_config_toml(1, 'a"b\nc'))["model"] == 'a"b\nc'


def test_windows_is_refused_with_the_way_that_works(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    with pytest.raises(SystemExit) as ei:
        amdx._codex_preflight()
    assert "Linux and macOS only for now; on Windows, run a4sx and Codex in WSL" in str(ei.value.code)


def test_a_codex_cell_is_refused_with_the_codex_fix(monkeypatch):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "codex")
    with pytest.raises(SystemExit) as ei:
        amdx._cell_premint_refusals(types.SimpleNamespace(harness="codex", env=None, session=None))
    assert "Codex doesn't run as a cell" in str(ei.value.code) and "harness=claude-code" not in str(ei.value.code)
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "0")
    with pytest.raises(SystemExit) as ei:   # with explicit opt-out (=0): unchanged
        amdx._cell_premint_refusals(types.SimpleNamespace(harness="codex", env=None, session=None))
    assert "has no launcher yet" in str(ei.value.code)


def test_a_wrapper_that_exits_on_sigterm_leaves_no_child(fake, monkeypatch, tmp_path):
    # the group's leader exits at once on SIGTERM; its child ignores it: only the final group SIGKILL stops the child
    exe = _write_fake_codex(tmp_path / "bin" / "codex", WRAPPER_CODEX.format(py=sys.executable).replace(
        "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n    child.wait()", "    child.wait()"))
    pidf = tmp_path / "child.pid"
    monkeypatch.setenv("FAKE_CHILD_PID", str(pidf))
    assert amdx._codex_launch(str(exe), dict(os.environ), 45678, "s3cret", "up", None) == 0
    child = int(pidf.read_text())
    import time as _t
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            return
        _t.sleep(0.1)
    os.kill(child, 9)
    pytest.fail("the server's child outlived the launch")


def test_the_signal_handlers_are_put_back_on_every_return(fake, monkeypatch):
    import signal
    mine = lambda *a: None   # noqa: E731
    old = {sg: signal.signal(sg, mine) for sg in (signal.SIGTERM, signal.SIGHUP)}
    try:
        _run(fake, monkeypatch)                                   # a normal launch
        assert all(signal.getsignal(sg) is mine for sg in old)
        monkeypatch.setattr(amdx, "CODEX_SOCKET_WAIT_S", 1)
        assert _run(fake, monkeypatch, FAKE_CODEX_NO_SOCKET="1") == 1   # the no-socket return
        assert all(signal.getsignal(sg) is mine for sg in old)
    finally:
        for sg, h in old.items():
            signal.signal(sg, h)


@pytest.mark.skipif(sys.platform == "win32", reason="SIGTERM terminates the Windows pytest host process")
def test_a_sigterm_while_the_server_starts_still_cleans_up(fake, monkeypatch):
    import signal, threading
    before = signal.getsignal(signal.SIGTERM)
    monkeypatch.setattr(amdx, "CODEX_SOCKET_WAIT_S", 10)
    timer = threading.Timer(1.0, lambda: os.kill(os.getpid(), signal.SIGTERM))
    timer.start()
    try:
        with pytest.raises(SystemExit) as ei:
            _run(fake, monkeypatch, FAKE_CODEX_NO_SOCKET="1")
    finally:
        timer.cancel()
    assert ei.value.code == 128 + signal.SIGTERM
    server = [c for c in fake.calls() if c["kind"] == "server"][0]
    sock = server["argv"][2][len("unix://"):]
    assert not os.path.lexists(os.path.dirname(sock))            # the socket's folder is gone
    out = __import__("subprocess").run(["ps", "-eo", "args"], capture_output=True, text=True).stdout
    assert f"{fake.exe} app-server --listen unix://{sock}" not in out   # and the server with it
    assert signal.getsignal(signal.SIGTERM) is before   # the handler from before the launch is back


def test_del_in_a_model_name_is_valid_toml():
    import tomllib
    assert tomllib.loads(amdx._codex_config_toml(1, "a\x7fb"))["model"] == "a\x7fb"


def test_a_signal_during_the_cleanup_waits_for_it_and_then_reaches_the_old_handler(fake, monkeypatch):
    # tmux kill / a closed terminal: HUP, then TERM, while the server is being stopped
    import signal, threading
    got = []
    mine = lambda signum, _f: got.append(signum)   # noqa: E731
    old = {sg: signal.signal(sg, mine) for sg in (signal.SIGTERM, signal.SIGHUP)}
    real_stop = amdx._codex_stop_group

    def stop_with_signals(server):
        # from another thread, as the kernel may pick the proxy's thread
        th = threading.Thread(daemon=True, target=lambda: (os.kill(os.getpid(), signal.SIGHUP), os.kill(os.getpid(), signal.SIGTERM)))
        th.start()
        th.join(5)
        assert not th.is_alive()
        import time as _t
        _t.sleep(0.2)
        real_stop(server)
    monkeypatch.setattr(amdx, "_codex_stop_group", stop_with_signals)
    try:
        assert _run(fake, monkeypatch) == 0          # the launch ends normally ...
        sock = [c for c in fake.calls() if c["kind"] == "server"][0]["argv"][2][len("unix://"):]
        assert not os.path.lexists(os.path.dirname(sock))   # ... with the whole cleanup done ...
        assert sorted(got) == sorted([signal.SIGHUP, signal.SIGTERM])   # ... then both signals, to the old handler
        assert all(signal.getsignal(sg) is mine for sg in old)
    finally:
        for sg, h in old.items():
            signal.signal(sg, h)


def test_a_read_only_state_folder_is_a_refusal_not_a_traceback(fake, monkeypatch):
    monkeypatch.setattr(amdx, "_codex_overlay_base", lambda: (_ for _ in ()).throw(PermissionError(13, "Permission denied", "/ro/a4sx")))
    with pytest.raises(SystemExit) as ei:
        amdx._codex_preflight()
    assert "so Codex's settings can't be private there. Make that folder a real folder of yours" in str(ei.value.code)


@pytest.mark.parametrize("rt,xdg", [("/tmp", True), ("/run/user/1000", False)])
def test_xdg_runtime_dir_is_named_only_where_it_helps(monkeypatch, rt, xdg):
    monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: rt)
    assert ("XDG_RUNTIME_DIR" in amdx._codex_private_dir_text(amdx.ConfigError("refusing x"), "socket")) is xdg


@pytest.mark.parametrize("kw", [{"reasoning_proxy": "off"}, {"session": "b"}, {"from_compact": "x"},
                                {"passthrough": ["--x"]}, {"mesh": "msh_x"}])
def test_flag_refusals_come_before_sign_in_and_onboarding(cx, monkeypatch, kw):
    cx.state.signed_in = False
    monkeypatch.setattr(amdx_p, "_load_lib", lambda: pytest.fail("the library was read"))
    with pytest.raises(SystemExit) as ei:
        amdx_p.cmd_launch(cx.ns(harness="codex", **kw))
    assert str(ei.value.code).endswith("Nothing was started.") and not cx.calls


@pytest.mark.skipif(sys.platform == "win32", reason="SIGTERM terminates the Windows pytest host process")
def test_a_second_signal_and_a_ctrl_c_during_the_cleanup_of_a_failed_start_dont_cut_it_short(fake, monkeypatch):
    # the dangerous phase: the server never came up (still before the TUI's supervisor), and while the group is
    # being stopped a SIGTERM and a Ctrl-C arrive. The whole cleanup runs; then the SIGTERM reaches the old handler
    # and the Ctrl-C is the usual KeyboardInterrupt.
    import signal
    got = []
    old = signal.signal(signal.SIGTERM, lambda signum, _f: got.append(signum))
    monkeypatch.setattr(amdx, "CODEX_SOCKET_WAIT_S", 1)
    real_stop = amdx._codex_stop_group
    stopped = []

    def stop_with_signals(server):
        os.kill(os.getpid(), signal.SIGTERM)
        os.kill(os.getpid(), signal.SIGINT)
        import time as _t
        _t.sleep(0.2)
        real_stop(server)
        stopped.append(server.poll() is not None)
    monkeypatch.setattr(amdx, "_codex_stop_group", stop_with_signals)
    try:
        with pytest.raises(KeyboardInterrupt):
            _run(fake, monkeypatch, FAKE_CODEX_NO_SOCKET="1")
        sock = [c for c in fake.calls() if c["kind"] == "server"][0]["argv"][2][len("unix://"):]
        assert stopped == [True] and not os.path.lexists(os.path.dirname(sock))
        assert got == [signal.SIGTERM]
        assert signal.getsignal(signal.SIGINT) is signal.default_int_handler
    finally:
        signal.signal(signal.SIGTERM, old)


def test_an_overlay_that_cant_be_made_after_preflight_is_a_refusal(fake, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_codex_overlay", lambda: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    assert _run(fake, monkeypatch) == 1
    assert "so Codex's settings can't be private there" in capsys.readouterr().err
    assert not fake.calls()   # nothing was started


def test_the_tuis_supervisor_takes_the_signals_and_sigint_is_put_back(fake, monkeypatch):
    # the real supervisor: Ctrl-C typed at the TUI must not stop a4sx (and the server) while the TUI runs
    import signal
    seen = []

    def spy(child):
        seen.append((child.args, signal.getsignal(signal.SIGINT)))
        real_sup(child)
        seen.append(signal.getsignal(signal.SIGINT))
    real_sup = REAL_SUPERVISOR
    monkeypatch.setattr(amdx, "_pf_supervisor_signals", spy)
    sentinel = lambda *a: None   # noqa: E731
    before = {sg: signal.signal(sg, sentinel) for sg in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    try:
        assert _run(fake, monkeypatch) == 0
        assert seen and seen[0][0][1] == "--remote"           # called with the TUI
        assert seen[-1] == signal.SIG_IGN                      # it ignores Ctrl-C while the TUI runs
        for sg in before:
            assert signal.getsignal(sg) is sentinel            # and every handler from before the launch is back
    finally:
        for sg, h in before.items():
            signal.signal(sg, h)


def test_a_noted_ctrl_c_is_given_last(fake, monkeypatch):
    import signal
    got = []
    old = signal.signal(signal.SIGHUP, lambda signum, _f: got.append(signum))
    real_stop = amdx._codex_stop_group

    def stop_with_signals(server):
        os.kill(os.getpid(), signal.SIGINT)
        os.kill(os.getpid(), signal.SIGHUP)
        import time as _t
        _t.sleep(0.2)
        real_stop(server)
    monkeypatch.setattr(amdx, "_codex_stop_group", stop_with_signals)
    try:
        with pytest.raises(KeyboardInterrupt):
            _run(fake, monkeypatch)
        assert got == [signal.SIGHUP]   # the SIGHUP reached its handler before the Ctrl-C's KeyboardInterrupt
    finally:
        signal.signal(signal.SIGHUP, old)
