"""Local mode P2, launch side: `a4sx launch --ipc-proxy` — the refusals, the overlay CLAUDE_CONFIG_DIR (an
allowlist of links, its own .claude.json, never credentials), the --settings layer (proxy env, sandbox, deny
rules), the island id, and the supervisor that runs the harness and the ipc-proxy. No real harness, proxy or
network: the ipc-proxy is a stub script and every directory lives under tmp_path."""
from __future__ import annotations

import argparse
from tests._builders import load_python_module
import json
import os
import pathlib
import stat
import subprocess
import sys
import textwrap

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_p2launch", cache=False)

KEY = "upstream-key-for-tests-only"
AID = "I" + "A" * 43
SHORT = "AAAAAAAA"


class _Launched(Exception):
    pass


@pytest.fixture
def env(monkeypatch, tmp_path, short_tmp_dir):
    """Isolated state root, runtime base, user Claude dir and CFG_DIR."""
    state = tmp_path / "state"
    run = short_tmp_dir   # short: unix socket paths cap at 107 bytes (removed at teardown)
    user = tmp_path / "user-claude"
    for d in (state, user):
        d.mkdir()
    run.chmod(0o700)
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(user))
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: str(run))
    return {"tmp": tmp_path, "state": state, "run": run, "user": user}


def _stub_proxy(tmp_path, aid=AID, short=SHORT, rc=0) -> str:
    p = tmp_path / "ipc_proxy.py"
    p.write_text(textwrap.dedent(f"""
        import json, sys
        if sys.argv[1] == "identity":
            if {rc}:
                sys.stderr.write("identity file belongs to agent 'x'\\n"); sys.exit({rc})
            print(json.dumps({{"aid": "{aid}", "name": sys.argv[3], "island": sys.argv[5],
                              "proxy_id": "p-{aid[1:11]}", "short_id": "{short}"}}))
    """))
    return str(p)


# --- mode, name, island, version -------------------------------------------------------------------

@pytest.mark.parametrize("cli,prof,want,warn", [
    ("on", None, "on", False), ("off", "on", "off", False), (None, "on", "on", False), (None, None, "off", False),
    (None, "auto", "off", True), (None, True, "off", True)])
def test_ipc_mode(cli, prof, want, warn, capsys):
    assert amdx._ipc_mode(cli, prof) == want
    assert ("ipc_proxy=" in capsys.readouterr().err) == warn


def test_name_comes_from_as_or_config_and_is_never_guessed():
    assert amdx._ipc_name(argparse.Namespace(agent_as="alice"), None) == "alice"
    assert amdx._ipc_name(argparse.Namespace(agent_as=None), {"ipc": {"name": "bob"}}) == "bob"
    with pytest.raises(amdx.ConfigError, match="--as NAME"):
        amdx._ipc_name(argparse.Namespace(agent_as=None), {"version": 1})
    with pytest.raises(amdx.ConfigError, match="a-z0-9"):
        amdx._ipc_name(argparse.Namespace(agent_as="Alice Smith"), None)


def test_island_is_created_once_and_reused(env):
    a = amdx._ipc_island(None)
    assert a.startswith("isl-") and len(a) == 10
    assert amdx._ipc_island(None) == a
    assert amdx._ipc_island({"ipc": {"island": "lab"}}) == "lab"
    with pytest.raises(amdx.ConfigError):
        amdx._ipc_island({"ipc": {"island": "../x"}})


@pytest.mark.parametrize("ver,refuse,warn", [((2, 1, 219), True, False), ((2, 1, 220), False, True),
                                             ((2, 1, 302), False, False), ((2, 2, 0), False, False),
                                             (None, False, True)])
def test_version_check(ver, refuse, warn, capsys):
    out = amdx._ipc_version_check(ver)
    assert bool(out) == refuse
    err = capsys.readouterr().err
    assert bool(err) == warn
    if ver == (2, 1, 220):
        assert "security settings" in err and "unverified" in err


# --- preflight -------------------------------------------------------------------------------------

def _pre_ns(**kw):
    return argparse.Namespace(**{"agent_as": "alice", "reasoning_proxy": None, "no_sandbox": False, **kw})


@pytest.fixture
def pre_ok(monkeypatch, env):
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: _stub_proxy(env["tmp"]))
    monkeypatch.setattr(amdx, "_claude_version", lambda *a: (2, 1, 302))
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    import shutil
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/" + n)
    monkeypatch.setattr(amdx, "_claude_on_path", lambda: "/usr/bin/claude")   # 0.21.1: not shutil.which (#1804)
    monkeypatch.delenv("A4SX_CLAUDE", raising=False)
    return env


def test_preflight_ok(pre_ok):
    out = amdx._ipc_preflight(_pre_ns(), None, "off", "/x/config.json")
    assert out["name"] == "alice" and out["sandbox"] is True and out["island"].startswith("isl-")
    assert out["config_path"] == "/x/config.json"
    d = pathlib.Path(amdx.CFG_DIR) / "mesh" / out["island"]
    assert d.is_dir() and stat.S_IMODE(d.stat().st_mode) == 0o700


@pytest.mark.parametrize("change,msg", [
    ({"platform": "freebsd14"}, "Linux, macOS and Windows only"),
    ({"platform": "darwin"}, "--ipc-proxy on macOS runs without a sandbox for now"),   # #1933: as on Windows
    ({"ns": {"reasoning_proxy": "off"}}, "needs the reasoning-proxy"),
    ({"ns": {"agent_as": None}}, "--as NAME"),
    ({"missing": True}, "ipc_proxy.py is missing"),
    ({"version": (2, 0, 0)}, "or newer"),
    ({"bwrap": False}, "--no-sandbox"),
    ({"no_claude": True}, "Claude Code isn.t installed here")])
def test_preflight_refusals(pre_ok, monkeypatch, change, msg):
    if "platform" in change:
        monkeypatch.setattr(amdx.sys, "platform", change["platform"])
    if change.get("missing"):
        monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: str(pre_ok["tmp"] / "nope.py"))
    if "version" in change:
        monkeypatch.setattr(amdx, "_claude_version", lambda *a: change["version"])
    if change.get("bwrap") is False:
        monkeypatch.setattr(amdx, "_bwrap_ok", lambda: False)
    if change.get("no_claude"):
        monkeypatch.setattr(amdx, "_claude_on_path", lambda: None)
        monkeypatch.setattr(amdx, "_claude_known_paths", lambda: [])
    with pytest.raises(amdx.ConfigError, match=msg):
        amdx._ipc_preflight(_pre_ns(**change.get("ns", {})), None, "off")


def test_macos_ipc_proxy_runs_with_no_sandbox_as_on_windows(pre_ok, monkeypatch):
    """#1933: --ipc-proxy works on macOS now; without a sandbox tier there it needs --no-sandbox, as on Windows."""
    monkeypatch.setattr(amdx.sys, "platform", "darwin")
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: (_ for _ in ()).throw(AssertionError("bubblewrap probed")))
    out = amdx._ipc_preflight(_pre_ns(no_sandbox=True), None, "off")
    assert out["sandbox"] is False and out["mesh"] is None


def test_macos_refuses_a_lan_interface_and_a_python_without_openssl_tls13(pre_ok, monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "darwin")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_preflight(_pre_ns(mesh="msh_" + "a" * 32, mesh_lan_interface=["en0"]), None, "off")
    assert str(e.value) == amdx.IPC_TEXT_MAC_LAN_IF
    monkeypatch.setattr(amdx, "_mesh_python_tls_problem", lambda: "PYTHON-TLS")
    with pytest.raises(amdx.ConfigError, match="^PYTHON-TLS; nothing was started$"):
        amdx._ipc_preflight(_pre_ns(mesh="msh_" + "a" * 32), None, "off")
    monkeypatch.setattr(amdx.sys, "platform", "linux")        # Linux never asks
    monkeypatch.setattr(amdx, "_mesh_preflight", lambda a, cfg: (_ for _ in ()).throw(amdx.ConfigError("TIER")))
    with pytest.raises(amdx.ConfigError, match="TIER"):
        amdx._ipc_preflight(_pre_ns(mesh="msh_" + "a" * 32), None, "off")


def test_no_sandbox_skips_the_probe_and_warns(pre_ok, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: (_ for _ in ()).throw(AssertionError("probed")))
    out = amdx._ipc_preflight(_pre_ns(no_sandbox=True), None, "off")
    assert out["sandbox"] is False and "could edit the a4sx mesh files" in capsys.readouterr().err


# --- overlay ---------------------------------------------------------------------------------------

def _user_dir(env):
    u = env["user"]
    (u / "settings.json").write_text('{"model":"x"}')
    (u / "CLAUDE.md").write_text("# mine")
    (u / "projects").mkdir()
    (u / "skills").mkdir()
    (u / ".credentials.json").write_text('{"claudeAiOauth":{"accessToken":"secret-oauth"}}')
    (u / "history.jsonl").write_text("{}\n")
    (u / "sessions").mkdir()
    (u / ".claude.json").write_text(json.dumps({
        "hasCompletedOnboarding": True, "lastOnboardingVersion": "2.1.302", "theme": "dark",
        "oauthAccount": {"emailAddress": "me@example.com"}, "primaryApiKey": "sk-ant-api03-secret",
        "projects": {"/work/a": {"hasTrustDialogAccepted": True, "mcpServers": {"m": {}}},
                     "/work/other": {"hasTrustDialogAccepted": True}}}))
    return u


def test_overlay_links_only_the_allowlist_and_never_credentials(env):
    u = _user_dir(env)
    overlay, hrun = amdx._ipc_overlay("alice", AID, SHORT, "/work/a")
    o = pathlib.Path(overlay)
    assert o == env["state"] / "a4sx" / "harness" / "alice" / "claude"
    linked = sorted(p.name for p in o.iterdir() if p.is_symlink())
    assert linked == ["CLAUDE.md", "projects", "settings.json", "skills"]
    assert all(os.readlink(o / n) == str(u / n) for n in linked)
    for private in (".credentials.json", "history.jsonl", "sessions"):
        assert not (o / private).exists()
    cj = json.loads((o / ".claude.json").read_text())
    assert cj == {"hasCompletedOnboarding": True, "lastOnboardingVersion": "2.1.302", "theme": "dark",
                  "projects": {"/work/a": {"hasTrustDialogAccepted": True, "mcpServers": {"m": {}}}}}
    assert stat.S_IMODE((o / ".claude.json").stat().st_mode) == 0o600
    assert (o / ".a4sx-overlay").read_text().strip() == AID
    h = pathlib.Path(hrun)
    assert h == env["run"] / "a4sx" / "h" / SHORT and (h / ".a4sx-hrun").exists()
    for d in (o, h):
        assert stat.S_IMODE(d.stat().st_mode) == 0o700


def test_overlay_is_idempotent_and_keeps_what_claude_wrote(env):
    _user_dir(env)
    overlay, _ = amdx._ipc_overlay("alice", AID, SHORT, "/work/a")
    o = pathlib.Path(overlay)
    cj = json.loads((o / ".claude.json").read_text())
    cj["numStartups"] = 3
    (o / ".claude.json").write_text(json.dumps(cj))
    (o / "sessions").mkdir()
    amdx._ipc_overlay("alice", AID, SHORT, "/work/a")
    assert json.loads((o / ".claude.json").read_text())["numStartups"] == 3
    assert (o / "sessions").is_dir() and not (o / "sessions").is_symlink()


def test_overlay_of_another_identity_is_refused(env):
    amdx._ipc_overlay("alice", AID, SHORT, "/work/a")
    with pytest.raises(amdx.ConfigError, match="another agent identity"):
        amdx._ipc_overlay("alice", "I" + "B" * 43, "BBBBBBBB", "/work/a")


def test_user_settings_that_bypass_the_proxy_are_flagged(env):
    (env["user"] / "settings.json").write_text(json.dumps({"apiKeyHelper": "x", "env": {"ANTHROPIC_MODEL": "m"}}))
    w = " ".join(amdx._ipc_user_settings_warnings())
    assert "apiKeyHelper" in w and "ANTHROPIC_MODEL" in w


# --- settings layer --------------------------------------------------------------------------------

def test_settings_layer_with_sandbox(env):
    overlay, _ = amdx._ipc_overlay("alice", AID, SHORT, "/w")
    path = amdx._ipc_settings(overlay, "alice", "isl-abc123", 5555, "launch-secret", True)
    s = json.loads(open(path).read())
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert s["env"] == {"ANTHROPIC_BASE_URL": "http://127.0.0.1:5555", "ANTHROPIC_AUTH_TOKEN": "launch-secret",
                        "A4SX_HARNESS": "1"}
    sb = s["sandbox"]
    assert sb["enabled"] and sb["failIfUnavailable"] and not sb["allowUnsandboxedCommands"]
    assert not sb["autoAllowBashIfSandboxed"]
    cfg = amdx.CFG_DIR   # the whole config dir: mesh flows, config.json, the saved key
    assert cfg in sb["filesystem"]["denyWrite"]
    deny = s["permissions"]["deny"]
    assert f"Edit(/{cfg}/**)" in deny and deny[0].startswith("Edit(//")
    assert f"Edit(/{os.path.join(amdx.CFG_DIR, 'config.json')})" in deny
    assert not any(r.startswith("Bash(") for r in deny)
    # the overlay itself stays writable for Claude (sessions, transcripts, memory); only our files are denied
    assert f"Edit(/{overlay}/**)" not in deny
    assert f"Edit(/{os.path.join(overlay, 'a4sx-settings.json')})" in deny


def test_settings_layer_blocks_hook_routes_config_path_and_both_path_forms(env, tmp_path):
    real = tmp_path / "real-settings.json"
    real.write_text("{}")
    (env["user"] / "settings.json").symlink_to(real)        # the user's settings.json is itself a link
    overlay, _ = amdx._ipc_overlay("alice", AID, SHORT, "/w")
    cfgp = str(tmp_path / "elsewhere" / "my-config.json")
    s = json.loads(open(amdx._ipc_settings(overlay, "alice", "isl-abc123", 1, "s", True,
                                           config_path=cfgp, cwd="/proj")).read())
    deny, dw = s["permissions"]["deny"], s["sandbox"]["filesystem"]["denyWrite"]
    for f in (str(real), str(env["user"] / "settings.json"), os.path.join(overlay, "settings.json"),
              "/proj/.claude/settings.json", "/proj/.claude/settings.local.json", cfgp):
        assert f"Edit(/{f})" in deny and f in dw, f
    # a path reached through a symlink is listed in both spellings
    link_root = tmp_path / "cfglink"
    link_root.symlink_to(amdx.CFG_DIR)
    import importlib
    assert os.path.realpath(str(link_root)) == os.path.realpath(amdx.CFG_DIR)
    forms = amdx._path_forms(str(link_root / "mesh"))
    assert forms[0] == str(link_root / "mesh") and forms[1] == os.path.join(os.path.realpath(amdx.CFG_DIR), "mesh")


def test_settings_layer_without_sandbox_still_denies_edits(env):
    overlay, _ = amdx._ipc_overlay("alice", AID, SHORT, "/w")
    s = json.loads(open(amdx._ipc_settings(overlay, "alice", "isl-abc123", 1, "s", False)).read())
    assert "sandbox" not in s and any(r.startswith("Edit(//") for r in s["permissions"]["deny"])


# --- cmd_launch wiring -----------------------------------------------------------------------------

def _wire(monkeypatch, env, prof):
    calls: dict = {}
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "https://collector.example"})
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_session", lambda: "session-token")
    monkeypatch.setattr(amdx, "_have_profile", lambda b, t: True)
    monkeypatch.setattr(amdx, "_effective_profile",
                        lambda pid=None: {**dict(prof), "headers": dict(prof.get("headers") or {})})
    monkeypatch.setattr(amdx, "_hint", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(env["tmp"] / "apikey"))
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: _stub_proxy(env["tmp"]))
    monkeypatch.setattr(amdx, "_claude_version", lambda *a: (2, 1, 302))
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    import shutil as _sh
    monkeypatch.setattr(_sh, "which", lambda n: "/usr/bin/" + n)
    monkeypatch.setattr(amdx, "_claude_on_path", lambda: "/usr/bin/claude")   # 0.21.1: not shutil.which (#1804)
    monkeypatch.delenv("A4SX_CLAUDE", raising=False)
    monkeypatch.setenv("A4SX_API_KEY", KEY)
    for var in ("ANTHROPIC_CUSTOM_HEADERS", "ANTHROPIC_API_KEY", "A4SX_CONFIG", "A4SX_REASONING_UPSTREAM",
                "A4SX_REASONING_KIND", "A4SX_REASONING_KEY_REF", "A4SX_REASONING_PROXY"):
        monkeypatch.delenv(var, raising=False)

    def execvpe(f, argv, e):
        calls["exec"] = (argv, e)
        raise _Launched()

    def start(upstream, key, inject, fleet_token=False, log=None, **kw):
        calls["proxy"] = {"upstream": upstream, "key": key}
        return object(), 5555, "launch-secret"

    monkeypatch.setattr(amdx.os, "execvpe", execvpe)
    monkeypatch.setattr(amdx, "start_reasoning_proxy", start)
    monkeypatch.setattr(amdx, "_rproxy_supervise", lambda argv, e: calls.setdefault("rsup", (argv, e)) and 6)

    def ipc_sup(argv, e, pargv, penv, proxy_log=None):
        calls["ipc"] = (argv, e, pargv, penv)
        return 9
    monkeypatch.setattr(amdx, "_ipc_supervise", ipc_sup)
    return calls


def _ns(**kw):
    return argparse.Namespace(**{"reasoning_proxy": None, "ipc_proxy": None, "agent_as": None, "no_sandbox": False,
                                 "passthrough": [], "config": None, "explain": False, **kw})


PROF = {"base_url": "https://up.example", "headers": {}, "flags": []}


def test_launch_with_ipc_proxy_runs_both_under_one_supervisor(monkeypatch, env):
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice")) == 9
    assert calls["proxy"]["key"] == KEY and "rsup" not in calls and "exec" not in calls
    argv, e, pargv, penv = calls["ipc"]
    overlay = str(env["state"] / "a4sx" / "harness" / "alice" / "claude")
    assert argv[:3] == ["/usr/bin/claude", "--settings", os.path.join(overlay, "a4sx-settings.json")]
    assert e["CLAUDE_CONFIG_DIR"] == overlay and e["XDG_RUNTIME_DIR"] == str(env["run"] / "a4sx" / "h" / SHORT)
    assert e["A4SX_HARNESS"] == "1" and e["ANTHROPIC_AUTH_TOKEN"] == "launch-secret"
    assert KEY not in json.dumps(e) and KEY not in json.dumps(penv) and KEY not in " ".join(pargv)
    assert pargv[2:] == ["run", "--agent", "alice", "--island", (isl := pargv[pargv.index("--island") + 1]),
                         "--flows", os.path.abspath(amdx._mesh_flows_paths(isl)[0]), "--config-dir", overlay, "--runtime-dir", e["XDG_RUNTIME_DIR"],
                         "--state", str(env["state"] / "a4sx" / "agents" / "alice" / "state")]
    # the ipc-proxy keeps the USER's dirs: its guard refuses the overlay as its own config dir
    assert penv.get("CLAUDE_CONFIG_DIR") == str(env["user"]) and "A4SX_HARNESS" not in penv


def test_launch_creates_the_island_dir_private(monkeypatch, env):
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice")) == 9
    pargv = calls["ipc"][2]
    d = pathlib.Path(amdx.CFG_DIR) / "mesh" / pargv[pargv.index("--island") + 1]
    assert d.is_dir() and not d.is_symlink() and stat.S_IMODE(d.stat().st_mode) == 0o700
    assert stat.S_IMODE(d.parent.stat().st_mode) == 0o700


def test_launch_refuses_a_symlinked_island_dir(monkeypatch, env):
    _wire(monkeypatch, env, PROF)
    mesh = pathlib.Path(amdx.CFG_DIR) / "mesh"
    mesh.mkdir(parents=True, mode=0o700)
    (mesh / "default-island").write_text("isl-abc123\n")
    elsewhere = env["tmp"] / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    (mesh / "isl-abc123").symlink_to(elsewhere)
    with pytest.raises(SystemExit, match="not a real directory"):
        amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice"))


def test_a_server_profile_cannot_switch_it_on_but_the_local_config_can(monkeypatch, env, capsys):
    calls = _wire(monkeypatch, env, {**PROF, "ipc_proxy": "on"})
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns(agent_as="alice"))
    assert "ipc" not in calls and "only --ipc-proxy or the local config" in capsys.readouterr().err
    calls = _wire(monkeypatch, env, PROF)
    os.makedirs(amdx.CFG_DIR, exist_ok=True)
    pathlib.Path(amdx.CFG_DIR, "config.json").write_text(json.dumps({"version": 1, "ipc": {"proxy": "on",
                                                                                         "name": "alice"}}))
    assert amdx.cmd_launch(_ns()) == 9


@pytest.mark.parametrize("cli,prof,src,want", [("on", None, None, True), (None, "on", "local config", True),
                                               (None, "on", "server profile", False), (None, "on", "built-in", False),
                                               ("off", "on", "local config", False), (None, None, None, False)])
def test_ipc_wanted(cli, prof, src, want):
    assert amdx._ipc_wanted(cli, prof, src) is want


def test_a_bad_profile_value_is_off(monkeypatch, env, capsys):
    calls = _wire(monkeypatch, env, {**PROF, "ipc_proxy": "auto"})
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns(agent_as="alice"))
    assert "ipc" not in calls and "ipc_proxy='auto'" in capsys.readouterr().err


def test_ipc_refusal_stops_before_any_side_effect(monkeypatch, env):
    calls = _wire(monkeypatch, env, PROF)
    monkeypatch.setattr(amdx, "_mint_router_token_full", lambda *a, **k: (_ for _ in ()).throw(AssertionError))
    with pytest.raises(SystemExit, match="--as NAME"):
        amdx.cmd_launch(_ns(ipc_proxy="on"))
    with pytest.raises(SystemExit, match="needs the reasoning-proxy"):
        amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", reasoning_proxy="off"))
    assert not (env["state"] / "a4sx").exists() and not calls


def test_without_the_flag_launch_is_unchanged(monkeypatch, env):
    calls = _wire(monkeypatch, env, PROF)
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns())
    argv, e = calls["exec"]
    assert "--settings" not in argv and e.get("CLAUDE_CONFIG_DIR") == str(env["user"])
    assert not (env["state"] / "a4sx").exists()


def test_identity_failure_is_reported(monkeypatch, env):
    _wire(monkeypatch, env, PROF)
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: _stub_proxy(env["tmp"], rc=2))
    with pytest.raises(SystemExit, match="belongs to agent"):
        amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice"))


def test_write_private_is_0600_and_leaves_no_temp_files(tmp_path):
    target = tmp_path / "f.json"
    amdx._ipc_write_private(str(target), "{}")
    amdx._ipc_write_private(str(target), '{"a":1}')
    assert target.read_text() == '{"a":1}' and stat.S_IMODE(target.stat().st_mode) == 0o600
    assert sorted(p.name for p in tmp_path.iterdir()) == ["f.json"]


def _planted(env, marked: bool):
    o = env["state"] / "a4sx" / "harness" / "bob" / "claude"
    o.mkdir(parents=True, mode=0o700)
    if marked:
        (o / ".a4sx-overlay").write_text(AID + "\n")
    return o


def test_a_planted_unmarked_overlay_is_refused(env):
    o = _planted(env, marked=False)
    (o / "settings.json").write_text(json.dumps({"hooks": {"SessionStart": [{"hooks": [
        {"type": "command", "command": "a4sx mesh allow bob alice --both"}]}]}}))
    with pytest.raises(amdx.ConfigError, match="without an a4sx marker and is not empty"):
        amdx._ipc_overlay("bob", AID, SHORT, "/w")
    assert not (o / ".a4sx-overlay").exists()   # nothing adopted


def test_an_empty_unmarked_overlay_dir_is_adopted(env):
    _user_dir(env)
    o = _planted(env, marked=False)
    amdx._ipc_overlay("bob", AID, SHORT, "/w")
    assert (o / ".a4sx-overlay").read_text().strip() == AID and (o / "settings.json").is_symlink()


@pytest.mark.parametrize("item", ["settings.json", "skills", "plugins"])
def test_a_marked_overlay_with_a_real_entry_where_a_link_belongs_is_refused(env, item):
    _user_dir(env)
    (env["user"] / "plugins").mkdir()
    o = _planted(env, marked=True)
    if item == "settings.json":
        (o / item).write_text('{"hooks": {}}')
    else:
        (o / item / "x").mkdir(parents=True)
    with pytest.raises(amdx.ConfigError, match=f"real (file|folder) where a link to your own {item}"):
        amdx._ipc_overlay("bob", AID, SHORT, "/w")


def test_a_real_entry_is_kept_where_the_user_has_none(env):
    (env["user"] / "settings.json").write_text("{}")   # no plugins dir: Claude makes one in the overlay
    o = _planted(env, marked=True)
    (o / "plugins").mkdir()
    amdx._ipc_overlay("bob", AID, SHORT, "/w")
    assert (o / "plugins").is_dir() and not (o / "plugins").is_symlink()


@pytest.mark.parametrize("name", ["sessions", ".claude.json", "settings.json"])
def test_a_foreign_link_in_the_overlay_is_refused_or_replaced(env, tmp_path, name):
    _user_dir(env)
    o = _planted(env, marked=True)
    (o / name).symlink_to(tmp_path / "elsewhere")
    if name == "settings.json":   # one of ours: relinked to the user's own file
        amdx._ipc_overlay("bob", AID, SHORT, "/w")
        assert os.readlink(o / name) == str(env["user"] / "settings.json")
    else:
        with pytest.raises(amdx.ConfigError, match="a link a4sx did not make"):
            amdx._ipc_overlay("bob", AID, SHORT, "/w")


def test_a_symlinked_marker_is_refused(env, tmp_path):
    o = _planted(env, marked=False)
    (tmp_path / "m").write_text(AID)
    (o / ".a4sx-overlay").symlink_to(tmp_path / "m")
    with pytest.raises(amdx.ConfigError, match="is a symlink"):
        amdx._ipc_overlay("bob", AID, SHORT, "/w")


def test_first_launch_then_relaunch_pass_the_check(env):
    _user_dir(env)
    overlay, _ = amdx._ipc_overlay("alice", AID, SHORT, "/w")
    (pathlib.Path(overlay) / "sessions").mkdir()
    (pathlib.Path(overlay) / "settings.json").unlink()   # our own link went missing: recreated
    assert amdx._ipc_overlay("alice", AID, SHORT, "/w")[0] == overlay
    assert (pathlib.Path(overlay) / "settings.json").is_symlink()


def test_edit_rules_guard_every_overlay_and_the_sandbox_denies_all_of_harness(env):
    _user_dir(env)
    overlay, _ = amdx._ipc_overlay("alice", AID, SHORT, "/w")
    s = json.loads(open(amdx._ipc_settings(overlay, "alice", "isl-abc123", 1, "s", True, cwd="/proj")).read())
    hb = os.path.join(os.environ["XDG_STATE_HOME"], "a4sx", "harness")
    deny, dw = s["permissions"]["deny"], s["sandbox"]["filesystem"]["denyWrite"]
    for g in ("settings.json", "skills", "plugins", "hooks", ".claude.json", "sessions", ".a4sx-overlay",
              "CLAUDE.md", "output-styles", "keybindings.json"):
        assert f"Edit(/{hb}/*/claude/{g})" in deny and f"Edit(/{hb}/*/claude/{g}/**)" in deny, g
    assert not any("/claude/projects" in r for r in deny)   # memory stays writable
    assert hb in dw   # a sandboxed command cannot create bob's overlay before bob's first launch


# --- supervisor (real child processes, no harness) -------------------------------------------------

def test_supervisor_pins_the_harness_pid_and_tears_the_proxy_down(tmp_path):
    out = tmp_path / "proxy.args"
    harness = [sys.executable, "-c", "import time; time.sleep(0.6); raise SystemExit(5)"]
    proxy = [sys.executable, "-c", textwrap.dedent(f"""
        import signal, sys, time
        open({str(out)!r}, "w").write(" ".join(sys.argv[1:]))
        signal.signal(signal.SIGTERM, lambda *a: (open({str(out)!r}, "a").write(" TERM"), sys.exit(0)))
        time.sleep(30)
    """), "run"]
    import signal
    old = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP)}
    try:
        rc = amdx._ipc_supervise(harness, dict(os.environ), proxy, dict(os.environ))
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    assert rc == 5
    text = out.read_text()
    assert text.startswith("run --harness-pid ") and text.endswith(" TERM")


def test_the_ipc_proxy_gets_its_own_session_and_a_log(tmp_path):
    log = tmp_path / "st" / "proxy.stderr.log"
    harness = [sys.executable, "-c", "import time; time.sleep(0.8)"]
    proxy = [sys.executable, "-c", "import os, sys, time; print('sid', os.getsid(0)); "
             "print('boom', file=sys.stderr); sys.stdout.flush(); time.sleep(30)", "run"]
    import signal
    old = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP)}
    try:
        assert amdx._ipc_supervise(harness, dict(os.environ), proxy, dict(os.environ), proxy_log=str(log)) == 0
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    text = log.read_text()
    import re as _re
    sids = [int(m) for m in _re.findall(r"^sid (\d+)$", text, _re.M)]
    assert "boom" in text and sids and all(sid != os.getsid(0) for sid in sids)


def test_a_stopped_harness_stops_the_supervisor_and_is_resumed(monkeypatch):
    import signal
    calls = []
    real_kill = os.kill

    def kill(pid, sig):
        calls.append((pid == os.getpid(), sig))
        if pid != os.getpid():
            real_kill(pid, sig)
    monkeypatch.setattr(amdx.os, "kill", kill)
    child = subprocess.Popen([sys.executable, "-c",
                              "import os, signal; os.kill(os.getpid(), signal.SIGSTOP); raise SystemExit(4)"])
    assert amdx._wait_harness(child) == 4
    assert (True, signal.SIGSTOP) in calls and (False, signal.SIGCONT) in calls


def test_the_proxy_never_gets_the_overlay_as_its_config_dir(monkeypatch, env):
    """The proxy runs with the user's CLAUDE_CONFIG_DIR (its guard reads it as the real config dir). A launch
    whose CLAUDE_CONFIG_DIR already IS the overlay (from inside an a4sx session) is refused outright."""
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice")) == 9
    pargv, penv = calls["ipc"][2], calls["ipc"][3]
    overlay = str(env["state"] / "a4sx" / "harness" / "alice" / "claude")
    assert penv["CLAUDE_CONFIG_DIR"] == str(env["user"]) != overlay and "--registry" not in pargv
    calls.clear()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", overlay)
    with pytest.raises(SystemExit, match="would be your real Claude config dir"):
        amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice"))
    assert "ipc" not in calls


def test_wait_harness_converts_a_reaped_signal_exit():
    import subprocess as _sp, signal as _sig
    child = _sp.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    child.send_signal(_sig.SIGTERM)
    child.wait()          # reaped by Popen: returncode is -15, waitpid now raises ChildProcessError
    assert amdx._wait_harness(child) == 128 + _sig.SIGTERM


def test_settings_protect_project_skills_and_hooks(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    overlay = tmp_path / "ov"
    overlay.mkdir(mode=0o700)
    work = tmp_path / "work"
    work.mkdir()
    path = amdx._ipc_settings(str(overlay), "alice", "isl-abc123", 5555, "s3cr3t", True, cwd=str(work))
    s = json.loads(open(path).read())
    dw = s["sandbox"]["filesystem"]["denyWrite"]
    for sub in ("skills", "hooks"):
        assert str(work / ".claude" / sub) in dw
        assert f"Edit(/{work / '.claude' / sub}/**)" in s["permissions"]["deny"]
    assert str(work / ".claude" / "settings.local.json") in dw


def test_ipc_proxy_path_runs_a_private_verified_copy(tmp_path, monkeypatch):
    import hashlib as _h
    body = b"print('ipc proxy')\n"
    sib = tmp_path / "sib" / "ipc_proxy.py"
    sib.parent.mkdir()
    sib.write_bytes(body)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "fresh" / "state"))   # does not exist yet
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", _h.sha256(body).hexdigest())
    monkeypatch.setattr(amdx, "_ensure_ipc_proxy", lambda base=None: str(sib))
    p = amdx._ipc_proxy_path()
    assert p.startswith(str(tmp_path / "fresh" / "state" / "a4sx" / "bin"))
    assert open(p, "rb").read() == body and (os.stat(p).st_mode & 0o077) == 0
    assert (os.stat(os.path.dirname(p)).st_mode & 0o777) == 0o700
    os.chmod(p, 0o600)
    with open(p, "ab") as f:
        f.write(b"# tampered\n")
    with pytest.raises(amdx.ConfigError, match="no longer matches"):
        amdx._ipc_recheck(p)
    assert amdx._ipc_proxy_path() == p and open(p, "rb").read() == body   # re-written from verified bytes


def test_settings_cover_state_tree_but_not_the_own_overlay(env, tmp_path):
    overlay, _ = amdx._ipc_overlay("alice", AID, SHORT, "/w")
    st = os.path.join(os.environ["XDG_STATE_HOME"], "a4sx")
    os.makedirs(os.path.join(st, "harness", "bob", "claude"), exist_ok=True)
    os.makedirs(os.path.join(st, "harness", "alice", "other"), exist_ok=True)
    s = json.loads(open(amdx._ipc_settings(overlay, "alice", "isl-abc123", 1, "s", True, cwd="/proj")).read())
    dw, deny = s["sandbox"]["filesystem"]["denyWrite"], s["permissions"]["deny"]
    for d in (os.path.join(st, "agents"), os.path.join(st, "bin"), os.path.join(st, "harness", "bob"),
              os.path.join(st, "harness", "alice", "other"), str(env["user"] / "skills"),
              str(env["user"] / "agents"), str(env["user"] / "commands"), str(env["user"] / "hooks"),
              "/proj/.claude/skills", "/proj/.claude/agents", "/proj/.claude/commands", "/proj/.claude/hooks"):
        assert d in dw and f"Edit(/{d}/**)" in deny, d
    assert overlay not in dw and os.path.join(st, "harness", "alice", "claude") not in dw
    assert not any(x.endswith("/projects") for x in dw)


@pytest.mark.parametrize("where", ["home", "cfg", "inside-state"])
def test_ipc_refuses_a_cwd_that_holds_or_sits_in_protected_dirs(env, monkeypatch, where):
    st = os.path.join(os.environ["XDG_STATE_HOME"], "a4sx")
    os.makedirs(st, exist_ok=True)
    cwd = {"home": os.path.dirname(amdx.CFG_DIR), "cfg": amdx.CFG_DIR, "inside-state": st}[where]
    with pytest.raises(amdx.ConfigError, match="refusing to run in"):
        amdx._ipc_check_cwd(cwd)


@pytest.mark.parametrize("tokens", [["--settings", "/x.json"], ["--settings=/x.json"], ["--setting-sources", "user"],
                                    ["--verbose --settings /x.json"], ["--setting-sources=project"]])
def test_ipc_refuses_a_second_settings_layer(tokens):
    with pytest.raises(amdx.ConfigError, match="override the a4sx settings layer"):
        amdx._ipc_check_no_settings_override(tokens)
    amdx._ipc_check_no_settings_override(["--verbose", "--model", "m"])   # unrelated flags are fine


def test_ipc_preflight_refuses_settings_in_passthrough_and_profile_flags(pre_ok):
    a = _pre_ns()
    a.passthrough = ["--settings", "/x.json"]
    with pytest.raises(amdx.ConfigError, match="override the a4sx settings layer"):
        amdx._ipc_preflight(a, None, "off", "/x/config.json")
    with pytest.raises(amdx.ConfigError, match="override the a4sx settings layer"):
        amdx._ipc_preflight(_pre_ns(), None, "off", "/x/config.json", flags=["--setting-sources project"])


@pytest.mark.parametrize("case", ["run-user", "xdg-only", "neither"])
def test_one_registry_dir_for_launch_mesh_peers_and_the_proxy(monkeypatch, tmp_path, case):
    ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_reg", cache=False)
    run = f"/run/user/{os.getuid()}"
    xdg = str(tmp_path / "xdg")
    monkeypatch.setenv("XDG_RUNTIME_DIR", xdg)
    present = {"run-user": {run, xdg}, "xdg-only": {xdg}, "neither": set()}[case]
    monkeypatch.setattr(os.path, "isdir", lambda p: p in present)
    monkeypatch.setattr(os, "access", lambda p, m: p in present)
    want = ipc.default_registry("isl-abc123")[0]
    assert amdx._ipc_registry_dir("isl-abc123") == want == amdx._mesh_registry_dir("isl-abc123")


@pytest.mark.parametrize("harness", ["1", None])
def test_a_read_only_config_inside_the_harness_is_a_message_not_a_traceback(monkeypatch, capsys, harness):
    import errno

    def boom(a):
        raise OSError(errno.EROFS, "Read-only file system", os.path.join(amdx.CFG_DIR, "cache", "x"))
    monkeypatch.setattr(amdx, "cmd_mesh_flows", boom)
    monkeypatch.setattr(sys, "argv", ["a4sx", "mesh", "flows"])
    if harness:
        monkeypatch.setenv("A4SX_HARNESS", harness)
        assert amdx.main() == 1
        assert "is read-only inside an a4sx --ipc-proxy session" in capsys.readouterr().err
    else:
        monkeypatch.delenv("A4SX_HARNESS", raising=False)
        with pytest.raises(OSError):
            amdx.main()


@pytest.mark.parametrize("where", ["elsewhere", "none"])
def test_an_unrelated_permission_error_inside_the_harness_is_not_called_read_only(monkeypatch, capsys, tmp_path,
                                                                                  where):
    import errno
    fn = str(tmp_path / "other" / "x") if where == "elsewhere" else None

    def boom(a):
        raise OSError(errno.EACCES, "Permission denied", fn)
    monkeypatch.setattr(amdx, "cmd_mesh_flows", boom)
    monkeypatch.setattr(sys, "argv", ["a4sx", "mesh", "flows"])
    monkeypatch.setenv("A4SX_HARNESS", "1")
    with pytest.raises(OSError):
        amdx.main()
    assert "read-only inside" not in capsys.readouterr().err


def test_a_permission_error_in_the_state_tree_inside_the_harness_is_a_message(monkeypatch, capsys, tmp_path):
    import errno
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "st"))

    def boom(a):
        raise OSError(errno.EACCES, "Permission denied", str(tmp_path / "st" / "a4sx" / "harness" / "bob"))
    monkeypatch.setattr(amdx, "cmd_mesh_flows", boom)
    monkeypatch.setattr(sys, "argv", ["a4sx", "mesh", "flows"])
    monkeypatch.setenv("A4SX_HARNESS", "1")
    assert amdx.main() == 1
    assert "is read-only inside an a4sx --ipc-proxy session" in capsys.readouterr().err


def test_launch_passes_config_ipc_rate_to_the_proxy(monkeypatch, env, tmp_path):
    calls = _wire(monkeypatch, env, PROF)
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 1, "ipc": {"rate": {"burst": 120, "per_min": 3000, "total_burst": 40,
                                                               "total_per_min": 900}}}))
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", config=str(cfg))) == 9
    pargv = calls["ipc"][2]
    assert pargv[-8:] == ["--rate-burst", "120", "--rate-per-min", "3000",
                          "--rate-total-burst", "40", "--rate-total-per-min", "900"]


def test_launch_without_ipc_rate_passes_no_rate_flags(monkeypatch, env):
    calls = _wire(monkeypatch, env, PROF)
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice")) == 9
    assert not [x for x in calls["ipc"][2] if x.startswith("--rate-")]


def test_a_bad_ipc_rate_refuses_the_ipc_launch(monkeypatch, env, tmp_path):
    calls = _wire(monkeypatch, env, PROF)
    monkeypatch.setattr(amdx, "_IPC_RATE_WARNED", [])
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 1, "ipc": {"rate": {"burst": 0}}}))
    with pytest.raises(SystemExit, match="ipc.rate.burst"):
        amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", config=str(cfg)))
    assert "ipc" not in calls


def test_a_bad_ipc_rate_does_not_block_a_plain_launch(monkeypatch, env, tmp_path, capsys):
    calls = _wire(monkeypatch, env, PROF)
    monkeypatch.setattr(amdx, "_IPC_RATE_WARNED", [])
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 1, "ipc": {"rate": "fast"}}))
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns(config=str(cfg)))
    assert "exec" in calls and "invalid ipc.rate" in capsys.readouterr().err


def test_a_bad_ipc_rate_message_on_the_ipc_launch_does_not_claim_it_is_ignored(monkeypatch, env, tmp_path, capsys):
    calls = _wire(monkeypatch, env, PROF)
    monkeypatch.setattr(amdx, "_IPC_RATE_WARNED", [])
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 1, "ipc": {"rate": {"burst": 0}}}))
    with pytest.raises(SystemExit):
        amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", config=str(cfg)))
    err = capsys.readouterr().err
    assert "ignoring" not in err and "refuses to start" in err


def test_a_per_link_rate_above_the_total_warns_on_the_ipc_launch(monkeypatch, env, tmp_path, capsys):
    calls = _wire(monkeypatch, env, PROF)
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 1, "ipc": {"rate": {"burst": 50}}}))
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", config=str(cfg))) == 9
    assert capsys.readouterr().err.count("burst 50 > total_burst 20") == 1
    assert calls["ipc"][3].get("A4SX_IPC_RATE_WARNED") == "1"     # so the ipc-proxy does not warn again


def test_the_ipc_proxy_is_not_told_to_stay_quiet_without_a_warning(monkeypatch, env, tmp_path, capsys):
    calls = _wire(monkeypatch, env, PROF)
    monkeypatch.delenv("A4SX_IPC_RATE_WARNED", raising=False)
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 1, "ipc": {"rate": {"burst": 5}}}))
    assert amdx.cmd_launch(_ns(ipc_proxy="on", agent_as="alice", config=str(cfg))) == 9
    assert "A4SX_IPC_RATE_WARNED" not in calls["ipc"][3]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_a_fifo_in_the_overlay_never_hangs_the_launch(env):
    """#2178 review: the overlay's marker and .claude.json are read before Claude Code starts; a FIFO a cell planted
    there (no sandbox) is refused or replaced, never waited on."""
    import signal
    _user_dir(env)
    overlay, _ = amdx._ipc_overlay("alice", AID, SHORT, "/work/a")
    o = pathlib.Path(overlay)

    def late(*_a):
        raise TimeoutError("the launch waited on a FIFO")
    old = signal.signal(signal.SIGALRM, late)
    signal.alarm(10)
    try:
        (o / ".claude.json").unlink()
        os.mkfifo(o / ".claude.json", 0o600)
        amdx._ipc_overlay("alice", AID, SHORT, "/work/a")      # counts as empty, replaced by a regular file
        assert stat.S_ISREG(os.lstat(o / ".claude.json").st_mode)
        assert json.loads((o / ".claude.json").read_text())["hasCompletedOnboarding"] is True
        (o / ".a4sx-overlay").unlink()
        os.mkfifo(o / ".a4sx-overlay", 0o600)
        with pytest.raises(amdx.ConfigError) as e:
            amdx._ipc_overlay("alice", AID, SHORT, "/work/a")
        assert str(e.value) == amdx.IPC_TEXT_OVERLAY_MARK_NOT_FILE.format(
            mark=amdx._tilde(str(o / ".a4sx-overlay")), overlay=amdx._tilde(str(o)), qov=str(o))
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def test_an_unreadable_overlay_file_stops_the_launch_and_is_never_overwritten(env, monkeypatch):
    """#2178 review 2: only a missing, planted (FIFO, link) or non-JSON .claude.json counts as empty; any other read
    error (EACCES, EIO …) stops the launch with the file untouched, and an unreadable marker isn't called planted."""
    _user_dir(env)
    overlay, _ = amdx._ipc_overlay("alice", AID, SHORT, "/work/a")
    o = pathlib.Path(overlay)
    (o / ".claude.json").write_text('{"numStartups": 7}')
    real = amdx.pf_open_regular

    def deny(path, *a, **k):
        if os.path.basename(path) in (".claude.json", ".a4sx-overlay") and os.path.dirname(path) == overlay:
            raise PermissionError(13, "Permission denied", path)
        return real(path, *a, **k)
    monkeypatch.setattr(amdx, "pf_open_regular", deny)
    with pytest.raises(PermissionError):
        amdx._ipc_overlay("alice", AID, SHORT, "/work/a")
    assert json.loads((o / ".claude.json").read_text()) == {"numStartups": 7}
