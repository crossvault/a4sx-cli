"""CLI 0.21.1: where Claude Code is, and no refusal after "Start this cell? y" (#1801, a user's first native Windows run).

- `claude` is resolved on every platform in one order: A4SX_CLAUDE, the config's harness.claude_path, PATH, then the
  places its installers put it (Windows: ~/.local/bin/claude.exe, %APPDATA%/npm/claude.cmd, the VS Code extension's
  bundled binary, newest version first; macOS/Linux: ~/.local/bin/claude, ~/.claude/local/claude). An explicit path
  that isn't a program is refused, never replaced by another one.
- when it isn't found, the message says what, why, the exact fix, and the consequence;
- the harness the supervisor starts is exactly the resolved path (no second, different lookup);
- every launch refusal that needs neither the cell's key nor its profile comes before the claim (so before its link
  and "Start this cell?"), before a code is read, and before a stored cell's key is used; nothing is stored;
- a stored cell refused that way starts once Claude Code is installed;
- the credential-less mint probe also reads 503 router_not_yet_available as "not offered".
"""
from __future__ import annotations

import json
import os
import pathlib
import stat
import sys

import pytest

from tests.test_cli_mesh_registry import MESH, OTHER, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import (_empty_xdg, _launch, _no_argv_codes, _store_cell,  # noqa: F401
                                            launcher)
from tests.test_cli_mesh_cell_claim import (_approved, _claim_server, _host_name, _launch_ns,  # noqa: F401
                                            _nothing_stored)
from tests.test_cli_0192_cell_messages import _signed_in

REAL_PRECHECKS = amdx._cell_launch_prechecks
CLAIM = "/meshes/cells/claim"
MINT = amdx.MESH_CELL_ROUTER_TOKEN
PROXY = "/x/ipc_proxy.py"
CAPS = {"mesh": [amdx.MESH_PROTO], "cell": True, "keep_signins": True, "lan_interface": True}


def _exe(p: pathlib.Path) -> str:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("#!/bin/sh\necho 2.1.302\n")
    p.chmod(0o755)
    return str(p)


@pytest.fixture
def clean_claude_env(monkeypatch, tmp_path):
    """No A4SX_CLAUDE, nothing on PATH (PATH is one empty directory, `pathdir`), a home with nothing installed."""
    monkeypatch.delenv(amdx.CLAUDE_ENV, raising=False)
    monkeypatch.delenv("PYTEST_CLAUDE_ISOLATED", raising=False)
    monkeypatch.delenv("A4SX_TEST_NO_ANCESTOR_CLAUDE", raising=False)
    monkeypatch.delenv("PATHEXT", raising=False)
    home = tmp_path / "chome"
    home.mkdir()
    pathdir = tmp_path / "pathbin"
    pathdir.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("APPDATA", str(home / "AppData" / "Roaming"))
    monkeypatch.setenv("PATH", str(pathdir))
    return {"home": home, "pathdir": pathdir}


# ---- 1. the order -------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("plat", ["linux", "darwin"])
def test_unix_order_env_config_path_then_the_installers_places(clean_claude_env, monkeypatch, tmp_path, plat):
    monkeypatch.setattr(amdx._pf_sys, "platform", plat)
    home, pathdir = clean_claude_env["home"], clean_claude_env["pathdir"]
    assert amdx._claude_resolve(None)[0] is None
    legacy = _exe(home / ".claude" / "local" / "claude")
    assert amdx._claude_resolve(None) == (legacy, None)
    npm = _exe(pathdir / "claude")
    assert amdx._claude_resolve(None) == (npm, None)
    # #1804 review: ~/.local/bin is searched first, as in the PATH the launch gives the harness (and the exec searched
    # before 0.21.1), so the native install still beats an npm `claude` elsewhere on PATH
    native = _exe(home / ".local" / "bin" / "claude")
    assert amdx._claude_resolve(None) == (native, None)
    cfgd = _exe(tmp_path / "cfg" / "claude")
    cfg = {"harness": {"claude_path": cfgd}}
    assert amdx._claude_resolve(cfg) == (cfgd, None)
    envd = _exe(tmp_path / "env" / "claude")
    monkeypatch.setenv(amdx.CLAUDE_ENV, envd)
    assert amdx._claude_resolve(cfg) == (envd, None)


def test_unix_a_file_that_isnt_executable_isnt_claude(clean_claude_env, monkeypatch):
    monkeypatch.setattr(amdx._pf_sys, "platform", "linux")
    p = clean_claude_env["home"] / ".local" / "bin" / "claude"
    p.parent.mkdir(parents=True)
    p.write_text("x")
    p.chmod(0o644)
    assert amdx._claude_resolve(None)[0] is None


def test_windows_order_native_installer_npm_then_the_vscode_extension_newest_first(clean_claude_env, monkeypatch):
    monkeypatch.setattr(amdx._pf_sys, "platform", "win32")
    home = clean_claude_env["home"]
    ext = home / ".vscode" / "extensions"
    assert amdx._claude_resolve(None)[0] is None
    _exe(ext / "anthropic.claude-code-2.0.9-win32-x64" / "resources" / "native-binary" / "claude.exe")
    newest = _exe(ext / "anthropic.claude-code-2.0.10-win32-x64" / "resources" / "native-binary" / "claude.exe")
    _exe(ext / "someone.else-9.9.9" / "claude.exe")
    assert amdx._claude_resolve(None) == (newest, None)              # 2.0.10 > 2.0.9 (numbers, not text)
    npm = _exe(home / "AppData" / "Roaming" / "npm" / "claude.cmd")
    assert amdx._claude_resolve(None) == (npm, None)
    native = _exe(home / ".local" / "bin" / "claude.exe")
    assert amdx._claude_resolve(None) == (native, None)
    _exe(clean_claude_env["pathdir"] / "claude")                           # no PATHEXT name: CreateProcess can't run it
    assert amdx._claude_resolve(None) == (native, None)
    on_path = _exe(clean_claude_env["pathdir"] / "claude.cmd")
    assert amdx._claude_resolve(None) == (on_path, None)


def test_windows_vscode_extension_with_another_layout_is_searched(clean_claude_env, monkeypatch):
    monkeypatch.setattr(amdx._pf_sys, "platform", "win32")
    ext = clean_claude_env["home"] / ".vscode" / "extensions"
    found = _exe(ext / "anthropic.claude-code-2.1.0" / "dist" / "bin" / "claude.exe")
    assert amdx._claude_resolve(None) == (found, None)


def test_an_explicit_path_that_isnt_there_is_refused_never_replaced(clean_claude_env, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx._pf_sys, "platform", "linux")
    _exe(clean_claude_env["pathdir"] / "claude")
    gone = str(tmp_path / "gone" / "claude")
    assert amdx._claude_resolve({"harness": {"claude_path": gone}}) == (None, (
        f"harness.claude_path names {gone}, but no program is there, so a4sx can't start Claude Code. Fix it with: "
        "a4sx config set harness.claude_path <path to claude>, or remove it with: a4sx config set "
        "harness.claude_path off."))
    monkeypatch.setenv(amdx.CLAUDE_ENV, gone)
    assert amdx._claude_resolve(None) == (None, (
        f"A4SX_CLAUDE names {gone}, but no program is there, so a4sx can't start Claude Code. Set A4SX_CLAUDE to the "
        "path of claude, or unset it. To unset it in this terminal: unset A4SX_CLAUDE — then launch again: a4sx looks "
        "for claude in harness.claude_path and on your PATH."))


# ---- 2. the message -----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("plat,shell,install", [
    ("win32", " in PowerShell", "irm https://claude.ai/install.ps1 | iex"),
    ("linux", "", "curl -fsSL https://claude.ai/install.sh | bash"),
    ("darwin", "", "curl -fsSL https://claude.ai/install.sh | bash")])
def test_the_not_found_message_says_what_why_the_install_command_on_its_own_line_and_the_path_option(
        clean_claude_env, monkeypatch, plat, shell, install):
    monkeypatch.setattr(amdx._pf_sys, "platform", plat)
    assert amdx._claude_resolve(None) == (None, (
        "Claude Code isn't installed here, or a4sx can't find it (it isn't on PATH or where its installers put it). "
        f"Install it{shell} with:\n\n  {install}\n\n"
        "Or point a4sx at one that's already installed: a4sx config set harness.claude_path <path to claude>."))


@pytest.mark.parametrize("harness,win,cmd", [
    ("claude-code", True, "irm https://claude.ai/install.ps1 | iex"),
    ("claude-code", False, "curl -fsSL https://claude.ai/install.sh | bash"),
    ("codex", True, "npm install -g @openai/codex"),
    ("codex", False, "npm install -g @openai/codex"),
    ("aider", False, None)])
def test_the_install_table_per_harness_and_os(harness, win, cmd):
    assert amdx._harness_install_cmd(harness, win) == cmd


def test_the_codex_text_has_its_command_on_its_own_line_and_no_claude_path_option(monkeypatch):
    monkeypatch.setattr(amdx._pf_sys, "platform", "linux")
    assert amdx._harness_missing_text("codex") == (
        "Codex isn't installed here, or a4sx can't find it (it isn't on PATH or where its installers put it). Install "
        "it with:\n\n  npm install -g @openai/codex")


# ---- 3. the config key --------------------------------------------------------------------------------------------
def test_config_set_and_remove_harness_claude_path(tmp_path, capsys):
    import types
    cfgp = tmp_path / "c" / "config.json"
    target = _exe(tmp_path / "bin" / "claude")

    def cfg(key, value):
        return amdx.cmd_config(types.SimpleNamespace(action="set", key=key, value=value, config=str(cfgp)))
    assert cfg("harness.claude_path", target) == 0
    assert json.loads(cfgp.read_text())["harness"] == {"claude_path": target}
    assert cfg("harness.claude_path", "claude.exe") == 1                   # not a full path: not saved
    assert "harness.claude_path: the full path of the claude program" in capsys.readouterr().err
    assert json.loads(cfgp.read_text())["harness"] == {"claude_path": target}
    assert cfg("harness.claude_path", "off") == 0
    assert "harness" not in json.loads(cfgp.read_text()) or json.loads(cfgp.read_text())["harness"] == {}
    assert cfg("harness.other", "x") == 2


# ---- 4. the supervisor starts exactly the resolved path -------------------------------------------------------------
def test_ipc_preflight_returns_the_resolved_path_and_refuses_with_the_message(clean_claude_env, monkeypatch, tmp_path):
    import argparse
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: PROXY)
    monkeypatch.setattr(amdx.os.path, "isfile", lambda p, _real=os.path.isfile: p == PROXY or _real(p))
    monkeypatch.setattr(amdx, "_ipc_island", lambda cfg: "isl-abcdef")
    monkeypatch.setattr(amdx, "_ipc_secure_dir", lambda *a: None)
    monkeypatch.setattr(amdx, "_ipc_check_cwd", lambda *_a: None)
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)
    asked = []
    monkeypatch.setattr(amdx, "_claude_version", lambda p=None: asked.append(p) or (2, 1, 302))
    ns = argparse.Namespace(agent_as="alice", reasoning_proxy=None, no_sandbox=False)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_preflight(ns, None, "on")
    assert str(e.value).startswith("Claude Code isn't installed here") and str(e.value).endswith(
        "Nothing was started.") and "not on PATH" not in str(e.value).split("(")[0]
    target = _exe(clean_claude_env["home"] / ".local" / "bin" / "claude")
    out = amdx._ipc_preflight(ns, None, "on")
    assert out["claude"] == target and asked == [target]


# ---- 5. every key-independent refusal comes before the claim, the code and the stored key ---------------------------
@pytest.fixture
def pre(launcher, monkeypatch, tmp_path, clean_claude_env):
    """`launcher` with the real prechecks: a Linux host where only reduced isolation runs, claude installed (A4SX_CLAUDE)
    and a proxy with every capability; launches stop at the ipc-proxy preflight."""
    monkeypatch.setattr(amdx, "_cell_launch_prechecks", REAL_PRECHECKS)
    monkeypatch.setattr(amdx, "_mesh_managed_settings_paths", lambda: [])
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: PROXY)
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, PROXY, dict(CAPS))
    monkeypatch.setattr(amdx, "_claude_version", lambda p=None: (2, 1, 302))
    clean_claude_env["exe"] = _exe(tmp_path / "installed" / "claude")
    monkeypatch.setenv(amdx.CLAUDE_ENV, clean_claude_env["exe"])
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    launcher.cc = clean_claude_env
    return launcher


def _no_claude(reg, monkeypatch):
    monkeypatch.delenv(amdx.CLAUDE_ENV, raising=False)


def _old_claude(reg, monkeypatch):
    monkeypatch.setattr(amdx, "_claude_version", lambda p=None: (2, 0, 0))


def _no_keep_signins_cap(reg, monkeypatch):
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, PROXY, {**CAPS, "keep_signins": False})
    _signed_in(reg.base, monkeypatch)


def _no_lan_cap(reg, monkeypatch):
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, PROXY, {**CAPS, "lan_interface": False})


def _unreadable_island(reg, monkeypatch):
    """0.21.4, a user's run: ~/.config/a4sx/mesh/default-island no longer opens for this account."""
    p = os.path.join(amdx.CFG_DIR, "mesh", "default-island")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write("isl-abcdef\n")
    real = open

    def fake(f, *a, **k):
        if os.path.abspath(str(f)) == p:
            raise PermissionError(13, "Permission denied", str(f))
        return real(f, *a, **k)
    monkeypatch.setattr(amdx, "open", fake, raising=False)


REFUSALS = [
    # (id, setup, launch kwargs, config extra, the refusal's text)
    ("state-file", _unreadable_island, {}, {}, "default-island: you can't open it\n  Fix it:\n    chmod 600 "),
    ("no-claude", _no_claude, {}, {}, "Claude Code isn't installed here, or a4sx can't find it"),
    ("old-claude", _old_claude, {}, {}, "--ipc-proxy needs Claude Code 2.1.220 or newer (found 2.0.0)"),
    ("harness", None, {"harness": "no-such"}, {}, "launch profile harness='no-such' has no launcher yet"),
    ("env", None, {"env": ["ANTHROPIC_API_KEY=x"]}, {}, "is not on the claude-code env allow-list"),
    ("session", None, {"session": "my-base"}, {}, "seeding from a saved session needs a sign-in"),
    ("rproxy-off", None, {"reasoning_proxy": "off"}, {}, "needs the reasoning-proxy"),
    ("settings", None, {"passthrough": ["--settings", "x.json"]}, {}, "refusing --settings in the launch flags"),
    ("rate", None, {}, {"ipc": {"rate": {"burst": 0}}}, "ipc.rate.burst"),
    ("keep-signins-cap", _no_keep_signins_cap, {}, {}, "needs a newer ipc_proxy.py"),
    ("lan-cap", _no_lan_cap, {"mesh_lan_interface": ["Ethernet 2"]}, {}, "--mesh-lan-interface needs a newer"),
]


def _cfg(tmp_path, extra) -> str:
    p = tmp_path / "pre-config.json"
    p.write_text(json.dumps({"version": 1, "reasoning": {"upstream": "https://up.example"}, **extra}))
    return str(p)


@pytest.mark.parametrize("rid,setup,kw,extra,text", REFUSALS, ids=[r[0] for r in REFUSALS])
def test_a_new_cell_is_refused_before_the_claim_link_and_the_question(pre, tmp_path, monkeypatch, capsys,
                                                                       rid, setup, kw, extra, text):
    reg = pre
    _claim_server(reg, (200, _approved()))
    if setup:
        setup(reg, monkeypatch)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p: pytest.fail(f"asked {p!r}"))
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=True, yes=False, config=_cfg(tmp_path, extra), **kw))
    msg = str(e)
    assert text in msg, msg
    assert msg.endswith("Nothing was sent or stored; once that's fixed, start again with: a4sx launch --new-cell "
                        "--mesh-reduced-isolation"), msg
    assert not [c for c in reg.calls if c.path.startswith(CLAIM)]           # no claim, so no link
    assert "Approve this new cell in your browser" not in out_of(capsys)
    assert "sel" not in reg.seen
    _nothing_stored(reg)


@pytest.mark.parametrize("rid,setup,kw,extra,text", REFUSALS, ids=[r[0] for r in REFUSALS])
def test_a_code_is_refused_before_it_is_read_or_spent(pre, tmp_path, monkeypatch, rid, setup, kw, extra, text):
    reg = pre
    if setup:
        setup(reg, monkeypatch)
    monkeypatch.setattr(sys.stdin, "readline", lambda *a: pytest.fail("the code was read"))
    monkeypatch.setattr(amdx.getpass, "getpass", lambda *a, **k: pytest.fail("the code was asked for"))
    e = _launch(_launch_ns(tmp_path, cell="-", config=_cfg(tmp_path, extra), **kw))
    assert text in str(e) and str(e).endswith(
        "Nothing was sent or stored; once that's fixed, start again with: a4sx launch --cell - --mesh-reduced-isolation")
    assert not [c for c in reg.calls if "redeem" in c.path]
    _nothing_stored(reg)


@pytest.mark.parametrize("rid,setup,kw,extra,text", REFUSALS, ids=[r[0] for r in REFUSALS])
def test_a_stored_cell_is_refused_before_its_key_is_used_and_stays_stored(pre, tmp_path, monkeypatch,
                                                                          rid, setup, kw, extra, text):
    reg = pre
    key = _store_cell()
    if setup:
        setup(reg, monkeypatch)
    e = _launch(_launch_ns(tmp_path, cell="reviewer", config=_cfg(tmp_path, extra), **kw))
    assert text in str(e) and str(e).endswith(
        "Nothing was started; the cell «reviewer» stays stored; start it later with: a4sx launch --cell reviewer "
        "--mesh-reduced-isolation")
    assert not [c for c in reg.calls if c.auth is not None]                 # the cell's key went nowhere
    assert key.exists() and "sel" not in reg.seen


def test_the_owners_windows_run_claude_missing_then_installed_the_stored_cell_starts(pre, tmp_path, monkeypatch):
    reg = pre
    _store_cell()
    monkeypatch.delenv(amdx.CLAUDE_ENV, raising=False)
    e = _launch(_launch_ns(tmp_path, cell="reviewer"))
    assert str(e) == (
        "a4sx: Claude Code isn't installed here, or a4sx can't find it (it isn't on PATH or where its installers put "
        "it). Install it with:\n\n  curl -fsSL https://claude.ai/install.sh | bash\n\n"
        "Or point a4sx at one that's already installed: a4sx config set harness.claude_path <path to claude>.\n"
        "Nothing was started; the cell «reviewer» stays stored; start it later with: a4sx launch --cell reviewer "
        "--mesh-reduced-isolation")
    _exe(reg.cc["home"] / ".local" / "bin" / "claude")                      # the installer's place
    assert str(_launch(_launch_ns(tmp_path, cell="reviewer"))) == "stop-at-ipc-preflight"
    assert reg.seen["sel"]["cell"]["name"] == "reviewer"


def test_a_new_cell_with_claude_installed_asks_and_after_yes_starts(pre, tmp_path, monkeypatch, capsys):
    reg = pre
    _claim_server(reg, (200, _approved()))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    asked = []
    monkeypatch.setattr("builtins.input", lambda p: asked.append(p) or "y")
    assert str(_launch(_launch_ns(tmp_path, cell=None, new_cell=True, yes=False))) == "stop-at-ipc-preflight"
    assert asked == ["Start this cell? [y/N] "]


def test_sandbox_tier_refuses_enable_all_project_mcp_servers_before_the_claim(pre, tmp_path, monkeypatch):
    reg = pre
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)                   # tier (a) runs here
    d = pathlib.Path(os.getcwd()) / ".claude"
    d.mkdir()
    (d / "settings.json").write_text(json.dumps({"enableAllProjectMcpServers": True}))
    _claim_server(reg, (200, _approved()))
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh_reduced_isolation=False))
    assert "mesh mode refuses enableAllProjectMcpServers" in str(e)
    assert str(e).endswith("start again with: a4sx launch --new-cell")
    assert not [c for c in reg.calls if c.path.startswith(CLAIM)]


def test_a_mesh_other_than_the_one_named_is_said_before_the_question_not_refused_after_yes(
        pre, tmp_path, monkeypatch, capsys):
    reg = pre
    _claim_server(reg, (200, _approved()))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p: print("<asked>", file=sys.stderr) or "y")
    assert str(_launch(_launch_ns(tmp_path, cell=None, new_cell=True, yes=False, mesh=OTHER))) == \
        "stop-at-ipc-preflight"
    out = out_of(capsys)
    note = (f"a4sx: you named {OTHER} with --mesh, but the cell was added to the mesh above in the browser; answer y "
            "to start it there.")
    assert note in out and out.index(note) < out.index("<asked>")
    assert reg.seen["sel"]["mesh_id"] == MESH


# ---- 6. model access before the question ----------------------------------------------------------------------------
@pytest.mark.parametrize("answer,offered", [
    ((401, {"error": {"code": "auth_missing", "message": "Sign in"}}), True),
    ((404, {"error": {"code": "not_found", "message": "No such route"}}), False),
    ((405, {"error": {"code": "method_not_allowed", "message": "x"}}), False),
    ((503, {"error": {"code": "router_not_yet_available", "message": "x"}}), False),
    ((503, {"error": {"code": "warming", "message": "x"}}), True)])
def test_the_credential_less_probe(reg, answer, offered):
    reg.on("POST", MINT, answer)
    assert amdx._cell_model_offered(reg.base) is offered
    assert all(c.auth is None for c in reg.calls if c.path == MINT)


def test_no_model_access_and_no_upstream_name_the_flag_before_the_claim(pre, tmp_path, monkeypatch):
    """#1860 re-review: without --mesh-reduced-isolation a missing model access is said up front, before the claim
    starts. 0.26.5: the host's Claude Code login is the default also in reduced isolation, so the command names only
    the flag, and with the flag there is nothing to ask (no probe)."""
    reg = pre
    from tests.test_cli_0192_cell_messages import _no_upstream
    bare = _no_upstream(monkeypatch, tmp_path)
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "SESSION", raising=False)
    reg.on("POST", MINT, (503, {"error": {"code": "router_not_yet_available", "message": "x"}}))
    _claim_server(reg, (200, _approved()))
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=True, config=bare, mesh_reduced_isolation=False))
    assert "has no model access here: the a4sx router isn't open for your account yet" in str(e)
    assert "  a4sx launch --new-cell --mesh-reduced-isolation" in str(e) and "--local-login" not in str(e)
    assert not [c for c in reg.calls if c.path.startswith(CLAIM)]
    _nothing_stored(reg)
    # with the flag (and with --local-login too) there is nothing to ask: no probe
    n = len([c for c in reg.calls if c.path == MINT])
    for kw in ({}, {"local_login": True}):
        a = _launch_ns(tmp_path, cell=None, new_cell=True, config=bare, **kw)
        assert amdx._cell_reduced_check(a, None, "a4sx launch --new-cell", None, "A new cell") is None
    assert len([c for c in reg.calls if c.path == MINT]) == n


def test_the_version_is_0_21_2():
    assert amdx.__version__ == "1.1.2"


# ---- 7. #1804 review --------------------------------------------------------------------------------------------------
def test_windows_never_runs_a_claude_from_the_current_directory_or_a_relative_path_entry(
        clean_claude_env, monkeypatch, tmp_path):
    """A repo's own claude.cmd / claude.exe is never started (nor asked for its --version): Windows' own lookup (and
    shutil.which there) tries the current directory first; `.`, empty and relative PATH entries are skipped too."""
    monkeypatch.setattr(amdx._pf_sys, "platform", "win32")
    repo = tmp_path / "repo"
    _exe(repo / "claude.cmd")
    _exe(repo / "claude.exe")
    _exe(repo / "bin" / "claude.cmd")
    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", "bin", str(clean_claude_env["pathdir"])]))
    assert amdx._claude_resolve(None)[0] is None
    native = _exe(clean_claude_env["home"] / ".local" / "bin" / "claude.exe")
    assert amdx._claude_resolve(None) == (native, None)
    good = _exe(clean_claude_env["pathdir"] / "claude.exe")
    got = amdx._claude_resolve(None)[0]
    assert got == good and os.path.isabs(got)


def test_unix_relative_and_empty_path_entries_are_skipped(clean_claude_env, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx._pf_sys, "platform", "linux")
    repo = tmp_path / "repo"
    _exe(repo / "claude")
    _exe(repo / "bin" / "claude")
    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", "bin"]))
    assert amdx._claude_resolve(None)[0] is None
    monkeypatch.setenv("PATH", os.pathsep.join(["bin", str(clean_claude_env["pathdir"])]))
    good = _exe(clean_claude_env["pathdir"] / "claude")
    assert amdx._claude_resolve(None) == (good, None)


@pytest.mark.parametrize("rel", ["claude", "bin/claude", "./claude"])
def test_a_relative_a4sx_claude_is_refused_like_the_config_key(clean_claude_env, monkeypatch, tmp_path, rel):
    monkeypatch.setattr(amdx._pf_sys, "platform", "linux")
    _exe(tmp_path / "bin" / "claude")
    _exe(tmp_path / "claude")
    monkeypatch.chdir(tmp_path)
    _exe(clean_claude_env["pathdir"] / "claude")                           # never used instead
    monkeypatch.setenv(amdx.CLAUDE_ENV, rel)
    assert amdx._claude_resolve(None) == (None, (
        f"A4SX_CLAUDE names {rel}, which isn't a full path, so a4sx can't start Claude Code. Set A4SX_CLAUDE to the "
        "full path of claude (claude.exe on Windows), or unset it."))


@pytest.mark.parametrize("arch,first", [("arm64", "arm64"), ("x64", "x64"), (None, "arm64")])
def test_vscode_version_tie_prefers_the_host_architecture_else_a_stable_order(
        clean_claude_env, monkeypatch, arch, first):
    monkeypatch.setattr(amdx._pf_sys, "platform", "win32")
    monkeypatch.setattr(amdx, "_claude_host_arch", lambda: arch)
    ext = clean_claude_env["home"] / ".vscode" / "extensions"
    paths = {a: _exe(ext / f"anthropic.claude-code-2.1.0-win32-{a}" / "resources" / "native-binary" / "claude.exe")
             for a in ("x64", "arm64")}
    old = _exe(ext / "anthropic.claude-code-2.0.0-win32-arm64" / "resources" / "native-binary" / "claude.exe")
    got = amdx._claude_vscode_paths(str(clean_claude_env["home"]))
    assert got[0] == paths[first] and got[-1] == old and len(got) == 3
    assert amdx._claude_vscode_paths(str(clean_claude_env["home"])) == got   # the same order every time


def test_no_launch_execs_a_bare_claude():
    """Every launch starts the resolved absolute path (or is refused): nothing hands `claude` to exec or a child's argv
    for a second lookup, and _claude_cmd has no bare fallback."""
    import re
    src = (pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py").read_text()
    for pat in (r"execv\w*\(\s*[\"']claude[\"']", r"(?:Popen|run|call|check_output|check_call)\(\s*\[\s*[\"']claude[\"']",
                r"\bor\s+[\"']claude[\"']", r"which\(\s*[\"']claude[\"']", r"argv\s*=\s*\(?\[\s*[\"']claude[\"']"):
        assert not re.search(pat, src), pat
    assert "os.execvpe(argv[0], argv, env)" in src and "[claude_bin] + preset_flags" in src


@pytest.fixture
def plain(clean_claude_env, monkeypatch, tmp_path):
    """A plain `launch` (no --ipc-proxy, --mesh or --cell) against a stubbed collector; exec and the reasoning-proxy
    supervisor are captured. Nothing is minted (the profile has its own upstream)."""
    cfgd = tmp_path / "plain-cfg"
    cfgd.mkdir()
    monkeypatch.setattr(amdx._pf_sys, "platform", "linux")
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfgd))
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(cfgd / "apikey"))
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "https://collector.example"})
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_session", lambda: "sess")
    monkeypatch.setattr(amdx, "_have_profile", lambda *a: True)
    monkeypatch.setattr(amdx, "_hint", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_fetch_presets", lambda harness, token=None: ([], ""))
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False, raising=False)
    for k in ("A4SX_API_KEY", "AGENT_MDX_API_KEY", "ANTHROPIC_API_KEY", "EMIT_TOKEN_FILE",
              "ANTHROPIC_CUSTOM_HEADERS", "A4SX_CONFIG", "A4SX_REASONING_UPSTREAM", "A4SX_REASONING_KIND",
              "A4SX_REASONING_PROXY", "A4SX_DEFAULT_MODEL", "AMDX_DEFAULT_MODEL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("A4SX_API_KEY", "provider-key")
    prof = {"harness": "claude-code", "model": "m1", "base_url": "https://up.example", "flags": []}
    st: dict = {"calls": []}

    def http(method, base, path, token=None, **k):
        st["calls"].append(path)
        if path.startswith("/library/profile"):
            return 200, {"profile": dict(prof)}
        raise AssertionError(path)
    monkeypatch.setattr(amdx, "_http", http)
    monkeypatch.setattr(amdx, "_mint_router_token_full", lambda *a, **k: pytest.fail("minted"))

    def fake_exec(prog, argv, env):
        st["exec"] = (prog, argv)
        raise SystemExit(0)
    monkeypatch.setattr(amdx.os, "execvpe", fake_exec)
    monkeypatch.setattr(amdx, "start_reasoning_proxy", lambda *a, **k: (object(), 5555, "s"))
    monkeypatch.setattr(amdx, "_rproxy_supervise", lambda argv, env: st.update(supervise=argv) or 0)
    work = tmp_path / "plain-work"
    work.mkdir()
    monkeypatch.chdir(work)

    def run(rp=None, config=None):
        ns = argparse.Namespace(set_api_key=None, profile=None, harness=None, model=None, upstream=None,
                                router_tenant=None, session=None, from_compact=False, trust_base=False, passthrough=[],
                                explain=False, no_presets=True, env=None, provider=None, config=config,
                                reasoning_proxy=rp, ipc_proxy=None, mesh=None, cell=None, new_cell=False,
                                preflight=False, seed_only=False)
        try:
            r = amdx.cmd_launch(ns)
        except SystemExit as e:
            return e.code
        return r
    st["run"] = run
    st["cc"] = clean_claude_env
    return st


import argparse  # noqa: E402


@pytest.mark.parametrize("rp", ["off", "on"])
def test_a_plain_launch_starts_the_resolved_path_exec_and_supervisor(plain, rp):
    native = _exe(plain["cc"]["home"] / ".local" / "bin" / "claude")
    _exe(plain["cc"]["pathdir"] / "claude")                                 # npm's: loses to the native one
    assert plain["run"](rp=rp) == 0
    if rp == "off":
        assert plain["exec"][0] == native and plain["exec"][1][0] == native
    else:
        assert plain["supervise"][0] == native and "exec" not in plain


@pytest.mark.parametrize("rp", ["off", "on"])
def test_a_plain_launch_with_a4sx_claude_missing_is_refused_not_replaced(plain, monkeypatch, tmp_path, rp):
    _exe(plain["cc"]["pathdir"] / "claude")                                 # on PATH, but A4SX_CLAUDE names another
    gone = str(tmp_path / "gone" / "claude")
    monkeypatch.setenv(amdx.CLAUDE_ENV, gone)
    assert plain["run"](rp=rp) == (
        f"a4sx: A4SX_CLAUDE names {gone}, but no program is there, so a4sx can't start Claude Code. Set A4SX_CLAUDE "
        "to the path of claude, or unset it. To unset it in this terminal: unset A4SX_CLAUDE — then launch again: a4sx "
        "looks for claude in harness.claude_path and on your PATH. Nothing was started.")
    assert "exec" not in plain and "supervise" not in plain


def test_a_plain_launch_with_the_config_path_missing_is_refused_not_replaced(plain, tmp_path):
    _exe(plain["cc"]["pathdir"] / "claude")
    gone = str(tmp_path / "gone" / "claude")
    cfgp = tmp_path / "plain-config.json"
    cfgp.write_text(json.dumps({"version": 1, "harness": {"claude_path": gone}}))
    msg = plain["run"](rp="off", config=str(cfgp))
    assert msg == (f"a4sx: harness.claude_path names {gone}, but no program is there, so a4sx can't start Claude Code. "
                   "Fix it with: a4sx config set harness.claude_path <path to claude>, or remove it with: a4sx config "
                   "set harness.claude_path off. Nothing was started.")
    assert "exec" not in plain


@pytest.mark.parametrize("rp", ["off", "on"])
def test_a_plain_launch_with_nothing_installed_shows_the_install_command(plain, rp):
    assert plain["run"](rp=rp) == (
        "a4sx: Claude Code isn't installed here, or a4sx can't find it (it isn't on PATH or where its installers put "
        "it). Install it with:\n\n  curl -fsSL https://claude.ai/install.sh | bash\n\n"
        "Or point a4sx at one that's already installed: a4sx config set harness.claude_path <path to claude>.\n"
        "Nothing was started.")
    assert "exec" not in plain and "supervise" not in plain


def test_new_cell_mesh_yes_into_another_mesh_is_refused_and_stores_nothing(pre, tmp_path, capsys):
    reg = pre
    _claim_server(reg, (200, _approved()))
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=True, yes=True, mesh=OTHER))
    assert str(e) == (f"a4sx: --mesh asked for {OTHER}, but the browser approved mesh {MESH}; with --yes nothing was "
                      "stored and the new cell's key was revoked")
    _nothing_stored(reg)
    assert "you named" not in out_of(capsys) and "sel" not in reg.seen


def test_the_retry_command_keeps_mesh(pre, tmp_path, monkeypatch):
    reg = pre
    _claim_server(reg, (200, _approved()))
    monkeypatch.delenv(amdx.CLAUDE_ENV, raising=False)
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh=OTHER))
    assert str(e).endswith("Nothing was sent or stored; once that's fixed, start again with: a4sx launch --new-cell "
                           f"--mesh {OTHER} --mesh-reduced-isolation"), str(e)
    assert not [c for c in reg.calls if c.path.startswith(CLAIM)]
    e = _launch(_launch_ns(tmp_path, cell="-", mesh=OTHER))
    assert str(e).endswith(f"start again with: a4sx launch --cell - --mesh {OTHER} --mesh-reduced-isolation"), str(e)


# ---- 0.21.2: the start folder (a user's native Windows run: launched from the home folder) ---------------------------
def test_0212_a_stored_cell_from_the_home_folder_is_refused_with_why_and_an_example(pre, tmp_path, monkeypatch):
    reg = pre
    monkeypatch.setattr(amdx, "_IPC_RISK_ACCEPTED", [False])
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)                   # tier (a): no flag needed for the tier
    key = _store_cell()
    home = os.path.dirname(amdx.CFG_DIR)
    monkeypatch.chdir(home)
    e = str(_launch(_launch_ns(tmp_path, cell="reviewer", mesh_reduced_isolation=False)))
    assert e.startswith(f"a4sx: --ipc-proxy: refusing to run in {amdx._tilde(home)}: it contains the a4sx ")
    assert "the agent works in the folder it is started in and could read what is stored under it, including the " \
           "cell's key; to accept that for this one launch, add --mesh-reduced-isolation." in e
    assert e.endswith("for example in a terminal:\n  mkdir -p ~/projects/reviewer && cd ~/projects/reviewer\n"
                      "then run the same command there.\nNothing was started; the cell «reviewer» stays stored; start "
                      "it later with: a4sx launch --cell reviewer"), e
    assert key.exists() and not [c for c in reg.calls if c.auth is not None]


def test_0212_with_the_flag_the_home_folder_is_a_warning_and_the_cell_starts(pre, tmp_path, monkeypatch, capsys):
    reg = pre
    monkeypatch.setattr(amdx, "_IPC_RISK_ACCEPTED", [False])
    _store_cell()
    home = os.path.dirname(amdx.CFG_DIR)
    monkeypatch.chdir(home)
    assert str(_launch(_launch_ns(tmp_path, cell="reviewer", mesh_reduced_isolation=True))) == "stop-at-ipc-preflight"
    err = capsys.readouterr().err
    assert f"a4sx: warning: {amdx._tilde(home)} contains " in err
    assert f"the a4sx config dir ({amdx._tilde(amdx.CFG_DIR)})" in err
    assert err.count("warning:") == 1 and ("with --mesh-reduced-isolation the agent in the cell can read the files "
                                           "under") in err and "including the cell's key." in err
    assert reg.seen["sel"]["cell"]["name"] == "reviewer"
    monkeypatch.chdir(amdx.CFG_DIR)                                         # a real conflict stays refused
    e = str(_launch(_launch_ns(tmp_path, cell="reviewer", mesh_reduced_isolation=True)))
    assert "it is the a4sx config dir" in e and "could break or overwrite them" in e and "stays stored" in e
