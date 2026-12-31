"""Grok Build cells (experimental, A4SX_EXPERIMENTAL=grok), g1: the launcher's pieces. The program resolved once and
version-gated; the person's own sign-in found (never copied); the cell's private GROK_HOME and its config.toml as
proven on Grok Build 1.0.92 (P1–P6, the review, 11-26); Grok's environment."""
from __future__ import annotations

import json
import os
import sys
import stat
import types

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401


@pytest.fixture(autouse=True)
def _no_grok_launch_left():
    """#2517 review S7: the module's Grok-launch flag is a launch's own; never left for the next test."""
    amdx._GROK_LAUNCH[0] = False
    yield
    amdx._GROK_LAUNCH[0] = False


def _fake_grok(tmp, version="grok 1.0.92 (b06756fd6256)"):
    d = tmp / "bin"
    d.mkdir(exist_ok=True)
    if sys.platform == "win32":
        exe = d / "grok.cmd"
        line = f"echo {version}" if version else "echo."
        exe.write_text(f"@echo off\r\n{line}\r\n", encoding="utf-8")
        return str(d), str(exe)
    exe = d / "grok"
    exe.write_text(f"#!/bin/sh\necho '{version}'\n")
    exe.chmod(0o755)
    return str(d), str(exe)


def test_the_switch(monkeypatch):
    monkeypatch.delenv("A4SX_EXPERIMENTAL", raising=False)
    assert amdx._grok_experimental()
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "codex, Grok")
    assert amdx._grok_experimental()
    for off in ("0", "false", "off", "-grok"):
        monkeypatch.setenv("A4SX_EXPERIMENTAL", off)
        assert not amdx._grok_experimental()


@pytest.mark.parametrize("out,want", [("grok 1.0.92 (b06756fd6256)", (1, 0, 92)), ("grok 2.10.3", (2, 10, 3)),
                                      ("no version here", None)])
def test_the_version(env, out, want):
    _d, exe = _fake_grok(env["tmp"], out)
    assert amdx._grok_version(exe) == want


def test_preflight_resolves_once_and_gates_the_version(env, monkeypatch):
    d, exe = _fake_grok(env["tmp"])
    monkeypatch.setenv("PATH", d)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    assert amdx._grok_preflight() == exe
    (env["tmp"] / "old").mkdir()
    d2, _ = _fake_grok(env["tmp"] / "old", "grok 1.0.91 (x)")
    monkeypatch.setenv("PATH", d2)
    with pytest.raises(SystemExit) as e:
        amdx._grok_preflight()
    assert "Grok Build 1.0.91 is older than 1.0.92" in str(e.value) and "Nothing was started." in str(e.value)
    monkeypatch.setenv("PATH", str(env["tmp"] / "empty"))
    with pytest.raises(SystemExit) as e:
        amdx._grok_preflight()
    assert "Grok Build isn't installed here" in str(e.value) and "https://docs.x.ai/build" in str(e.value)


def test_not_on_windows(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    with pytest.raises(SystemExit) as e:
        amdx._grok_preflight()
    assert "Grok cells run on Linux and macOS only for now" in str(e.value)


def test_the_sign_in_in_order_and_never_a_copy(env, monkeypatch):
    home = env["tmp"] / "h"
    (home / ".grok").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    import shutil
    monkeypatch.setattr(shutil, "which", lambda c: None)
    base = {"HOME": str(home)}
    with pytest.raises(SystemExit) as e:
        amdx._grok_auth_path({}, base)
    assert "Grok Build isn't signed in here (no ~/.grok/auth.json)" in str(e.value) and "grok login --device-auth" in str(e.value)
    (home / ".grok" / "auth.json").write_text("{}")
    assert amdx._grok_auth_path({}, base) == str(home / ".grok" / "auth.json")
    gh = env["tmp"] / "gh"
    gh.mkdir()
    (gh / "auth.json").write_text("{}")
    assert amdx._grok_auth_path({}, {**base, "GROK_HOME": str(gh)}) == str(gh / "auth.json")
    om = env["tmp"] / "om"
    om.mkdir()
    (om / "auth.json").write_text("{}")
    assert amdx._grok_auth_path({}, {**base, "GROK_HOME": str(gh), "OMARCHY_AGENT_GROK_HOME": str(om)}) == str(om / "auth.json")
    mine = env["tmp"] / "mine.json"
    mine.write_text("{}")
    assert amdx._grok_auth_path({"harness": {"grok_auth_path": str(mine)}},
                                {**base, "OMARCHY_AGENT_GROK_HOME": str(om)}) == str(mine)


def test_omarchys_account_switcher_is_asked_when_there(env, monkeypatch):
    home = env["tmp"] / "h"
    home.mkdir()
    acct = env["tmp"] / "acct"
    acct.mkdir()
    (acct / "auth.json").write_text("{}")
    import shutil
    import subprocess
    monkeypatch.setattr(shutil, "which", lambda c: "/usr/bin/" + c if c == "omarchy-agent-account-home" else None)
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: types.SimpleNamespace(stdout=str(acct) + "\n")
                        if argv == ["omarchy-agent-account-home", "grok"] else pytest.fail(argv))
    assert amdx._grok_auth_path({}, {"HOME": str(home)}) == str(acct / "auth.json")


def test_the_overlay_is_private_and_stable_per_cell(env):
    a = amdx._grok_overlay("grok-cell")
    assert a == amdx._grok_overlay("grok-cell") and a.endswith(os.path.join("a4sx", "grok", "grok-cell"))
    assert stat.S_IMODE(os.stat(a).st_mode) == 0o700
    assert not a.startswith(os.path.join(os.path.expanduser("~"), ".grok"))


def test_the_config_toml_is_what_p1_to_p6_proved(env):
    home = amdx._grok_overlay("c1")
    amdx._grok_write_overlay(home)
    text = open(os.path.join(home, "config.toml"), encoding="utf-8").read()
    assert "[cli]\nuse_leader = true" in text
    for x in ("mcps", "hooks", "sessions", "agents"):
        assert f"{x} = false" in text
    assert "skills" not in text and "rules" not in text           # owner's default: they stay on
    assert 'exclude = ["GROK_AUTH_PATH"]' in text
    assert stat.S_IMODE(os.stat(os.path.join(home, "config.toml")).st_mode) == 0o600
    import tomllib
    assert tomllib.loads(text)["shell_environment_policy"]["exclude"] == ["GROK_AUTH_PATH"]


def test_groks_environment(env):
    child = amdx._grok_child_env({"PATH": "/bin", "ANTHROPIC_API_KEY": "k", "OPENAI_API_KEY": "k", "A4SX_TOKEN": "t",
                                  "GROK_HOME": "/theirs", "GROK_LEADER_SOCKET": "/elsewhere", "TERM": "xterm",
                                  "CLAUDE_CONFIG_DIR": "/c", "CLAUDE_CODE_OAUTH_TOKEN": "t"},
                                 "/overlay", "/me/.grok/auth.json")
    assert child["GROK_HOME"] == "/overlay" and child["GROK_AUTH_PATH"] == "/me/.grok/auth.json"
    assert not {"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "A4SX_TOKEN", "GROK_LEADER_SOCKET", "CLAUDE_CONFIG_DIR",
                "CLAUDE_CODE_OAUTH_TOKEN"} & set(child)
    assert child["PATH"] == "/bin" and child["TERM"] == "xterm"
    assert all(child[f"GROK_CLAUDE_{x}_ENABLED"] == "0" for x in ("MCPS", "HOOKS", "SESSIONS", "AGENTS"))


@pytest.mark.parametrize("attr,val,want", [
    ("reasoning_proxy", "on", "takes no --reasoning-proxy"), ("upstream", "https://x", "takes no --upstream"),
    ("session", "saved", "don't take a saved session"), ("passthrough", ["-x"], "don't take extra arguments"),
    ("join", "-", "don't take --join")])
def test_the_flag_refusals(attr, val, want):
    a = types.SimpleNamespace(**{attr: val})
    with pytest.raises(SystemExit) as e:
        amdx._grok_flag_refusals(a)
    assert want in str(e.value) and "Nothing was started." in str(e.value)
    amdx._grok_flag_refusals(types.SimpleNamespace(reasoning_proxy="off"))   # off is fine


# ---- the cell launch (M1) ------------------------------------------------------------------------------------------
from tests.test_cli_mesh_cell_first import ipc, launcher, host, reg, _launch_ns, _launch, _redeem_ok, REDEEM, CARD, MESH  # noqa: F401,E402


def _grok_pre(tmp, name="gcell"):
    home = amdx._grok_overlay(name)
    amdx._grok_write_overlay(home)
    auth = tmp / "auth.json"
    auth.write_text("{}")
    path = str(__import__("pathlib").Path(ipc.__file__))
    return {"name": name, "island": "isl", "mesh": None, "proxy_path": path, "sandbox": False, "config_path": None,
            "cfg": None, "rate": {}, "harness": "grok", "grok_bin": "/opt/grok/grok", "grok_home": home,
            "grok_auth": str(auth)}


def test_a_grok_cell_starts_grok_leader_under_the_proxy_and_stops_its_leader(env, monkeypatch):
    seen, killed = {}, []

    def supervise(hargv, env_, proxy_argv, proxy_env, **kw):
        seen.update(hargv=hargv, env=env_, proxy_argv=proxy_argv)
        return 0
    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_ipc_settings", lambda *a, **k: pytest.fail("Claude's settings layer for Grok"))
    monkeypatch.setattr(amdx, "_grok_leader_kill", lambda exe, home: killed.append((exe, home)))
    pre = _grok_pre(env["tmp"])
    base = {"PATH": "/bin", "ANTHROPIC_API_KEY": "k", "A4SX_TOKEN": "t", "CLAUDE_CONFIG_DIR": "/theirs"}
    assert amdx._ipc_launch(pre, ["/opt/grok/grok", "--leader"], base, None, None, "") == 0
    assert seen["hargv"] == ["/opt/grok/grok", "--leader"]
    e = seen["env"]
    assert e["GROK_HOME"] == pre["grok_home"] and e["GROK_AUTH_PATH"] == pre["grok_auth"] and e["A4SX_HARNESS"] == "1"
    assert "CLAUDE_CONFIG_DIR" not in e and "ANTHROPIC_API_KEY" not in e and "A4SX_TOKEN" not in e
    pa = seen["proxy_argv"]
    assert pa[pa.index("--harness-kind") + 1] == "grok" and pa[pa.index("--grok-home") + 1] == pre["grok_home"]
    assert pa[pa.index("--grok-bin") + 1] == "/opt/grok/grok"
    assert pa[pa.index("--grok-auth") + 1] == pre["grok_auth"]      # a path for the bridge, never its content
    assert killed == [("/opt/grok/grok", pre["grok_home"])]


def test_the_leader_is_stopped_even_when_the_launch_fails(env, monkeypatch):
    killed = []

    def supervise(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_grok_leader_kill", lambda exe, home: killed.append(home))
    pre = _grok_pre(env["tmp"])
    with pytest.raises(RuntimeError):
        amdx._ipc_launch(pre, ["/opt/grok/grok", "--leader"], {"PATH": "/bin"}, None, None, "")
    assert killed == [pre["grok_home"]]


def test_a_grok_cell_never_gets_the_claude_sandbox_tier(monkeypatch):
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", "x")
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    claude = types.SimpleNamespace(mesh=MESH, harness=None)
    assert amdx._mesh_select_tier(claude, None)["tier"] == "sandbox"
    grok = types.SimpleNamespace(mesh=MESH, harness="grok")
    assert amdx._mesh_select_tier(grok, None)["tier"] == "reduced"


def test_grok_runs_as_a_cell_only_for_now():
    with pytest.raises(SystemExit) as e:
        amdx._launch_grok(types.SimpleNamespace(mesh_cell=None), None, None)
    assert "Grok Build runs as a cell only for now: start it with --cell <name> (or --new-cell)" in str(e.value)


def test_the_leader_kill_uses_the_cells_grok_home_and_never_raises(monkeypatch):
    import subprocess
    got = []
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: got.append((argv, k["env"]["GROK_HOME"])))
    amdx._grok_leader_kill("/opt/grok/grok", "/home/x/state/a4sx/grok/c")
    assert got == [(["/opt/grok/grok", "leader", "kill"], "/home/x/state/a4sx/grok/c")]
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(OSError("gone")))
    assert amdx._grok_leader_kill("/opt/grok/grok", "/h") == amdx.GROK_LEADER_GONE_WHY   # #2828 S1: said, not raised



def test_the_sign_in_path_is_a_config_setting():
    out = amdx._validate_config({"version": 1, "harness": {"grok_auth_path": "~/.grok/auth.json"}})
    assert out["harness"] == {"grok_auth_path": "~/.grok/auth.json"} and "grok_auth_path" in amdx.CONFIG_HARNESS_KEYS
    for bad in ("relative/auth.json", "", "/a\nb", 7):
        with pytest.raises(amdx.ConfigError) as e:
            amdx._validate_config({"version": 1, "harness": {"grok_auth_path": bad}})
        assert "harness.grok_auth_path: the full path of your Grok sign-in" in str(e.value)


# ---- through cmd_launch, with the real cell prechecks (review of #2517: B1, B2) ---------------------------------
from tests.test_cli_mesh_cell_first import _store_cell  # noqa: E402


@pytest.fixture
def grok_cmd(host, monkeypatch, tmp_path):
    """cmd_launch for a stored cell, the cell prechecks real; it stops where the Grok launch (or anything) would start."""
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "grok")
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    monkeypatch.setattr(amdx, "_launch_cell_proxy_ok", lambda: None)
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: str(__import__("pathlib").Path(ipc.__file__)))   # no fetch
    amdx._mesh_proxy_supports(str(__import__("pathlib").Path(ipc.__file__)))   # its capabilities, as a launch reads them
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)               # a host where Claude Code's sandbox runs
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", "x")
    seen = {"mint": 0}
    monkeypatch.setattr(amdx, "_cell_model_access", lambda *a, **k: seen.update(mint=seen["mint"] + 1) or None)

    def pre(a, cfg, rp, cp, flags=None, harness=None):
        seen.update(tier=a.mesh_sel["tier"], pre_harness=harness)
        return {"name": "reviewer", "island": "isl", "mesh": a.mesh_sel, "proxy_path": "/p", "sandbox": False}
    monkeypatch.setattr(amdx, "_ipc_preflight", pre)
    monkeypatch.setattr(amdx, "_ipc_launch_lock_or_exit", lambda p: None)
    monkeypatch.setattr(amdx, "_launch_grok", lambda a, cfg, p: (seen.update(grok=True), 0)[1])
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    _store_cell()
    return seen


def test_a_typed_grok_cell_launch_reaches_grok_as_a_reduced_cell_and_mints_nothing(grok_cmd, tmp_path):
    from tests.test_cli_mesh_cell_first import _launch_ns
    a = _launch_ns(tmp_path, cell="reviewer", harness="grok", mesh_reduced_isolation=True)
    assert amdx.cmd_launch(a) == 0
    assert grok_cmd == {"mint": 0, "tier": "reduced", "pre_harness": "grok", "grok": True}
    assert amdx._cell_reduced_why() == amdx.GROK_TEXT_REDUCED_WHY      # the consent's reason, also on a bwrap host


def test_a_profile_can_never_pick_grok(grok_cmd, tmp_path, monkeypatch):
    """B2: a profile's harness=grok used to reach the Grok launch through the Claude path (a mint, the sandbox tier,
    no consent question). Now it is refused before anything is started."""
    from tests.test_cli_mesh_cell_first import _launch_ns
    monkeypatch.setattr(amdx, "_cell_profile_premint", lambda a: None)    # a Claude cell's own server reads: not here
    monkeypatch.setattr(amdx, "_cell_resume_decide", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_resolve_launch", lambda a, cfg: ({"harness": "grok"}, {}, {}))   # a profile says grok
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(_launch_ns(tmp_path, cell="reviewer", harness=None))
    assert "a launch profile can't choose Grok yet; start it with --harness grok" in str(e.value)
    assert not grok_cmd.get("grok")


def test_reduced_isolation_counts_for_a_grok_cell_on_a_bwrap_host(grok_cmd, tmp_path, monkeypatch):
    """S6: the risk scope is read after the Grok flag is set, so --mesh-reduced-isolation counts for a Grok cell."""
    from tests.test_cli_mesh_cell_first import _launch_ns
    seen = {}
    real = amdx._ipc_risk_scope
    def scope(a):   # #2517 review nit: the real scope always runs (an `or` after a True skipped it)
        seen["grok_at_scope"] = amdx._GROK_LAUNCH[0]
        seen["scope"] = got = real(a)
        return got
    monkeypatch.setattr(amdx, "_ipc_risk_scope", scope)
    assert amdx.cmd_launch(_launch_ns(tmp_path, cell="reviewer", harness="grok", mesh_reduced_isolation=True)) == 0
    assert seen["grok_at_scope"] is True and seen["scope"] is True   # and the real scope took the flag


# ---- the review's M1 run on the Omarchy VM (11-27 20:50Z) -------------------------------------------------------------
def test_a_grok_cells_proxy_argv_has_no_settings_layer_and_no_none(host, tmp_path):
    """The launch crashed with a TypeError: `--mesh-settings None` (a Grok cell has no Claude settings layer)."""
    from tests.test_cli_mesh_cell_first import IID
    key = _store_cell()
    cell = amdx._mesh_find_cell("reviewer", None)
    path = str(__import__("pathlib").Path(ipc.__file__))
    amdx._mesh_proxy_supports(path)
    pre = {"mesh": {"tier": "reduced", "key": str(key), "mesh_id": MESH, "registry": "https://r.example",
                    "cell": cell}, "cfg": None, "name": "reviewer", "proxy_path": path, "harness": "grok"}
    argv, fds, _t = amdx._mesh_launch_parts(pre, ["proxy"], None, {})
    for fd in fds:
        os.close(fd)
    assert None not in argv and "--mesh-settings" not in argv
    assert argv[argv.index("--mesh-cell") + 1] == IID


def test_a_grok_cells_consent_question_names_the_grok_sign_in_and_the_model_access(capsys, monkeypatch):
    amdx._GROK_LAUNCH[0] = True
    monkeypatch.setattr("builtins.input", lambda p="": "n")
    assert amdx._cell_consent_ask({"name": "grok-m1"}, [], None) is False
    q = capsys.readouterr().err
    assert "a4sx can't sandbox Grok Build" in q and "your Grok sign-in" in q
    assert "this cell's key, and with it the cell's model access" in q    # S8: the key alone can mint
    assert "your Claude Code login" in q                                   # still readable: every file is


def test_a_grok_cells_consent_is_its_own_and_claudes_is_unchanged():
    import hashlib
    claude = amdx._cell_consent_text_id()
    want = hashlib.sha256((amdx.MESH_TEXT_CELL_CONSENT_ASK + "\x00" + amdx.MESH_TEXT_CELL_CONSENT_ASK_ROUTER + "\x00"
                           + amdx.MESH_TEXT_CELL_CONSENT_ASK_ROUTER_ANY).encode()).hexdigest()[:16]
    assert claude == want                                                  # every stored Claude yes still counts
    amdx._GROK_LAUNCH[0] = True
    assert amdx._cell_consent_text_id() != claude                          # a Claude yes never counts for Grok


# ---- H1 per harness: --hold-for-approval on a Grok cell (person-hold-every-harness design 12-04 §3) ----------------
def _hold_parts(host, monkeypatch, caps=None, harness="grok"):
    key = _store_cell()
    cell = amdx._mesh_find_cell("reviewer", None)
    path = str(__import__("pathlib").Path(ipc.__file__))
    amdx._mesh_proxy_supports(path)
    if caps is not None:   # an older proxy: this one's capabilities, its hold's as given
        old = {k: v for k, v in amdx._MESH_PROXY_CAPS[path].items() if k not in ("person_hold", "person_hold_kinds")}
        monkeypatch.setitem(amdx._MESH_PROXY_CAPS, path, {**old, **caps})
    pre = {"mesh": {"tier": "reduced", "key": str(key), "mesh_id": MESH, "registry": "https://r.example",
                    "cell": cell}, "cfg": None, "name": "reviewer", "proxy_path": path, "harness": harness,
           "person_hold": True}
    argv, fds, _t = amdx._mesh_launch_parts(pre, ["proxy", "--harness-kind", "grok"], None, {})
    for fd in fds:
        os.close(fd)
    return argv


def test_a_grok_cell_gets_the_hold_and_the_caveat_without_a_sandbox_tier(host, monkeypatch, capsys):
    argv = _hold_parts(host, monkeypatch)
    assert "--hold-for-approval" in argv and argv[argv.index("--harness-kind") + 1] == "grok"
    err = capsys.readouterr().err
    assert "Messages from the mesh to «reviewer» wait for your approval." in err
    assert amdx.HOLD_TEXT_REDUCED_NO_TIER.format(cell="reviewer") in err
    assert "start «reviewer» in the sandbox tier" not in err          # advice a Grok cell can't take


def test_a_claude_cell_keeps_its_sandbox_tier_advice(host, monkeypatch, capsys):
    argv = _hold_parts(host, monkeypatch, harness="claude-code")
    assert "--hold-for-approval" in argv
    assert amdx.HOLD_TEXT_REDUCED.format(cell="reviewer") in capsys.readouterr().err


@pytest.mark.parametrize("caps", [{"person_hold": True}, {"person_hold": True, "person_hold_kinds": ["claude"]}, {}])
def test_an_older_proxy_is_refused_before_it_starts(host, monkeypatch, caps):
    """An older proxy refuses --hold-for-approval with --harness-kind at its start with a raw message: the launcher
    asks its capabilities first and says the approved IPC_TEXT_PERSON_HOLD_OLD_PROXY."""
    with pytest.raises(amdx.ConfigError) as e:
        _hold_parts(host, monkeypatch, caps=caps)
    assert str(e.value) == amdx.IPC_TEXT_PERSON_HOLD_OLD_PROXY


def test_a_grok_cell_with_the_hold_runs_grok_with_the_markers(env, monkeypatch):
    """Grok itself gets A4SX_HARNESS (and, in a mesh, A4SX_MESH_SESSION); its config.toml excludes GROK_AUTH_PATH
    while letting a4sx's in-cell markers reach commands Grok runs (#2932; all other A4SX_* stay stripped by
    _grok_child_env)."""
    seen = {}
    monkeypatch.setattr(amdx, "_ipc_supervise", lambda hargv, env_, *a, **k: seen.update(env=env_) or 0)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_grok_leader_kill", lambda exe, home: None)
    pre = {**_grok_pre(env["tmp"]), "person_hold": True}
    assert amdx._ipc_launch(pre, ["/opt/grok/grok"], {"PATH": "/bin"}, None, None, "") == 0
    assert seen["env"]["A4SX_HARNESS"] == "1"
    toml = open(os.path.join(pre["grok_home"], "config.toml")).read()
    assert '[shell_environment_policy]\nexclude = ["GROK_AUTH_PATH"]' in toml
