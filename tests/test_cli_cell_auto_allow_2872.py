"""#2872 piece 1: `mesh cell auto-allow NAME on|off|unset`, a stored setting per cell in the style of
`mesh cell local-login`.

- set, show and unset; kept in cells.json by instance id, the file 0600;
- precedence: --auto-allow-ipc-messages / --no-auto-allow-ipc-messages > the cell's setting > config
  ipc.auto_allow_messages > off, into the §26.7 launch mode (`auto_allow_ipc`) the ipc-proxy gets;
- the resume command restarts the stored cell, so its setting applies there too;
- `launch --explain` names the value and its source;
- bad names are refused as for local-login. (#2872 piece 2 then made the default "on" for a cell that starts with
  permission prompts skipped: tests/test_cli_auto_allow_default_2872.py.)
Every value is synthetic.
"""
from __future__ import annotations

import fnmatch
import json
import os
import pathlib
import stat
import sys
import types

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _store_cell  # noqa: F401
from tests._builders import load_python_module

CELL = {"instance_id": IID, "name": "reviewer"}


def _set(state, name="reviewer"):
    return amdx.cmd_mesh_cell_auto_allow(amdx.argparse.Namespace(name=name, state=state, mesh=None))


def _saved() -> dict:
    return json.loads(pathlib.Path(amdx._mesh_cells_list_path()).read_text())


def _a(flag=None, cell=CELL, **kw):
    return types.SimpleNamespace(auto_allow_ipc_messages=flag == "on", no_auto_allow_ipc_messages=flag == "off",
                                 mesh_cell=dict(cell) if cell else None, **kw)


def _cfg(host_state):
    return {} if host_state is None else {"ipc": {"auto_allow_messages": host_state == "on"}}


def _main_args(monkeypatch, argv: list):
    """The real parser (main()), with cmd_launch / the cell command recorded instead of run."""
    seen = {}
    monkeypatch.delenv(amdx.MESH_SESSION_ENV, raising=False)
    monkeypatch.delenv("A4SX_HARNESS", raising=False)
    monkeypatch.setattr(amdx, "_in_a4sx_harness", lambda: False)
    monkeypatch.setattr(amdx, "cmd_launch", lambda a: seen.setdefault("a", a) and 0)
    monkeypatch.setattr(amdx, "cmd_mesh_cell_auto_allow", lambda a: seen.setdefault("a", a) and 0)
    for fn in ("_set_cfg_dir", "_rewrite_legacy_base", "_rename_notice"):
        monkeypatch.setattr(amdx, fn, lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_migrate_config", lambda: None)
    monkeypatch.setattr(sys, "argv", ["a4sx", *argv])
    amdx.main()
    return seen["a"]


# ---- 1. set, show, unset ---------------------------------------------------------------------------------------------
def test_set_show_and_unset_are_kept_by_instance_id(host, capsys):
    _store_cell()
    assert amdx._cell_auto_allow_state(CELL) is None
    assert _set(None) == 0
    assert out_of(capsys) == ("«reviewer» (mesh «review-ring»): auto-allow is not set for this cell, so config "
                              "ipc.auto_allow_messages decides (now: not set, so the default: on if the cell runs "
                              "in bypassPermissions, else Claude Code's own settings decide).\n")   # #2872 piece 2
    assert _set("on") == 0
    assert out_of(capsys) == (
        "«reviewer» (mesh «review-ring») now takes mesh messages without asking you, at every start (as with "
        "--auto-allow-ipc-messages). If Claude Code works without asking in this cell, a peer's message can then "
        "lead to tool calls without a prompt. It often does when no permission mode is set. `a4sx mesh cell auto-allow reviewer off` turns it off.\n")
    assert _saved()["auto_allow_ipc"] == [IID] and "auto_allow_ipc_off" not in _saved()
    assert amdx._cell_auto_allow_state(CELL) is True
    _set(None)
    assert out_of(capsys) == "«reviewer» (mesh «review-ring»): auto-allow is on.\n"
    assert _set("off") == 0
    assert out_of(capsys) == (
        "«reviewer» (mesh «review-ring») now asks you before each mesh message, at every start, whatever the host "
        "config says. `a4sx mesh cell auto-allow reviewer unset` goes back to the host config.\n")
    assert _saved()["auto_allow_ipc_off"] == [IID] and "auto_allow_ipc" not in _saved()
    assert amdx._cell_auto_allow_state(CELL) is False
    _set(None)
    assert out_of(capsys) == "«reviewer» (mesh «review-ring»): auto-allow is off.\n"
    assert _set("unset") == 0
    assert out_of(capsys) == ("«reviewer» (mesh «review-ring») has no auto-allow setting of its own now: config "
                              "ipc.auto_allow_messages decides, else the default: in bypassPermissions the "
                              "cell takes the mesh messages the mesh's rules route without asking you, else Claude "
                              "Code's own settings decide.\n")   # #2872 piece 2
    assert not {"auto_allow_ipc", "auto_allow_ipc_off"} & set(_saved())
    assert amdx._cell_auto_allow_state(CELL) is None


def test_the_show_names_the_host_config_when_the_cell_has_none(host, capsys, tmp_path, monkeypatch):
    _store_cell()
    cfgp = tmp_path / "c.json"
    cfgp.write_text(json.dumps({"version": 1, "ipc": {"auto_allow_messages": True}}))
    monkeypatch.setenv(amdx.ENV_PREFIX + "CONFIG", str(cfgp))
    _set(None)
    assert "decides (now: on)." in out_of(capsys)


def test_it_leaves_local_login_and_the_other_cells_alone(host, capsys):
    _store_cell()
    _store_cell(name="other", iid="ins_" + "8" * 32)
    amdx.cmd_mesh_cell_local_login(amdx.argparse.Namespace(name="reviewer", state="on", mesh=None))
    _set("on")
    s = _saved()
    assert s["auto_allow_ipc"] == [IID] and s["local_login"] == [IID]
    assert amdx._cell_auto_allow_state({"instance_id": "ins_" + "8" * 32}) is None
    _set("off", name="other")
    assert _saved()["auto_allow_ipc"] == [IID] and _saved()["auto_allow_ipc_off"] == ["ins_" + "8" * 32]


def test_mesh_cells_shows_it(host, capsys):
    _store_cell()
    amdx.cmd_mesh_cells(amdx.argparse.Namespace(json=False, refresh=False))
    assert "auto-allow" not in out_of(capsys)
    _set("on")
    capsys.readouterr()
    amdx.cmd_mesh_cells(amdx.argparse.Namespace(json=False, refresh=False))
    assert ", auto-allow on" in out_of(capsys)
    _set("off")
    capsys.readouterr()
    amdx.cmd_mesh_cells(amdx.argparse.Namespace(json=False, refresh=False))
    assert ", auto-allow off" in out_of(capsys)


def test_forgetting_the_cell_drops_its_setting(host, capsys):
    _store_cell()
    _set("on")
    amdx.cmd_mesh_cell_forget(amdx.argparse.Namespace(name="reviewer", mesh=None))
    assert "auto_allow_ipc" not in _saved()


# ---- 2. the file, the names ------------------------------------------------------------------------------------------
@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_the_cell_list_stays_private(host, capsys):
    _store_cell()
    _set("on")
    p = pathlib.Path(amdx._mesh_cells_list_path())
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert not [x for x in p.parent.iterdir() if x.name.endswith(".tmp")]   # written through a temp file and a rename


@pytest.mark.parametrize("bad", ["Reviewer", "a b", "../x", "", "x" * 49, "rev;iewer"])
def test_bad_names_are_refused_as_for_local_login(host, bad):
    _store_cell()
    with pytest.raises(SystemExit) as e:
        _set("on", name=bad)
    with pytest.raises(SystemExit) as ll:
        amdx.cmd_mesh_cell_local_login(amdx.argparse.Namespace(name=bad, state="on", mesh=None))
    assert str(e.value) == str(ll.value) and "is not a cell name" in str(e.value)
    assert not {"auto_allow_ipc", "auto_allow_ipc_off"} & set(_saved() if pathlib.Path(
        amdx._mesh_cells_list_path()).exists() else {})


def test_an_unknown_cell_is_refused_as_for_local_login(host):
    _store_cell()
    with pytest.raises(SystemExit) as e:
        _set("on", name="nobody")
    assert str(e.value) == "a4sx: no cell named «nobody» is stored on this host. `a4sx mesh cells` lists them"


def test_the_parser_takes_on_off_unset_or_nothing(monkeypatch, capsys):
    for st in ("on", "off", "unset"):
        a = _main_args(monkeypatch, ["mesh", "cell", "auto-allow", "reviewer", st])
        assert (a.name, a.state) == ("reviewer", st)
    assert _main_args(monkeypatch, ["mesh", "cell", "auto-allow", "reviewer"]).state is None
    with pytest.raises(SystemExit):
        _main_args(monkeypatch, ["mesh", "cell", "auto-allow", "reviewer", "maybe"])


# ---- 3. precedence ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("flag", ["on", "off", None])
@pytest.mark.parametrize("cell", ["on", "off", None])
@pytest.mark.parametrize("hst", ["on", "off", None])
def test_the_precedence_matrix(host, capsys, tmp_path, flag, cell, hst):
    _store_cell()
    if cell:
        _set(cell)
    a, cfg = _a(flag), _cfg(hst)
    if flag:
        want = (flag == "on", "flag")
    elif cell:
        want = (cell == "on", "cell")
    elif hst:
        want = (hst == "on", "config")
    else:
        want = (False, "default")
    assert amdx._ipc_auto_allow_choice(a, cfg) == want
    src = amdx._ipc_auto_allow_source(a, cfg)
    assert bool(src) is want[0]
    # what the ipc-proxy gets: --mesh-launch-mode ...,auto_allow_ipc=0|1 (§26.7), unchanged on the wire
    assert amdx._mesh_launch_mode([], src, cwd=str(tmp_path / "proj")) == \
        {"permission_bypass": False, "auto_allow_ipc": want[0]}


def test_nothing_set_anywhere_is_todays_behaviour(host):
    _store_cell()
    assert amdx._ipc_auto_allow_source(_a(), {}) is None
    assert amdx._ipc_auto_allow_source(types.SimpleNamespace(auto_allow_ipc_messages=False), {}) is None
    assert amdx._ipc_auto_allow_source(types.SimpleNamespace(), None) is None   # no cell, no flags at all
    # the existing sources keep their names in the launch line
    assert amdx._ipc_auto_allow_source(_a("on"), {}) == "--auto-allow-ipc-messages"
    assert amdx._ipc_auto_allow_source(_a(), _cfg("on")) == "config ipc.auto_allow_messages"


def test_the_launch_line_names_the_cells_setting(host, capsys):
    _store_cell()
    _set("on")
    src = amdx._ipc_auto_allow_source(_a(), {})
    assert src == "the cell's setting `a4sx mesh cell auto-allow reviewer on`"
    assert amdx._ipc_auto_allow_notice(src, True, ["--permission-mode", "default"]) == (
        "a4sx: auto-allow ipc messages is on (the cell's setting `a4sx mesh cell auto-allow reviewer on`): messages "
        "from peers the proxy lets through (the mesh policy and your flows) go straight to Claude, without asking you "
        "first.")


def test_a_start_that_holds_each_message_isnt_turned_off_by_the_cells_on(host, capsys):
    """The agent host starts a cell with its fd, and --hold-for-approval holds for `mesh held`: a cell's stored `on`
    yields to them (it never makes the agent host's start fail), the host config still refuses as before."""
    _store_cell()
    _set("on")
    for kw in ({"agent_host_fd": 7}, {"hold_for_approval": True}):
        assert amdx._ipc_auto_allow_choice(_a(**kw), {}) == (False, "default")
        assert amdx._ipc_auto_allow_choice(_a(**kw), _cfg("on")) == (True, "config")   # unchanged: refused later
        assert amdx._ipc_auto_allow_choice(_a("on", **kw), {}) == (True, "flag")
    mesh = {"cell": CELL, "tier": "reduced"}
    with pytest.raises(amdx.ConfigError):   # an explicit flag with the agent host stays refused
        amdx._ipc_host_fd(_a("on", agent_host_fd=7), mesh, amdx._ipc_auto_allow_source(_a("on", agent_host_fd=7), {}))
    _set("off")
    assert amdx._ipc_auto_allow_choice(_a(agent_host_fd=7), _cfg("on")) == (False, "cell")


def test_a_cell_without_a_stored_entry_uses_the_host_config(host):
    _store_cell()
    _set("on")
    other = {"instance_id": "ins_" + "9" * 32, "name": "fresh"}   # a cell made by this start (a code, --new-cell)
    assert amdx._ipc_auto_allow_choice(_a(cell=other), {}) == (False, "default")
    assert amdx._ipc_auto_allow_choice(_a(cell=None), _cfg("on")) == (True, "config")


def test_the_flags_parse_and_exclude_each_other(monkeypatch, capsys):
    a = _main_args(monkeypatch, ["launch", "--cell", "reviewer", "--no-auto-allow-ipc-messages"])
    assert a.no_auto_allow_ipc_messages is True and a.auto_allow_ipc_messages is False
    a = _main_args(monkeypatch, ["launch", "--cell", "reviewer"])
    assert a.no_auto_allow_ipc_messages is False and a.auto_allow_ipc_messages is False
    with pytest.raises(SystemExit):
        _main_args(monkeypatch, ["launch", "--auto-allow-ipc-messages", "--no-auto-allow-ipc-messages"])
    assert "not allowed with argument" in capsys.readouterr().err


# ---- 4. the resume command -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("typed,want", [([], (True, "cell")),
                                        (["--no-auto-allow-ipc-messages"], (False, "flag"))])
def test_the_resume_command_uses_the_stored_value(host, monkeypatch, capsys, typed, want):
    _store_cell()
    _set("on")
    sid = "0f6b2c1e-1111-4222-8333-944455556666"
    toks = amdx._cell_resume_tokens("reviewer", ["launch", "--cell", "reviewer", *typed, "--"], sid)
    assert "--auto-allow-ipc-messages" not in toks           # nothing added: the stored setting does it
    assert toks[toks.index("--cell") + 1] == "reviewer"
    a = _main_args(monkeypatch, toks[toks.index("launch"):])
    a.mesh_cell = dict(CELL)                                 # what _launch_cell sets for the stored cell
    assert amdx._ipc_auto_allow_choice(a, {}) == want


# ---- 5. --explain ----------------------------------------------------------------------------------------------------
ORDER = ("  (auto_allow_ipc_messages, highest first: --auto-allow-ipc-messages or --no-auto-allow-ipc-messages > `a4sx "
         "mesh cell auto-allow NAME on|off` > config ipc.auto_allow_messages > the default; only for --ipc-proxy, --mesh and "
         "--cell starts)")


def test_explain_shows_the_value_and_its_source(host, capsys):
    _store_cell()
    assert amdx._explain_auto_allow(_a(), {}) == [
        "  auto_allow_ipc_messages = default    [default: nothing is set]", amdx._explain_auto_allow_default(),
        ORDER]   # #2872 piece 2: the default is decided at the start
    assert amdx._explain_auto_allow(_a(), _cfg("on"))[0] == \
        "  auto_allow_ipc_messages = true    [host config ipc.auto_allow_messages]"
    assert amdx._explain_auto_allow(_a(), _cfg("off"))[0] == \
        "  auto_allow_ipc_messages = false    [host config ipc.auto_allow_messages]"
    _set("on")
    assert amdx._explain_auto_allow(_a(), _cfg("off"))[0] == \
        "  auto_allow_ipc_messages = true    [cell setting `a4sx mesh cell auto-allow reviewer on`]"
    _set("off")
    assert amdx._explain_auto_allow(_a(), _cfg("on"))[0] == \
        "  auto_allow_ipc_messages = false    [cell setting `a4sx mesh cell auto-allow reviewer off`]"
    assert amdx._explain_auto_allow(_a("on"), {})[0] == \
        "  auto_allow_ipc_messages = true    [command line --auto-allow-ipc-messages]"
    assert amdx._explain_auto_allow(_a("off"), _cfg("on"))[0] == \
        "  auto_allow_ipc_messages = false    [command line --no-auto-allow-ipc-messages]"
    _set("on")
    assert amdx._explain_auto_allow(_a(agent_host_fd=7), {}) == [
        "  auto_allow_ipc_messages = default    [default: nothing is set]", amdx._explain_auto_allow_default(),
        "  (the cell's setting `a4sx mesh cell auto-allow reviewer on` doesn't apply to this start: "
        "--agent-host-fd holds each message for your decision)".replace("--agent-host-fd", amdx.AGENT_HOST_FD_FLAG),
        ORDER]


def test_launch_explain_prints_it(host, capsys, tmp_path, monkeypatch):
    """The plain `launch --explain` (no cell) carries the lines too, after local_login's."""
    cfgp = tmp_path / "c.json"
    cfgp.write_text(json.dumps({"version": 1, "ipc": {"auto_allow_messages": True}}))
    monkeypatch.setattr(amdx, "_have_token", lambda: False)
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "https://srv.example"})
    monkeypatch.setattr(amdx, "_claude_cmd", lambda cfg=None: "claude")
    monkeypatch.setattr(amdx, "_fetch_presets", lambda harness, token=None: ([], ""))
    monkeypatch.setattr(amdx, "_hint", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    ns = amdx.argparse.Namespace(
        seed_only=False, set_api_key=None, preflight=False, mesh=None, ipc_proxy=None, explain=True, harness=None,
        reasoning_proxy=None, model=None, upstream=None, router_tenant=None, profile=None, session=None,
        passthrough=[], config=str(cfgp), cell=None, new_cell=False, local_login=False, trust_base=False)
    assert amdx.cmd_launch(ns) == 0
    out = out_of(capsys)
    assert "  auto_allow_ipc_messages = true    [host config ipc.auto_allow_messages]\n" in out
    assert ORDER in out and out.index("local_login") < out.index("auto_allow_ipc_messages =")


def test_the_version_is_bumped():
    assert amdx.__version__ == "1.1.0"


# ---- 6. the review: the agent can't set it; the holds `on` never lifts ----------------------
@pytest.mark.parametrize("state", ["on", "off", "unset", None])
def test_inside_a_mesh_session_the_command_is_refused(monkeypatch, capsys, state):
    """Design check A: the agent in a cell can't set (or read) the setting for itself. The existing guard
    (_mesh_session_blocks: every `mesh` subcommand but `deliveries`) refuses it before it runs, with the person's
    fix (no command to copy: it changes a setting)."""
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    ran = []
    monkeypatch.setattr(amdx, "cmd_mesh_cell_auto_allow", lambda a: ran.append(a) or 0)
    monkeypatch.setattr(sys, "argv", ["a4sx", "mesh", "cell", "auto-allow", "reviewer", *([state] if state else [])])
    assert amdx.main() == 1 and ran == []
    err = capsys.readouterr().err
    assert f"a4sx: {amdx.MESH_TEXT_IN_SESSION}.\n{amdx.MESH_TEXT_IN_SESSION_PERSON}\n" in err
    assert "Run this outside the mesh session" in err


def test_outside_a_mesh_session_it_runs(monkeypatch):
    monkeypatch.delenv(amdx.MESH_SESSION_ENV, raising=False)
    assert _main_args(monkeypatch, ["mesh", "cell", "auto-allow", "reviewer", "on"]).state == "on"


def _grants_proxy():
    return load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "ipc_proxy.py", "ipc_proxy_aa_2872", cache=False)


def test_on_never_lifts_the_grants_rule_for_another_persons_cell(host, capsys, tmp_path):
    """Design check B: in a grants mesh, a cell started with `on` counts as unattended (§26.7, the launch mode the
    proxy gets), so a message from another person's cell needs the `in_named` grant; the plain `in` grant, which
    reaches an attended cell (where Claude Code asks the person), is refused at the proxy instead. `on` tightens the
    grants check, as the flag does; it never lets another person's message in that the rules don't name."""
    ipc = _grants_proxy()
    _store_cell()
    peer = "a" * 32
    plain = {"peers": {peer: ipc.GRANT_IN}, "attended": True}
    named = {"peers": {peer: ipc.GRANT_IN | ipc.GRANT_IN_NAMED}, "attended": True}
    cwd = str(tmp_path / "proj")

    def launch():
        return amdx._mesh_launch_mode([], amdx._ipc_auto_allow_source(_a(), {}), cwd=cwd)
    assert ipc.grants_refusal(plain, launch(), peer, False, "message", "in") is None     # unset: attended
    _set("on")
    assert launch()["auto_allow_ipc"] is True
    assert ipc.grants_refusal(plain, launch(), peer, False, "message", "in") == "unattended"
    assert ipc.grants_refusal(named, launch(), peer, False, "message", "in") is None
    assert ipc.grants_refusal({"peers": {}, "attended": True}, launch(), peer, False, "message", "in") == "not_granted"
    assert ipc.grants_refusal(plain, launch(), peer, True, "message", "in") is None      # the person's own cells


def test_on_never_lifts_a_folders_or_the_organizations_hold(host, capsys, tmp_path, monkeypatch):
    """A repo's .claude/settings.json or managed settings with crossSessionInbound: hold beat a4sx's accept (as they
    beat the flag); the person's own user-level hold is what auto-allow is for."""
    _store_cell()
    _set("on")
    proj = tmp_path / "proj"
    (proj / ".claude").mkdir(parents=True)
    monkeypatch.setattr(amdx, "_mesh_managed_settings_paths", lambda: [])
    monkeypatch.setattr(amdx, "_user_claude_dir", lambda: str(tmp_path / "userclaude"))
    src = amdx._ipc_auto_allow_source(_a(), {})
    assert amdx._mesh_inbound_detail([], src, str(proj)) == ("accept", "auto_allow")
    (proj / ".claude" / "settings.json").write_text(json.dumps({"crossSessionInbound": "hold"}))
    assert amdx._mesh_inbound_detail([], src, str(proj)) == ("hold", "strict")


def test_the_person_hold_still_starts_with_the_cells_on(host, capsys, monkeypatch):
    """--hold-for-approval with a cell set `on`: the hold starts (the cell's `on` yields), where the flag would be
    refused as before."""
    _store_cell()
    _set("on")
    monkeypatch.setattr(amdx, "_person_hold_experimental", lambda: True)
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    mesh = {"cell": CELL, "tier": "reduced"}
    a = _a(hold_for_approval=True, agent_host_fd=None)
    assert amdx._ipc_person_hold(a, mesh, amdx._ipc_auto_allow_source(a, {}), "claude-code") is True
    a = _a("on", hold_for_approval=True, agent_host_fd=None)
    with pytest.raises(amdx.ConfigError):
        amdx._ipc_person_hold(a, mesh, amdx._ipc_auto_allow_source(a, {}), "claude-code")


def test_the_agent_hosts_start_of_a_cell_set_on_is_not_refused(host, capsys):
    _store_cell()
    _set("on")
    a = _a(agent_host_fd=7)
    assert amdx._ipc_auto_allow_source(a, {}) is None   # so _ipc_host_fd never raises IPC_TEXT_HOST_FD_AUTO_ALLOW


# ---- 7. the strict review of #2881 (S1, N1, N2, N4) ---------------------------------------------------------------
def _layer_settings(tmp_path, **kw) -> dict:
    overlay = tmp_path / "ov"
    overlay.mkdir(exist_ok=True)
    return json.loads(open(amdx._ipc_settings(str(overlay), "alice", "isl-abc123", 1, "s", False, **kw)).read())


@pytest.mark.parametrize("state", ["on", "off", "unset"])
def test_s1_the_agents_shell_has_a_speed_bump_against_setting_it(host, tmp_path, state):
    """Part A: no Bash(...) deny rules are emitted in the settings layer (main()'s in-session refusal holds)."""
    deny = _layer_settings(tmp_path)["permissions"]["deny"]
    assert not any(r.startswith("Bash(") for r in deny)

