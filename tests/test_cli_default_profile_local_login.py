"""A default launch profile, and local_login in launch profiles (CLI 0.37.0).

- precedence: --local-login > `mesh cell local-login NAME on|off` > the local profile > the built-in default;
- a server profile (or a cell's mint profile) can't set local_login: it is read from the LOCAL config only;
- the built-in default profile «default» (local_login=true) is used only when nothing else is chosen;
- existing setups (server profiles, cells, configs without `profiles`) behave as before;
- an inconsistent profile is refused (what, why, the fix); `launch --explain` shows where local_login comes from.
"""
from __future__ import annotations

import json
import pathlib
import types

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _launch, _store_cell  # noqa: F401
from tests.test_cli_cell_launch_profile import ROUTER, _cell_ns, _mint_route, _mints, _reply, run  # noqa: F401
from tests.test_cli_local_login_cells import local  # noqa: F401
from tests._builders import load_python_module

SRV = "https://srv.example"


@pytest.fixture
def plain(monkeypatch, tmp_path):
    """A plain launch with a local config at A4SX_CONFIG (also passed as --config); signed in unless `signed_in` is
    flipped; the profile reads go through the real _effective_profile_parts against `answers`."""
    cfgp = tmp_path / "c.json"
    cfgp.write_text(json.dumps({"version": 1}))
    monkeypatch.setenv(amdx.ENV_PREFIX + "CONFIG", str(cfgp))
    for k in amdx.REASONING_ENV.values():
        monkeypatch.setenv(amdx.ENV_PREFIX + k, "")
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    for k in amdx.BUILTIN_DEFAULT_OWN_PROVIDER_ENV:   # the shell's own provider would keep the built-in default out
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setitem(amdx.DEFAULT_PROFILE, "base_url", "")
    state = types.SimpleNamespace(signed_in=True)
    monkeypatch.setattr(amdx, "_have_token", lambda: state.signed_in)

    def load_session():
        if not state.signed_in:
            raise SystemExit("a4sx: not signed in")
        return "session"
    monkeypatch.setattr(amdx, "_load_session", load_session)
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": SRV})
    monkeypatch.setattr(amdx, "_claude_cmd", lambda cfg=None: "claude")
    monkeypatch.setattr(amdx, "_fetch_presets", lambda harness, token=None: ([], ""))
    monkeypatch.setattr(amdx, "_hint", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "cmd_login", lambda ns: pytest.fail("no a4sx sign-in prompt"))
    monkeypatch.setattr(amdx, "_launch_onboard", lambda *a: pytest.fail("no first-run setup"))
    seen: dict = {}
    calls: list = []
    monkeypatch.setattr(amdx.os, "execvpe", lambda f, argv, env: seen.update(argv=argv, env=env))
    answers = {"/library/profiles": (200, {"profiles": {"default": {}}, "default": "default"}),
               "/library/profile": (200, {"profile": {}})}

    def http(method, base, path, token=None, **k):
        calls.append((method, path, k.get("body")))
        return answers.get(path, (404, {}))
    monkeypatch.setattr(amdx, "_http", http)

    def ns(**kw):
        d = dict(seed_only=False, set_api_key=None, preflight=False, mesh=None, ipc_proxy=None, explain=False,
                 harness=None, reasoning_proxy=None, model=None, upstream=None, router_tenant=None, profile=None,
                 session=None, passthrough=[], config=str(cfgp), cell=None, new_cell=False, local_login=False,
                 trust_base=False)
        d.update(kw)
        return amdx.argparse.Namespace(**d)

    lpp = tmp_path / amdx.LOCAL_PROFILES_FILE

    def cfg(**profiles):
        if profiles:
            lpp.write_text(json.dumps({"version": 1, "profiles": profiles}))
        elif lpp.exists():
            lpp.write_text(json.dumps({"version": 1, "profiles": {}}))
    return types.SimpleNamespace(answers=answers, seen=seen, calls=calls, ns=ns, cfg=cfg, path=cfgp, lpp=lpp,
                                 state=state)


def _pns(**kw):
    d = dict(name=None, set=None, header=None, flag=None, env=None, env_null=None, env_unset=None, set_default=None,
             delete=None, effective=False, exports=False, copy=None, force=False)
    d.update(kw)
    return amdx.argparse.Namespace(**d)


def _local(plain) -> dict:
    return json.loads(plain.lpp.read_text()).get("profiles") or {} if plain.lpp.exists() else {}


def _is_local(plain) -> bool:
    return (plain.seen.get("argv") or [None])[0] == "claude" and "ANTHROPIC_BASE_URL" not in plain.seen.get("env", {})


# ---- 1. the precedence matrix --------------------------------------------------------------------------------------
@pytest.mark.parametrize("flag", [False, True])
@pytest.mark.parametrize("cell", [None, True, False])
@pytest.mark.parametrize("profile", [None, True, False])
def test_precedence_flag_then_cell_setting_then_local_profile_then_builtin(plain, monkeypatch, flag, cell, profile):
    monkeypatch.setattr(amdx, "_cell_local_login_state", lambda c: cell)
    a = plain.ns(local_login=flag, mesh_cell={"name": "reviewer", "instance_id": IID})
    if profile is not None:
        plain.cfg(default={"local_login": profile})
    cfg = {"version": 1}
    want = ((True, "flag") if flag else (cell, "cell") if cell is not None else
            (profile, "profile") if profile is not None else (None, "builtin"))
    assert amdx._local_login_choice(a, cfg) == want


def test_the_local_profile_read_is_the_one_named_by_profile_else_default(plain):
    plain.cfg(default={"local_login": False}, work={"local_login": True})
    cfg = {"version": 1}
    assert amdx._local_login_choice(plain.ns(), cfg) == (False, "profile")
    assert amdx._local_login_choice(plain.ns(profile="work"), cfg) == (True, "profile")
    assert amdx._local_login_choice(plain.ns(profile="other"), cfg) == (None, "builtin")


def test_a_server_style_profiles_key_in_config_json_is_never_read(plain):
    """local_login lives in launch-profiles.json only; config.json keeps refusing unknown top-level keys, as every older
    CLI does."""
    with pytest.raises(amdx.ConfigError, match="unknown top-level key"):
        amdx._validate_config({"version": 1, "profiles": {"default": {"local_login": True}}})


# ---- 2. a server can't set it ----------------------------------------------------------------------------------------
def test_a_server_profile_cant_set_local_login(plain, capsys, monkeypatch):
    monkeypatch.setenv(amdx.ENV_PREFIX + "API_KEY", "k-test")
    plain.answers["/library/profile"] = (200, {"profile": {"base_url": "https://up.example", "local_login": True}})
    assert "local_login" not in amdx._profile_over_defaults({"local_login": True, "model": "m"})
    a = plain.ns(trust_base=True)
    prof, sources, _sh = amdx._resolve_launch(a, amdx._load_config(a))
    assert "local_login" not in prof and "local_login" not in sources
    assert amdx._local_login_choice(a, amdx._load_config(a)) == (None, "builtin")
    amdx.cmd_launch(a)
    assert plain.seen["env"].get("ANTHROPIC_BASE_URL") == "https://up.example"   # the server's base_url, as before
    assert "own sign-in" not in out_of(capsys)


def test_a_cells_mint_profile_cant_set_local_login(monkeypatch):
    monkeypatch.setattr(amdx, "_cell_local_login_state", lambda c: None)
    a = amdx.argparse.Namespace(local_login=False, profile=None, mesh_cell={"name": "x", "instance_id": IID},
                                cell_profile={"local_login": True, "use_router": True})
    assert amdx._local_login_choice(a, {"version": 1}) == (None, "builtin")


def test_a_server_profile_named_local_login_field_is_never_written_by_profile_set(plain, capsys):
    plain.answers["/library/profile?name=default"] = (200, {"profile": {"model": "m"}})
    plain.answers["/library/profiles/default"] = (200, {"profiles": {"default": {"model": "x"}}, "default": "default"})
    assert amdx.cmd_profile(_pns(set=["local_login=true", "model=x"])) == 0
    puts = [c for c in plain.calls if c[0] == "PUT"]
    assert len(puts) == 1 and "local_login" not in puts[0][2]["profile"] and puts[0][2]["profile"]["model"] == "x"
    assert _local(plain) == {"default": {"local_login": True}}


def test_profile_set_local_login_alone_never_calls_the_server(plain, capsys):
    plain.state.signed_in = False
    assert amdx.cmd_profile(_pns(set=["local_login=true"])) == 0
    assert plain.calls == [] and _local(plain) == {"default": {"local_login": True}}
    err = out_of(capsys)
    assert ("a4sx: saved local_login=true for the launch profile «default» on this host only (") in err
    assert "a server can't change it). Starts with this profile now run Claude Code on its own sign-in" in err


# ---- 3. the built-in default: only when nothing else is chosen -------------------------------------------------------
def test_a_fresh_install_starts_on_the_builtin_default(plain, capsys):
    plain.state.signed_in = False
    assert amdx.cmd_launch(plain.ns()) in (0, None)
    assert _is_local(plain)
    out = out_of(capsys)
    # #2282: lead with what happens and the next step; profile internals and #2158 hint follow
    lead = "a4sx: Starting Claude Code on its own sign-in. To use a4sx meshes, sign in first: `a4sx login`."
    details = ("(no a4sx sign-in and no launch profile are set up here, and the built-in default profile «default» "
               "has local_login=true, so Claude Code runs on its own sign-in on this host. "
               "`a4sx login` uses your a4sx launch profile and router instead; `a4sx profile --set local_login=false` "
               "turns this default off here.)")
    assert lead in out and details in out
    assert out.index(lead) < out.index(details)


def test_signed_in_with_no_profiles_keeps_the_first_run_setup(plain, capsys, monkeypatch):
    # #2158 review: no behaviour change for a signed-in person without a launch profile
    plain.answers["/library/profiles"] = (200, {"profiles": {}, "default": None})
    plain.answers["/library/profile"] = (200, {"profile": None})
    onboard = []
    monkeypatch.setattr(amdx, "_launch_onboard", lambda *a: onboard.append(a))
    monkeypatch.setattr(amdx, "_is_interactive", lambda: True, raising=False)
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(amdx.sys.stdout, "isatty", lambda: True, raising=False)
    amdx.cmd_launch(plain.ns())
    assert onboard and "built-in default profile" not in out_of(capsys)


def test_signed_in_with_no_profiles_non_interactive_says_how_as_before(plain, capsys, monkeypatch):
    plain.answers["/library/profiles"] = (200, {"profiles": {}, "default": None})
    plain.answers["/library/profile"] = (200, {"profile": None})
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False)
    assert amdx.cmd_launch(plain.ns()) == 2 and plain.seen == {}
    assert "no launch profile. Run `a4sx launch` once in a terminal" in out_of(capsys)


@pytest.mark.parametrize("kw", [dict(upstream="https://up.example"), dict(profile="work"), dict(session="s"),
                                dict(harness="codex")])
def test_the_builtin_default_isnt_used_when_the_start_names_something(plain, monkeypatch, kw):
    plain.state.signed_in = False
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False)
    assert amdx.cmd_launch(plain.ns(**kw)) == 2   # as before: "not set up. Run `a4sx login` ..."
    assert plain.seen == {}


def test_the_builtin_default_isnt_used_next_to_an_env_base_url(plain, monkeypatch):
    plain.state.signed_in = False
    monkeypatch.setitem(amdx.DEFAULT_PROFILE, "base_url", "https://from-env.example")
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False)
    assert amdx.cmd_launch(plain.ns()) == 2 and plain.seen == {}


def test_local_login_false_turns_the_builtin_default_off(plain, monkeypatch):
    plain.state.signed_in = False
    plain.cfg(default={"local_login": False})
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False)
    assert amdx.cmd_launch(plain.ns()) == 2 and plain.seen == {}


def test_local_login_false_refuses_where_the_default_would_switch(plain):
    plain.cfg(default={"local_login": False})
    e = str(_launch(plain.ns()))
    assert e == ("a4sx: no router and no base_url are set up (launch profile, local config, ANTHROPIC_BASE_URL), and "
                 "your launch profile «default» sets local_login=false on this host, so Claude Code's own sign-in isn't "
                 "used and nothing was started. Either say where the model traffic goes (`a4sx profile --set "
                 "base_url=<URL>`, or `a4sx profile --set use_router=true` with a paid workspace), or allow the "
                 "sign-in again: `a4sx profile --set local_login=true` (this start only: add --local-login).")
    assert plain.seen == {}
    amdx.cmd_launch(plain.ns(local_login=True))   # the flag outranks it
    assert _is_local(plain)


# ---- 4. existing setups are unchanged --------------------------------------------------------------------------------
def test_a_server_profile_with_a_base_url_is_used_as_before(plain, capsys, monkeypatch):
    monkeypatch.setenv(amdx.ENV_PREFIX + "API_KEY", "k-test")
    plain.answers["/library/profile"] = (200, {"profile": {"base_url": "https://up.example"}})
    amdx.cmd_launch(plain.ns(trust_base=True))
    assert plain.seen["env"].get("ANTHROPIC_BASE_URL") == "https://up.example"


def test_a_server_profile_without_router_or_base_url_keeps_the_old_default_line(plain, capsys):
    plain.answers["/library/profile"] = (200, {"profile": {"model": "m"}})
    amdx.cmd_launch(plain.ns())
    assert _is_local(plain)
    assert ("a4sx: no router and no base_url are set up (launch profile, local config, ANTHROPIC_BASE_URL), so Claude "
            "Code runs on its own sign-in on this host.") in out_of(capsys)


def test_a_config_without_profiles_and_a_cell_list_without_the_off_list_read_as_before(plain):
    assert amdx._validate_config({"version": 1}) == {"version": 1, "reasoning": {}}
    assert amdx._mesh_cells_local_login_ids({"local_login": [IID]}) == [IID]
    assert amdx._mesh_cells_local_login_ids({}, "local_login_off") == []


def test_mesh_cell_local_login_off_is_kept_and_on_clears_it(local, tmp_path, capsys):
    _store_cell()
    assert amdx._cell_local_login_state({"instance_id": IID}) is None
    amdx.cmd_mesh_cell_local_login(amdx.argparse.Namespace(name="reviewer", state="off", mesh=None))
    saved = json.loads(pathlib.Path(amdx._mesh_cells_list_path()).read_text())
    assert saved["local_login_off"] == [IID] and "local_login" not in saved
    assert amdx._cell_local_login_state({"instance_id": IID}) is False
    assert "This setting outranks your launch profile: local_login=true in it no longer applies to this cell" in \
        out_of(capsys)
    amdx.cmd_mesh_cell_local_login(amdx.argparse.Namespace(name="reviewer", state="on", mesh=None))
    saved = json.loads(pathlib.Path(amdx._mesh_cells_list_path()).read_text())
    assert saved["local_login"] == [IID] and "local_login_off" not in saved
    assert amdx._cell_local_login_state({"instance_id": IID}) is True


# ---- 5. the local profile in a launch, and the inconsistent ones -----------------------------------------------------
def test_local_profile_true_beats_a_server_router_with_a_note(plain, capsys):
    plain.cfg(default={"local_login": True})
    plain.answers["/library/profile"] = (200, {"profile": {"use_router": True, "base_url": "https://up.example"}})
    amdx.cmd_launch(plain.ns())
    assert _is_local(plain)
    out = out_of(capsys)
    assert ("a4sx: launch profile «default»: local_login=true on this host, so Claude Code runs on its own sign-in (no "
            "router, no base_url). `a4sx profile --set local_login=false` changes that.") in out
    assert ("a4sx: note: the local profile «default» sets local_login=true, so use_router, base_url from your server "
            "profile is not used for this start.") in out


def test_local_profile_true_with_upstream_on_the_command_line_is_refused(plain):
    plain.cfg(work={"local_login": True})
    plain.answers["/library/profile?name=work"] = (200, {"profile": {"model": "m"}})
    assert str(_launch(plain.ns(profile="work", upstream="https://up.example"))) == (
        "a4sx: your launch profile «work» sets local_login=true on this host (Claude Code's own sign-in), so it can't "
        "be combined with --upstream, and nothing was started. Drop --upstream to start on that sign-in, or turn the "
        "setting off with `a4sx profile --name work --set local_login=false` and start again with --upstream.")
    assert plain.seen == {}


def test_local_profile_true_with_a_local_reasoning_upstream_is_refused(plain):
    plain.path.write_text(json.dumps({"version": 1, "reasoning": {"upstream": "https://up.example"}}))
    plain.cfg(default={"local_login": True})
    assert str(_launch(plain.ns())) == (
        "a4sx: your launch profile «default» sets local_login=true on this host (Claude Code's own sign-in), but "
        "reasoning.upstream in the local config names a reasoning upstream, and a start can't use both, so nothing "
        "was started. Either turn the setting off with `a4sx profile --set local_login=false`, or remove "
        "reasoning.upstream in the local config to start on the sign-in.")


def test_profile_set_local_login_true_with_a_base_url_in_the_same_command_is_refused(plain):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["local_login=true", "base_url=https://up.example"]))
    assert str(e.value) == (
        "a4sx: local_login=true runs Claude Code on its own sign-in, which uses no router and no base_url, so it "
        "can't be set together with base_url. Nothing was saved. Set one or the other: `a4sx profile --set "
        "local_login=true`, or keep base_url and leave local_login out.")
    assert _local(plain) == {} and not [c for c in plain.calls if c[0] == "PUT"]


def test_profile_set_local_login_true_checks_your_actual_default_profile_and_the_local_upstream(plain):
    plain.answers["/library/profile"] = (200, {"profile": {"base_url": "https://up.example"}})   # default named "work"
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["local_login=true"]))
    assert "your launch profile «default» on the server sets base_url" in str(e.value) and _local(plain) == {}
    plain.answers["/library/profile"] = (200, {"profile": {}})
    plain.path.write_text(json.dumps({"version": 1, "reasoning": {"upstream": "https://up.example"}}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["local_login=true"]))
    assert str(e.value) == (
        "a4sx: your local config sets reasoning.upstream, a reasoning upstream, and local_login=true would refuse every "
        "start next to it (a start can't use both). Nothing was saved. Remove reasoning.upstream from the local config "
        "first, or leave local_login out (`a4sx launch --local-login` still works for one start).")


@pytest.mark.parametrize("kw", [dict(upstream="https://up.example"), dict(router_tenant="__AUTO__")])
def test_a_new_cell_with_a_conflicting_local_profile_is_refused_before_any_claim(plain, monkeypatch, kw):
    """#2158 review BLOCK: the refusal comes in _cell_launch_prechecks, before a claim starts or a code is spent."""
    monkeypatch.setattr(amdx, "_a4sx_state_access_check", lambda: None)
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"default": None, "cells": []})
    plain.cfg(default={"local_login": True})
    cfg = {"version": 1}
    a = plain.ns(new_cell=True, **kw)
    with pytest.raises(SystemExit) as e:
        amdx._cell_launch_prechecks(a, cfg, "a4sx launch --new-cell")
    assert "sets local_login=true on this host (Claude Code's own sign-in), so it can't be combined with" in \
        str(e.value)
    # a stored cell set off decides itself: no refusal from the profile
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"default": None, "cells": [
        {"path": "/k", "local_login": False, "local_login_off": True}]})
    try:
        amdx._cell_launch_prechecks(plain.ns(cell="x", **kw), cfg, "again", stored="x", key="/k")
    except SystemExit as e2:
        assert "local_login=true" not in str(e2.code)


def test_profile_set_local_login_true_next_to_a_server_router_is_refused_with_the_clearing_command(plain):
    plain.answers["/library/profile?name=work"] = (200, {"profile": {"use_router": True}})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(name="work", set=["local_login=true"]))
    assert str(e.value) == (
        "a4sx: your launch profile «work» on the server sets use_router, which local_login=true would leave unused "
        "(it uses no router and no base_url). Nothing was saved. To switch this profile to Claude Code's own sign-in, "
        "clear it in the same command: `a4sx profile --name work --set local_login=true --set use_router=false`. To "
        "keep the router, leave local_login unset (`a4sx launch --local-login` still works for one start).")
    assert _local(plain) == {}
    plain.answers["/library/profiles/work"] = (200, {"profiles": {"work": {"use_router": "false"}}, "default": "work"})
    assert amdx.cmd_profile(_pns(name="work", set=["local_login=true", "use_router=false"])) == 0
    assert _local(plain) == {"work": {"local_login": True}}


@pytest.mark.parametrize("bad", ["maybe", "2", "tru"])
def test_profile_set_local_login_takes_only_true_or_false(plain, bad):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=[f"local_login={bad}"]))
    assert str(e.value) == ("a4sx: local_login takes true or false (or nothing, to remove it: `a4sx profile --set "
                            "local_login=`); nothing was saved.")


def test_profile_set_local_login_empty_removes_it(plain, capsys):
    plain.cfg(default={"local_login": False})
    assert amdx.cmd_profile(_pns(set=["local_login="])) == 0
    assert _local(plain) == {}
    assert "removed local_login from the launch profile «default» on this host" in out_of(capsys)


def test_profile_copy_doesnt_carry_local_login(plain):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(copy="default", name="work", set=["local_login=true"]))
    assert "local_login is kept on this host only, so --copy doesn't carry or set it" in str(e.value)


def test_the_config_refuses_a_non_boolean_local_login():
    with pytest.raises(amdx.ConfigError, match="profiles.default.local_login: true or false"):
        amdx._validate_local_profiles({"default": {"local_login": "yes"}})
    with pytest.raises(amdx.ConfigError, match="profiles: a profile name"):
        amdx._validate_local_profiles({"Bad Name": {"local_login": True}})


@pytest.mark.parametrize("text,why", [("{not json", "not valid JSON"), ("[]", "not a JSON object"),
                                      ('{"version": 1, "profiles": {"Bad Name": {}}}', "a profile name is"),
                                      ('{"version": 1, "profiles": {"default": {"local_login": "yes"}}}',
                                       "local_login: true or false")])
def test_a_broken_launch_profiles_file_is_ignored_with_one_line_and_the_fix(plain, capsys, text, why):
    # #2158 review: never stops a start; the same for launch, profile and profiles
    amdx._LOCAL_PROFILES_SAID.clear()
    plain.lpp.write_text(text)
    plain.state.signed_in = False
    assert amdx.cmd_launch(plain.ns()) in (0, None)
    assert _is_local(plain)   # as without the file: the built-in default on a fresh install
    out = out_of(capsys)
    assert f"a4sx: note: {plain.lpp} can't be used (" in out and why in out
    assert f"move it aside (`mv -- {plain.lpp} {plain.lpp}.bad`)" in out
    assert out.count("can't be used") == 1
    amdx.cmd_profiles(amdx.argparse.Namespace(json=False))   # the listing agrees: the built-in row applies
    assert "(built-in) local_login=true" in out_of(capsys)
    with pytest.raises(SystemExit) as e:   # a write never overwrites it
        amdx.cmd_profile(_pns(set=["local_login=true"]))
    assert "doesn't overwrite it: move it aside" in str(e.value.code) and plain.lpp.read_text() == text


def test_a_launch_profiles_file_from_a_newer_cli_is_ignored_not_fatal(plain, capsys):
    amdx._LOCAL_PROFILES_SAID.clear()
    text = json.dumps({"version": 2, "profiles": {"default": {"local_login": False}}})
    plain.lpp.write_text(text)
    plain.state.signed_in = False
    assert amdx.cmd_launch(plain.ns()) in (0, None) and _is_local(plain)
    out = out_of(capsys)
    assert f"a4sx: note: {plain.lpp} was written by a newer a4sx (version 2), so this a4sx ignores it" in out
    assert "`a4sx update` reads it again." in out
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["local_login=true"]))
    assert "written by a newer a4sx (version 2), and this a4sx doesn't change it" in str(e.value.code)
    assert plain.lpp.read_text() == text


def test_a_router_launch_with_a_broken_file_still_starts(plain, capsys, monkeypatch):
    amdx._LOCAL_PROFILES_SAID.clear()
    monkeypatch.setenv(amdx.ENV_PREFIX + "API_KEY", "k-test")
    plain.lpp.write_text("{not json")
    plain.answers["/library/profile"] = (200, {"profile": {"base_url": "https://up.example"}})
    amdx.cmd_launch(plain.ns(trust_base=True))
    assert plain.seen["env"].get("ANTHROPIC_BASE_URL") == "https://up.example"


# ---- 6. cells -------------------------------------------------------------------------------------------------------
def _cfg_with(reg, profiles: dict) -> None:
    (pathlib.Path(reg.bare).parent / amdx.LOCAL_PROFILES_FILE).write_text(json.dumps({"version": 1,
                                                                                     "profiles": profiles}))


def test_a_cell_follows_the_local_profile_and_mints_nothing(local, tmp_path, capsys):
    reg = local
    _store_cell()
    _mint_route(reg, (201, _reply()))
    _cfg_with(reg, {"default": {"local_login": True}})
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert _mints(reg) == [] and reg.seen["port"] is None
    out = out_of(capsys)
    assert "launch profile «default»: local_login=true on this host" in out
    # #2158 review: the line names this cell's own fix (an older a4sx may have dropped its `off`)
    assert "To keep only this cell on the router: `a4sx mesh cell local-login " in out and " off` (set it again if an " \
        "older a4sx rewrote the cell list and dropped it)." in out


def test_a_cell_set_off_outranks_the_local_profile(local, tmp_path):
    reg = local
    _store_cell()
    _mint_route(reg, (201, _reply()))
    _cfg_with(reg, {"default": {"local_login": True}})
    amdx.cmd_mesh_cell_local_login(amdx.argparse.Namespace(name="reviewer", state="off", mesh=None))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert len(_mints(reg)) == 1 and reg.seen["proxy"]["upstream"] == ROUTER


def test_the_builtin_default_never_outranks_a_cells_server_profile(local, tmp_path):
    reg = local
    _store_cell()
    _mint_route(reg, (201, _reply()))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert len(_mints(reg)) == 1 and reg.seen["proxy"]["upstream"] == ROUTER


# ---- 7. --explain and the listings -----------------------------------------------------------------------------------
def test_explain_shows_where_local_login_comes_from(plain, capsys):
    plain.state.signed_in = False
    amdx.cmd_launch(plain.ns(explain=True))
    out = out_of(capsys)
    assert ("  local_login = true    [built-in default profile «default»: nothing else is set up, so Claude Code runs on "
            "its own sign-in]") in out
    assert ("  (local_login, highest first: --local-login > `a4sx mesh cell local-login NAME on|off` > the local "
            "profile > the built-in default profile; a server profile can't set it)") in out
    amdx.cmd_launch(plain.ns(explain=True, local_login=True))
    assert "  local_login = true    [command line --local-login]" in out_of(capsys)
    plain.cfg(default={"local_login": False})
    amdx.cmd_launch(plain.ns(explain=True))
    assert f"  local_login = false    [local profile «default» in {plain.lpp}]" in out_of(capsys)
    plain.cfg()
    plain.state.signed_in = True
    plain.answers["/library/profile"] = (200, {"profile": {"base_url": "https://up.example"}})
    amdx.cmd_launch(plain.ns(explain=True))
    assert "  local_login = false    [built-in default profile «default» not used: base_url is set up]" in \
        out_of(capsys)


@pytest.mark.parametrize("kw,what", [(dict(profile="work"), "--profile"), (dict(session="s"), "--session"),
                                     (dict(upstream="https://up.example"), "--upstream")])
def test_explain_matches_the_launch_for_the_builtin_level(plain, capsys, monkeypatch, kw, what):
    # #2158 review: signed out, `--profile work` goes to the sign-in path, and --explain says so
    plain.state.signed_in = False
    amdx.cmd_launch(plain.ns(explain=True, **kw))
    assert (f"  local_login = false    [built-in default profile «default» not used: {what} is given, so the launch "
            "needs your a4sx sign-in]") in out_of(capsys)
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False)
    assert amdx.cmd_launch(plain.ns(**kw)) == 2 and plain.seen == {}


def test_explain_with_an_env_base_url_signed_out(plain, capsys, monkeypatch):
    plain.state.signed_in = False
    monkeypatch.setitem(amdx.DEFAULT_PROFILE, "base_url", "https://from-env.example")
    amdx.cmd_launch(plain.ns(explain=True))
    assert "  local_login = false    [built-in default profile «default» not used: base_url is set up]" in \
        out_of(capsys)


# ---- #2158 review: "your default profile" is the server's default one -------------------------------------------
def test_a_plain_launch_reads_the_local_entry_of_the_servers_default_profile(plain, capsys):
    plain.answers["/library/profiles"] = (200, {"profiles": {"work": {}, "default": {}}, "default": "work"})
    assert amdx.cmd_profile(_pns(set=["local_login=true"])) == 0   # no --name: your default profile, «work»
    assert _local(plain) == {"work": {"local_login": True}}
    assert "for the launch profile «work» on this host only" in out_of(capsys)
    amdx.cmd_launch(plain.ns())
    assert _is_local(plain)
    assert "launch profile «work»: local_login=true on this host" in out_of(capsys)
    amdx.cmd_launch(plain.ns(explain=True))
    assert f"  local_login = true    [local profile «work» in {plain.lpp}]" in out_of(capsys)


def test_the_builtin_default_entry_isnt_read_for_a_signed_in_default_named_otherwise(plain, capsys):
    plain.answers["/library/profiles"] = (200, {"profiles": {"work": {}}, "default": "work"})
    plain.answers["/library/profile"] = (200, {"profile": {"model": "m"}})
    plain.cfg(default={"local_login": False})   # set for «default», which isn't your default profile here
    amdx.cmd_launch(plain.ns())
    assert _is_local(plain)   # the old default line: nothing is set up, and «default»'s false isn't read
    assert "your launch profile «default» sets local_login=false" not in out_of(capsys)


def test_explain_shows_a_cell_setting(local, tmp_path, capsys):
    reg = local
    _store_cell()
    amdx.cmd_mesh_cell_local_login(amdx.argparse.Namespace(name="reviewer", state="on", mesh=None))
    out_of(capsys)
    amdx.cmd_launch(_cell_ns(tmp_path, reg, explain=True))
    assert "  local_login = true    [cell setting `a4sx mesh cell local-login reviewer on`]" in out_of(capsys)


def test_profiles_lists_the_builtin_default_without_a_sign_in(plain, capsys):
    plain.state.signed_in = False
    assert amdx.cmd_profiles(amdx.argparse.Namespace(json=False)) == 0
    out = out_of(capsys)
    assert ("default           (built-in) local_login=true: Claude Code's own sign-in on this host, used when nothing else is "
            "set up") in out
    plain.cfg(default={"local_login": False}, work={"local_login": True})
    amdx.cmd_profiles(amdx.argparse.Namespace(json=False))
    out = out_of(capsys)
    assert "(built-in)" not in out and "default           (this host only) local_login=false" in out
    assert "work              (this host only) local_login=true" in out


def test_profiles_marks_this_hosts_setting_next_to_a_server_profile(plain, capsys):
    plain.cfg(default={"local_login": True})
    plain.answers["/library/profiles"] = (200, {"profiles": {"default": {"model": "m"}}, "default": "default"})
    amdx.cmd_profiles(amdx.argparse.Namespace(json=False))
    out = out_of(capsys)
    assert "default           m    local_login=true (this host)" in out and "(built-in)" not in out


def test_profile_show_without_a_sign_in_is_the_builtin_default(plain, capsys):
    plain.state.signed_in = False
    assert amdx.cmd_profile(_pns()) == 0
    out = out_of(capsys)
    assert '"local_login": true' in out and "the built-in default profile «default»" in out


# ---- 8. mixed versions and roll-backs ------------------------------------------------------------------------------


# ---- published guide versions are immutable (#2158 review) ---------------------------------------------------------


# ---- #2158 review, round 2 ----------------------------------------------------------------------------------------
def test_a_launch_profiles_file_that_isnt_text_is_ignored_not_a_traceback(plain, capsys):
    amdx._LOCAL_PROFILES_SAID.clear()
    plain.lpp.write_bytes(b"\xff\xfe\x00garbage\x80")
    plain.state.signed_in = False
    assert amdx.cmd_launch(plain.ns()) in (0, None) and _is_local(plain)
    assert "can't be used (not UTF-8 text)" in out_of(capsys)
    assert amdx.cmd_profiles(amdx.argparse.Namespace(json=False)) == 0
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["local_login=true"]))
    assert "not UTF-8 text" in str(e.value.code) and "doesn't overwrite it" in str(e.value.code)


def test_an_unreadable_default_profile_is_refused_not_read_as_default(plain, capsys):
    # S1: «default» says true, but which profile is your default can't be read: refused, never the sign-in
    plain.cfg(default={"local_login": True})
    plain.answers["/library/profiles"] = (503, {"error": {"code": "unavailable"}})
    plain.answers["/library/profile"] = (503, {"error": {"code": "unavailable"}})
    e = str(_launch(plain.ns()))
    assert e.startswith(f"a4sx: {SRV} didn't say which launch profile is your default (")
    assert f"of this host's local_login settings ({plain.lpp}) applies, and nothing was started" in e
    assert "`a4sx launch --profile <id>`, or `a4sx launch --local-login`" in e and plain.seen == {}
    with pytest.raises(SystemExit) as ex:   # `profile` without --name: the same, never saved under «default»
        amdx.cmd_profile(_pns(set=["local_login=false"]))
    assert "nothing was changed" in str(ex.value.code) and "`a4sx profile --name <id> …`" in str(ex.value.code)
    assert _local(plain) == {"default": {"local_login": True}}


def test_the_default_profile_read_is_short_and_only_with_local_profiles(plain, monkeypatch):
    seen = []
    real = amdx._http

    def http(method, base, path, token=None, **k):
        seen.append((path, k.get("timeout")))
        return real(method, base, path, token=token, **k)
    monkeypatch.setattr(amdx, "_http", http)
    amdx.cmd_launch(plain.ns())   # no local profiles: never asked
    assert ("/library/profiles", amdx.LL_DEFAULT_TIMEOUT) not in seen
    plain.cfg(default={"local_login": True})
    amdx.cmd_launch(plain.ns())
    assert ("/library/profiles", amdx.LL_DEFAULT_TIMEOUT) in seen and amdx.LL_DEFAULT_TIMEOUT <= 10


def test_a_mesh_start_never_asks_the_server_which_profile_is_the_default(plain):
    # S2: the strict tiers use no a4sx sign-in: --mesh / --cell read --profile's or «default»'s
    plain.cfg(work={"local_login": True})
    a = plain.ns(mesh="m_" + "a" * 20)
    plain.calls.clear()
    assert amdx._local_profile_name(a) == "default"
    assert not [c for c in plain.calls if c[1] == "/library/profiles"]
    a2 = plain.ns()
    a2.mesh_cell = {"name": "alpha"}
    assert amdx._local_profile_name(a2) == "default"
    assert not [c for c in plain.calls if c[1] == "/library/profiles"]


# ---- #2158 review, round 3 ----------------------------------------------------------------------------------------
def test_a_bare_new_cell_never_asks_the_server_which_profile_is_the_default(plain):
    plain.cfg(work={"local_login": True})
    plain.answers["/library/profiles"] = (200, {"profiles": {"work": {}}, "default": "work"})
    a = plain.ns(new_cell=True)
    plain.calls.clear()
    assert amdx._local_profile_name(a) == "default"
    assert not [c for c in plain.calls if c[1] == "/library/profiles"]


@pytest.mark.parametrize("var", ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK",
                                 "CLAUDE_CODE_USE_VERTEX"])
def test_a_provider_of_your_own_in_the_shell_keeps_the_builtin_default_out(plain, monkeypatch, capsys, var):
    plain.state.signed_in = False
    monkeypatch.setenv(var, "1")
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False)
    assert amdx.cmd_launch(plain.ns()) == 2 and plain.seen == {}   # as before: "not set up. Run `a4sx login` ..."
    amdx.cmd_launch(plain.ns(explain=True))
    assert f"not used: {var} is set up]" in out_of(capsys)


def test_profile_show_without_local_profiles_makes_no_extra_read(plain, capsys):
    plain.calls.clear()
    assert amdx.cmd_profile(_pns()) == 0
    assert [c[1] for c in plain.calls] == ["/library/profile"]


def test_an_expired_sign_in_leads_with_login(plain):
    plain.cfg(default={"local_login": True})
    plain.answers["/library/profiles"] = (401, {"error": {"code": "unauthorized"}})
    e = str(_launch(plain.ns()))
    assert "Try again, or name the profile: `a4sx login` and run it again (" in e


# ---- #2158 review, round 4 ----------------------------------------------------------------------------------------
def test_a_deeply_nested_file_is_ignored_not_a_traceback(plain, capsys):
    amdx._LOCAL_PROFILES_SAID.clear()
    plain.lpp.write_text("[" * 20000)
    plain.state.signed_in = False
    assert amdx.cmd_profiles(amdx.argparse.Namespace(json=False)) == 0
    assert amdx.cmd_launch(plain.ns()) in (0, None) and _is_local(plain)
    assert "can't be used (not valid JSON)" in out_of(capsys)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["local_login=true"]))
    assert "doesn't overwrite it" in str(e.value.code)


@pytest.mark.parametrize("var", ["CLAUDE_CODE_USE_FOUNDRY", "CLAUDE_CODE_OAUTH_TOKEN", "AWS_BEARER_TOKEN_BEDROCK",
                                 "ANTHROPIC_FOUNDRY_API_KEY"])
def test_every_provider_local_login_would_strip_keeps_the_builtin_default_out(plain, monkeypatch, var):
    plain.state.signed_in = False
    monkeypatch.setenv(var, "1")
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False)
    assert amdx.cmd_launch(plain.ns()) == 2 and plain.seen == {}


def test_one_command_never_writes_two_different_profiles(plain):
    plain.answers["/library/profiles"] = (200, {"profiles": {"work": {}, "default": {}}, "default": "work"})
    plain.calls.clear()
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["model=m", "local_login=true"]))
    assert ("without --name, local_login goes to your default launch profile «work», but the other changes of this "
            "command go to the server profile «default», so nothing was changed.") in str(e.value.code)
    assert not [c for c in plain.calls if c[0] == "PUT"] and _local(plain) == {}


def test_signed_in_listings_never_show_the_builtin_default_as_active(plain, capsys):
    plain.answers["/library/profiles"] = (200, {"profiles": {}, "default": None})
    amdx.cmd_profiles(amdx.argparse.Namespace(json=False))
    assert "(built-in)" not in out_of(capsys)
    plain.answers["/library/profile"] = (200, {"profile": None})
    amdx.cmd_profile(_pns())
    assert "built-in default profile" not in out_of(capsys)


def test_saving_for_a_non_default_profile_says_what_cells_read(plain, capsys):
    plain.answers["/library/profiles"] = (200, {"profiles": {"work": {}}, "default": "work"})
    assert amdx.cmd_profile(_pns(set=["local_login=true"])) == 0
    assert "Cell starts (--cell, --mesh, agent-host) read «default»" in out_of(capsys)


# ---- #2158 review, round 5 ----------------------------------------------------------------------------------------
def test_a_fifo_at_launch_profiles_json_never_hangs(plain, capsys):
    import os
    amdx._LOCAL_PROFILES_SAID.clear()
    os.mkfifo(plain.lpp)
    plain.state.signed_in = False
    assert amdx.cmd_launch(plain.ns()) in (0, None) and _is_local(plain)
    assert "can't be used (not a regular file)" in out_of(capsys)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["local_login=true"]))
    assert "not a regular file" in str(e.value.code)


def test_signed_in_with_nothing_lists_as_before(plain, capsys):
    plain.answers["/library/profiles"] = (200, {"profiles": {}, "default": None})
    assert amdx.cmd_profiles(amdx.argparse.Namespace(json=False)) == 0
    out = out_of(capsys)
    assert ("(no launch profiles — `a4sx profile --set model=… [--name work]` to add one; or use the UI: Account → "
            "Launch profile)") in out and "built-in" not in out


# ---- #2158 review, round 6: --explain signed in says what the start does --------------------------------------------
def test_explain_signed_in_with_an_empty_profile_matches_the_local_start(plain, capsys):
    plain.answers["/library/profile"] = (200, {"profile": {"model": "m"}})
    amdx.cmd_launch(plain.ns(explain=True))
    assert ("  local_login = true    [the default: no router and no base_url are set up (launch profile, local config, "
            "ANTHROPIC_BASE_URL), so Claude Code runs on its own sign-in]") in out_of(capsys)
    amdx.cmd_launch(plain.ns())
    assert _is_local(plain)


def test_explain_signed_in_without_a_profile_says_first_run(plain, capsys):
    plain.answers["/library/profiles"] = (200, {"profiles": {}, "default": None})
    plain.answers["/library/profile"] = (200, {"profile": None})
    amdx.cmd_launch(plain.ns(explain=True))
    assert "and have no launch profile, so the start walks the first-run setup]" in out_of(capsys)


def test_explain_warns_when_the_local_profile_start_is_refused(plain, capsys):
    plain.cfg(default={"local_login": True})
    amdx.cmd_launch(plain.ns(explain=True, upstream="https://up.example"))
    assert ("warning: local_login=true from the local profile «default» can't be combined with --upstream, so this "
            "start is refused") in out_of(capsys)


def test_explain_with_an_unknown_profile_says_the_start_is_refused(plain, capsys):
    amdx.cmd_launch(plain.ns(explain=True, profile="nope"))
    assert "not used: there is no launch profile named «nope», so the start is refused]" in out_of(capsys)


def test_explain_for_a_mesh_start_leaves_it_to_the_tier():
    a = amdx.argparse.Namespace(local_login=False, mesh="m_" + "a" * 20, mesh_cell=None, profile=None, upstream=None,
                                router_tenant=None, _ll_default="default")
    lines = amdx._explain_local_login(a, {}, {})
    assert lines[0] == amdx.LL_EXPLAIN_BUILTIN_MESH
