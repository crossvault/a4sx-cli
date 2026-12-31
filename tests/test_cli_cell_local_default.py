"""CLI 0.26.5: a new user's cell runs on this host's Claude Code sign-in, and /login in it sticks (2026-11-11).

Covered here, with the command lines the VS Code extension runs (`launch --cell NAME --mesh-reduced-isolation`,
`launch --new-cell --mesh-reduced-isolation`) on a host where only reduced isolation runs (no sandbox yet):

- the default: no router and no launch profile -> Claude Code's own sign-in, also in reduced isolation; a launch profile
  -> that profile; an explicit --a4sx-router -> the router (never the own sign-in);
- no a4sx credential, router key or proxy setting reaches the harness on the own sign-in; the mesh ipc-proxy still runs;
- no login on the host: the cell starts anyway; /login in it writes the host's Claude Code login store (never the
  overlay), the next start uses it, and the agent's Read tool is denied both that file and the overlay's;
- the permission fix ("Fix it now?"), then the launch goes on and starts claude.
"""
from __future__ import annotations

import json
import os
import pathlib
import stat
import sys
import types

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import _empty_xdg, _launch, _no_argv_codes, _store_cell  # noqa: F401
from tests.test_cli_cell_launch_profile import MINT, ROUTER, _cell_ns, _mint_route, _mints, _reply, run  # noqa: F401
from tests.test_cli_mesh_cell_claim import _approved, _claim_server, _host_name, _launch_ns  # noqa: F401
from tests.test_cli_local_login_cells import _harness_env_is_clean, local, plain  # noqa: F401
from tests._netguard import guarded_env

NO_ROUTER = (402, {"error": {"code": "router_needs_paid_workspace", "message": "paid workspace"}})
NOT_OPEN = (503, {"error": {"code": "router_not_yet_available", "message": "not open"}})
NOT_OFFERED = (404, {"error": {"code": "not_found", "message": "Not Found"}})
REAL_PRECHECKS = amdx._cell_launch_prechecks
REAL_PROBLEM = amdx._a4sx_entry_problem


@pytest.fixture
def newuser(local, monkeypatch):
    """`local` (the overlay launch recorded), with no a4sx sign-in on this host at all."""
    for pre in amdx.ENV_PREFIXES:
        monkeypatch.delenv(pre + "SESSION", raising=False)
    for k in amdx._LOCAL_LOGIN_SCRUB:                                 # nothing in the shell that replaces the login
        monkeypatch.delenv(k, raising=False)
    assert not os.path.exists(amdx.SESSION_FILE)
    return local


def _on_own_sign_in(reg) -> None:
    assert reg.seen["ipc"] and reg.seen["port"] is None and "proxy" not in reg.seen   # no reasoning-proxy
    assert reg.seen["argv"] == ["claude"]
    _harness_env_is_clean(reg.seen["env"])


# ---- 1. the default --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("answer,why", [
    (NO_ROUTER, "no a4sx router is set up for your account (it comes with a paid workspace)"),
    (NOT_OPEN, "the a4sx router isn't open for your account yet"),
    (NOT_OFFERED, "this server doesn't offer a4sx model access for cells yet")])
def test_no_router_and_no_profile_runs_a_stored_cell_on_the_own_sign_in_in_reduced_isolation(
        newuser, tmp_path, capsys, answer, why):
    reg = newuser
    _store_cell()
    _mint_route(reg, answer)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True)) == 0
    _on_own_sign_in(reg)
    out = out_of(capsys)
    assert out.count(f"a4sx: --cell: {why}, so Claude Code runs on its own sign-in on this host.\n") == 1
    assert "Nothing was started" not in out and "--local-login" not in out


@pytest.mark.parametrize("answer", [NO_ROUTER, NOT_OPEN])
def test_the_extensions_new_cell_command_claims_the_cell_and_starts_it_on_the_own_sign_in(
        newuser, tmp_path, capsys, answer):
    reg = newuser
    _claim_server(reg, (200, _approved(name="reviewer")))
    reg.on("POST", MINT, answer)
    assert amdx.cmd_launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh_reduced_isolation=True,
                                      config=reg.bare)) == 0
    _on_own_sign_in(reg)
    out = out_of(capsys)
    assert "is in the mesh «review-ring»" in out and "so Claude Code runs on its own sign-in on this host." in out


def test_signed_in_to_a4sx_with_no_launch_profile_is_the_own_sign_in_too(newuser, tmp_path, capsys, monkeypatch):
    from tests.test_cli_0192_cell_messages import _signed_in
    reg = newuser
    _signed_in(reg.base, monkeypatch)
    reg.on("GET", "/library/profiles", (200, {"profiles": []}))
    _store_cell()
    _mint_route(reg, NOT_OPEN)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True)) == 0
    _on_own_sign_in(reg)
    assert "a4sx: --cell: you have no launch profile, so Claude Code runs on its own sign-in on this host." in \
        out_of(capsys)


def test_a_cells_launch_profile_still_routes_through_the_router(newuser, tmp_path):
    reg = newuser
    _store_cell()
    _mint_route(reg, (201, _reply()))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True)) == 0
    assert reg.seen["port"] == 5555 and reg.seen["proxy"]["upstream"] == ROUTER
    assert len(_mints(reg)) == 1


def test_an_explicit_router_flag_is_never_swapped_for_the_own_sign_in(newuser, tmp_path):
    """No a4sx sign-in here, no router for the account: --a4sx-router asks for the router, so the launch says what
    the router needs instead of starting on the Claude Code login."""
    reg = newuser
    _store_cell()
    _mint_route(reg, NO_ROUTER)
    e = _launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True, router_tenant="__AUTO__"))
    assert str(e) == "a4sx: the router needs a sign-in — run `a4sx login` first"
    assert "ipc" not in reg.seen


NO_KEY = ("a4sx: --cell: {why}, and --upstream https://up.example needs a key, but none is set for it here, so nothing "
          "was started. Set one (export ANTHROPIC_API_KEY, `a4sx config set reasoning.key_ref env:<VARIABLE>`, or "
          "`a4sx launch --set-api-key <KEY>`) and start again, or drop --upstream: {then}.")
THEN_LOCAL = "the cell then runs on this host's Claude Code sign-in"
WHYS_BY_CODE = [(402, "no a4sx router is set up for your account (it comes with a paid workspace)"),
                (503, "the a4sx router isn't open for your account yet"),
                (404, "this server doesn't offer a4sx model access for cells yet")]
WHYS = [(NO_ROUTER, "no a4sx router is set up for your account (it comes with a paid workspace)"),
        (NOT_OPEN, "the a4sx router isn't open for your account yet"),
        (NOT_OFFERED, "this server doesn't offer a4sx model access for cells yet")]


@pytest.mark.parametrize("answer,why", WHYS)
def test_an_explicit_upstream_with_a_key_is_used_never_the_own_sign_in(newuser, tmp_path, capsys, monkeypatch,
                                                                        answer, why):
    """#1900 review (BLOCK): --upstream on a cell with no model access from the server is the person's choice of
    server: the model traffic goes there (reasoning-proxy, their key), never silently to the Claude Code login."""
    reg = newuser
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-own-key")
    _store_cell()
    _mint_route(reg, answer)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True, upstream="https://up.example")) == 0
    assert reg.seen["port"] == 5555 and reg.seen["proxy"]["upstream"] == "https://up.example"
    assert reg.seen["proxy"]["key"] == "sk-test-own-key"
    out = out_of(capsys)
    assert (f"a4sx: --cell: {why}, so the cell sends its model traffic to --upstream https://up.example through the "
            "reasoning-proxy, with your key for it, not on this host's Claude Code sign-in.\n") in out
    assert "runs on its own sign-in" not in out


@pytest.mark.parametrize("answer,why", WHYS)
def test_an_explicit_upstream_without_a_key_is_refused_with_both_fixes(newuser, tmp_path, monkeypatch, answer, why):
    reg = newuser
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    _store_cell()
    _mint_route(reg, answer)
    e = _launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True, upstream="https://up.example"))
    assert str(e) == NO_KEY.format(why=why, then=THEN_LOCAL)
    assert "ipc" not in reg.seen


PROFILE_LOCAL = ("a4sx: --profile work can't be used for this start: the cell would run on this host's Claude Code "
                 "sign-in because {reason}, and that sign-in uses no launch profile, so --profile would be ignored. "
                 "Nothing was started. Drop --profile to start it on that sign-in: `{cmd}`.")
CMD = "a4sx launch --cell reviewer --mesh-reduced-isolation"


@pytest.mark.parametrize("answer,reason,more", [
    (NO_ROUTER, "no a4sx router is set up for your account (it comes with a paid workspace)", ""),
    (NOT_OPEN, "the a4sx router isn't open for your account yet",
     " Or sign in first (`a4sx login`): with your a4sx sign-in the cell uses your launch profile «work»."),
    (NOT_OFFERED, "this server doesn't offer a4sx model access for cells yet",
     " Or sign in first (`a4sx login`): with your a4sx sign-in the cell uses your launch profile «work».")])
def test_an_explicit_profile_on_the_own_sign_in_is_refused_with_the_fix_that_applies(newuser, tmp_path, answer, reason,
                                                                                     more):
    reg = newuser
    _store_cell()
    _mint_route(reg, answer)
    e = _launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True, profile="work"))
    assert str(e) == PROFILE_LOCAL.format(reason=reason, cmd=CMD) + more
    assert "ipc" not in reg.seen


def test_profile_with_the_local_login_flag_or_setting_names_that_reason(newuser, tmp_path):
    reg = newuser
    _store_cell()
    e = _launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True, profile="work", local_login=True))
    assert str(e) == PROFILE_LOCAL.format(reason="you added --local-login",
                                          cmd="a4sx launch --cell reviewer --local-login --mesh-reduced-isolation")
    amdx.cmd_mesh_cell_local_login(amdx.argparse.Namespace(name="reviewer", state="on", mesh=None))
    e = _launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True, profile="work"))
    assert str(e) == PROFILE_LOCAL.format(
        reason="it is set to run there with `a4sx mesh cell local-login reviewer on`", cmd=CMD)
    assert _mints(reg) == [] and "ipc" not in reg.seen


def test_profile_next_to_a_working_upstream_without_a_sign_in_is_refused(newuser, tmp_path, monkeypatch):
    reg = newuser
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-own-key")
    _store_cell()
    _mint_route(reg, NO_ROUTER)
    e = _launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True, profile="work", upstream="https://up.example"))
    assert str(e) == (
        "a4sx: --profile work can't be used for this start: no a4sx router is set up for your account (it comes "
        "with a paid workspace), so the cell sends its model traffic to --upstream https://up.example, and with no a4sx "
        "sign-in on this host there is no launch profile to read, so --profile would be ignored. Nothing was started. "
        "Drop --profile to start it on --upstream: `a4sx launch --cell reviewer --mesh-reduced-isolation --upstream "
        "https://up.example`.")
    assert "ipc" not in reg.seen
    # with no key either: the one refusal names that too (one fix is enough)
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    e = _launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True, profile="work", upstream="https://up.example"))
    assert str(e).endswith(
        "Drop --profile to start it on --upstream: `a4sx launch --cell reviewer --mesh-reduced-isolation --upstream "
        "https://up.example`. --upstream also needs a key, and none is set here: set one (export ANTHROPIC_API_KEY, "
        "`a4sx config set reasoning.key_ref env:<VARIABLE>`, or `a4sx launch --set-api-key <KEY>`) before that start, "
        f"or drop --upstream too: {THEN_LOCAL}.")


@pytest.mark.parametrize("answer,why", WHYS[:2])
@pytest.mark.parametrize("key", [True, False])
def test_signed_in_with_an_upstream_says_where_the_traffic_goes(newuser, tmp_path, capsys, monkeypatch, answer, why,
                                                                key):
    """#1900 delta review nit 1: no "uses your a4sx sign-in and your launch profile" line; the --upstream texts."""
    from tests.test_cli_0192_cell_messages import _signed_in
    reg = newuser
    _signed_in(reg.base, monkeypatch)
    reg.on("GET", "/library/profiles", (200, {"profiles": []}))
    if key:
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-own-key")
    _store_cell()
    _mint_route(reg, answer)
    a = _cell_ns(tmp_path, reg, mesh_reduced_isolation=True, upstream="https://up.example")
    if key:
        assert amdx.cmd_launch(a) == 0
        assert reg.seen["proxy"]["upstream"] == "https://up.example" and reg.seen["port"] == 5555
        out = out_of(capsys)
        assert f"{why}, so the cell sends its model traffic to --upstream https://up.example" in out
        assert "uses your a4sx sign-in and your launch profile" not in out and "own sign-in on this host." not in out
    else:
        assert str(_launch(a)) == NO_KEY.format(why=why, then=THEN_LOCAL)   # no launch profile on the account
        assert "ipc" not in reg.seen


@pytest.mark.parametrize("profiles,answer,then", [
    ((200, {"profiles": [{"id": "work"}]}), NOT_OPEN, "the cell then uses your a4sx sign-in and your launch profile"),
    ((200, {"profiles": [{"id": "work"}]}), NOT_OFFERED, "the cell then uses your a4sx sign-in and your launch profile"),
    ((200, {"profiles": [{"id": "work"}]}), NO_ROUTER, THEN_LOCAL),     # a 402 never uses the a4sx sign-in
    ((200, {"profiles": []}), NOT_OPEN, THEN_LOCAL),
    ((502, {"error": {"code": "bad_gateway"}}), NOT_OPEN,
     "the cell then uses your a4sx sign-in and your launch profile, or this host's Claude Code sign-in if you have no "
     "launch profile")])
def test_the_no_key_refusal_names_what_dropping_upstream_really_does(newuser, tmp_path, monkeypatch, capsys, profiles,
                                                                    answer, then):
    """#1900 third review: the consequence comes from the launch's own decision (_cell_session_fallback, the 402 rule,
    the account's profiles), and following it does exactly that."""
    from tests.test_cli_0192_cell_messages import _signed_in
    reg = newuser
    _signed_in(reg.base, monkeypatch)
    reg.on("GET", "/library/profiles", profiles)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    _store_cell()
    _mint_route(reg, answer)
    why = dict(WHYS_BY_CODE)[answer[0]]
    assert str(_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True, upstream="https://up.example"))) == \
        NO_KEY.format(why=why, then=then)
    if then == THEN_LOCAL:       # follow the advice: it does what it said
        assert amdx.cmd_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True)) == 0
        assert reg.seen["port"] is None
    elif profiles[0] == 200:
        assert "uses your a4sx sign-in and your launch profile" in amdx.MESH_TEXT_CELL_SESSION_FALLBACK.format(prog="a4sx")


def test_a_stored_local_login_cell_with_upstream_is_refused_before_the_up_front_block(newuser, tmp_path):
    reg = newuser
    _store_cell()
    amdx.cmd_mesh_cell_local_login(amdx.argparse.Namespace(name="reviewer", state="on", mesh=None))
    e = str(_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=False, upstream="https://up.example")))
    assert e.startswith("a4sx: the cell «reviewer» is set to run on this host's Claude Code sign-in")
    assert "If you accept that" not in e and _mints(reg) == []


@pytest.mark.parametrize("flag,attr,value", [("--upstream", "upstream", "https://up.example"),
                                             ("--a4sx-router", "router_tenant", "__AUTO__")])
def test_a_cell_set_to_local_login_refuses_an_explicit_server(newuser, tmp_path, flag, attr, value):
    reg = newuser
    _store_cell()
    amdx.cmd_mesh_cell_local_login(amdx.argparse.Namespace(name="reviewer", state="on", mesh=None))
    e = _launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True, **{attr: value}))
    assert str(e) == (
        "a4sx: the cell «reviewer» is set to run on this host's Claude Code sign-in (`a4sx mesh cell local-login "
        f"reviewer on`), so it can't use {flag} too, and nothing was started. Drop {flag} to start it on that sign-in, "
        f"or turn the setting off with `a4sx mesh cell local-login reviewer off` and start it again with {flag}.")
    assert _mints(reg) == [] and "ipc" not in reg.seen


def test_the_up_front_block_keeps_the_upstream_in_the_command_it_names(newuser, tmp_path, monkeypatch):
    """Without --mesh-reduced-isolation (a new cell without a terminal, #2118): --upstream is the cell's own upstream
    (no probe, no "no reasoning upstream" claim), and the one command keeps it, so following it doesn't start the cell
    on another server."""
    reg = newuser
    reg.on("POST", MINT, NOT_OFFERED)
    monkeypatch.setattr(amdx, "_mesh_read_cell_code", lambda v: pytest.fail("the code is read only after the block"))
    msg = str(_launch(_cell_ns(tmp_path, reg, cell="-", mesh_reduced_isolation=False, upstream="https://up.example")))
    assert "no reasoning upstream of its own" not in msg
    assert "\n  a4sx launch --cell - --upstream https://up.example --mesh-reduced-isolation\n" in msg
    assert reg.calls == [] or all(c.path != MINT for c in reg.calls)
    msg = str(_launch(_cell_ns(tmp_path, reg, cell="-", mesh_reduced_isolation=False, router_tenant="acme")))
    assert "\n  a4sx launch --cell - --a4sx-router=acme --mesh-reduced-isolation\n" in msg


def test_the_fix_offer_drops_the_run_it_again_tails_windows_too(monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_a4sx_isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    win = "\n".join(["refusing C:\\x: it is not private to you.", "  Fix it in PowerShell:", "    icacls x",
                     amdx.PF_WIN_TAIL, "  Or, for a cell launch …"])
    unwritable = "refusing C:\\x: it is not private to you.\n  Fix it in PowerShell:\n    icacls x\n" + amdx.PF_WIN_TAIL_UNCHANGED
    for refusal in (win, unwritable, "refusing the a4sx folders: …\n  Fix it:\n    chmod 700 x\n" + amdx.A4SX_STATE_TAIL):
        assert amdx._a4sx_fix_offer(refusal, [["true"]], ["true"]) == "declined"
        err = capsys.readouterr().err
        assert "Then run the command again" not in err and "Fix it" in err


def test_separate_user_isolation_still_needs_the_flag(monkeypatch):
    a = types.SimpleNamespace(mesh="msh_x", mesh_sel={"tier": "uid"}, mesh_cell=None, router_tenant=None)
    with pytest.raises(SystemExit) as e:
        amdx._local_default(a, amdx.LOCAL_LOGIN_WHY_NONE)
    assert "in uid isolation the agent's shell can read your Claude Code login" in str(e.value)
    for tier in ("reduced", "sandbox"):
        a.mesh_sel = {"tier": tier}
        assert amdx._local_default(a, amdx.LOCAL_LOGIN_WHY_NONE) == (
            "no router and no base_url are set up (launch profile, local config, ANTHROPIC_BASE_URL), so Claude Code "
            "runs on its own sign-in on this host.")
    a.router_tenant = "__AUTO__"
    assert amdx._local_default(a, amdx.LOCAL_LOGIN_WHY_NONE) is None


def test_without_the_reduced_flag_the_block_names_just_the_flag(newuser, tmp_path, monkeypatch):
    """The up-front block for a new cell without a terminal (#2118; before any claim or key use): no model access ->
    the cell would run on the Claude Code login; the one command it names no longer needs --local-login."""
    reg = newuser
    reg.on("POST", MINT, NOT_OFFERED)
    monkeypatch.setattr(amdx, "_mesh_read_cell_code", lambda v: pytest.fail("the code is read only after the block"))
    msg = str(_launch(_cell_ns(tmp_path, reg, cell="-", mesh_reduced_isolation=False)))
    assert msg.startswith("a4sx: The cell has no model access here: this server doesn't offer a4sx model "
                          "access for cells yet, and no reasoning upstream of its own is set. It can run on this host's "
                          "Claude Code login instead, with reduced isolation:")
    assert "\n  a4sx launch --cell - --mesh-reduced-isolation\n" in msg and "--local-login" not in msg


# ---- 2. plain launches keep their precedence --------------------------------------------------------------------
def test_plain_launch_a_profile_with_a_base_url_is_used_not_the_own_sign_in(plain, monkeypatch, capsys):
    plain.answers["/library/profile"] = (200, {"profile": {"base_url": "https://up.example", "model": "m-1"}})
    monkeypatch.setattr(amdx, "_rproxy_supervise", lambda argv, env: plain.seen.update(argv=argv, env=env) or 0)
    monkeypatch.setattr(amdx, "start_reasoning_proxy",
                        lambda up, key, inject, **kw: plain.seen.update(up=up) or (object(), 5555, "s"))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-own-key")
    amdx.cmd_launch(plain.ns())
    assert "on its own sign-in" not in out_of(capsys)
    assert plain.seen.get("up") == "https://up.example" or plain.seen["env"].get("ANTHROPIC_BASE_URL") == \
        "https://up.example"


def test_plain_launch_the_router_flag_mints_a_router_token(plain, monkeypatch):
    def mint(*a, **k):
        raise SystemExit("minted-router-token")
    monkeypatch.setattr(amdx, "_mint_router_token_full", mint)
    assert str(_launch(plain.ns(router_tenant="__AUTO__"))) == "minted-router-token"
    assert plain.seen == {}


# ---- 3. no a4sx credential in the harness; the mesh ipc-proxy still runs ----------------------------------------
@pytest.fixture
def overlay_launch(monkeypatch, tmp_path, short_tmp_dir):
    """The real _ipc_launch up to the supervisor (recorded): a fresh HOME with no Claude Code login, a stand-in
    `claude` whose `auth status` and `login` use the store Claude Code 2.1.322 uses on Linux
    ($CLAUDE_SECURESTORAGE_CONFIG_DIR/.credentials.json when set, else $CLAUDE_CONFIG_DIR, else ~/.claude)."""
    home = tmp_path / "home"
    home.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    run_dir = short_tmp_dir   # short: unix socket paths cap at 107 bytes (removed at teardown)
    run_dir.chmod(0o700)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    for k in ("CLAUDE_CONFIG_DIR", amdx.CLAUDE_SECURESTORAGE_ENV, "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY",
              "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("A4SX_SESSION", "ge_tok_" + "s" * 40)   # an a4sx credential in the shell: never passed on
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: str(run_dir))
    proxy = tmp_path / "ipc_proxy.py"
    proxy.write_text("import json, sys\nif sys.argv[1] == 'identity':\n    print(json.dumps({'aid': 'I' + 'A' * 43, "
                     "'name': sys.argv[3], 'island': sys.argv[5], 'proxy_id': 'p-x', 'short_id': 'AAAAAAAA'}))\n")
    claude = tmp_path / "bin" / "claude"
    claude.parent.mkdir()
    claude.write_text(
        "#!/bin/sh\n"
        'store="${CLAUDE_SECURESTORAGE_CONFIG_DIR:-${CLAUDE_CONFIG_DIR:-$HOME/.claude}}"\n'
        'if [ "$1" = auth ] && [ "$2" = status ]; then\n'
        '  if [ -f "$store/.credentials.json" ]; then echo \'{"loggedIn": true, "authMethod": "claude.ai"}\';\n'
        '  else echo \'{"loggedIn": false, "authMethod": "none"}\'; fi; exit 0; fi\n'
        'if [ "$1" = login ]; then mkdir -p "$store" && umask 077 && '
        'echo \'{"claudeAiOauth": {"accessToken": "sk-ant-oat01-test"}}\' > "$store/.credentials.json"; exit 0; fi\n')
    claude.chmod(0o755)
    seen: list = []
    # a cell's mesh launch: the key fd and the off-watch are not what is tested here
    monkeypatch.setattr(amdx, "_mesh_launch_parts", lambda pre, pargv, spath, holder: (pargv + ["--mesh", MESH], (),
                                                                                        None))
    monkeypatch.setattr(amdx, "_mesh_off_watch", lambda *a, **k: None)

    def sup(hargv, env, pargv, penv, proxy_log=None, **kw):
        seen.append({"argv": hargv, "env": dict(env), "proxy_argv": pargv, "proxy_env": dict(penv)})
        return 0
    monkeypatch.setattr(amdx, "_ipc_supervise", sup)

    def launch(**mesh_extra):
        pre = {"name": "reviewer", "island": "isl-test01", "proxy_path": str(proxy), "sandbox": False,
               "config_path": None, "cfg": None,
               "mesh": {"tier": "reduced", "mesh_id": MESH, "mesh_name": "review-ring", "registry": "https://r.example",
                        "cell": {"name": "reviewer", "instance_id": "ins_" + "7" * 32}, **mesh_extra}}
        return amdx._ipc_launch(pre, [str(claude)], amdx._local_login_env(dict(os.environ))[0], None, None, "")
    return types.SimpleNamespace(home=home, claude=str(claude), seen=seen, launch=launch, state=state)


@pytest.mark.skipif(sys.platform.startswith("win"), reason="a POSIX shell script stands in for claude")
def test_no_login_on_the_host_starts_the_session_and_login_in_it_is_used_next_time(overlay_launch, capsys,
                                                                                    monkeypatch):
    o = overlay_launch
    monkeypatch.setattr(amdx, "_claude_first_run", lambda env: False)   # set up here (the first run: #1999 item 6)
    host_store = o.home / ".claude"
    cred = host_store / ".credentials.json"
    # first start: Claude Code isn't signed in here; the session starts anyway and says how to sign in
    assert o.launch() == 0
    first = o.seen[-1]
    out = out_of(capsys)
    assert ("a4sx: Claude Code isn't signed in on this host yet, so the session starts without a sign-in: run /login "
            "in it. Claude Code saves that sign-in in ~/.claude/.credentials.json, as a plain `claude` would, and the "
            "next start of this session uses it.\n") in out
    env = first["env"]
    overlay = env["CLAUDE_CONFIG_DIR"]
    assert env[amdx.CLAUDE_SECURESTORAGE_ENV] == str(host_store) and overlay != str(host_store)
    # no a4sx credential, router key or proxy setting in the harness: model traffic goes to Anthropic directly
    for k in ("ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY", "A4SX_SESSION", "EMIT_TOKEN_FILE"):
        assert k not in env, k
    settings = json.loads(pathlib.Path(first["argv"][first["argv"].index("--settings") + 1]).read_text())
    assert "ANTHROPIC_BASE_URL" not in settings["env"] and "ANTHROPIC_AUTH_TOKEN" not in settings["env"]
    # the Read tool is denied the host's login file and the overlay's own one
    assert f"Read(/{cred})" in settings["permissions"]["deny"]
    assert f"Read(/{os.path.join(overlay, '.credentials.json')})" in settings["permissions"]["deny"]
    # the mesh-side ipc-proxy still runs next to the harness (messages, peers), without the a4sx session either
    assert first["proxy_argv"][2:4] == ["run", "--agent"] and first["proxy_argv"][-2:] == ["--mesh", MESH]
    assert "A4SX_SESSION" not in first["proxy_env"] and env[amdx.MESH_SESSION_ENV] == "1"
    # reduced isolation: the start says the agent's shell can read that login, after the line that says to sign in
    assert "a4sx: warning: no sandbox for the agent's shell here: it can read your Claude Code login" in out
    assert out.index("isn't signed in on this host yet") < out.index("warning: no sandbox for the agent's shell")
    # /login in the session (what the stand-in does is where Claude Code 2.1.322 writes): the host's store
    import subprocess
    subprocess.run([o.claude, "login"], env=env, check=True)
    assert cred.is_file() and stat.S_IMODE(cred.stat().st_mode) == 0o600
    assert not os.path.exists(os.path.join(overlay, ".credentials.json"))
    # the next start uses it: no notice, same store
    assert o.launch() == 0
    assert "isn't signed in" not in out_of(capsys)
    assert o.seen[-1]["env"][amdx.CLAUDE_SECURESTORAGE_ENV] == str(host_store)
    # and a plain `claude` on this host finds the same login
    plain_env = guarded_env({"PATH": "/usr/bin:/bin", "HOME": str(o.home)})
    assert '"loggedIn": true' in subprocess.run([o.claude, "auth", "status"], env=plain_env, capture_output=True,
                                                text=True).stdout


@pytest.mark.skipif(sys.platform.startswith("win"), reason="a POSIX shell script stands in for claude")
def test_a_login_already_on_the_host_is_used_without_a_notice(overlay_launch, capsys):
    o = overlay_launch
    (o.home / ".claude").mkdir()
    (o.home / ".claude" / ".credentials.json").write_text(json.dumps({"claudeAiOauth": {"accessToken": "x"}}))
    assert o.launch() == 0
    assert "isn't signed in" not in out_of(capsys)
    assert o.seen[-1]["env"][amdx.CLAUDE_SECURESTORAGE_ENV] == str(o.home / ".claude")


@pytest.mark.skipif(sys.platform.startswith("win"), reason="a POSIX shell script stands in for claude")
def test_a_launch_from_an_attached_session_passes_on_none_of_its_cell(overlay_launch, monkeypatch):
    monkeypatch.setenv("A4SX_CELL", "mia")
    monkeypatch.setenv("A4SX_SESSION_ID", "s1")
    assert overlay_launch.launch() == 0
    env = overlay_launch.seen[-1]["env"]
    assert env["A4SX_HARNESS"] == "1" and not {"A4SX_CELL", "A4SX_SESSION_ID"} & set(env)


def test_the_sign_in_check_still_refuses_a_login_the_session_cant_use(tmp_path, monkeypatch):
    """An existing login an old Claude Code can't read from the overlay, or a Console API key: refused with the fix,
    as before (/login would not fix those)."""
    no = tmp_path / "claude"
    no.write_text("#!/bin/sh\necho '{\"loggedIn\": false}'\n")
    no.chmod(0o755)
    real = tmp_path / "real"
    real.mkdir()
    (real / ".credentials.json").write_text(json.dumps({"claudeAiOauth": {"accessToken": "x"}}))
    env = {"PATH": "/usr/bin:/bin", "CLAUDE_CONFIG_DIR": str(tmp_path / "ovl"), amdx.CLAUDE_SECURESTORAGE_ENV: str(real)}
    monkeypatch.setattr(amdx, "_claude_version", lambda p=None: (2, 1, 100))
    assert amdx._local_login_overlay_check(str(no), env).startswith("Claude Code (2.1.100) couldn't use the sign-in")


# ---- 4. the permission fix, then the launch goes on --------------------------------------------------------------
@pytest.mark.parametrize("answer", [NO_ROUTER, None])
def test_after_the_permission_fix_the_launch_goes_on_and_starts_claude(newuser, tmp_path, capsys, monkeypatch, answer):
    reg = newuser
    _store_cell()
    _mint_route(reg, answer or (201, _reply()))
    bad = os.path.join(amdx._state_home(), "a4sx", "cells-note.json")
    pathlib.Path(bad).write_text("{}")
    os.chmod(bad, 0)

    def problem(p, st, is_dir):   # tests may run as root, who opens anything: mode 0 stands in for "can't open"
        if not is_dir and stat.S_IMODE(os.lstat(p).st_mode) == 0:
            return "you can't open it", None, False, False
        return REAL_PROBLEM(p, st, is_dir)
    monkeypatch.setattr(amdx, "_a4sx_entry_problem", problem)
    monkeypatch.setattr(amdx, "_cell_launch_prechecks", REAL_PRECHECKS)     # the real one, with its offer
    monkeypatch.setattr(amdx, "_claude_resolve", lambda cfg=None: ("claude", None))
    monkeypatch.setattr(amdx, "_claude_version", lambda p=None: amdx.IPC_TESTED_CLAUDE)
    monkeypatch.setattr(amdx, "_a4sx_isatty", lambda: True)
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or "y")
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True)) == 0
    assert asked == [amdx.A4SX_FIX_PROMPT]
    assert stat.S_IMODE(os.lstat(bad).st_mode) == 0o600
    assert reg.seen["argv"] == ["claude"] or reg.seen["argv"][0] == "claude"   # claude starts
    out = out_of(capsys)
    assert "a4sx: fixed: the a4sx folders open for you now; going on.\n" in out
    # before the question, the report doesn't claim that nothing was started
    assert out.index("you can't open it") < out.index("a4sx: ran: chmod 600") < out.index("going on")
    assert "Nothing was started" not in out
    if answer is None:
        assert reg.seen["port"] == 5555                                     # its launch profile: the router
    else:
        _on_own_sign_in(reg)


def test_no_at_the_fix_question_starts_nothing_and_says_so(newuser, tmp_path, monkeypatch):
    reg = newuser
    _store_cell()
    bad = os.path.join(amdx._state_home(), "a4sx", "cells-note.json")
    pathlib.Path(bad).write_text("{}")
    os.chmod(bad, 0)
    monkeypatch.setattr(amdx, "_a4sx_entry_problem", lambda p, st, d: ("you can't open it", None, False, False)
                        if not d and stat.S_IMODE(os.lstat(p).st_mode) == 0 else None)
    monkeypatch.setattr(amdx, "_cell_launch_prechecks", REAL_PRECHECKS)
    monkeypatch.setattr(amdx, "_a4sx_isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    msg = str(_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True)))
    assert "you answered no" in msg and "Nothing was started." in msg
    assert "ipc" not in reg.seen and _mints(reg) == []


@pytest.mark.skipif(sys.platform.startswith("win"), reason="a POSIX shell script stands in for claude")
def test_after_a_fresh_yes_the_shell_reads_warning_isnt_said_again(overlay_launch, capsys, monkeypatch):
    """#2289 item 4: the one-time question just named the Claude Code login and its refresh token; the start right
    after it doesn't repeat that as a warning. Every later start (no fresh yes) still says it."""
    o = overlay_launch
    monkeypatch.setattr(amdx, "_claude_first_run", lambda env: False)
    assert o.launch(consent="ask", consent_fresh=True) == 0
    assert "no sandbox for the agent's shell" not in out_of(capsys)
    assert o.launch(consent="stored") == 0
    assert "a4sx: warning: no sandbox for the agent's shell here: it can read your Claude Code login" in out_of(capsys)


def test_the_profile_refusal_command_never_echoes_an_upstream_path_or_query(newuser, tmp_path, monkeypatch):
    # #2669: stderr can land in launch-notices.log and the scrollback: a typed --upstream with a path token, query or
    # userinfo is named by a placeholder in the re-run command, and shown as its origin in the sentence
    reg = newuser
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-own-key")
    _store_cell()
    _mint_route(reg, NO_ROUTER)
    e = _launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=True, profile="work",
                         upstream="https://user:pa55word@up.example/tok-in-path?key=qsecret#frag"))
    assert str(e) == (
        "a4sx: --profile work can't be used for this start: no a4sx router is set up for your account (it comes "
        "with a paid workspace), so the cell sends its model traffic to --upstream https://up.example, and with no a4sx "
        "sign-in on this host there is no launch profile to read, so --profile would be ignored. Nothing was started. "
        "Drop --profile to start it on --upstream: `a4sx launch --cell reviewer --mesh-reduced-isolation --upstream "
        "<your upstream URL>`.")
    for s in ("pa55word", "user", "tok-in-path", "qsecret", "frag", "?", "***@"):
        assert s not in str(e)
