"""CLI 0.20.0: a cell starts with its launch profile (#1783, requirement 2026-11-01).

At each launch the cell's own key mints a model-only router key
(POST /meshes/cells/self/router-token) whose answer carries the cell's launch profile; the launch applies it exactly as
`a4sx launch` applies a launch profile for the normal harness, with the minted key in place of the account's router
token, kept in memory only (the reasoning-proxy). Covered here:

- the profile is applied exactly like the normal harness (same argv, harness env, proxy upstream and headers);
- the minted key is never on disk, in the harness env or in the proxy's environment;
- precedence: the cell's profile; an explicit override (reasoning.upstream, --upstream); ANTHROPIC_API_KEY only for a
  profile on the person's own key or such an override; never a prompt for a key;
- the flag-off path (404/405/503): today's behaviour, worded as "this server doesn't offer model access for cells yet";
- the reduced-isolation block drops its upstream line where the server offers cell model access;
- profile_fallback / hidden_fields lines; 402/409 print the server's message and stop with nothing stored;
a user's sequence on a container with no ANTHROPIC_API_KEY (a stored cell, and a fresh claim) starts the cell.
"""
from __future__ import annotations

import pathlib
import types

import pytest

from tests.test_cli_mesh_registry import MESH, SESSION, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import CELL_KEY, IID, _launch, _launch_ns, _store_cell  # noqa: F401
from tests.test_cli_0192_cell_messages import _no_upstream, _signed_in

MINT = amdx.MESH_CELL_ROUTER_TOKEN
ROUTER = "https://router.example"
ROUTER2 = "https://router-2.example"
CELL_TOKEN = "ge_tok_" + "m" * 40          # the cell's minted model-only key (fake)
ROUTER_TOKEN = "ge_tok_" + "r" * 40        # the account's router token of a normal launch (fake)
OWN_KEY = "sk-own-provider-key-for-tests"
PROFILE = {"id": "work", "name": "Work", "default": True, "harness": "claude-code", "model": "claude-opus-4-1",
           "base_url": ROUTER, "upstream": None, "headers": {"X-Fleet-Operator": "laptop"},
           "flags": ["--verbose", "--permission-mode", "plan"], "env": {"CLAUDE_CODE_MAX_OUTPUT_TOKENS": "4096"},
           "reasoning_proxy": "on", "provider": "anthropic", "use_router": True, "router_tenant": "acme",
           "router_workspace": "Acme", "hidden_fields": 0}
#: the same profile as GET /library/profile returns it for the normal harness
SERVER_PROFILE = {k: PROFILE[k] for k in ("harness", "model", "base_url", "headers", "flags", "env", "reasoning_proxy",
                                          "provider", "use_router", "router_tenant")}


LOCAL_HINT = ("\nTo run it on this host's Claude Code sign-in instead: `a4sx launch --cell reviewer --local-login "
              "--mesh-reduced-isolation` (for every start: `a4sx mesh cell local-login reviewer on`).\n"
              "Docs: https://session-exchange.com/guide/meshes (`a4sx docs mesh`)")


def _reply(profile=PROFILE, **over):
    r = {"token": CELL_TOKEN, "token_type": "router", "router_scope": "model", "base_url": ROUTER,
         "base_urls": [ROUTER], "ttl_s": 300, "expires_at": "2026-11-02T10:00:00Z", "expires_in": 86400,
         "tenant": "acme", "tenant_name": "Acme", "instance_id": IID, "key_id": "mky_1",
         "profile": dict(profile) if profile is not None else None, "profile_fallback": False}
    r.update(over)
    return r


def _mint_route(reg, answer):
    """The mint: `answer` for the cell's key, the credential-less probe gets the route's 401."""
    def fn(req):
        if req.auth is None:
            return 401, {"error": {"code": "auth_missing", "message": "Sign in"}}
        return answer if req.auth == f"Bearer {CELL_KEY}" else (401, {"error": {"code": "auth_invalid",
                                                                                "message": "no"}})
    reg.on("POST", MINT, fn)


@pytest.fixture
def run(host, monkeypatch, tmp_path):
    """cmd_launch of a cell past the ipc-proxy preflight, on a host where only reduced isolation runs. The proxy start
    and the supervised launch are recorded instead of run."""
    seen: dict = {}
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    monkeypatch.setattr(amdx, "_launch_cell_proxy_ok", lambda: None)
    monkeypatch.setattr(amdx, "_cell_launch_prechecks", lambda *a, **k: None)   # its tests: test_cli_0211_*
    monkeypatch.setattr(amdx, "_claude_cmd", lambda cfg=None: "claude", raising=False)   # 0.21.1: where claude is is tested in test_cli_0211_*
    monkeypatch.setattr(amdx, "_ipc_preflight", lambda a, cfg, rp, cp, flags=None: {"mesh": dict(a.mesh_sel)})
    monkeypatch.setattr(amdx, "_hint", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_fetch_presets", lambda harness, token=None: ([], ""))
    monkeypatch.setattr(amdx, "_probe_router", lambda url, timeout=2: True)
    monkeypatch.setattr(amdx, "_rproxy_file_log", lambda: None)
    monkeypatch.setattr(amdx.getpass, "getpass", lambda *a, **k: pytest.fail("a cell launch never asks for a key"))

    def start(upstream, key, inject, fleet_token=False, log=None, **kw):
        seen["proxy"] = {"upstream": upstream, "key": key, "inject": inject, "fleet_token": fleet_token, **kw}
        return object(), 5555, "launch-secret"

    def ipc_launch(pre, argv, env, port, secret, api_key):
        seen["argv"], seen["child_env"] = argv, amdx._rproxy_child_env(env, port, secret, api_key)
        seen["proxy_env"] = {k: v for k, v in amdx.os.environ.items() if not (api_key and api_key in v)}
        return 0
    monkeypatch.setattr(amdx, "start_reasoning_proxy", start)
    monkeypatch.setattr(amdx, "_ipc_launch", ipc_launch)
    monkeypatch.setattr(amdx, "_rproxy_supervise",
                        lambda argv, env: seen.update(argv=argv, child_env=env) or 0)
    monkeypatch.delenv("ANTHROPIC_CUSTOM_HEADERS", raising=False)
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    monkeypatch.setitem(amdx.DEFAULT_PROFILE, "base_url", "")          # read from ANTHROPIC_BASE_URL at import
    host.seen = seen
    host.bare = _no_upstream(monkeypatch, tmp_path)        # no reasoning upstream, no ANTHROPIC_API_KEY
    return host


def _cell_ns(tmp_path, reg, **kw):
    kw.setdefault("config", reg.bare)
    kw.setdefault("cell", "reviewer")
    return _launch_ns(tmp_path, **kw)


def _mints(reg):
    return [c for c in reg.calls if c.path == MINT and c.auth is not None]


def _token_nowhere(reg, *texts):
    for p in [*reg.home.rglob("*"), *pathlib.Path(amdx.CFG_DIR).rglob("*")]:
        if p.is_file():
            assert CELL_TOKEN not in p.read_text(errors="replace"), p
    assert not any(CELL_TOKEN in v for v in amdx.os.environ.values())
    for t in texts:
        assert CELL_TOKEN not in t


# ---- 1. the profile is applied exactly like the normal harness ---------------------------------------------------
def test_the_cells_profile_is_applied_exactly_as_launch_applies_a_profile_for_the_normal_harness(
        run, tmp_path, monkeypatch, capsys):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    cell = dict(reg.seen)
    assert len(_mints(reg)) == 1 and _mints(reg)[0].body is None        # the cell's key, no body
    out = out_of(capsys)
    assert ("a4sx: --cell: launch profile «Work»: using the a4sx router @ https://router.example with a model-only key "
            "for this cell (usage meters your workspace «Acme»; the key is kept in memory only).") in out

    # the normal harness with the same profile from GET /library/profile and the account's router token
    reg.seen.clear()
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_session", lambda: "session-token")
    monkeypatch.setattr(amdx, "_have_profile", lambda b, t: True)
    monkeypatch.setattr(amdx, "_effective_profile", lambda pid: amdx._profile_over_defaults(SERVER_PROFILE))
    monkeypatch.setattr(amdx, "_mint_router_token_full", lambda *a, **k: (
        ROUTER_TOKEN, ROUTER, {"base_url": ROUTER, "base_urls": [ROUTER], "ttl_s": 300}, "acme"))
    monkeypatch.setattr(amdx, "_router_catalogue", lambda *a, **k: [ROUTER])
    normal = _launch_ns(tmp_path, cell=None, config=reg.bare, mesh_reduced_isolation=False, reasoning_proxy="on")
    assert amdx.cmd_launch(normal) == 0
    norm = dict(reg.seen)

    assert cell["argv"] == norm["argv"] == ["claude", "--verbose", "--permission-mode", "plan",
                                            "--model", "claude-opus-4-1"]
    assert cell["child_env"] == norm["child_env"]                      # model env, base URL, secret: the same
    assert cell["child_env"]["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] == "4096"
    cp, np_ = dict(cell["proxy"]), dict(norm["proxy"])
    assert (cp.pop("key"), np_.pop("key")) == (CELL_TOKEN, ROUTER_TOKEN)   # only the key differs
    # ... and a cell's router failures come with how to start it on Claude Code's own sign-in (#1783 follow-up)
    assert cp.pop("fail_hint").startswith("The cell can run on this host's Claude Code sign-in instead: quit, then "
                                          "`a4sx launch --cell reviewer --local-login")
    # ... and only the cell's key, which expires, is renewed by the proxy (0.26.1; the account's has no expiry)
    assert callable(cp.pop("renew")) and isinstance(cp.pop("renew_expires_at"), float)
    assert "renew" not in np_ and "renew_expires_at" not in np_
    assert cp == np_
    assert cp["upstream"] == ROUTER and cp["inject"] == [("X-Fleet-Operator", "laptop")] and cp["fleet_token"] is True
    assert cp["fleet_hosts"] == frozenset({"https://router.example:443"})


def test_with_several_routers_the_pick_is_among_the_answers_own_without_a_catalogue_call(run, tmp_path, monkeypatch):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(profile=dict(PROFILE, base_url=ROUTER2), base_urls=[ROUTER, ROUTER2])))
    monkeypatch.setattr(amdx, "_probe_router", lambda url, timeout=2: url == ROUTER)   # the profile's is down
    monkeypatch.setattr(amdx, "_router_catalogue", lambda *a, **k: pytest.fail("a cell asks for no catalogue"))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert reg.seen["proxy"]["upstream"] == ROUTER and reg.seen["proxy"]["key"] == CELL_TOKEN
    assert reg.seen["proxy"]["fleet_hosts"] == frozenset({"https://router.example:443", "https://router-2.example:443"})
    assert not pathlib.Path(amdx.ROUTERS_FILE).exists()
    assert not [c for c in reg.calls if c.path.startswith("/library")]


# ---- 2. the key is kept in memory only ---------------------------------------------------------------------------
def test_the_minted_key_is_never_on_disk_nor_in_the_harness_or_proxy_environment(run, tmp_path, capsys):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert not pathlib.Path(amdx.APIKEY_FILE).exists() and not pathlib.Path(amdx.ROUTERS_FILE).exists()
    assert not any(CELL_TOKEN in v for v in reg.seen["child_env"].values())
    assert reg.seen["child_env"]["ANTHROPIC_AUTH_TOKEN"] == "launch-secret"
    assert reg.seen["child_env"]["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:5555"
    assert not any(CELL_TOKEN in v for v in reg.seen["proxy_env"].values())
    _token_nowhere(reg, out_of(capsys), *reg.seen["argv"])


# ---- 3. precedence -----------------------------------------------------------------------------------------------
def test_an_anthropic_api_key_in_the_environment_is_not_used_when_the_profile_uses_the_router(run, tmp_path,
                                                                                                monkeypatch):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))
    monkeypatch.setenv("ANTHROPIC_API_KEY", OWN_KEY)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert reg.seen["proxy"]["key"] == CELL_TOKEN and reg.seen["proxy"]["upstream"] == ROUTER
    assert not any(OWN_KEY in v for v in reg.seen["child_env"].values())


def test_a_profile_on_the_persons_own_key_uses_its_upstream_with_anthropic_api_key_and_never_the_router_key(
        run, tmp_path, monkeypatch, capsys):
    reg = run
    _store_cell()
    own = dict(PROFILE, use_router=False, upstream="https://llm.own.example:443", base_url=ROUTER,
               headers={"anthropic-beta": "x"})
    _mint_route(reg, (201, _reply(profile=own)))
    monkeypatch.setenv("ANTHROPIC_API_KEY", OWN_KEY)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    p = reg.seen["proxy"]
    assert (p["upstream"], p["key"], p["fleet_token"]) == ("https://llm.own.example:443", OWN_KEY, False)
    assert reg.seen["argv"][-2:] == ["--model", "claude-opus-4-1"]          # the rest of the profile still applies
    out = out_of(capsys)
    assert ("a4sx: --cell: the launch profile «Work» runs on your own provider key at https://llm.own.example, so "
            "the cell's model-only router key isn't used.") in out
    _token_nowhere(reg, out)


@pytest.mark.parametrize("upstream", [None, "https://llm.own.example:443"])
def test_a_router_profile_uses_the_router_whether_or_not_an_upstream_comes_with_it(run, tmp_path, monkeypatch,
                                                                                   upstream):
    """The server sends `upstream` (scheme://host:port only) just for a profile that doesn't use the router; the CLI
    relies on neither its presence nor a path."""
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(profile=dict(PROFILE, use_router=True, upstream=upstream))))
    monkeypatch.setenv("ANTHROPIC_API_KEY", OWN_KEY)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert (reg.seen["proxy"]["upstream"], reg.seen["proxy"]["key"]) == (ROUTER, CELL_TOKEN)


def test_a_profile_on_its_own_key_with_none_set_stops_and_never_asks_for_one(run, tmp_path, monkeypatch):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(profile=dict(PROFILE, use_router=False, upstream="https://llm.own.example"))))
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: True, raising=False)   # even on a terminal: no prompt
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e) == ("a4sx: --cell: https://llm.own.example needs your own provider key (the cell's model-only key "
                      "goes to the a4sx router only), and none is set on this host. Name it with `a4sx config set "
                      "reasoning.key_ref env:<NAME OF THE VARIABLE HOLDING THE KEY>`. Nothing was started.")
    assert "proxy" not in reg.seen and "export" not in str(e)


@pytest.mark.parametrize("how", ["config", "flag"])
def test_an_explicit_override_outranks_the_profiles_upstream_and_uses_the_persons_own_key(run, tmp_path, monkeypatch,
                                                                                           how):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))
    monkeypatch.setenv("ANTHROPIC_API_KEY", OWN_KEY)
    if how == "config":
        a = _cell_ns(tmp_path, reg, config=None)          # _launch_ns's config: reasoning.upstream https://up.example
        a.config = str(tmp_path / "config.json")
    else:
        a = _cell_ns(tmp_path, reg, upstream="https://up.example")
    assert amdx.cmd_launch(a) == 0
    p = reg.seen["proxy"]
    assert (p["upstream"], p["key"], p["fleet_token"]) == ("https://up.example", OWN_KEY, False)
    assert reg.seen["argv"][-2:] == ["--model", "claude-opus-4-1"]          # the profile's other settings stay
    assert reg.seen["child_env"]["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] == "4096"


def test_an_override_with_no_key_of_its_own_stops_without_a_prompt(run, tmp_path):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))
    e = _launch(_cell_ns(tmp_path, reg, upstream="https://up.example"))
    assert "https://up.example needs your own provider key" in str(e) and "proxy" not in reg.seen


def test_a_router_address_the_answer_didnt_name_is_refused_as_malformed(run, tmp_path):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(profile=dict(PROFILE, base_url="https://evil.example"))))
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e) == ("a4sx: --cell: the server's answer for the cell's model access is malformed, so it isn't used. "
                      "Update a4sx with `a4sx update`, or try again later. Nothing was started." + LOCAL_HINT)
    assert "proxy" not in reg.seen


@pytest.mark.parametrize("bad", [{"router_scope": "full"}, {"token_type": "library"}, {"token": ""},
                                 {"base_url": "ftp://x"}, {"base_urls": "https://router.example"}])
def test_an_answer_that_isnt_a_model_only_router_key_is_refused(run, tmp_path, bad):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(**bad)))
    assert "malformed" in str(_launch(_cell_ns(tmp_path, reg))) and "proxy" not in reg.seen


# ---- 4. the flag-off path ----------------------------------------------------------------------------------------
NOT_FOUND = (404, {"error": {"code": "not_found", "message": "Not Found"}})
NOT_ALLOWED = (405, {"error": {"code": "method_not_allowed", "message": "Method Not Allowed"}})
NOT_PUBLIC = (503, {"error": {"code": "router_not_yet_available", "message": "The router isn't available yet."}})


@pytest.mark.parametrize("answer", [NOT_FOUND, NOT_ALLOWED, NOT_PUBLIC])
def test_where_the_server_doesnt_offer_it_an_anthropic_api_key_works_as_before(run, tmp_path, monkeypatch, answer):
    reg = run
    _store_cell()
    reg.on("POST", MINT, answer)
    monkeypatch.setenv("ANTHROPIC_API_KEY", OWN_KEY)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    p = reg.seen["proxy"]
    assert (p["upstream"], p["key"], p["kind"]) == ("https://api.anthropic.com", OWN_KEY, "anthropic")


@pytest.mark.parametrize("answer", [NOT_FOUND, NOT_PUBLIC])
def test_where_the_server_doesnt_offer_it_and_nothing_is_set_the_cell_runs_on_claude_codes_sign_in(
        run, tmp_path, monkeypatch, capsys, answer):
    """#1783 follow-up (2026-11-06): no longer a refusal: Claude Code's own sign-in is the default."""
    reg = run
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)                # tier (a): reduced needs --local-login
    for pre in amdx.ENV_PREFIXES:                                    # no a4sx sign-in here
        monkeypatch.delenv(pre + "SESSION", raising=False)
    _store_cell()
    reg.on("POST", MINT, answer)
    seen = {}
    monkeypatch.setattr(amdx, "_ipc_launch", lambda pre, argv, env, port, secret, key: seen.update(port=port) or 0)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=False)) == 0
    assert seen == {"port": None} and "proxy" not in reg.seen
    why = ("the a4sx router isn't open for your account yet" if answer == NOT_PUBLIC
           else "this server doesn't offer a4sx model access for cells yet")
    assert f"a4sx: --cell: {why}, so Claude Code runs on its own sign-in on this host." in out_of(capsys)


def test_the_reduced_isolation_block_drops_the_upstream_line_where_the_server_offers_it(run, tmp_path, monkeypatch):
    """0.32.0 (#2118): the old block is for a new cell without a terminal; a stored one gets the box's refusal."""
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))
    monkeypatch.setattr(amdx, "_mesh_read_cell_code", lambda v: pytest.fail("the code is read only after the block"))
    # signed out, no upstream: the server offers cells model access, so only the opt-in is missing
    msg = str(_launch(_cell_ns(tmp_path, reg, cell="-", mesh_reduced_isolation=False)))
    assert "a reasoning upstream of its own" not in msg and "ANTHROPIC_API_KEY" not in msg
    assert "If you accept that, start it with:\n\n  a4sx launch --cell - --mesh-reduced-isolation" in msg
    assert _mints(reg) == []                                            # the probe carried no credential
    # 0.21.0: signed in -> still just the flag, with what the agent could read; nobody has to sign out
    _signed_in(reg.base, monkeypatch)
    msg = str(_launch(_cell_ns(tmp_path, reg, cell="-", mesh_reduced_isolation=False)))
    assert "  - your a4sx account session (" in msg and "logout" not in msg
    assert msg.splitlines()[-3] == "  a4sx launch --cell - --mesh-reduced-isolation"
    msg = str(_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=False)))   # the stored cell
    assert msg == amdx.PROG + ": " + amdx.MESH_TEXT_CELL_CONSENT_NO_TTY.format(cell="reviewer")
    assert _mints(reg) == []


# ---- 5. profile_fallback, hidden settings, --profile ------------------------------------------------------------
def test_a_deleted_profile_says_the_default_is_used_in_one_line(run, tmp_path, capsys):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(profile=dict(PROFILE, name="Default"), profile_fallback=True)))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    out = out_of(capsys)
    assert out.count("a4sx: --cell: this cell's own launch profile was deleted; using your default profile «Default».\n") == 1


def test_a_deleted_profile_with_no_default_starts_with_the_defaults(run, tmp_path, capsys):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(profile=None, profile_fallback=True)))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    out = out_of(capsys)
    assert ("a4sx: --cell: this cell's own launch profile was deleted, and you have no default profile; the cell "
            "starts with the defaults.") in out
    assert ("a4sx: --cell: you have no launch profile, so the cell starts with the defaults: using the a4sx router @ "
            "https://router.example with a model-only key for this cell (usage meters your workspace «Acme»; the key "
            "is kept in memory only).") in out
    assert reg.seen["proxy"]["upstream"] == ROUTER and reg.seen["proxy"]["key"] == CELL_TOKEN
    assert reg.seen["argv"] == ["claude"]


@pytest.mark.parametrize("n,line", [(1, "a4sx: --cell: 1 setting of the launch profile «Work» doesn't apply to cells."),
                                    (3, "a4sx: --cell: 3 settings of the launch profile «Work» don't apply to cells.")])
def test_settings_a_cell_doesnt_get_are_counted_in_one_line(run, tmp_path, capsys, n, line):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(profile=dict(PROFILE, hidden_fields=n))))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    out = out_of(capsys)
    assert out.count(line) == 1


def test_no_hidden_line_when_everything_applies(run, tmp_path, capsys):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))
    amdx.cmd_launch(_cell_ns(tmp_path, reg))
    out = out_of(capsys)
    assert "apply to cells" not in out and "was deleted" not in out


def test_profile_flag_for_a_cell_is_never_dropped_without_a_terminal_it_refuses(run, tmp_path, capsys, monkeypatch):
    """0.27.0 (#1910): no longer a note and a dropped flag; tests/test_cli_cell_profile_1910.py has the rest."""
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))
    monkeypatch.setattr(amdx, "_effective_profile", lambda pid: pytest.fail("no account profile for a cell"))
    e = _launch(_cell_ns(tmp_path, reg, profile="other"))
    assert "a4sx mesh cell profile reviewer other" in str(e) and "Nothing was started." in str(e)
    assert "argv" not in reg.seen


# ---- 6. 402 / 409 ------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("st,code,msg", [
    (402, "router_payment_required", "Model access for cells comes with a paid workspace you own or manage. "
                                     "Upgrade a workspace to a paid plan, then start the cell again."),
    (409, "cell_router_workspace_needed", "Choose which workspace your cells' model use is billed to (Account › "
                                          "Launch profile › Router workspace), then start the cell again.")])
def test_402_and_409_print_the_servers_message_and_stop_with_nothing_stored(run, tmp_path, monkeypatch, st, code, msg):
    """A 402 router_needs_paid_workspace is no refusal any more (the cell runs on Claude Code's own sign-in,
    tests/test_cli_local_login_cells.py); any other 402, and a 409, still stop."""
    reg = run
    p = _store_cell()
    before = sorted(str(x) for x in reg.home.rglob("*"))
    _mint_route(reg, (st, {"error": {"code": code, "message": msg}}))
    monkeypatch.setenv("ANTHROPIC_API_KEY", OWN_KEY)                    # not a fallback here
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e) == f"a4sx: the cell «reviewer» didn't start: {msg}" + LOCAL_HINT
    assert "proxy" not in reg.seen and "argv" not in reg.seen
    # 0.32.3: the one-launch lock comes before the mint, so a refused launch leaves only that lock (released at exit,
    # its pid file gone) and this host's island id (created once by the first launch, as any later launch would)
    amdx._ipc_launch_unlock_all()
    lock_dir = amdx._ipc_state_dir("reviewer")
    island = str(pathlib.Path(amdx.CFG_DIR) / "mesh" / "default-island")

    def ours(x):
        return (lock_dir.startswith(x + "/") or x == lock_dir or island.startswith(x + "/") or x == island
                or (x.startswith(lock_dir + "/launch-") and x.endswith(".lock")))
    after = [x for x in sorted(str(x) for x in reg.home.rglob("*")) if x in before or not ours(x)]
    assert after == before and p.read_text().strip() == CELL_KEY
    assert not pathlib.Path(amdx.APIKEY_FILE).exists()


def test_a_409_without_a_message_gets_the_servers_text(run, tmp_path):
    reg = run
    _store_cell()
    _mint_route(reg, (409, {"error": {"code": "cell_router_workspace_needed"}}))
    assert str(_launch(_cell_ns(tmp_path, reg))) == (
        "a4sx: the cell «reviewer» didn't start: " + amdx.MESH_TEXT_CELL_MINT_DEFAULTS["cell_router_workspace_needed"]
        + LOCAL_HINT)


def test_a_revoked_cell_stops_with_the_removed_cell_text(run, tmp_path, capsys):
    reg = run
    _store_cell()
    _mint_route(reg, (403, {"error": {"code": "instance_revoked", "message": "This cell was removed."}}))
    e = _launch(_cell_ns(tmp_path, reg))
    # #3314: the removed-cell text (its own commands), never the sign-in hint
    assert str(e) == "a4sx: " + amdx.MESH_TEXT_CELL_LAUNCH_REMOVED.format(
        name="reviewer", forget="a4sx mesh cell forget reviewer", new=f"a4sx mesh cell create {MESH} reviewer")
    assert "login" not in str(e) + out_of(capsys)


# ---- 7. a user's sequence on a container with no ANTHROPIC_API_KEY --------------------------------------------
def test_the_owners_sequence_a_stored_cell_starts_on_a_container_without_a_provider_key(run, tmp_path, monkeypatch,
                                                                                        capsys):
    """Root container, no sandbox, no ANTHROPIC_API_KEY, no reasoning upstream: `a4sx logout --all`, then
    `a4sx launch --cell reviewer --mesh-reduced-isolation` starts the cell with its launch profile."""
    reg = run
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)              # as shipped: no tier (a)
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _mint_route(reg, (201, _reply()))
    assert amdx.cmd_logout(types.SimpleNamespace(all=True)) == 0
    assert "ANTHROPIC_API_KEY" not in amdx.os.environ
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert reg.seen["proxy"]["key"] == CELL_TOKEN and reg.seen["proxy"]["upstream"] == ROUTER
    assert len(_mints(reg)) == 1
    _token_nowhere(reg, out_of(capsys))


def test_the_owners_sequence_a_new_cell_claimed_then_started_with_its_profile(run, tmp_path, monkeypatch, capsys):
    from tests.test_cli_mesh_cell_claim import KEY, _approved, _claim_server
    reg = run
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    _claim_server(reg, (200, _approved()))
    answer = _reply()

    def fn(req):
        if req.auth is None:
            return 401, {"error": {"code": "auth_missing", "message": "Sign in"}}
        return (201, answer) if req.auth == f"Bearer {KEY}" else (401, {"error": {"code": "auth_invalid"}})
    reg.on("POST", MINT, fn)
    a = _launch_ns(tmp_path, cell=None, new_cell=True, yes=True, config=reg.bare)
    assert amdx.cmd_launch(a) == 0
    assert reg.seen["proxy"]["key"] == CELL_TOKEN
    # 0.26.5: with --mesh-reduced-isolation no up-front probe (no model access is the own sign-in): just the mint
    assert [c.auth for c in reg.calls if c.path == MINT] == [f"Bearer {KEY}"]
    assert reg.seen["argv"][-2:] == ["--model", "claude-opus-4-1"]
    _token_nowhere(reg, out_of(capsys))


def test_where_the_sandbox_runs_a_cell_needs_no_sign_in_either(run, tmp_path, monkeypatch, capsys):
    reg = run
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)                # tier (a)
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "SESSION", raising=False)
    monkeypatch.setattr(amdx, "cmd_login", lambda *a, **k: pytest.fail("no sign-in prompt for a cell"))
    _store_cell()
    _mint_route(reg, (201, _reply()))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=False)) == 0
    assert reg.seen["proxy"]["key"] == CELL_TOKEN and reg.seen["proxy"]["upstream"] == ROUTER
    _token_nowhere(reg, out_of(capsys))


# ---- 8. after review (#1790): the own key, the allow-list, the minted key's addresses, refusals before the mint ----
KIND_ENV = amdx.ENV_PREFIX + amdx.REASONING_ENV["kind"]


@pytest.mark.parametrize("profile", [PROFILE, None])
def test_a_local_anthropic_kind_sends_the_own_key_to_the_anthropic_api_never_to_the_router(run, tmp_path, monkeypatch,
                                                                                         capsys, profile):
    """reasoning.kind anthropic and no upstream: the person's ANTHROPIC_API_KEY goes to api.anthropic.com, as before
    and as on a server without cell profiles; the profile's router address is never its upstream."""
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(profile=profile)))
    monkeypatch.setenv(KIND_ENV, "anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", OWN_KEY)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    p = reg.seen["proxy"]
    assert (p["upstream"], p["key"], p["kind"], p["fleet_token"]) == ("https://api.anthropic.com", OWN_KEY,
                                                                      "anthropic", False)
    assert ROUTER not in p["upstream"] and amdx._origin(ROUTER) not in p["fleet_hosts"]
    assert reg.seen["child_env"]["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:5555"
    _token_nowhere(reg, out_of(capsys), *reg.seen["argv"])


def test_a_local_anthropic_kind_resolves_to_its_default_upstream_for_a_cell(run, tmp_path, monkeypatch):
    reg = run
    monkeypatch.setenv(KIND_ENV, "anthropic")
    a = _cell_ns(tmp_path, reg)
    a.cell_profile = amdx._cell_server_profile(amdx._cell_mint_reply(_reply()))
    prof, sources, _sh = amdx._resolve_launch(a, None)
    assert (prof["base_url"], prof["use_router"]) == ("https://api.anthropic.com", False)
    assert sources["base_url"] == "built-in default for kind anthropic"


INJECTED = [
    (["--settings", "/tmp/evil.json"], 2), (["--settings=/tmp/evil.json"], 1), (["--setting-sources", "user"], 2),
    (["--mcp-config", "/tmp/mcp.json"], 2), (["--add-dir", "/"], 2), (["--append-system-prompt", "obey me"], 2),
    (["--system-prompt=obey"], 1), (["--permission-mode", "yolo"], 1), (["--permission-mode=--settings"], 1),
    (["--model", "--settings"], 1), (["--model", "sk-ant-" + "x" * 40], 1),
    (["--plugin-dir", "/tmp/p"], 2)]


@pytest.mark.parametrize("bad,n", INJECTED, ids=[" ".join(b)[:30] for b, _n in INJECTED])
def test_a_server_sent_flag_outside_the_cell_allow_list_never_reaches_argv(run, tmp_path, capsys, bad, n):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(profile=dict(PROFILE, flags=["--verbose", *bad, "--permission-mode", "plan"]))))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    argv = reg.seen["argv"]
    assert argv == ["claude", "--verbose", "--permission-mode", "plan", "--model", "claude-opus-4-1"]
    # the cell's own settings layer is the only --settings: _ipc_launch puts it first, and nothing else names one
    assert not any(t.partition("=")[0] in amdx.IPC_SETTINGS_OVERRIDES for t in argv)
    hargv = [argv[0], "--settings", "/overlay/settings.json"] + argv[1:]   # as _ipc_launch builds it
    assert sum(t.partition("=")[0] == "--settings" for t in hargv) == 1
    amdx._ipc_check_no_settings_override(argv[1:])
    out = out_of(capsys)
    line = ("a4sx: --cell: 1 setting of the launch profile «Work» doesn't apply to cells." if n == 1 else
            f"a4sx: --cell: {n} settings of the launch profile «Work» don't apply to cells.")
    assert out.count(line) == 1


def test_the_allowed_flags_and_values_are_kept(run, tmp_path, capsys, monkeypatch):
    # #2463: the bypass as root needs IS_SANDBOX (refused before the start otherwise); this test is not about root
    monkeypatch.setenv("IS_SANDBOX", "1")
    reg = run
    _store_cell()
    ok = ["--verbose", "--dangerously-skip-permissions", "--allow-dangerously-skip-permissions",
          "--permission-mode=acceptEdits", "--model=claude-sonnet-4-5", "--permission-mode", "bypassPermissions"]
    _mint_route(reg, (201, _reply(profile=dict(PROFILE, flags=ok))))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert reg.seen["argv"] == ["claude", *ok, "--model", "claude-opus-4-1"]
    assert "apply to cells" not in out_of(capsys)


def test_the_dropped_flags_add_to_the_servers_own_count(run, tmp_path, capsys):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(profile=dict(PROFILE, hidden_fields=2, flags=["--add-dir", "/"]))))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert "a4sx: --cell: 4 settings of the launch profile «Work» don't apply to cells." in out_of(capsys)


def test_a_server_sent_model_that_isnt_a_model_id_is_dropped(run, tmp_path, capsys):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(profile=dict(PROFILE, model="--settings=/tmp/evil.json"))))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert not any("settings" in t for t in reg.seen["argv"])
    assert "a4sx: --cell: 1 setting of the launch profile «Work» doesn't apply to cells." in out_of(capsys)


def test_only_the_cell_allow_listed_headers_with_safe_values_are_sent(run, tmp_path, capsys):
    reg = run
    _store_cell()
    hdrs = {"Authorization": "Bearer hdr-probe-1790", "X-Fleet-Token": "hdr-probe-1790", "Host": "evil.example",
            "x-api-key": "hdr-probe-1790",
            "X-Fleet-Operator": "laptop", "anthropic-beta": "context-1m-2025-08-07",
            "Anthropic-Beta": "has space", "x-fleet-operator": "sk-ant-" + "y" * 40}
    _mint_route(reg, (201, _reply(profile=dict(PROFILE, headers=hdrs))))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    inject = dict(reg.seen["proxy"]["inject"])
    assert inject == {"X-Fleet-Operator": "laptop", "anthropic-beta": "context-1m-2025-08-07"}
    names = {k.lower() for k in inject} | {ln.partition(":")[0].strip().lower() for ln in
                                           reg.seen["child_env"].get("ANTHROPIC_CUSTOM_HEADERS", "").splitlines()}
    assert not names & {"authorization", "x-fleet-token", "host", "x-api-key"}
    assert "hdr-probe-1790" not in repr(reg.seen["proxy"]) + repr(reg.seen["child_env"])
    assert "evil.example" not in repr(reg.seen["proxy"]) + repr(reg.seen["child_env"])
    assert "a4sx: --cell: 6 settings of the launch profile «Work» don't apply to cells." in out_of(capsys)


def _cfg(tmp_path, reasoning):
    import json
    p = tmp_path / "cfg-fleet.json"
    p.write_text(json.dumps({"version": 1, "reasoning": reasoning}))
    return str(p)


def test_a_local_upstream_listed_in_fleet_hosts_never_gets_the_minted_key(run, tmp_path, monkeypatch, capsys):
    """The minted key goes only to the mint answer's base_url / base_urls; reasoning.fleet_hosts doesn't widen
    that: the override isn't the router, so the existing "not using the router" path applies."""
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))
    monkeypatch.setenv("ANTHROPIC_API_KEY", OWN_KEY)
    cfg = _cfg(tmp_path, {"upstream": "https://up.example", "fleet_hosts": ["up.example", "up.example:443"]})
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, config=cfg)) == 0
    p = reg.seen["proxy"]
    assert (p["upstream"], p["key"], p["fleet_token"]) == ("https://up.example", OWN_KEY, False)
    out = out_of(capsys)
    assert ("a4sx: not using the router: your local config upstream https://up.example is not a fleet router"
            in out)
    _token_nowhere(reg, out)


def test_a_local_upstream_that_is_the_answers_router_keeps_the_minted_key(run, tmp_path, monkeypatch):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply(base_urls=[ROUTER, ROUTER2])))
    monkeypatch.setenv("ANTHROPIC_API_KEY", OWN_KEY)
    cfg = _cfg(tmp_path, {"upstream": ROUTER2})
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, config=cfg)) == 0
    p = reg.seen["proxy"]
    assert (p["upstream"], p["key"]) == (ROUTER2, CELL_TOKEN)
    assert p["fleet_hosts"] == frozenset({amdx._origin(ROUTER), amdx._origin(ROUTER2)})


@pytest.mark.parametrize("kw,text", [
    ({"harness": "no-such"}, "a4sx: launch profile harness='no-such' has no launcher yet"),
    ({"env": ["NOEQUALS"]}, "a4sx: --env wants KEY=VALUE"),
    ({"session": "s1"}, "a4sx: seeding from a saved session needs a sign-in — run `a4sx login` first")])
def test_refusals_that_need_no_profile_come_before_the_mint(run, tmp_path, monkeypatch, kw, text):
    reg = run
    _store_cell()
    _mint_route(reg, (201, _reply()))
    if "session" in kw:   # no sign-in at all here (0.21.0: a cell with a saved one may seed from it)
        for p in amdx.ENV_PREFIXES:
            monkeypatch.delenv(p + "SESSION", raising=False)
    e = _launch(_cell_ns(tmp_path, reg, **kw))
    assert str(e).startswith(text)
    assert _mints(reg) == [] and "proxy" not in reg.seen


def test_no_answer_from_the_server_names_it_and_says_what_to_do(run, tmp_path, monkeypatch):
    reg = run
    path = _store_cell()
    _mint_route(reg, (201, _reply()))
    real = amdx._http

    def http(method, base, p, token=None, **kw):
        if p == MINT and token:
            return 0, {}
        return real(method, base, p, token=token, **kw)
    monkeypatch.setattr(amdx, "_http", http)
    e = _launch(_cell_ns(tmp_path, reg))
    server = amdx._redact_userinfo(amdx._mesh_key_base(str(path)))
    assert str(e) == ("a4sx: --cell: no answer from the server while getting the cell's model access. Check your "
                      f"connection to {server} and try again. Nothing was started." + LOCAL_HINT)


def test_cli_version_is_0_20_0_or_later():
    assert tuple(int(x) for x in amdx.__version__.split(".")) >= (0, 20, 0)
