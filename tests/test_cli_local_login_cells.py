"""Cells (and launches) on the host's own Claude Code sign-in, and the docs pointers (#1783 follow-up, 2026-11-06).

Covered here:

- the resolver: no router set up (402 router_needs_paid_workspace, a server without cells model access and nothing
  else here) -> Claude Code's own sign-in, said in one line; a router that is set up but doesn't answer -> a refusal
  naming `--local-login` and `mesh cell local-login`; `--local-login` / `mesh cell local-login NAME on` -> no mint,
  no reasoning-proxy, no ANTHROPIC_BASE_URL / API key / auth token in the harness env;
- the overlay pieces: the settings layer carries no proxy env and denies reading the login file, the sign-in check;
- the reasoning-proxy's hint on a router 503; router-token / router-config texts;
- `a4sx docs [topic]`, the Docs pointers, and the in-session refusal's exact command.
"""
from __future__ import annotations

import http.server
import json
import pathlib
import sys
import threading
import types
import urllib.request

import pytest
from tests._netguard import guarded_env

from tests.test_cli_mesh_registry import MESH, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import CELL_KEY, IID, _launch, _store_cell  # noqa: F401
from tests.test_cli_cell_launch_profile import (MINT, ROUTER, _cell_ns, _mint_route, _mints, _reply,  # noqa: F401
                                                run)

DOCS = "https://session-exchange.com/guide"


@pytest.fixture
def local(run, monkeypatch):
    """`run` (test_cli_cell_launch_profile), with the overlay launch recorded as it is called (port None: no
    reasoning-proxy) instead of through _rproxy_child_env."""
    def ipc_launch(pre, argv, env, port, secret, api_key):
        run.seen.update(argv=argv, env=dict(env), port=port, secret=secret, api_key=api_key, ipc=True)
        return 0
    monkeypatch.setattr(amdx, "_ipc_launch", ipc_launch)
    return run


def _harness_env_is_clean(env: dict) -> None:
    for k in ("ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_CUSTOM_HEADERS",
              "EMIT_TOKEN_FILE"):
        assert k not in env, k


# ---- 1. the resolver ---------------------------------------------------------------------------------------------
def test_no_router_for_the_account_runs_the_cell_on_claude_codes_own_sign_in(local, tmp_path, capsys, monkeypatch):
    reg = local
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)                # tier (a): the agent's shell is sandboxed
    _store_cell()
    _mint_route(reg, (402, {"error": {"code": "router_needs_paid_workspace", "message": "paid workspace"}}))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=False)) == 0
    assert "proxy" not in reg.seen and reg.seen["ipc"] and reg.seen["port"] is None
    assert reg.seen["argv"] == ["claude"]
    _harness_env_is_clean(reg.seen["env"])
    out = out_of(capsys)
    assert out.count("a4sx: --cell: no a4sx router is set up for your account (it comes with a paid workspace), so "
                     "Claude Code runs on its own sign-in on this host.\n") == 1
    assert "didn't start" not in out


@pytest.mark.parametrize("answer,why", [
    ((404, {"error": {"code": "not_found", "message": "Not Found"}}),
     "this server doesn't offer a4sx model access for cells yet"),
    ((503, {"error": {"code": "router_not_yet_available", "message": "x"}}),
     "the a4sx router isn't open for your account yet")])
def test_a_server_without_cells_model_access_and_nothing_else_set_up_is_the_local_sign_in_too(
        local, tmp_path, capsys, monkeypatch, answer, why):
    reg = local
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)
    for pre in amdx.ENV_PREFIXES:                                    # no a4sx sign-in here
        monkeypatch.delenv(pre + "SESSION", raising=False)
    _store_cell()
    reg.on("POST", MINT, answer)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=False)) == 0
    assert reg.seen["port"] is None and "proxy" not in reg.seen
    assert f"a4sx: --cell: {why}, so Claude Code runs on its own sign-in on this host." in out_of(capsys)


def test_in_reduced_isolation_the_own_sign_in_is_the_default_too(local, tmp_path, capsys):
    """0.26.5 (2026-11-11), replacing #1860's opt-in: with --mesh-reduced-isolation (the person accepted that
    the agent runs as them) a 402 starts the cell on the own sign-in, said in one line; the start's warning that the
    agent's shell can read the login is _ipc_launch's (test_cli_cell_local_default)."""
    reg = local
    _store_cell()
    reg.on("POST", MINT, (402, {"error": {"code": "router_needs_paid_workspace", "message": "x"}}))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0 and reg.seen["port"] is None
    assert ("a4sx: --cell: no a4sx router is set up for your account (it comes with a paid workspace), so Claude Code "
            "runs on its own sign-in on this host.") in out_of(capsys)
    # asked for: the same
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, local_login=True)) == 0 and reg.seen["port"] is None


def test_in_reduced_isolation_no_model_access_is_said_up_front_with_the_flag_command(local, tmp_path):
    """#1860 re-review (#1801): before any code is read, claim started or key used. 0.32.0 (#2118): a stored cell
    without a terminal and a stored yes gets the box's refusal; nothing is minted or started."""
    reg = local
    _store_cell()
    reg.on("POST", MINT, (404, {"error": {"code": "not_found", "message": "Not Found"}}))
    msg = str(_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=False)))
    assert msg == amdx.PROG + ": " + amdx.MESH_TEXT_CELL_CONSENT_NO_TTY.format(cell="reviewer")
    assert _mints(reg) == [] and "ipc" not in reg.seen


def test_the_reduced_block_names_the_claude_code_login_when_the_cell_runs_on_it(local, tmp_path, monkeypatch):
    """A new cell started without a terminal still gets the old block (no stored yes can exist for it): it names the
    Claude Code login the cell would run on."""
    reg = local
    monkeypatch.setattr(amdx, "_mesh_read_cell_code", lambda v: pytest.fail("the code is read only after the block"))
    msg = str(_launch(_cell_ns(tmp_path, reg, cell="-", local_login=True, mesh_reduced_isolation=False)))
    assert "It runs on your Claude Code login, and the agent's shell can read that login (" in msg
    assert "including its refresh token.\nIf you accept that, start it with:" in msg


def test_local_login_flag_mints_nothing_and_passes_no_upstream_settings(local, tmp_path, monkeypatch, capsys):
    reg = local
    _store_cell()
    _mint_route(reg, (201, _reply()))
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://elsewhere.example")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-should-not-pass")
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "tok-should-not-pass")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "oat-should-not-pass")
    monkeypatch.setenv("CLAUDE_CODE_USE_BEDROCK", "1")
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, local_login=True)) == 0
    assert _mints(reg) == [] and "proxy" not in reg.seen and reg.seen["port"] is None
    _harness_env_is_clean(reg.seen["env"])
    out = out_of(capsys)
    assert "a4sx: --local-login: Claude Code runs on its own sign-in on this host (no router, no base_url).\n" in out
    assert ("a4sx: --local-login: not passing ANTHROPIC_BASE_URL, ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN, "
            "CLAUDE_CODE_OAUTH_TOKEN, CLAUDE_CODE_USE_BEDROCK from your shell to Claude Code (they would replace its "
            "own sign-in).") in out
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in reg.seen["env"] and "CLAUDE_CODE_USE_BEDROCK" not in reg.seen["env"]
    assert "sk-should-not-pass" not in out and "tok-should-not-pass" not in out


def test_mesh_cell_local_login_on_is_kept_per_cell_and_off_goes_back_to_the_router(local, tmp_path, capsys):
    reg = local
    _store_cell()
    _mint_route(reg, (201, _reply()))
    ns = amdx.argparse.Namespace(name="reviewer", state="on", mesh=None)
    assert amdx.cmd_mesh_cell_local_login(ns) == 0
    assert "«reviewer» (mesh «review-ring») now runs on this host's Claude Code sign-in at every start" in out_of(capsys)
    saved = json.loads(pathlib.Path(amdx._mesh_cells_list_path()).read_text())
    assert saved["local_login"] == [IID]
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert _mints(reg) == [] and reg.seen["port"] is None
    assert ("a4sx: --cell: «reviewer» runs on this host's Claude Code sign-in (`a4sx mesh cell local-login reviewer "
            "off` changes that).") in out_of(capsys)
    amdx.cmd_mesh_cell_local_login(amdx.argparse.Namespace(name="reviewer", state="off", mesh=None))
    assert "local_login" not in json.loads(pathlib.Path(amdx._mesh_cells_list_path()).read_text())
    reg.seen.clear()
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    assert len(_mints(reg)) == 1 and reg.seen["proxy"]["upstream"] == ROUTER


def test_a_router_that_is_set_up_but_doesnt_answer_refuses_with_the_local_login_commands(local, tmp_path,
                                                                                          monkeypatch):
    reg = local
    _store_cell()
    _mint_route(reg, (201, _reply()))
    monkeypatch.setattr(amdx, "_probe_router", lambda url, timeout=2: False)
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e) == (
        "a4sx: the cell «reviewer» didn't start: its launch profile sends it through the a4sx router, and no router it "
        "may use answered its health check (https://router.example). Nothing was started; the cell stays stored.\n"
        "To run it on this host's Claude Code sign-in instead: `a4sx launch --cell reviewer --local-login "
        "--mesh-reduced-isolation` (for every start: `a4sx mesh cell local-login reviewer on`).\n"
        f"Docs: {DOCS}/meshes (`a4sx docs mesh`)")
    assert "proxy" not in reg.seen and "ipc" not in reg.seen


def test_a_409_names_the_local_login_commands_after_the_servers_message(local, tmp_path):
    reg = local
    _store_cell()
    _mint_route(reg, (409, {"error": {"code": "cell_router_workspace_needed", "message": "Choose a workspace."}}))
    msg = str(_launch(_cell_ns(tmp_path, reg)))
    assert msg.startswith("a4sx: the cell «reviewer» didn't start: Choose a workspace.\nTo run it on this host's "
                          "Claude Code sign-in instead: `a4sx launch --cell reviewer --local-login")
    assert "ipc" not in reg.seen


@pytest.mark.parametrize("flag,attr,value", [("--upstream", "upstream", "https://x.example"),
                                             ("--a4sx-router", "router_tenant", "__AUTO__")])
def test_local_login_with_an_upstream_or_the_router_flag_is_refused_before_anything(local, tmp_path, flag, attr,
                                                                                    value):
    reg = local
    _store_cell()
    e = _launch(_cell_ns(tmp_path, reg, local_login=True, **{attr: value}))
    assert str(e) == (f"a4sx: --local-login runs Claude Code on its own sign-in, so it can't be combined with {flag}. "
                      "Drop one of them; nothing was started.")
    assert reg.calls == [] or all(c.path != MINT for c in reg.calls)


def test_a_plain_launch_with_no_router_and_no_base_url_runs_on_the_own_sign_in(monkeypatch, tmp_path, capsys):
    cfgp = tmp_path / "c.json"
    cfgp.write_text(json.dumps({"version": 1}))
    for k in amdx.REASONING_ENV.values():
        monkeypatch.setenv(amdx.ENV_PREFIX + k, "")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-not-for-claude")
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    monkeypatch.setitem(amdx.DEFAULT_PROFILE, "base_url", "")
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_session", lambda: "session")
    monkeypatch.setattr(amdx, "_have_profile", lambda b, t: True)
    monkeypatch.setattr(amdx, "_effective_profile", lambda pid: amdx._profile_over_defaults({"model": "m-1"}))
    monkeypatch.setattr(amdx, "_claude_cmd", lambda cfg=None: "claude")
    monkeypatch.setattr(amdx, "_fetch_presets", lambda harness, token=None: ([], ""))
    monkeypatch.setattr(amdx, "_hint", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_mint_router_token_full", lambda *a, **k: pytest.fail("no router"))
    seen = {}
    monkeypatch.setattr(amdx.os, "execvpe", lambda f, argv, env: seen.update(argv=argv, env=env))
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    a = amdx.argparse.Namespace(seed_only=False, set_api_key=None, preflight=False, mesh=None, ipc_proxy=None,
                                explain=False, harness=None, reasoning_proxy=None, model=None, upstream=None,
                                router_tenant=None, profile=None, session=None, passthrough=[], config=str(cfgp),
                                cell=None, new_cell=False, local_login=False, trust_base=False)
    amdx.cmd_launch(a)
    assert seen["argv"] == ["claude", "--model", "m-1"]
    _harness_env_is_clean(seen["env"])
    assert ("a4sx: no router and no base_url are set up (launch profile, local config, ANTHROPIC_BASE_URL), so "
            "Claude Code runs on its own sign-in on this host.") in out_of(capsys)


@pytest.fixture
def plain(monkeypatch, tmp_path):
    """A plain launch, signed in, no local config upstream; the profile read goes through the real
    _effective_profile_parts against `answers` (path -> (status, body))."""
    cfgp = tmp_path / "c.json"
    cfgp.write_text(json.dumps({"version": 1}))
    for k in amdx.REASONING_ENV.values():
        monkeypatch.setenv(amdx.ENV_PREFIX + k, "")
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    monkeypatch.setitem(amdx.DEFAULT_PROFILE, "base_url", "")
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_session", lambda: "session")
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "https://srv.example"})
    monkeypatch.setattr(amdx, "_claude_cmd", lambda cfg=None: "claude")
    monkeypatch.setattr(amdx, "_fetch_presets", lambda harness, token=None: ([], ""))
    monkeypatch.setattr(amdx, "_hint", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    seen: dict = {}
    monkeypatch.setattr(amdx.os, "execvpe", lambda f, argv, env: seen.update(argv=argv, env=env))
    answers = {"/library/profiles": (200, {"profiles": [{"id": "default"}]}), "/library/profile": (200, {"profile": {}})}

    def http(method, base, path, token=None, **k):
        return answers.get(path, (404, {}))
    monkeypatch.setattr(amdx, "_http", http)

    def ns(**kw):
        d = dict(seed_only=False, set_api_key=None, preflight=False, mesh=None, ipc_proxy=None, explain=False,
                 harness=None, reasoning_proxy=None, model=None, upstream=None, router_tenant=None, profile=None,
                 session=None, passthrough=[], config=str(cfgp), cell=None, new_cell=False, local_login=False,
                 trust_base=False)
        d.update(kw)
        return amdx.argparse.Namespace(**d)
    return types.SimpleNamespace(answers=answers, seen=seen, ns=ns)


def test_an_unknown_profile_name_is_refused_by_name(plain):
    plain.answers["/library/profile?name=typo"] = (200, {"profile": {}})
    e = _launch(plain.ns(profile="typo"))
    assert str(e) == ("a4sx: there is no launch profile named «typo», so nothing was started. `a4sx profiles` lists "
                      "yours; drop --profile to use your default one.")
    assert plain.seen == {}


@pytest.mark.parametrize("answer,why", [((503, {"error": {"code": "warming"}}),
                                         "Could not load your server profile (server error 503). Your local defaults are being used; try again in a moment or run `a4sx cell status`."),
                                        ((0, {}), "no answer"),
                                        ((401, {}), "your a4sx sign-in was not accepted (HTTP 401); `a4sx login` "
                                                    "signs you in again")])
def test_a_failed_profile_read_is_never_taken_for_no_router(plain, answer, why):
    plain.answers["/library/profile"] = answer
    e = _launch(plain.ns())
    assert str(e) == (f"a4sx: couldn't read your launch profiles from https://srv.example ({why}), so nothing was "
                      "started: without them a4sx can't tell whether you use the router or a base_url. Try again, "
                      "or run Claude Code on its own sign-in: `a4sx launch --local-login`.")
    assert plain.seen == {}


def test_profiles_that_cant_be_checked_refuse_instead_of_onboarding(plain, monkeypatch):
    plain.answers["/library/profiles"] = (502, {"error": {"code": "bad_gateway"}})
    monkeypatch.setattr(amdx, "_launch_onboard", lambda *a: pytest.fail("no onboarding on a failed check"))
    assert str(_launch(plain.ns())).startswith("a4sx: couldn't read your launch profiles from https://srv.example "
                                               "(Could not load your server profile (server error 502).")
    assert amdx._have_profile("https://srv.example", "t") is None


def test_a_server_that_answered_with_no_profile_runs_on_the_own_sign_in(plain, capsys):
    amdx.cmd_launch(plain.ns())
    assert plain.seen["argv"] == ["claude"]
    assert "so Claude Code runs on its own sign-in on this host." in out_of(capsys)


# ---- 2. the overlay pieces ---------------------------------------------------------------------------------------
def test_the_settings_layer_on_the_own_sign_in_has_no_proxy_env_and_denies_reading_the_login(tmp_path, monkeypatch):
    real = tmp_path / "real-claude"
    real.mkdir()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(real))
    monkeypatch.delenv(amdx.CLAUDE_SECURESTORAGE_ENV, raising=False)
    overlay = tmp_path / "overlay"
    overlay.mkdir()
    path = amdx._ipc_settings(str(overlay), "rev", "isl", None, None, True, cwd=str(tmp_path))
    s = json.loads(pathlib.Path(path).read_text())
    assert "ANTHROPIC_BASE_URL" not in s["env"] and "ANTHROPIC_AUTH_TOKEN" not in s["env"]
    cred = str(real / ".credentials.json")
    assert f"Read(/{cred})" in s["permissions"]["deny"]
    assert cred in s["sandbox"]["filesystem"]["denyRead"]
    # with the reasoning-proxy: its env, and the login is read-denied as well (every overlay launch)
    path = amdx._ipc_settings(str(overlay), "rev", "isl", 5555, "sec", True, cwd=str(tmp_path))
    s = json.loads(pathlib.Path(path).read_text())
    assert s["env"]["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:5555" and f"Read(/{cred})" in s["permissions"]["deny"]
    assert cred in s["sandbox"]["filesystem"]["denyRead"]


def _fake_claude(tmp_path, body: str) -> str:
    p = tmp_path / "claude"
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(0o755)
    return str(p)


@pytest.mark.skipif(sys.platform.startswith("win"), reason="a POSIX shell script stands in for claude")
def test_the_sign_in_check_refuses_an_old_claude_and_passes_a_shared_login_and_no_login(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_claude_first_run", lambda env: False)   # set up here (the first run: #1999 item 6)
    env = guarded_env({"PATH": "/usr/bin:/bin", "CLAUDE_CONFIG_DIR": str(tmp_path / "ovl"),
                       amdx.CLAUDE_SECURESTORAGE_ENV: str(tmp_path / "real")})
    ok = _fake_claude(tmp_path, 'echo \'{"loggedIn": true, "authMethod": "claude.ai"}\'\n')
    assert amdx._local_login_overlay_check(ok, env) is None
    no = _fake_claude(tmp_path, 'echo \'{"loggedIn": false}\'\n')
    # 0.26.5: no login on the host at all: the session starts, and /login in it signs Claude Code in (said once)
    assert amdx._local_login_overlay_check(no, env) is None
    assert out_of(capsys).count("run /login in it. Claude Code saves that sign-in in ") == 1
    # a login file is there, but this Claude Code can't use it from the overlay; the real dir is never run against
    calls = tmp_path / "calls"
    old = _fake_claude(tmp_path, f'echo "$CLAUDE_CONFIG_DIR" >> {calls}\necho \'{{"loggedIn": false}}\'\n')
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / ".credentials.json").write_text(json.dumps({"claudeAiOauth": {"accessToken": "x"}}))
    monkeypatch.setattr(amdx, "_claude_version", lambda p=None: (2, 1, 100))
    assert amdx._local_login_overlay_check(old, env) == (
        "Claude Code (2.1.100) couldn't use the sign-in stored on this host from the session: it is too old to share "
        "it (it needs CLAUDE_SECURESTORAGE_CONFIG_DIR support), or that sign-in has expired. Update it with `claude "
        "update` and sign in again with `claude auth login`, then start again. Nothing was started.")
    assert calls.read_text().splitlines() == [str(tmp_path / "ovl")]
    assert sorted(x.name for x in (tmp_path / "real").iterdir()) == [".credentials.json"]   # nothing written there
    # a Console API key login (the login file holding only MCP servers' logins): said, with the fix
    (tmp_path / "real" / ".credentials.json").write_text(json.dumps({"mcpOAuth": {"srv": {"accessToken": "y"}}}))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "real"))
    (tmp_path / "real" / ".claude.json").write_text(json.dumps({"primaryApiKey": "sk-ant-api-not-printed"}))
    got = amdx._local_login_overlay_check(old, env)
    assert got.startswith("Claude Code on this host is signed in with a Console API key, and that kind of sign-in "
                          "isn't shared with a4sx sessions") and "sk-ant-api-not-printed" not in got
    # no JSON (an older `auth status`): nothing is claimed, the launch goes on
    text = _fake_claude(tmp_path, "echo Logged in\n")
    assert amdx._local_login_overlay_check(text, env) is None


# ---- 3. the reasoning-proxy's hint on a router 503 ---------------------------------------------------------------
def test_a_router_503_reaches_claude_code_with_the_routers_message_and_the_hint():
    class Up(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length") or 0))
            body = json.dumps({"type": "error", "error": {"type": "api_error", "message": "no upstream for tenant"}})
            self.send_response(503)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *_):
            pass
    up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Up)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    try:
        srv, port, secret = amdx.start_reasoning_proxy(f"http://127.0.0.1:{up.server_address[1]}", "k", [],
                                                       fail_hint="HINT `a4sx launch --cell x --local-login`")
        req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/messages", data=b"{}", method="POST",
                                     headers={"x-api-key": secret, "content-type": "application/json"})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, timeout=10)
        assert e.value.code == 503
        msg = json.loads(e.value.read())["error"]["message"]
        assert msg == ("a4sx reasoning-proxy: the a4sx router answered 503: no upstream for tenant. "
                       "HINT `a4sx launch --cell x --local-login`")
        srv.shutdown()
    finally:
        up.shutdown()


# ---- 4. router texts ---------------------------------------------------------------------------------------------
def test_the_router_not_yet_available_refusal_names_the_own_sign_in_first(monkeypatch):
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (503, {"error": {"code": "router_not_yet_available"}}))
    with pytest.raises(SystemExit) as e:
        amdx._router_token_call("https://x", "t", "acme")
    msg = str(e.value)
    assert msg.startswith("a4sx: the a4sx router is not available yet, so no router token can be minted and nothing "
                          "was started. To run Claude Code on its own sign-in instead (your Claude subscription, no "
                          "router): `a4sx launch --local-login` for this run, or `a4sx profile --set "
                          "use_router=false`")
    assert msg.index("--local-login") < msg.index("base_url=<url>")
    assert msg.endswith(f"Docs: {DOCS}/fleet-router (`a4sx docs router`)")


@pytest.mark.parametrize("route,cred,ok", [
    ("anthropic", "sk-ant-api03-pasted", False),
    ("anthropic", "sk-ant-oat01-a-setup-token", False),
    ("anthropic", json.dumps({"claudeAiOauth": {"accessToken": "x" * 20}}), True),
    ("codex", "sk-pasted", False),
    ("codex", json.dumps({"tokens": {"access_token": "y" * 20}}), True),
    ("openrouter", "sk-or-anything", True)])
def test_router_config_checks_the_login_file_shape_without_printing_it(route, cred, ok):
    got = amdx._router_cred_shape_problem(route, cred)
    assert (got is None) == ok
    if not ok:
        assert cred not in got and "Nothing was stored." in got and "--key-file" in got


def test_router_config_says_the_router_isnt_open_yet_instead_of_relaunch(monkeypatch, capsys):
    calls = []

    def http(method, base, path, token=None, body=None, timeout=None, **k):
        calls.append((method, path))
        if path.startswith("/library/router-config/"):
            return 200, {"route": "anthropic", "model": "m", "secret": "anthropic-session", "producer": "p"}
        return 200, {"prerequisites": {"reachable_public": False}}
    monkeypatch.setattr(amdx, "_http", http)
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "https://x"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "s")
    a = amdx.argparse.Namespace(tenant="acme", route="anthropic", model="m", key=None, key_file=None,
                                secret_name=None)
    a.key = json.dumps({"claudeAiOauth": {"accessToken": "z" * 20}})
    assert amdx.cmd_router_config(a) == 0
    err = capsys.readouterr().err
    assert ("Stored; the router isn't open for your account yet, so a launch through it would fail. Until it opens, "
            "launch without the router: `a4sx launch --local-login`") in err
    assert "relaunch through the router" not in err
    assert calls[-1] == ("GET", "/library/router-status/acme")


# ---- 5. docs -----------------------------------------------------------------------------------------------------
def test_docs_lists_the_topics_and_each_topic_prints_its_summary_and_page(capsys):
    assert amdx.cmd_docs(amdx.argparse.Namespace(topic=None)) == 0
    out = capsys.readouterr().out
    for t in ("launch", "mesh", "router", "library", "connect"):
        assert f"  {t}" in out
    assert amdx.cmd_docs(amdx.argparse.Namespace(topic="cells")) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[-1] == f"Docs: {DOCS}/meshes" and "--local-login" in out
    assert amdx.cmd_docs(amdx.argparse.Namespace(topic="nope")) == 2
    assert "no docs topic 'nope'" in capsys.readouterr().err


def test_docs_works_inside_a_mesh_session(monkeypatch, capsys):
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    monkeypatch.setattr(sys, "argv", ["a4sx", "docs", "router"])
    assert amdx.main() == 0
    assert f"Docs: {DOCS}/fleet-router" in capsys.readouterr().out


def test_inside_a_mesh_session_the_refusal_names_the_exact_command_with_secrets_hidden(monkeypatch, capsys):
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    monkeypatch.setattr(sys, "argv", ["a4sx", "list", "--key", "sk-secret-value", "--env", "A=b"])
    with pytest.raises(SystemExit):   # argparse: `list` takes neither; the refusal comes first only for known flags
        amdx.main()
    monkeypatch.setattr(sys, "argv", ["a4sx", "list"])
    assert amdx.main() == 1
    err = capsys.readouterr().err
    assert "Fix: open a normal terminal outside the cell and run it there: a4sx list\n" in err
    assert f"Docs: {DOCS}/meshes" in err
    assert amdx._rerun_command(["fetch", "--key", "sk-x", "--env", "A=b", "--header=H=v", "--base",
                                "https://u:pw@h.example/x"]) == (
        "a4sx fetch --key '<…>' --env 'A=<…>' '--header=H=<…>' --base 'https://<…>@h.example/x'")


@pytest.mark.parametrize("arg,shown", [("https://u:p/a@ss@h.example/x", "'https://<…>@h.example/x'"),
                                       ("https://tok123@h.example", "'https://<…>@h.example'"),
                                       ("https://u:p@ss@h.example/a@b", "'https://<…>@h.example/a@b'"),
                                       ("https://example.com/@alice/coll", "https://example.com/@alice/coll"),
                                       ("https://h.example:8443/x@y", "'https://<…>@y'"),
                                       ("https://abc/def==@h.example", "'https://<…>@h.example'"),
                                       ("https://user:2024/pw@h.example/x", "'https://<…>@h.example/x'"),
                                       ("https://u:p?w@h.example", "'https://<…>@h.example'"),
                                       ("https://u:p#w@h.example", "'https://<…>@h.example'"),
                                       ("https://tok?en@h.example", "'https://<…>@h.example'"),
                                       ("https://tok#en@h.example", "'https://<…>@h.example'"),
                                       ("https://u:pw/@h.example", "'https://<…>@h.example'"),
                                       ("https://abc/def/@h.example", "'https://<…>@h.example'"),
                                       ("https://localhost:8080/@alice", "https://localhost:8080/@alice"),
                                       ("https://h.example?u=a@b", "'https://h.example?u=a@b'"),
                                       ("--base=https://u:pw@h", "'--base=https://<…>@h'")])
def test_url_userinfo_is_masked_whatever_it_holds(arg, shown):
    assert amdx._rerun_command(["list", arg]) == f"a4sx list {shown}"


def test_argparse_abbreviations_of_masked_options_are_masked_too(monkeypatch):
    monkeypatch.setattr(amdx, "_CLI_OPTIONS", ["--key", "--key-file", "--env", "--model", "--set-api-key"])
    assert amdx._rerun_command(["x", "--ke", "sk-1", "--en", "A=b", "--set-api=sk-2", "--mod", "m"]) == (
        "a4sx x --ke '<…>' --en 'A=<…>' '--set-api=<…>' --mod m")


def test_a_push_that_skips_the_scrub_is_never_echoed_and_says_why(monkeypatch, capsys):
    ns = amdx.argparse.Namespace
    assert amdx._rerun_ok(ns(cmd="push", no_scrub=False, keep_pii=False))
    assert not amdx._rerun_ok(ns(cmd="push", no_scrub=True, keep_pii=False))
    assert not amdx._rerun_ok(ns(cmd="push", no_scrub=False, keep_pii=True))
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    monkeypatch.setattr(sys, "argv", ["a4sx", "push", "--no-scrub", "--latest"])
    assert amdx.main() == 1
    err = capsys.readouterr().err
    assert ("It turns off part or all of the scrubbing of what gets uploaded, so the person runs it themselves in a "
            "normal terminal outside the cell; it isn't something to run for them.") in err and "Fix:" not in err


@pytest.mark.parametrize("argv", [["router-config", "--key", "sk-secret-value"], ["config", "set", "ipc.name", "x"], ["config", "set", "ipc.name", "sk-secret-value"],
                                  ["mesh", "allow", "a", "b"], ["mesh", "cell", "local-login", "c", "on"],
                                  ["login"], ["profile", "--set", "use_router=false"]])
def test_inside_a_mesh_session_commands_that_change_security_are_never_echoed(monkeypatch, capsys, argv):
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    monkeypatch.setattr(sys, "argv", ["a4sx", *argv])
    # With self_guard on: every security-changing command is refused without echoing args or secrets.
    monkeypatch.setenv("A4SX_SELF_GUARD", "1")
    assert amdx.main() == 1
    err = capsys.readouterr().err
    assert ("It changes the a4sx sign-in, keys or security settings, so the person runs it themselves in a normal "
            "terminal outside the cell; it isn't something to run for them.") in err
    assert "Fix:" not in err and "sk-secret-value" not in err
    # With self_guard off (default since #4184): `config set` is allowed (and still never echoes values/secrets),
    # while all other security-changing commands stay refused without echoing.
    monkeypatch.delenv("A4SX_SELF_GUARD", raising=False)
    if argv[:2] == ["config", "set"]:
        assert amdx.main() == 0
        out, err = capsys.readouterr()
        assert "Fix:" not in err and "sk-secret-value" not in out and "sk-secret-value" not in err
    else:
        assert amdx.main() == 1
        err = capsys.readouterr().err
        assert ("It changes the a4sx sign-in, keys or security settings, so the person runs it themselves in a normal "
                "terminal outside the cell; it isn't something to run for them.") in err
        assert "Fix:" not in err and "sk-secret-value" not in err


def test_claude_settings_that_replace_the_sign_in_are_warned_about(tmp_path, monkeypatch):
    d = tmp_path / "cc"
    d.mkdir()
    (d / "settings.json").write_text(json.dumps({"apiKeyHelper": "x", "env": {"ANTHROPIC_BASE_URL": "https://y",
                                                                              "ANTHROPIC_MODEL": "m"}}))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(d))
    proj = tmp_path / "proj"
    (proj / ".claude").mkdir(parents=True)
    (proj / ".claude" / "settings.local.json").write_text(json.dumps({"env": {"CLAUDE_CODE_USE_VERTEX": "1"}}))
    assert amdx._local_login_settings_warnings(str(proj)) == [
        f"{d / 'settings.json'} sets apiKeyHelper, ANTHROPIC_BASE_URL: Claude Code uses that in this session instead "
        "of its own sign-in. Remove it from that file to run on the sign-in.",
        f"{proj / '.claude' / 'settings.local.json'} sets CLAUDE_CODE_USE_VERTEX: Claude Code uses that in this "
        "session instead of its own sign-in. Remove it from that file to run on the sign-in."]


@pytest.mark.skipif(not hasattr(__import__("os"), "mkfifo"), reason="needs a FIFO")
def test_a_project_settings_file_that_isnt_a_regular_file_is_never_read(tmp_path, monkeypatch):
    import os
    d = tmp_path / "cc"
    d.mkdir()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(d))
    proj = tmp_path / "proj"
    (proj / ".claude").mkdir(parents=True)
    os.mkfifo(proj / ".claude" / "settings.json")                     # reading it would hang
    (proj / ".claude" / "settings.local.json").symlink_to("/dev/zero")
    assert amdx._local_login_settings_warnings(str(proj)) == []
    big = proj / ".claude" / "settings.local.json"
    big.unlink()
    big.write_text(json.dumps({"apiKeyHelper": "x", "pad": "y" * (1 << 20)}))   # over the 1 MiB cap
    assert amdx._local_login_settings_warnings(str(proj)) == []


def test_a_failed_profile_read_on_a_mesh_launch_keeps_its_mesh_flags_in_the_local_login_command():
    a = amdx.argparse.Namespace(mesh="msh_" + "a" * 26, agent_as="rev-1", mesh_reduced_isolation=True)
    got = amdx._profile_unreadable(a, "https://srv.example", "no answer")
    assert got.endswith(f"`a4sx launch --mesh msh_{'a' * 26} --as rev-1 --local-login --mesh-reduced-isolation`.")


@pytest.mark.parametrize("cmd,topic", [("launch", "launch"), ("mesh", "mesh"), ("router-config", "router"),
                                       ("router-token", "router"), ("profile", "launch"), ("push", "library")])
def test_help_epilogs_point_at_the_docs(monkeypatch, capsys, cmd, topic):
    monkeypatch.delenv(amdx.MESH_SESSION_ENV, raising=False)
    monkeypatch.setattr(sys, "argv", ["a4sx", cmd, "--help"])
    with pytest.raises(SystemExit):
        amdx.main()
    assert f"Docs: {DOCS}/{amdx.DOCS_TOPICS[topic][0]} (`a4sx docs {topic}`)" in capsys.readouterr().out
