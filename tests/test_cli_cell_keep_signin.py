"""CLI 0.21.0: a cell keeps the a4sx sign-ins saved on its host (decision 2026-11-02).

- with --mesh-reduced-isolation, stored sign-ins and keys (the account session, another cell's key) no longer stop a
  cell: the launch lists what the agent in the cell can read and use, and goes on;
- without the flag the cell doesn't start, and the flag is the only fix named (no logout, no unpair);
- model access stays the cell's model-only mint (memory only); where the server doesn't offer it, the launch uses the
  saved sign-in's launch profile and router token, as `a4sx launch` does, and says so in one line;
- neither the launcher's 60 s re-check nor the proxy ends mesh mode over a stored sign-in for such a cell.
"""
from __future__ import annotations

import os
import pathlib

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, la, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _launch, _store_cell, ipc  # noqa: F401
from tests.test_cli_mesh_cell_first import FAST, FakeRegistry, StubHost  # noqa: F401
from tests.test_cli_0192_cell_messages import STORED, _signed_in
from tests.test_cli_cell_launch_profile import (CELL_TOKEN, MINT, NOT_ALLOWED, NOT_FOUND, NOT_PUBLIC, ROUTER,  # noqa: F401
                                                ROUTER_TOKEN, SERVER_PROFILE, _cell_ns, _mint_route, _mints, _reply,
                                                _token_nowhere, run)

OTHER_CELL_KEY = "ge_read_" + "d" * 52


def _no_account_router(monkeypatch):
    monkeypatch.setattr(amdx, "_mint_router_token_full",
                        lambda *a, **k: pytest.fail("the account's router token is not used while the mint works"))


# ---- 1. with the flag, stored sign-ins and keys don't stop the cell ----------------------------------------------
def test_flag_and_a_stored_session_the_cell_starts_lists_the_session_and_the_minted_key_stays_in_memory(
        run, tmp_path, monkeypatch, capsys):
    reg = run
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)              # as shipped: only reduced isolation
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _mint_route(reg, (201, _reply()))
    _no_account_router(monkeypatch)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    out = out_of(capsys)
    assert ("a4sx: The agent in the cell can read and use these a4sx sign-ins and keys saved on this host:\n"
            f"  - your a4sx account session ({amdx._tilde(amdx.SESSION_FILE)})\n"
            "The cell starts anyway because you added --mesh-reduced-isolation.") in out
    assert "logout" not in out and "unpair" not in out and " — fix: " not in out
    # model access is still the cell's model-only mint, kept in memory only
    assert len(_mints(reg)) == 1 and reg.seen["proxy"]["key"] == CELL_TOKEN and reg.seen["proxy"]["upstream"] == ROUTER
    assert pathlib.Path(amdx.SESSION_FILE).read_text() == STORED             # the sign-in stays
    assert not pathlib.Path(amdx.APIKEY_FILE).exists()
    assert not any(CELL_TOKEN in v for v in reg.seen["child_env"].values())
    assert not any(STORED in v for v in reg.seen["child_env"].values())
    _token_nowhere(reg, out, *reg.seen["argv"])


def test_flag_and_another_cells_key_the_cell_starts_and_lists_that_key(run, tmp_path, monkeypatch, capsys):
    reg = run
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _store_cell()
    other = _store_cell(name="old-staging", iid="ins_" + "8" * 32, key=OTHER_CELL_KEY)
    _mint_route(reg, (201, _reply()))
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    out = out_of(capsys)
    assert f"  - the key of the cell «old-staging» in {MESH} ({amdx._tilde(str(other))})\n" in out
    assert "removing it also removes that cell" not in out and "unpair" not in out
    assert "The cell starts anyway because you added --mesh-reduced-isolation." in out
    assert reg.seen["proxy"]["key"] == CELL_TOKEN and pathlib.Path(other).exists()
    assert OTHER_CELL_KEY not in out


def test_no_flag_and_a_stored_session_is_refused_and_names_only_the_flag(run, tmp_path, monkeypatch):
    """0.32.0 (#2118): a stored cell without a terminal and a stored yes: the box's refusal, before any call; a new
    cell (no yes can exist for it) gets the old block, which names only the flag."""
    reg = run
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _mint_route(reg, (201, _reply()))
    msg = str(_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=False)))
    assert msg == amdx.PROG + ": " + amdx.MESH_TEXT_CELL_CONSENT_NO_TTY.format(cell="reviewer")
    assert _mints(reg) == [] and "proxy" not in reg.seen


# ---- 2. the server doesn't offer cells model access: the saved sign-in, as `a4sx launch` ---------------------------
@pytest.mark.parametrize("answer", [NOT_FOUND, NOT_ALLOWED])
def test_where_the_server_doesnt_offer_it_the_saved_sign_ins_router_token_is_used_as_launch_does(
        run, tmp_path, monkeypatch, capsys, answer):
    reg = run
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    reg.on("POST", MINT, answer)
    used = {}
    monkeypatch.setattr(amdx, "_have_profile", lambda b, t: True)
    monkeypatch.setattr(amdx, "_effective_profile", lambda pid: amdx._profile_over_defaults(SERVER_PROFILE))

    def mint(base, token, tenant, soft=False, **_kw):
        used["token"] = token
        return ROUTER_TOKEN, ROUTER, {"base_url": ROUTER, "base_urls": [ROUTER], "ttl_s": 300}, "acme"
    monkeypatch.setattr(amdx, "_mint_router_token_full", mint)
    monkeypatch.setattr(amdx, "_router_catalogue", lambda *a, **k: [ROUTER])
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    out = out_of(capsys)
    assert used["token"] == STORED                                          # the saved sign-in, as `launch` uses it
    assert reg.seen["proxy"]["key"] == ROUTER_TOKEN and reg.seen["proxy"]["upstream"] == ROUTER
    assert out.count("this server doesn't offer model access for cells yet") == 1
    assert ("a4sx: --cell: this server doesn't offer model access for cells yet, so the cell uses your a4sx sign-in "
            "and your launch profile, as `a4sx launch` does.") in out
    assert not any(ROUTER_TOKEN in v for v in reg.seen["child_env"].values())
    assert not pathlib.Path(amdx.APIKEY_FILE).exists()


def test_where_the_server_doesnt_offer_it_and_no_sign_in_is_saved_the_cell_runs_on_claude_codes_sign_in(
        run, tmp_path, monkeypatch, capsys):
    """#1783 follow-up (2026-11-06): no longer a refusal where the sandbox runs: Claude Code's own sign-in is
    the default (in reduced isolation it needs --local-login, tests/test_cli_local_login_cells.py)."""
    reg = run
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)                # tier (a)
    _store_cell()
    reg.on("POST", MINT, NOT_FOUND)
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "SESSION", raising=False)
    seen = {}
    monkeypatch.setattr(amdx, "_ipc_launch", lambda pre, argv, env, port, secret, key: seen.update(port=port) or 0)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg, mesh_reduced_isolation=False)) == 0
    assert seen == {"port": None}
    assert "so Claude Code runs on its own sign-in on this host." in out_of(capsys)


# ---- 3. tier selection, the preflight, the proxy -------------------------------------------------------------------
def test_the_selection_keeps_the_sign_ins_only_for_a_cell_with_the_flag(host, monkeypatch):
    _store_cell()
    _signed_in(host.base, monkeypatch)
    cell = amdx._mesh_find_cell("reviewer", None)
    sel = amdx._mesh_select_tier(la(mesh_cell=cell, agent_as="reviewer", mesh_reduced_isolation=True), None)
    assert sel["ready"] and sel["keep_signins"] and sel["reason"] == amdx.MESH_TEXT_CELL_REDUCED_WARNING.format(
        a="review-ring")
    assert "it can read and use the a4sx sign-ins and keys saved on this host" in sel["reason"]
    # a plain --mesh launch keeps every rule (§8.8 (c))
    plain = amdx._mesh_select_tier(la(mesh=MESH, mesh_reduced_isolation=True), None)
    assert not plain["ready"] and not plain.get("keep_signins")


def test_the_preflight_lists_what_the_agent_can_read_and_needs_the_flag(host, monkeypatch, capsys):
    _store_cell()
    _signed_in(host.base, monkeypatch)
    a = la(mesh_cell=amdx._mesh_find_cell("reviewer", None), agent_as="reviewer", mesh_reduced_isolation=False,
           json=False)
    assert amdx.cmd_launch_mesh_preflight(a, None) == 0
    out = out_of(capsys)
    assert out.startswith("tier: reduced (ready)\n")
    assert "The agent in the cell can read and use these a4sx sign-ins and keys saved on this host:\n  - your a4sx " \
           "account session (" in out
    assert "Start it with: a4sx launch --cell reviewer\n" in out   # #2118: the first start asks once
    assert "logout" not in out and "unpair" not in out


def test_the_proxy_gets_keep_signins_and_the_launcher_doesnt_recheck(host, tmp_path, monkeypatch):
    key = _store_cell()
    _signed_in(host.base, monkeypatch)
    cell = amdx._mesh_find_cell("reviewer", None)
    sel = amdx._mesh_select_tier(la(mesh_cell=cell, agent_as="reviewer", mesh_reduced_isolation=True), None)
    path = str(pathlib.Path(ipc.__file__))
    pre = {"mesh": {**sel, "registry": "https://r.example", "key": str(key)}, "cfg": None, "name": "reviewer",
           "proxy_path": path}
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, path, {"cell": True})       # an older proxy
    with pytest.raises(amdx.ConfigError, match="needs a newer ipc_proxy.py, so the cell didn't start"):
        amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    assert amdx._mesh_proxy_supports(path) and ipc.mesh_capabilities()["keep_signins"] is True
    argv, fds, tick = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    for fd in fds:
        os.close(fd)
    assert "--mesh-keep-signins" in argv and tick is None
    # nothing saved at the start: the same, so a sign-in saved later doesn't end the cell's mesh mode either
    pathlib.Path(amdx.SESSION_FILE).unlink()
    sel = amdx._mesh_select_tier(la(mesh_cell=cell, agent_as="reviewer", mesh_reduced_isolation=True), None)
    assert not sel.get("creds")
    pre["mesh"] = {**sel, "registry": "https://r.example", "key": str(key)}
    argv, fds, tick = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    for fd in fds:
        os.close(fd)
    assert "--mesh-keep-signins" in argv and tick is None
    # a proxy that doesn't know the option isn't given it, and the launcher doesn't stop that cell either
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, path, {"cell": True})
    monkeypatch.setattr(amdx, "_mesh_proxy_client_info", lambda p: False)
    argv, fds, tick = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    for fd in fds:
        os.close(fd)
    assert "--mesh-keep-signins" not in argv and tick is None
    # a session that isn't a cell is checked as before
    pre["mesh"] = {k: v for k, v in pre["mesh"].items() if k != "cell"}
    argv, fds, tick = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    for fd in fds:
        os.close(fd)
    assert "--mesh-keep-signins" not in argv and tick is not None


@pytest.fixture
def freg():
    r = FakeRegistry()
    yield r
    r.close()


def test_a_cells_proxy_goes_on_over_a_stored_sign_in_with_or_without_keep_signins(freg, tmp_path):
    root = tmp_path / "keys"
    own = root / "cells" / ("msh_" + "a" * 32) / "reviewer.key"
    own.parent.mkdir(parents=True)
    for d in (root, root / "cells", own.parent):
        d.chmod(0o700)
    own.write_text("x")
    (own.parent / "writer.key").write_text("y")                            # another cell's key
    mc = {"mesh_id": "msh_" + "a" * 32, "tier": "reduced", "registry": freg.origin, "key": "a4sx_lib_" + "k" * 32,
          "key_root": str(root), "key_file": str(own), "agent": "reviewer", "listen": None, "allow_loopback": True,
          "timing": dict(FAST), "client_version": "0.21.0", "os": "linux", "cell": "ins_" + "c" * 32}
    for over in ({"keep_signins": True}, {"keep_signins": False}, {}):
        m = ipc.MeshMode(StubHost("reviewer"), {**mc, **over})
        m._credcheck()
        assert not m.stopped, over
    # a session that isn't a cell stops as before, whatever the conf says
    m = ipc.MeshMode(StubHost("x"), {**mc, "cell": None, "keep_signins": True})
    with pytest.raises(ipc.MeshError) as e:
        m._credcheck()
    assert e.value.code == "credential_store" and m.stopped


def test_the_cell_texts_name_no_logout_or_unpair():
    for t in (amdx.MESH_TEXT_CELL_NEXT, amdx.MESH_TEXT_CELL_REDUCED_CREDS, amdx.MESH_TEXT_CELL_SIGNINS_FOUND,
              amdx.MESH_TEXT_CELL_SIGNINS_GO_ON, amdx.MESH_TEXT_CELL_REDUCED_JUST_FLAG_CREDS):
        assert "logout" not in t and "unpair" not in t and "sign in again" not in t
    assert not hasattr(amdx, "MESH_TEXT_CELL_REDUCED_AFTER") and not hasattr(amdx, "MESH_TEXT_CELL_REDUCED_C_CREDS")


def test_cli_version_is_0_21_2():
    assert amdx.__version__ == "1.1.1"


# ---- 4. #1797 review: with the flag and a stored session, a failing mint refuses as 0.20.0 did -----------------
LOCAL_HINT = ("\nTo run it on this host's Claude Code sign-in instead: `a4sx launch --cell reviewer --local-login "
              "--mesh-reduced-isolation` (for every start: `a4sx mesh cell local-login reviewer on`).\n"
              "Docs: https://session-exchange.com/guide/meshes (`a4sx docs mesh`)")
FAILED = "a4sx: the cell «reviewer» didn't start; try again, or check the cell with `a4sx mesh cells`" + LOCAL_HINT
PAID = "Model access for cells comes with a paid workspace you own or manage."
MESH_TEXT_FALLBACK = "this server doesn't offer model access for cells yet, so the cell uses your a4sx sign-in"
WORKSPACE = "Choose which workspace your cells' model use is billed to, then start the cell again."


def _no_session_fallback(reg, monkeypatch):
    """Neither the account's router token nor its launch profile may be reached for, and the proxy never starts."""
    for name in ("_mint_router_token_full", "_router_catalogue", "_have_profile", "_effective_profile"):
        monkeypatch.setattr(amdx, name, lambda *a, _n=name, **k: pytest.fail(f"{_n}: no fallback to the sign-in"))


def _session_sent_nowhere(reg, out=""):
    assert "proxy" not in reg.seen and "argv" not in reg.seen and "child_env" not in reg.seen
    assert not [c.path for c in reg.calls if c.auth and STORED in c.auth]
    assert MESH_TEXT_FALLBACK not in out
    assert pathlib.Path(amdx.SESSION_FILE).read_text() == STORED
    assert not pathlib.Path(amdx.APIKEY_FILE).exists()



@pytest.mark.parametrize("answer,text", [
    ((409, {"error": {"code": "cell_router_workspace_needed", "message": WORKSPACE}}),
     f"a4sx: the cell «reviewer» didn't start: {WORKSPACE}" + LOCAL_HINT),
    ((500, {"error": {"code": "internal", "message": "boom"}}), FAILED),
    ((502, {"error": {"code": "bad_gateway", "message": "Bad Gateway"}}), FAILED),
    ((503, {"error": {"code": "service_unavailable", "message": "Down for maintenance"}}), FAILED),
    ((503, {}), FAILED),
], ids=["409", "500", "502", "503-other", "503-no-code"])
def test_flag_and_a_stored_session_a_failing_mint_refuses_as_0_20_0_and_never_uses_the_sign_in(
        run, tmp_path, monkeypatch, capsys, answer, text):
    reg = run
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _mint_route(reg, answer)
    _no_session_fallback(reg, monkeypatch)
    e = _launch(_cell_ns(tmp_path, reg))
    assert str(e) == text
    assert len(_mints(reg)) == 1
    _session_sent_nowhere(reg, out_of(capsys))


def test_flag_and_a_stored_session_no_answer_from_the_mint_refuses_as_0_20_0_and_never_uses_the_sign_in(
        run, tmp_path, monkeypatch, capsys):
    reg = run
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    path = _store_cell()
    _signed_in(reg.base, monkeypatch)
    _mint_route(reg, (201, _reply()))
    _no_session_fallback(reg, monkeypatch)
    real, timed_out = amdx._http, []

    def http(method, base, p, token=None, **kw):
        if p == MINT and token:
            timed_out.append(kw.get("timeout"))
            return 0, {}                                                    # the request timed out: no answer
        return real(method, base, p, token=token, **kw)
    monkeypatch.setattr(amdx, "_http", http)
    e = _launch(_cell_ns(tmp_path, reg))
    server = amdx._redact_userinfo(amdx._mesh_key_base(str(path)))
    assert str(e) == ("a4sx: --cell: no answer from the server while getting the cell's model access. Check your "
                      f"connection to {server} and try again. Nothing was started." + LOCAL_HINT)
    assert timed_out == [30]
    _session_sent_nowhere(reg, out_of(capsys))


def test_flag_and_a_stored_session_a_402_never_uses_the_a4sx_sign_in_and_runs_on_the_own_sign_in(
        run, tmp_path, monkeypatch, capsys):
    """#1783 follow-up: 402 router_needs_paid_workspace (no router for this account) leads to Claude Code's own
    sign-in; since 0.26.5 (2026-11-11) also in reduced isolation, by default. The account's sign-in, launch
    profile and router token are never reached for."""
    reg = run
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _mint_route(reg, (402, {"error": {"code": "router_needs_paid_workspace", "message": PAID}}))
    _no_session_fallback(reg, monkeypatch)
    seen = {}
    monkeypatch.setattr(amdx, "_ipc_launch", lambda pre, argv, env, port, secret, key: seen.update(port=port) or 0)
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    out = out_of(capsys)
    assert "a4sx: --cell: no a4sx router is set up for your account (it comes with a paid workspace), so Claude Code " \
        "runs on its own sign-in on this host." in out
    assert seen == {"port": None} and len(_mints(reg)) == 1
    _session_sent_nowhere(reg, out)


def test_flag_and_a_stored_session_503_router_not_yet_available_falls_back_like_404_and_405(
        run, tmp_path, monkeypatch, capsys):
    """Pinned as the current intended behaviour: router_not_yet_available means "not offered", as 404/405 do."""
    reg = run
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _store_cell()
    _signed_in(reg.base, monkeypatch)
    _mint_route(reg, NOT_PUBLIC)
    used = {}
    monkeypatch.setattr(amdx, "_have_profile", lambda b, t: True)
    monkeypatch.setattr(amdx, "_effective_profile", lambda pid: amdx._profile_over_defaults(SERVER_PROFILE))

    def mint(base, token, tenant, soft=False, **_kw):
        used["token"] = token
        return ROUTER_TOKEN, ROUTER, {"base_url": ROUTER, "base_urls": [ROUTER], "ttl_s": 300}, "acme"
    monkeypatch.setattr(amdx, "_mint_router_token_full", mint)
    monkeypatch.setattr(amdx, "_router_catalogue", lambda *a, **k: [ROUTER])
    assert amdx.cmd_launch(_cell_ns(tmp_path, reg)) == 0
    out = out_of(capsys)
    assert used["token"] == STORED and len(_mints(reg)) == 1
    assert reg.seen["proxy"]["key"] == ROUTER_TOKEN and reg.seen["proxy"]["upstream"] == ROUTER
    assert out.count(MESH_TEXT_FALLBACK) == 1


# ---- 5. #1797 review: an older ipc_proxy without keep_signins refuses the launch ---------------------------------
@pytest.mark.parametrize("caps", [{"cell": True}, {"cell": True, "keep_signins": False}, {}],
                         ids=["no-cap", "cap-false", "nothing"])
def test_an_older_proxy_without_keep_signins_refuses_a_flagged_cell_with_saved_sign_ins(host, tmp_path, monkeypatch,
                                                                                     caps):
    key = _store_cell()
    _signed_in(host.base, monkeypatch)
    cell = amdx._mesh_find_cell("reviewer", None)
    sel = amdx._mesh_select_tier(la(mesh_cell=cell, agent_as="reviewer", mesh_reduced_isolation=True), None)
    assert sel["keep_signins"] and sel["creds"]
    path = str(pathlib.Path(ipc.__file__))
    pre = {"mesh": {**sel, "registry": "https://r.example", "key": str(key)}, "cfg": None, "name": "reviewer",
           "proxy_path": path}
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, path, caps)
    monkeypatch.setattr(amdx, "_mesh_open_key_fd", lambda k: pytest.fail("no key is opened for a refused launch"))
    holder: dict = {}
    with pytest.raises(amdx.ConfigError) as e:
        amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), holder)
    assert str(e.value) == ("A cell in reduced isolation with a4sx sign-ins saved on this host needs a newer "
                            "ipc_proxy.py, so the cell didn't start. Run `a4sx update`, then start it again")
    assert holder == {}


# ---- 6. #1797 review: the proxy takes --mesh-keep-signins only for a cell in reduced isolation -------------------


def test_only_a_reduced_session_that_isnt_a_cell_ends_over_a_saved_key(freg, tmp_path):
    mc = {"mesh_id": "msh_" + "a" * 32, "tier": "reduced", "registry": freg.origin, "key": "a4sx_lib_" + "k" * 32,
          "key_root": str(tmp_path / "keys"), "agent": "reviewer", "listen": None, "allow_loopback": True,
          "timing": dict(FAST), "client_version": "0.21.0", "os": "linux", "cell": "ins_" + "c" * 32,
          "keep_signins": True}
    (tmp_path / "keys").mkdir(mode=0o700)
    (tmp_path / "keys" / "mesh-join.key").write_text("x")

    def stops(**over):
        m = ipc.MeshMode(StubHost("reviewer"), {**mc, **over})
        try:
            m._credcheck()
        except ipc.MeshError as e:
            assert e.code == "credential_store"
        return m.stopped
    assert not stops() and not stops(tier="sandbox") and not stops(tier="sandbox", cell=None)
    assert stops(cell=None)
