"""CLI 0.19.2: clear messages around cells, the server in use, `update`, and no redirects (#1781).

- a bare `launch --cell` with no cell for the current server but cells for other servers claims nothing: it lists
  each cell (name, mesh or standalone, server) with the exact command that starts it, and exits non-zero.
- a server with meshes switched off says so ("Meshes aren't switched on at <server>"), never a raw method_not_allowed.
- when only reduced isolation can run, every `launch --cell` checks all of its conditions first and prints them in
  one block (or, when only the opt-in is missing, the one command), before any code is read or claim started.
- `update` downloads from the public apex unless --base / A4SX_BASE says otherwise, sends no credential, and
  explains a 401/403.
- `_http` follows no redirect, so Authorization (or a claim secret) never reaches another host.
- #1781 nits: the A4SX_SESSION note, the "default is another server's" message, the old-key live checks.
"""
from __future__ import annotations

import http.server
import io
import json
import pathlib
import sys
import threading
import types

import pytest

from tests.test_cli_mesh_registry import MESH, SESSION, amdx, host, la, ns, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import (CELL_KEY, CODE, REDEEM, _empty_xdg, _launch, _no_argv_codes,  # noqa: F401
                                            _redeem_ok, _store_cell, launcher)
from tests.test_cli_mesh_cell_claim import (AUTO, IID, KEY, _approved, _claim_server, _host_name,  # noqa: F401
                                            _launch_ns, _nothing_stored)

STAGING = "staging.example"
APEX = amdx.DEFAULT_BASE
STORED = "ge_sess_" + "p" * 40
OLD_KEY = "ge_read_" + "o" * 52
MESHES_ON = (401, {"error": {"code": "auth_required", "message": "Sign in"}})
NOT_ALLOWED = (405, {"error": {"code": "method_not_allowed", "message": "Method Not Allowed"}})


@pytest.fixture
def wire(monkeypatch, reg):
    """Every request (method, host, path, token, headers); only the fake registry answers, others get no answer."""
    calls = []
    real = amdx._http

    def rec(method, host, path, token=None, body=None, **kw):
        calls.append({"method": method, "host": host, "path": path, "token": token,
                      "headers": dict(kw.get("headers") or {})})
        if host != reg.base:
            return 0, (b"" if kw.get("raw") else None)
        return real(method, host, path, token=token, body=body, **kw)
    monkeypatch.setattr(amdx, "_http", rec)
    return calls


def _for_base(p: pathlib.Path, base: str) -> None:
    meta = json.loads(p.with_suffix(".json").read_text())
    amdx._ipc_write_private(str(p.with_suffix(".json")), json.dumps({**meta, "base": base}))


def _signed_in(base: str, monkeypatch) -> None:
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "SESSION", raising=False)
    pathlib.Path(amdx.CFG_DIR).mkdir(parents=True, exist_ok=True)
    pathlib.Path(amdx.SESSION_FILE).write_text(STORED)
    amdx._save_lib({"base": base})


def _no_env_base(monkeypatch) -> None:
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)


def _no_upstream(monkeypatch, tmp_path) -> str:
    """A config without a reasoning upstream, and no provider key in the environment."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    for k in amdx.REASONING_ENV.values():
        # blank, not deleted: a launch with ANTHROPIC_API_KEY writes A4SX_REASONING_KIND into os.environ itself, and
        # a key monkeypatch has set is restored afterwards (a deleted-but-absent one would leak into later tests)
        monkeypatch.setenv(amdx.ENV_PREFIX + k, "")
    p = tmp_path / "bare-config.json"
    p.write_text(json.dumps({"version": 1}))
    return str(p)


# ---- 1. a bare --cell never claims when the stored cells are other servers' ------------------------------------
def test_the_owners_sequence_staging_cell_logout_all_then_a_bare_cell_lists_it_and_claims_nothing_on_prod(
        launcher, tmp_path, wire, monkeypatch):
    reg = launcher
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)              # as shipped: no tier (a)
    p = _store_cell("cell01", iid=IID)                                  # claimed earlier with A4SX_BASE=<staging>
    _for_base(p, STAGING)
    _signed_in(APEX, monkeypatch)                                       # the sign-in is the apex's
    assert amdx.cmd_logout(types.SimpleNamespace(all=True)) == 0        # `a4sx logout --all`
    assert not pathlib.Path(amdx.SESSION_FILE).exists() and p.exists()  # the cell's own key stays
    _no_env_base(monkeypatch)                                           # a bare `a4sx launch --cell`
    n = len(wire)
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    assert e.code not in (0, None)
    msg = str(e)
    assert msg.startswith(f"a4sx: no cell for {APEX} is stored on this host, so nothing was started or claimed. The "
                          "one cell stored here is for another server:")
    assert f"«cell01»  mesh «review-ring»  on {STAGING}\n    A4SX_BASE=https://{STAGING} a4sx launch --cell cell01" in msg
    assert f"`a4sx launch --new-cell` claims a new cell on {APEX} instead." in msg
    assert wire[n:] == []                                               # no claim: nothing sent at all
    lst = amdx._mesh_cells_list(write=False)
    assert [c["name"] for c in lst["cells"]] == ["cell01"]              # and nothing stored


def test_several_cells_elsewhere_each_gets_its_server_and_command(launcher, tmp_path, wire, monkeypatch):
    p = _store_cell("alpha", iid=IID)
    _for_base(p, STAGING)
    q = _store_cell("beta", iid="ins_" + "9" * 32)
    _for_base(q, "other.example")
    _no_env_base(monkeypatch)
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    msg = str(e)
    assert "The cells stored here are for other servers:" in msg
    assert f"A4SX_BASE=https://{STAGING} a4sx launch --cell alpha" in msg
    assert "A4SX_BASE=https://other.example a4sx launch --cell beta" in msg
    assert not [c for c in wire if c["path"].startswith("/meshes")]


def test_a_default_cell_of_another_server_is_named_not_none_is_the_default(launcher, tmp_path, wire):
    reg = launcher
    p = _store_cell("alpha", iid=IID)
    _for_base(p, STAGING)
    amdx.cmd_mesh_cell_default(ns(name="alpha", mesh=None))
    for name, iid in (("beta", "ins_" + "8" * 32), ("gamma", "ins_" + "9" * 32)):
        _for_base(_store_cell(name, iid=iid), reg.base)
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    msg = str(e)
    assert "none is the default" not in msg
    assert (f"several cells for {reg.base} are stored on this host, and the default cell «alpha» is for {STAGING}, so "
            "none of them starts without its name:") in msg
    assert "a4sx launch --cell beta" in msg and f"A4SX_BASE=https://{STAGING} a4sx launch --cell alpha" in msg
    assert "Or make one the default here with `a4sx mesh cell default <name>`" in msg
    assert not [c for c in wire if c["path"].startswith("/meshes/cells/claim")]


# ---- 2. meshes switched off ------------------------------------------------------------------------------------
def test_a_claim_on_a_server_with_meshes_off_says_so_and_never_shows_method_not_allowed(launcher, tmp_path, capsys):
    reg = launcher
    _claim_server(reg, (200, _approved()), start=NOT_ALLOWED)          # GET /meshes: the unknown-route 404
    e = _launch(_launch_ns(tmp_path, cell=AUTO))
    out = str(e) + out_of(capsys)
    assert (f"Meshes aren't switched on at {reg.base}. If you meant another server, set A4SX_BASE. Nothing was "
            "stored") in out
    assert "method_not_allowed" not in out and "Method Not Allowed" not in out
    _nothing_stored(reg)


def test_any_mesh_call_on_a_server_with_meshes_off_says_so(reg, capsys):
    reg.on("GET", r"/meshes\?.*", NOT_ALLOWED)
    assert amdx.cmd_mesh_list_registry(ns(query=None, protocol=None, protocol_version=None, workspace=None,
                                          mine=False, joinable=False)) == 1
    out = out_of(capsys)
    assert f"Meshes aren't switched on at {reg.base}." in out and "method_not_allowed" not in out


def test_an_unknown_route_on_a_server_with_meshes_on_is_not_called_meshes_off(launcher, tmp_path, capsys):
    reg = launcher
    reg.on("GET", "/meshes", MESHES_ON)
    _claim_server(reg, (200, _approved()), start=NOT_ALLOWED)
    _launch(_launch_ns(tmp_path, cell=AUTO))
    out = out_of(capsys)
    assert "Meshes aren't switched on" not in out and "method_not_allowed" not in out
    assert f"{reg.base} doesn't offer this yet (HTTP 405); it may need a newer server." in out


def test_a_mesh_routes_own_404_is_still_shown_as_it_is(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (404, {"error": {"code": "mesh_not_found", "message": "No mesh found."}}))
    assert amdx.cmd_mesh_show(ns(mesh=MESH)) == 1
    assert "show the mesh failed: mesh_not_found: No mesh found." in out_of(capsys)
    assert "/meshes" not in [c.path for c in reg.calls]                 # no probe for a real mesh answer


# ---- 3. the reduced-isolation block: every condition up front ---------------------------------------------------
def test_the_owners_three_refusals_are_one_block_before_anything_happens(launcher, tmp_path, wire, monkeypatch):
    """A start on a root container met three refusals in a row: no tier, then the sign-in, then the upstream.
    0.21.0 (decision 2026-11-02): a saved sign-in is no condition any more. 0.32.0 (#2118 consent_once): a stored
    cell started without a terminal and without a stored yes gets the one refusal of the box, before any call; with
    the old flag it starts, keeping the other cell's key."""
    reg = launcher
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _store_cell("cell01", iid=IID)
    _store_cell("old-staging", iid="ins_" + "8" * 32, key="ge_read_" + "d" * 52)   # another cell's key stays
    cfg = _no_upstream(monkeypatch, tmp_path)
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "SESSION", raising=False)
    for signed_in in (False, True):
        if signed_in:
            _signed_in(reg.base, monkeypatch)
        e = _launch(_launch_ns(tmp_path, cell="cell01", mesh_reduced_isolation=False, config=cfg))
        assert e.code not in (0, None)
        assert str(e) == amdx.PROG + ": " + amdx.MESH_TEXT_CELL_CONSENT_NO_TTY.format(cell="cell01")
        assert not [c for c in wire if c["path"].startswith("/meshes")] and reg.seen == {}
    pathlib.Path(amdx.SESSION_FILE).unlink()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-not-a-real-key")
    assert str(_launch(_launch_ns(tmp_path, cell="cell01", config=cfg))) == "stop-at-ipc-preflight"


def test_without_the_flag_a_claim_is_refused_before_it_starts_and_names_only_the_flag(launcher, tmp_path, wire,
                                                                                      monkeypatch):
    reg = launcher
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _signed_in(reg.base, monkeypatch)
    _claim_server(reg, (200, _approved()))
    e = _launch(_launch_ns(tmp_path, cell=AUTO, mesh_reduced_isolation=False))
    msg = str(e)
    assert msg.startswith("a4sx: A new cell can only run with reduced isolation on this host:")
    assert "  - your a4sx account session (" in msg
    assert "\n\n  a4sx launch --cell --mesh-reduced-isolation\n\n" in msg and "logout" not in msg
    assert not [c for c in wire if c["path"].startswith("/meshes/cells/claim")]
    _nothing_stored(reg)


def test_the_block_comes_before_a_code_is_read_from_stdin(launcher, tmp_path, wire, monkeypatch):
    reg = launcher
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    reg.on("POST", REDEEM, _redeem_ok())
    stdin = io.StringIO(CODE + "\n")
    monkeypatch.setattr(sys, "stdin", stdin)
    e = _launch(_launch_ns(tmp_path, cell="-", mesh_reduced_isolation=False))
    assert "a4sx launch --cell - --mesh-reduced-isolation" in str(e)
    assert stdin.tell() == 0                                            # the code was not read, so not spent
    assert not [c for c in wire if c["path"] == REDEEM]


def test_no_block_where_the_sandbox_runs(launcher, tmp_path, wire, monkeypatch):
    reg = launcher
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)              # tier (a) with a passed canary
    _store_cell("cell01", iid=IID)
    _signed_in(reg.base, monkeypatch)
    assert str(_launch(_launch_ns(tmp_path, cell="cell01", mesh_reduced_isolation=False))) == "stop-at-ipc-preflight"
    assert reg.seen["sel"]["tier"] == "sandbox"


def test_where_bubblewrap_fails_without_an_upstream_the_block_names_the_flag(launcher, tmp_path, monkeypatch):
    """#1860 review: no model access and no upstream. 0.32.0 (#2118): without a terminal and a stored yes, the box's
    refusal names the terminal start and the flag."""
    _store_cell("cell01", iid=IID)                                     # host: canary passed, bubblewrap missing
    e = _launch(_launch_ns(tmp_path, cell="cell01", mesh_reduced_isolation=False,
                           config=_no_upstream(monkeypatch, tmp_path)))
    assert str(e) == amdx.PROG + ": " + amdx.MESH_TEXT_CELL_CONSENT_NO_TTY.format(cell="cell01")
    assert "--local-login" not in str(e)


def test_the_reduced_isolation_refusal_text_is_clear_and_keeps_the_found_list(host, monkeypatch):
    _store_cell()
    _signed_in(host.base, monkeypatch)
    a = la(mesh_cell=amdx._mesh_find_cell("reviewer", None), agent_as="reviewer", mesh_reduced_isolation=False)
    sel = amdx._mesh_select_tier(a, None)
    assert sel["reason"] == amdx.MESH_TEXT_CELL_REDUCED_CREDS.format(n="reviewer", a="review-ring")
    why = amdx._mesh_launch_refusal(sel)
    assert "didn't start: it would run as your own user here (\"reduced isolation\")" in why
    assert "the agent in it could read and use the a4sx sign-ins and keys saved on this host" in why
    assert ("Start it once in a terminal and accept reduced isolation, or add --mesh-reduced-isolation to accept it for "
            "this start only.") in why   # #2118
    assert "sign in again" not in why and "logout" not in why and "unpair" not in why
    assert "found:\n  - your a4sx account session (" in why and " — fix: " not in why
    assert why.endswith("\n  a4sx launch --cell reviewer --mesh-reduced-isolation")


# ---- 4. update ---------------------------------------------------------------------------------------------------
@pytest.fixture
def updater(tmp_path, monkeypatch):
    """`update` against a recorder: (host, path, token) of each call; the answer per host from `answers`."""
    import base64
    import hashlib
    import time
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    cli = tmp_path / "a4sx.py"
    cli.write_bytes(b'__version__ = "0.0.1"\n')
    monkeypatch.setattr(amdx, "__file__", str(cli))
    monkeypatch.setattr(amdx, "IPC_PROXY_SHA", "")
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)
    home = tmp_path / "home"
    (home / "cfg").mkdir(parents=True)
    amdx._set_cfg_dir(str(home / "cfg"))
    amdx._save_lib({"base": STAGING})                                   # signed in on staging
    pathlib.Path(amdx.SESSION_FILE).write_text(STORED)
    pin = "0" * 64
    body = f'__version__ = "9.9.9"\nIPC_PROXY_SHA = "{pin}"\n'.encode()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()
    b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    ib64u = lambda i: b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))
    kid = "a4sx-cli-release-unit"
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {
        kid: {"kty": "RSA", "alg": "RS256", "n": ib64u(pub.n), "e": ib64u(pub.e), "test": False}
    })
    manifest = amdx.release_manifest_canonical({
        "version": "9.9.9",
        "files": {"amdx.py": hashlib.sha256(body).hexdigest(), "ipc_proxy.py": pin},
        "ipc_proxy_sha": pin,
        "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "key_id": kid,
        "alg": "RS256",
    })
    sig = (b64u(key.sign(amdx.release_signing_input(manifest), padding.PKCS1v15(), hashes.SHA256())) + "\n").encode()
    st = types.SimpleNamespace(calls=[], answers={}, cli=cli, body=body)

    def fake(method, host, path, token=None, **kw):
        st.calls.append((host, path, token, dict(kw.get("headers") or {})))
        if host in st.answers:
            return st.answers[host]
        if path == "/cli/version":
            return 404, b""
        if path == "/cli/release.json":
            return 200, manifest
        if path == "/cli/release.json.sig":
            return 200, sig
        if path == "/cli/ipc_proxy.py":
            return 404, b""
        return 200, body
    monkeypatch.setattr(amdx, "_http", fake)
    yield st
    amdx._set_cfg_dir(amdx._pick_cfg_dir(*amdx._cfg_dirs()))


def test_update_downloads_from_the_apex_even_after_a_staging_login(updater, capsys):
    assert amdx.cmd_update(types.SimpleNamespace(base=None)) == 0
    assert {h for h, *_ in updater.calls} == {APEX}
    # no credential, ever; the only extra headers are /cli/version's no-cache pair (0.59.162, review P3)
    assert all(tok is None and (not hdr or (p == "/cli/version" and hdr == {"cache-control": "no-cache",
                                                                            "pragma": "no-cache"}))
               for _h, p, tok, hdr in updater.calls)
    assert updater.cli.read_bytes() == updater.body


def test_update_takes_a4sx_base_or_base_when_given(updater, monkeypatch):
    monkeypatch.setenv("A4SX_BASE", f"https://{STAGING}")
    assert amdx.cmd_update(types.SimpleNamespace(base=None)) == 0
    assert {h for h, *_ in updater.calls} == {STAGING}
    updater.calls.clear()
    assert amdx.cmd_update(types.SimpleNamespace(base="flag.example")) == 0
    assert {h for h, *_ in updater.calls} == {"flag.example"}
    assert all(tok is None for _h, _p, tok, _hd in updater.calls)       # the staging session is never sent
    assert amdx.cmd_update(None) == 0                                   # `update` called with no args still works


def test_update_explains_a_401_behind_a_staging_password(updater, monkeypatch):
    monkeypatch.setenv("A4SX_BASE", STAGING)
    updater.answers[STAGING] = (401, b"")
    with pytest.raises(SystemExit) as e:
        amdx.cmd_update(types.SimpleNamespace(base=None))
    assert str(e.value) == (f"update failed: {STAGING} asked for a password (HTTP 401). A test server such as staging "
                            "keeps its downloads behind one. Update from the public site instead: "
                            + ("`Remove-Item Env:A4SX_BASE; a4sx update`." if amdx.pf_win() else
                               "`env -u A4SX_BASE a4sx update`."))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_update(types.SimpleNamespace(base=STAGING))
    assert str(e.value).endswith("Update from the public site instead: `a4sx update` without --base.")
    assert updater.cli.read_bytes() == b'__version__ = "0.0.1"\n'      # nothing written


def test_update_explains_a_refusal_at_the_apex_and_other_failures(updater):
    updater.answers[APEX] = (403, b"")
    with pytest.raises(SystemExit) as e:
        amdx.cmd_update(None)
    assert str(e.value) == (f"update failed: {APEX} refused the download (HTTP 403). Try again later, or install "
                            "again: " + (f"irm https://{APEX}/install.ps1 | iex" if amdx.pf_win() else
                                         f"curl -fsSL https://{APEX}/install.sh | sh"))
    for st, want in ((302, f"update failed: {APEX} answered with a redirect (HTTP 302), which a4sx doesn't follow. "
                           "Check the server address."),
                     (0, f"update failed: could not reach {APEX}."), (500, f"update failed: HTTP 500 from {APEX}.")):
        updater.answers[APEX] = (st, b"")
        with pytest.raises(SystemExit) as e:
            amdx.cmd_update(None)
        assert str(e.value) == want


# ---- 5. _http follows no redirect (#1781) -------------------------------------------------------------------------
class _Srv:
    """A local HTTP server answering every request with `answer(path)` -> (status, headers, body); records requests."""

    def __init__(self, answer):
        self.seen: list = []
        me = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _do(self):
                n = int(self.headers.get("content-length") or 0)
                if n:
                    self.rfile.read(n)
                me.seen.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}})
                st, hdrs, body = answer(self.path)
                self.send_response(st)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            do_GET = do_POST = _do

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.host = f"127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def two_hosts():
    other = _Srv(lambda p: (200, {"content-type": "application/json"}, b'{"ok": true}'))
    first = _Srv(lambda p: (302, {"location": f"http://{other.host}/collect?x=1"}, b""))
    yield first, other
    first.close()
    other.close()


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_302_to_another_host_carries_no_authorization_because_it_is_not_followed(two_hosts, method):
    first, other = two_hosts
    st, r = amdx._http(method, first.host, "/meshes", token=SESSION, body={"a": 1} if method == "POST" else None)
    assert st == 302 and r["error"]["code"] == "redirect_refused"
    assert r["error"]["message"] == (f"{first.host} answered with a redirect (HTTP 302) to http://{other.host}. a4sx "
                                     "doesn't follow redirects, so nothing more was sent. Check the server address "
                                     "(--base or A4SX_BASE).")
    assert "collect" not in r["error"]["message"]                     # only scheme://host of the target is shown
    assert first.seen[0]["headers"]["authorization"] == f"Bearer {SESSION}"
    assert other.seen == []                                             # the other host got nothing: no header


def test_a_redirect_with_a_claim_secret_header_or_raw_is_not_followed_either(two_hosts):
    first, other = two_hosts
    st, body = amdx._http("GET", first.host, "/meshes/cells/claim/x", headers={"X-A4sx-Claim-Secret": "s"}, raw=True)
    assert (st, body) == (302, b"")
    assert other.seen == []


def test_a_same_host_redirect_is_not_followed_either():
    srv = _Srv(lambda p: (307, {"location": "/elsewhere"}, b"") if p == "/x" else (200, {}, b"{}"))
    try:
        st, r = amdx._http("GET", srv.host, "/x", token=SESSION)
        assert st == 307 and "another address on the same server" in r["error"]["message"]
        assert [s["path"] for s in srv.seen] == ["/x"]
    finally:
        srv.close()


def test_a_plain_answer_still_works_through_the_no_redirect_opener():
    srv = _Srv(lambda p: (200, {"content-type": "application/json"}, b'{"v": 1}'))
    try:
        assert amdx._http("GET", srv.host, "/healthz") == (200, {"v": 1})
    finally:
        srv.close()


# ---- 6. #1781 nits -------------------------------------------------------------------------------------------------
def test_an_env_session_with_a_saved_config_for_another_server_gets_one_note(reg, capsys, monkeypatch):
    monkeypatch.setattr(amdx, "_MESH_ENV_NOTE_SHOWN", [])
    pathlib.Path(amdx.CFG_DIR).mkdir(parents=True, exist_ok=True)
    amdx._save_lib({"base": STAGING})                                  # A4SX_SESSION + A4SX_BASE: the fixture's
    assert amdx._mesh_session() == SESSION
    assert amdx._mesh_session() == SESSION
    err = capsys.readouterr().err
    assert err.count(f"note: A4SX_SESSION is set, so it is sent to {reg.base}. The sign-in saved on this host is for "
                     f"{STAGING}. If A4SX_SESSION is from {STAGING}, set A4SX_BASE to match.") == 1


def test_no_note_when_the_saved_config_names_the_same_server_or_there_is_none(reg, capsys, monkeypatch):
    monkeypatch.setattr(amdx, "_MESH_ENV_NOTE_SHOWN", [])
    assert amdx._mesh_session() == SESSION                              # no amdx.json
    pathlib.Path(amdx.CFG_DIR).mkdir(parents=True, exist_ok=True)
    amdx._save_lib({"base": reg.base})
    assert amdx._mesh_session() == SESSION
    assert "note:" not in capsys.readouterr().err


def _old_cell_key(name="reviewer", base=None):
    p = _store_cell(name, iid="ins_" + "4" * 32, key=OLD_KEY)
    if base:
        _for_base(p, base)
    return p


def _card_by_key(old_status):
    def card(req):
        if req.auth == f"Bearer {OLD_KEY}":
            return old_status
        return 200, {"mesh_id": MESH, "name": "review-ring"}
    return card


def test_redeem_keeps_a_live_old_key_and_revokes_the_new_one(reg, wire):
    p = _old_cell_key(base=reg.base)
    reg.on("POST", REDEEM, _redeem_ok())
    reg.on("GET", f"/meshes/{MESH}", _card_by_key((200, {"mesh_id": MESH, "name": "review-ring"})))
    reg.on("POST", "/library/keys/self/revoke", (200, {"status": "revoked"}))
    with pytest.raises(SystemExit) as e:
        amdx._mesh_cell_redeem_store(reg.base, CODE)
    assert "this host already holds the key of a live cell «reviewer»" in str(e.value)
    assert p.read_text().strip() == OLD_KEY                             # untouched
    assert [c["token"] for c in wire if c["path"] == "/library/keys/self/revoke"] == [CELL_KEY]


def test_redeem_replaces_a_dead_old_key(reg, wire):
    p = _old_cell_key(base=reg.base)
    reg.on("POST", REDEEM, _redeem_ok())
    reg.on("GET", f"/meshes/{MESH}", _card_by_key((401, {"error": {"code": "auth_invalid", "message": "x"}})))
    cell = amdx._mesh_cell_redeem_store(reg.base, CODE)
    assert cell["key"] == str(p) and p.read_text().strip() == CELL_KEY
    assert not [c for c in wire if c["path"] == "/library/keys/self/revoke"]


def test_redeem_asks_about_the_old_key_only_where_it_was_issued(reg, wire):
    p = _old_cell_key(base=STAGING)
    reg.on("POST", REDEEM, _redeem_ok())
    reg.on("GET", f"/meshes/{MESH}", _card_by_key((200, {})))
    # STAGING gave no answer: kept, the new key refused (#2954/#3445; never replaced without a definite gone answer)
    with pytest.raises(SystemExit, match="couldn't check whether it is still in use"):
        amdx._mesh_cell_redeem_store(reg.base, CODE)
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    old = [c for c in wire if c["token"] == OLD_KEY]
    assert [(c["host"], c["path"]) for c in old] == [(STAGING, f"/meshes/{MESH}")]


def test_claim_keeps_a_live_old_key_and_revokes_the_new_one(reg, wire):
    p = _old_cell_key(name="work-station", base=reg.base)
    _claim_server(reg, (200, _approved()))
    reg.on("GET", f"/meshes/{MESH}", _card_by_key((200, {"mesh_id": MESH, "name": "review-ring"})))
    with pytest.raises(SystemExit) as e:
        amdx._mesh_cell_claim(ns(yes=True, agent_as=None, no_browser=True), reg.base, "--new-cell")
    assert "this host already holds the key of a cell «work-station»" in str(e.value)
    assert p.read_text().strip() == OLD_KEY
    assert [c["token"] for c in wire if c["path"] == "/meshes/cells/self/revoke"] == [KEY]
    old = [c for c in wire if c["token"] == OLD_KEY]
    assert [(c["host"], c["path"]) for c in old] == [(reg.base, f"/meshes/{MESH}")]


def test_claim_asks_about_the_old_key_only_where_it_was_issued(reg, wire):
    p = _old_cell_key(name="work-station", base=STAGING)
    _claim_server(reg, (200, _approved()))
    # STAGING gave no answer: kept, the new key refused (#2954/#3445; never replaced without a definite gone answer)
    with pytest.raises(SystemExit, match="couldn't check whether it is still in use"):
        amdx._mesh_cell_claim(ns(yes=True, agent_as=None, no_browser=True), reg.base, "--new-cell")
    assert p.read_text(encoding="utf-8").strip() == OLD_KEY
    old = [c for c in wire if c["token"] == OLD_KEY]
    assert [(c["host"], c["path"]) for c in old] == [(STAGING, f"/meshes/{MESH}")]
