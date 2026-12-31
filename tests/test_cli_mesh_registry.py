"""`a4sx mesh …` against the mesh registry (specs/mesh-registry/v0.1, Mesh W0 PR-6), the pairing flow, the
§8.8 tier selection of `launch --mesh`, the key-placement rules, the refusals and the `mesh flows` rename.

The registry is a fake HTTP server on 127.0.0.1 that answers the spec's routes; the CLI talks to it through
its real `_http`. A human-only action answers 409 needs_signin with a confirm_url, exactly as §4.9 says, and
the CLI must open (or print) that link and never try to finish the action itself.
"""
from __future__ import annotations

import http.server
import importlib.util
from tests._builders import load_python_module
import io
import json
import os
import pathlib
import re
import socket
import stat
import subprocess
import sys
import threading
import time
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI = ROOT / "cli" / "amdx.py"
amdx = load_python_module(CLI, "amdx_cli_mesh_registry", cache=False)

SESSION = "ge_sess_" + "s" * 40
PAIRING_KEY = "ge_read_" + "p" * 52
PINNED_KEY = "ge_read_" + "q" * 52
MESH = "msh_" + "0" * 31 + "1"
OTHER = "msh_" + "0" * 31 + "2"
INVITE = "a4sx_minv_" + "A" * 22
CFI = "cfi_" + "c" * 32


class Fake:
    """Route table: (METHOD, path regex) -> fn(req) -> (status, body). Records every request."""

    def __init__(self):
        self.routes: list = []
        self.calls: list = []
        fake = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _do(self):
                n = int(self.headers.get("content-length") or 0)
                raw = self.rfile.read(n) if n else b""
                body = json.loads(raw) if raw else None
                req = types.SimpleNamespace(method=self.command, path=self.path, body=body,
                                            auth=self.headers.get("authorization"))
                fake.calls.append(req)
                for m, rx, fn in fake.routes:
                    if m == self.command and re.fullmatch(rx, self.path):
                        st, out, *extra = fn(req)   # (status, body) or (status, body, {header: value})
                        break
                else:
                    st, out, extra = 404, {"error": {"code": "not_found", "message": "No such route"}}, []
                data = b"" if st == 204 else json.dumps(out).encode()
                self.send_response(st)
                for k, v in (extra[0] if extra else {}).items():
                    self.send_header(k, v)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            do_GET = do_POST = do_DELETE = do_PATCH = do_PUT = _do

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.base = f"127.0.0.1:{self.srv.server_address[1]}"
        # poll_interval 0.05 (default 0.5): shutdown() waits up to one poll, i.e. ~0.45 s per test teardown
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def on(self, method, rx, fn):
        self.routes.insert(0, (method, rx, fn if callable(fn) else (lambda _r, v=fn: v)))

    def paths(self, method=None):
        return [c.path for c in self.calls if method is None or c.method == method]

    def needs_signin(self, url=None):
        url = url or f"http://{self.base}/meshes/confirm/{CFI}"
        return 409, {"error": {"code": "needs_signin", "message": "This needs you in your browser…",
                               "details": {"confirm_url": url, "intent_id": CFI, "expires_at": "2026-10-24T20:00:00Z"}}}


CARD = {"mesh_id": MESH, "name": "review-ring", "protocol": "review", "protocol_version": "1",
        "visibility": "private", "role": "owner", "status": "active", "member_count": 1, "join_policy": "invite"}


_REAL_SLEEP = time.sleep        # taken before any test patches time.sleep


@pytest.fixture
def reg(monkeypatch, tmp_path):
    fake = Fake()
    home = tmp_path / "home"
    (home / "cfg").mkdir(parents=True)
    for p in amdx.ENV_PREFIXES:
        for k in ("SESSION", "BASE", "API_KEY", "UPSTREAM_KEY"):
            monkeypatch.delenv(p + k, raising=False)
    monkeypatch.setenv("A4SX_SESSION", SESSION)
    monkeypatch.setenv("A4SX_BASE", fake.base)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / "state"))
    monkeypatch.setenv("A4SX_NO_BROWSER", "1")
    amdx._set_cfg_dir(str(home / "cfg"))
    monkeypatch.setattr(amdx, "OLD_CFG_DIR", str(home / "old-cfg"))
    # a 1 ms sleep, not a no-op: amdx.time IS the time module, so a no-op made every deadline loop in the process
    # (proxy, poller and fake-server threads included) busy-spin; one test spun ~22M times and, under load, ran
    # 130-180 s instead of ~15 s. 1 ms keeps the waits as short as before for what the tests see.
    monkeypatch.setattr(amdx.time, "sleep", lambda s: _REAL_SLEEP(0.001))
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)           # pairing tests: a host where tier (a) runs
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", (2, 1, 302))
    opened: list = []
    monkeypatch.setattr(amdx, "_mesh_open_url", lambda url, nb: opened.append(url) or not nb)
    fake.opened = opened
    fake.home = home
    yield fake
    amdx._set_cfg_dir(amdx._pick_cfg_dir(*amdx._cfg_dirs()))
    fake.srv.shutdown()
    fake.srv.server_close()


def ns(**kw):
    base = dict(json=False, no_browser=False, wait=False, yes=False)
    base.update(kw)
    return types.SimpleNamespace(**base)


def out_of(capsys):
    o = capsys.readouterr()
    return o.out + o.err


# ---- create / list / show --------------------------------------------------------------------------
def test_create_posts_the_spec_body_with_the_session(reg, capsys):
    reg.on("POST", "/meshes", (201, {**CARD, "rev": 1}))
    rc = amdx.cmd_mesh_create(ns(name="review-ring", protocol="review", protocol_version="1", description=None,
                                 visibility=None, join_policy=None, manifest_digest=None, manifest_ref=None))
    assert rc == 0
    c = reg.calls[-1]
    assert (c.method, c.path, c.auth) == ("POST", "/meshes", f"Bearer {SESSION}")
    assert c.body == {"name": "review-ring", "protocol": "review", "protocol_version": "1"}
    out = out_of(capsys)
    assert ("Created the mesh «review-ring» (" + MESH + "). It starts private:") in out
    assert "workspace" not in out


def test_create_refuses_a_bad_name_before_any_call(reg):
    with pytest.raises(SystemExit, match="1-64 lowercase"):
        amdx.cmd_mesh_create(ns(name="Bad_Name", protocol="p", protocol_version="1", description=None,
                                visibility=None, join_policy=None, manifest_digest=None, manifest_ref=None))
    assert reg.calls == []


def test_unlisted_is_refused_locally_until_the_registry_serves_it(reg, monkeypatch):
    """The registry answers every unlisted create with 400 unlisted_unavailable: the CLI says so itself, with
    the private alternatives, and sends nothing. One switch (MESH_UNLISTED_AVAILABLE) turns it back on."""
    args = dict(name="open-ring", protocol="p", protocol_version="1", description=None, visibility="unlisted",
                join_policy=None, manifest_digest=None, manifest_ref=None)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_create(ns(**args))
    msg = str(ei.value)
    assert "unlisted meshes aren't available yet" in msg and "invite" in msg and "--join-policy request" in msg
    assert "browser" not in msg
    assert reg.calls == []
    monkeypatch.setattr(amdx, "MESH_UNLISTED_AVAILABLE", True)               # once unlisted ships
    reg.on("POST", "/meshes", reg.needs_signin())
    assert amdx.cmd_mesh_create(ns(**args)) == amdx.MESH_EXIT_NEEDS_BROWSER
    assert reg.calls[-1].body["visibility"] == "unlisted"


def test_a_widening_create_opens_the_confirm_url_and_changes_nothing(reg, capsys):
    reg.on("POST", "/meshes", reg.needs_signin())
    rc = amdx.cmd_mesh_create(ns(name="open-ring", protocol="p", protocol_version="1", description=None,
                                 visibility=None, join_policy="request", manifest_digest=None, manifest_ref=None))
    assert rc == amdx.MESH_EXIT_NEEDS_BROWSER
    url = f"http://{reg.base}/meshes/confirm/{CFI}"
    assert reg.opened == [url]
    text = out_of(capsys)
    assert amdx.MESH_TEXT_NEEDS_BROWSER in text and url in text
    assert [c.method for c in reg.calls] == ["POST"]       # no retry, no other route, nothing "confirmed"


@pytest.mark.parametrize("url", ["https://evil.example/meshes/confirm/" + CFI, "javascript:alert(1)",
                                 "http://{base}/meshes/confirm/" + CFI + "?next=x", "http://{base}/meshes/other",
                                 "http://u:p@{base}/meshes/confirm/" + CFI, None])
def test_only_our_own_confirm_link_is_ever_opened(reg, capsys, url):
    u = url.format(base=reg.base) if url else None
    st, body = reg.needs_signin(u)
    if u is None:
        body["error"]["details"] = {}
    reg.on("POST", "/meshes/" + MESH + "/invites", (st, body))
    rc = amdx.cmd_mesh_invite(ns(mesh=MESH, list=False, revoke=None, max_uses=None, expires=None, email=None,
                                 role=None, note=None))
    assert rc == amdx.MESH_EXIT_NEEDS_BROWSER and reg.opened == []
    text = out_of(capsys)
    assert "gave no confirmation link. Nothing has changed." in text
    if u:
        assert u not in text


def test_wait_polls_the_intent_status_until_confirmed(reg, capsys):
    reg.on("POST", f"/meshes/{MESH}/requests/jrq_1/approve", reg.needs_signin())
    answers = iter([(200, {"status": "pending"}), (200, {"status": "confirmed", "result_ref": "mbr_9"})])
    reg.on("GET", f"/meshes/confirm/{CFI}/status", lambda r: next(answers))
    rc = amdx.cmd_mesh_approve(ns(mesh=MESH, request="jrq_1", deny=False, reason=None, wait=True))
    assert rc == 0
    assert reg.paths("GET").count(f"/meshes/confirm/{CFI}/status") == 2
    assert "confirmed in the browser. (mbr_9)" in out_of(capsys)


def test_wait_reports_a_declined_intent(reg, capsys):
    reg.on("POST", f"/meshes/{MESH}/requests/jrq_1/deny", reg.needs_signin())
    reg.on("GET", f"/meshes/confirm/{CFI}/status", (200, {"status": "declined"}))
    assert amdx.cmd_mesh_approve(ns(mesh=MESH, request="jrq_1", deny=True, reason="no", wait=True)) == 1
    assert reg.calls[0].body == {"reason": "no"}
    assert "declined in the browser; nothing changed" in out_of(capsys)


def test_list_follows_the_cursor_and_passes_the_filters(reg, capsys):
    pages = {None: {"meshes": [CARD], "next_cursor": "c2"},
             "c2": {"meshes": [{**CARD, "mesh_id": OTHER, "name": "b", "role": None, "member_count": None,
                                "member_count_bucket": "2-5", "federated_via": MESH}], "next_cursor": None}}

    def page(r):
        m = re.search(r"cursor=([^&]+)", r.path)
        return 200, pages[m.group(1) if m else None]
    reg.on("GET", r"/meshes\?.*", page)
    rc = amdx.cmd_mesh_list_registry(ns(query="rev", protocol="review", protocol_version=None, workspace=None,
                                        mine=True, joinable=True))
    assert rc == 0
    first = reg.calls[0].path
    assert "q=rev" in first and "protocol=review" in first and "owner=me" in first and "joinable=1" in first
    text = out_of(capsys)
    assert "review-ring" in text and "2-5 members" in text and f"via {MESH}" in text


def test_show_resolves_a_name_and_refuses_an_ambiguous_one(reg, capsys):
    reg.on("GET", r"/meshes\?q=review-ring.*", (200, {"meshes": [CARD]}))
    reg.on("GET", f"/meshes/{MESH}", (200, {**CARD, "description": "a ring", "rev": 4}))
    assert amdx.cmd_mesh_show(ns(mesh="review-ring")) == 0
    assert f"/meshes/{MESH}" in reg.paths("GET")
    assert "a ring" in out_of(capsys)
    reg.on("GET", r"/meshes\?q=review-ring.*", (200, {"meshes": [CARD, {**CARD, "mesh_id": OTHER}]}))
    with pytest.raises(SystemExit, match="several meshes are named"):
        amdx.cmd_mesh_show(ns(mesh="review-ring"))


def test_a_registry_error_is_one_line_with_its_code(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (404, {"error": {"code": "mesh_not_found", "message": "No mesh found."}}))
    assert amdx.cmd_mesh_show(ns(mesh=MESH)) == 1
    assert "show the mesh failed: mesh_not_found: No mesh found." in out_of(capsys)


def test_the_unknown_path_404_of_a_server_with_meshes_off_is_reported(reg, capsys):
    assert amdx.cmd_mesh_list_registry(ns(query=None, protocol=None, protocol_version=None, workspace=None,
                                          mine=False, joinable=False)) == 1
    out = out_of(capsys)   # 0.19.2: the meaning, not the raw code (GET /meshes answers the unknown-route 404 too)
    assert f"list meshes failed. Meshes aren't switched on at {reg.base}. If you meant another server, set " \
           "A4SX_BASE." in out and "not_found" not in out


# ---- join / leave ------------------------------------------------------------------------------------
@pytest.mark.parametrize("given", [INVITE, f"https://session-exchange.com/meshes/invite#{INVITE}", "-"])
def test_join_previews_shows_the_join_text_then_redeems(reg, capsys, monkeypatch, given):
    reg.on("POST", "/meshes/invite-preview", (200, {"card": CARD, "role": "member", "note": "welcome",
                                                     "expires_at": "2026-10-31T00:00:00Z"}))
    reg.on("POST", "/meshes/join", (200, CARD))
    if given == "-":
        monkeypatch.setattr(sys, "stdin", io.StringIO(INVITE + "\n"))
    assert amdx.cmd_mesh_join(ns(target=given, request=False, workspace=None, message=None, yes=True)) == 0
    assert [c.path for c in reg.calls] == ["/meshes/invite-preview", "/meshes/join"]
    assert reg.calls[1].body == {"invite": INVITE}
    text = out_of(capsys)
    assert amdx.MESH_TEXT_JOIN.format(a="review-ring") in text and "welcome" in text
    assert INVITE not in text                                   # the secret is never echoed


def test_join_without_a_terminal_or_yes_redeems_nothing(reg, capsys, monkeypatch):
    reg.on("POST", "/meshes/invite-preview", (200, {"card": CARD, "role": "member"}))
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    with pytest.raises(SystemExit, match="run the command again with --yes"):
        amdx.cmd_mesh_join(ns(target=INVITE, request=False, workspace=None, message=None))
    assert reg.paths() == ["/meshes/invite-preview"]


def test_join_refuses_something_that_is_not_an_invite(reg):
    with pytest.raises(SystemExit, match="not an a4sx mesh invite"):
        amdx.cmd_mesh_join(ns(target="https://x.example/whatever", request=False, workspace=None, message=None))
    assert reg.calls == []


def test_join_request_sends_the_message_and_says_an_admin_decides(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, {**CARD, "role": None}))
    reg.on("POST", f"/meshes/{MESH}/requests", (201, {"request_id": "jrq_7", "status": "pending"}))
    assert amdx.cmd_mesh_join(ns(target=MESH, request=True, workspace=None, message="hi", yes=True)) == 0
    assert reg.calls[-1].body == {"message": "hi"}
    assert "Your request to join «review-ring» was sent. An admin will decide. (request jrq_7)" in out_of(capsys)


def test_open_join_through_a_workspace_is_a_human_step(reg, capsys):
    reg.on("POST", f"/meshes/{MESH}/join", reg.needs_signin())
    assert amdx.cmd_mesh_join(ns(target=MESH, request=False, workspace="t_1", message=None)) == amdx.MESH_EXIT_NEEDS_BROWSER
    assert reg.calls[-1].body == {"workspace": "t_1"}


def test_leave_asks_unless_yes(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    reg.on("POST", f"/meshes/{MESH}/leave", (204, None))
    assert amdx.cmd_mesh_leave(ns(mesh=MESH, yes=True)) == 0
    assert reg.paths("POST") == [f"/meshes/{MESH}/leave"]
    assert "left «review-ring»" in out_of(capsys)


def test_the_owner_cannot_leave_and_is_told_why(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    reg.on("POST", f"/meshes/{MESH}/leave", (409, {"error": {"code": "last_owner", "message": "The owner can't leave."}}))
    assert amdx.cmd_mesh_leave(ns(mesh=MESH, yes=True)) == 1
    assert "last_owner" in out_of(capsys)


# ---- invite / requests / approve / members / peers --------------------------------------------------------
def test_invite_sends_the_fields_and_hands_over_to_the_browser(reg, capsys):
    reg.on("POST", f"/meshes/{MESH}/invites", reg.needs_signin())
    rc = amdx.cmd_mesh_invite(ns(mesh=MESH, list=False, revoke=None, max_uses=3, expires="2d", email="a@b.example",
                                 role="member", note="for the review"))
    assert rc == amdx.MESH_EXIT_NEEDS_BROWSER
    assert reg.calls[-1].body == {"max_uses": 3, "expires_in_s": 172800, "bound_email": "a@b.example",
                                  "role": "member", "note": "for the review"}


def test_invite_list_and_revoke(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}/invites", (200, {"invites": [{"invite_id": "inv_1", "status": "active",
                                                                  "role": "member", "uses": 0, "max_uses": 1,
                                                                  "expires_at": "2026-10-31T00:00:00Z", "bound": True}]}))
    reg.on("DELETE", f"/meshes/{MESH}/invites/inv_1", (204, None))
    assert amdx.cmd_mesh_invite(ns(mesh=MESH, list=True, revoke=None)) == 0
    assert "inv_1  active  member  uses 0/1" in out_of(capsys)
    assert amdx.cmd_mesh_invite(ns(mesh=MESH, list=False, revoke="inv_1")) == 0
    assert reg.paths("DELETE") == [f"/meshes/{MESH}/invites/inv_1"]


def test_requests_lists_and_withdraws(reg, capsys):
    reg.on("GET", rf"/meshes/{MESH}/requests\?status=pending", (200, {"requests": [
        {"request_id": "jrq_1", "display_name": "Bo", "message": "let me in", "status": "pending",
         "created_at": "2026-10-24T10:00:00Z"}]}))
    reg.on("DELETE", f"/meshes/{MESH}/requests/jrq_2", (204, None))
    assert amdx.cmd_mesh_requests(ns(mesh=MESH, withdraw=None, status="pending")) == 0
    text = out_of(capsys)
    assert "jrq_1  Bo  pending" in text and "mesh approve" in text
    assert amdx.cmd_mesh_requests(ns(mesh=MESH, withdraw="jrq_2", status="pending")) == 0
    assert reg.paths("DELETE") == [f"/meshes/{MESH}/requests/jrq_2"]


def test_approve_is_a_human_step(reg):
    reg.on("POST", f"/meshes/{MESH}/requests/jrq_1/approve", reg.needs_signin())
    assert amdx.cmd_mesh_approve(ns(mesh=MESH, request="jrq_1", deny=False, reason=None)) == amdx.MESH_EXIT_NEEDS_BROWSER
    assert reg.calls[-1].body == {"role": "member"}


def test_members_pages_and_counts_sessions(reg, capsys):
    pages = iter([(200, {"members": [{"member_id": "mbr_1", "display_name": "Al", "role": "owner", "status": "active",
                                      "instances": [{"instance_id": "ins_1"}, {"instance_id": "ins_2"}]}],
                         "next_cursor": "n"}),
                  (200, {"members": [{"member_id": "mbr_2", "display_name": "Bo", "role": "member",
                                      "status": "active", "instances": []}], "next_cursor": None})])
    reg.on("GET", rf"/meshes/{MESH}/members\?.*", lambda r: next(pages))
    assert amdx.cmd_mesh_members(ns(mesh=MESH, status=None)) == 0
    text = out_of(capsys)
    assert "mbr_1" in text and "2 sessions" in text and "mbr_2" in text and "0 sessions" in text


def test_peers_lists_the_registered_sessions(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}/instances", (200, {"instances": [
        {"instance_id": "ins_1", "name": "cell-3", "aid": "I" + "a" * 43, "isolation": "sandbox", "status": "active"}]}))
    a = ns(mesh=MESH, island=None, registry=None)
    assert amdx.cmd_mesh_peers(a) == 0
    text = out_of(capsys)
    assert "ins_1" in text and "cell-3" in text and "sandbox" in text and "member proxies only" in text


# ---- the rename: `mesh flows`, and the one-release aliases ------------------------------------------------
def _run(home, *args, **env):
    e = {k: v for k, v in os.environ.items()
         if (k == "A4SX_TEST_NO_ANCESTOR_CLAUDE" or not k.startswith(("A4SX_", "AMDX_", "AGENT_MDX_")))
         and k not in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT")}
    e.update(HOME=str(home), XDG_STATE_HOME=str(home / "state"), XDG_RUNTIME_DIR=str(home / "run"),
             A4SX_MESH_TEST_CREATE_IDENTITY="1", A4SX_BASE="http://127.0.0.1:9")   # #2512: never the live site
    e.update(env)
    e.pop("XDG_CONFIG_HOME", None)
    return subprocess.run([sys.executable, str(CLI), *args], env=e, capture_output=True, text=True, timeout=60)


def test_mesh_flows_and_the_deprecated_spellings(tmp_path):
    home = tmp_path / "h"
    home.mkdir()
    assert _run(home, "mesh", "allow", "alice", "bob", "--create-identity").returncode == 0
    new = _run(home, "mesh", "flows")
    assert new.returncode == 0 and "alice -> bob" in new.stdout and "note:" not in new.stderr
    # CLI 1.0.0 Plan 1 Gate 2: removed deprecated spellings exit 2 (argparse error).
    old = _run(home, "mesh", "list", "--island")
    assert old.returncode == 2
    reg = tmp_path / "reg"
    reg.mkdir(mode=0o700)
    run_new = _run(home, "mesh", "flows", "--running", "--registry", str(reg))
    assert run_new.returncode == 0 and "(no running proxies)" in run_new.stdout
    run_old = _run(home, "mesh", "peers", "--registry", str(reg))
    assert run_old.returncode == 2
    bare = _run(home, "mesh", "peers")
    assert bare.returncode == 2


def test_help_and_completion_name_the_new_commands(tmp_path):
    home = tmp_path / "h"
    home.mkdir()
    helptext = _run(home, "mesh", "--help").stdout
    for sub in ("flows", "create", "list", "show", "join", "leave", "invite", "requests", "approve", "members",
                "peers", "pair"):
        assert sub in helptext
    assert "was `mesh list`" in helptext
    comp = amdx._bash_completion()
    assert " mesh " in comp and "create list show join leave invite requests approve members peers pair unpair flows" in comp
    assert "mesh    flows|allow|deny|island" in amdx.__doc__


# ---- pairing ----------------------------------------------------------------------------------------------
def _pair_server(reg, reply, *, scope_echo=True):
    reg.on("POST", "/auth/cli/start", (200, {"code": "dc_1", "user_code": "ABCD-EFGH", "login_url":
                                              f"http://{reg.base}/auth/cli/choose?code=dc_1", "expires_in": 60}))
    reg.on("GET", r"/auth/cli/poll\?code=dc_1", (200, reply))
    reg.on("POST", "/library/keys/self/revoke", (200, {"status": "revoked"}))


def test_pair_stores_a_pairing_key_only_in_the_key_root(reg, capsys):
    _pair_server(reg, {"status": "ok", "token": PAIRING_KEY, "token_type": "library", "token_id": "lib_1",
                       "scopes": ["mesh:join"], "binding": "pairing"})
    assert amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier=None, rotate=False)) == 0
    start = reg.calls[0]
    assert start.path == "/auth/cli/start" and start.auth is None
    assert start.body["token_type"] == "library" and start.body["scopes"] == ["mesh:join"]
    assert start.body["binding"] == "pairing" and "meshes" not in start.body
    key = reg.home / "state" / "a4sx" / "keys" / "mesh-join.key"
    assert key.read_text().strip() == PAIRING_KEY
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert stat.S_IMODE(key.parent.stat().st_mode) == 0o700
    meta = json.loads((key.parent / "mesh-join.json").read_text())
    assert meta["binding"] == "pairing" and meta["scopes"] == ["mesh:join"] and PAIRING_KEY not in json.dumps(meta)
    assert PAIRING_KEY not in out_of(capsys)


@pytest.mark.parametrize("reply", [
    {"status": "ok", "token": PAIRING_KEY, "token_type": "library", "scopes": ["mesh:join"]},          # no binding
    {"status": "ok", "token": PAIRING_KEY, "token_type": "library", "scopes": ["mesh:join", "library:read"],
     "binding": "pairing"},
    {"status": "ok", "token": PAIRING_KEY, "token_type": "library", "scopes": ["mesh:join"], "binding": "pairing",
     "meshes": [MESH]},
])
def test_a_reply_that_is_not_a_pairing_key_is_revoked_and_not_stored(reg, capsys, reply):
    _pair_server(reg, reply)
    with pytest.raises(SystemExit, match="not a mesh pairing key; it was revoked and nothing was stored"):
        amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier=None, rotate=False))
    rv = [c for c in reg.calls if c.path == "/library/keys/self/revoke"]
    assert len(rv) == 1 and rv[0].auth == f"Bearer {PAIRING_KEY}"
    assert not (reg.home / "state" / "a4sx" / "keys" / "mesh-join.key").exists()


def test_a_full_session_from_the_poll_is_signed_out_and_not_stored(reg):
    _pair_server(reg, {"status": "ok", "session": SESSION})
    reg.on("POST", "/auth/logout", (200, {"ok": True}))
    with pytest.raises(SystemExit, match="nothing was stored"):
        amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier=None, rotate=False))
    assert "/auth/logout" in reg.paths("POST")
    assert not (reg.home / "state" / "a4sx" / "keys").exists()


def test_pair_pinned_stores_a_one_mesh_key_with_the_mesh_name(reg, capsys):
    _pair_server(reg, {"status": "ok", "token": PINNED_KEY, "token_type": "library", "scopes": ["mesh:join"],
                       "meshes": [MESH]})
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    assert amdx.cmd_mesh_pair(ns(base=None, pinned=MESH, tier=None, rotate=False)) == 0
    assert reg.calls[0].body["meshes"] == [MESH] and "binding" not in reg.calls[0].body
    get = [c for c in reg.calls if c.path == f"/meshes/{MESH}"][0]
    assert get.auth == f"Bearer {PINNED_KEY}"
    key = reg.home / "state" / "a4sx" / "keys" / "pinned" / f"{MESH}.key"
    assert key.read_text().strip() == PINNED_KEY and stat.S_IMODE(key.stat().st_mode) == 0o600
    assert amdx._mesh_reduced_key(MESH) == (str(key), "review-ring")
    assert amdx._mesh_reduced_key(OTHER) == (None, OTHER)


def test_pair_refuses_to_overwrite_and_rotate_revokes_the_old_key(reg):
    _pair_server(reg, {"status": "ok", "token": PAIRING_KEY, "token_type": "library", "scopes": ["mesh:join"],
                       "binding": "pairing"})
    assert amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier=None, rotate=False)) == 0
    with pytest.raises(SystemExit, match="pass --rotate"):
        amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier=None, rotate=False))
    new = "ge_read_" + "n" * 52
    _pair_server(reg, {"status": "ok", "token": new, "token_type": "library", "scopes": ["mesh:join"],
                       "binding": "pairing"})
    assert amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier=None, rotate=True)) == 0
    rv = [c.auth for c in reg.calls if c.path == "/library/keys/self/revoke"]
    assert rv == [f"Bearer {PAIRING_KEY}"]
    assert (reg.home / "state" / "a4sx" / "keys" / "mesh-join.key").read_text().strip() == new


def test_pair_tier_uid_goes_to_the_proxy_tree_and_refuses_root_or_a_signed_in_user(reg, monkeypatch):
    assert amdx._mesh_pairing_key_path("uid") == str(reg.home / "a4sx" / "credentials" / "mesh-join.key")
    monkeypatch.setattr(amdx.os, "getuid", lambda: 0)
    with pytest.raises(SystemExit, match="not as root"):
        amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier="uid", rotate=False))
    monkeypatch.setattr(amdx.os, "getuid", lambda: 4242)
    pathlib.Path(amdx.SESSION_FILE).write_text(SESSION)
    with pytest.raises(SystemExit, match="must hold only its mesh key"):
        amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier="uid", rotate=False))
    assert reg.calls == []


@pytest.mark.parametrize("canary,bwrap", [(None, True), ((2, 1, 302), False)])
def test_pair_refuses_the_sandbox_key_where_no_launch_could_use_it(reg, monkeypatch, canary, bwrap):
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", canary)
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: bwrap)
    with pytest.raises(SystemExit, match="can't use the sandbox for mesh sessions"):
        amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier=None, rotate=False))
    assert reg.calls == []


def test_a_server_without_mesh_pairing_stores_nothing(reg):
    reg.on("POST", "/auth/cli/start", (400, {"error": {"code": "bad_scope", "message": "unknown scope"}}))
    with pytest.raises(SystemExit, match="can't pair mesh sessions yet"):
        amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier=None, rotate=False))


# ---- tier selection (§8.8) ----------------------------------------------------------------------------
def la(**kw):
    base = dict(mesh=MESH, mesh_reduced_isolation=False, no_sandbox=False, json=False)
    base.update(kw)
    return types.SimpleNamespace(**base)


@pytest.fixture
def host(reg, monkeypatch):
    """A Linux host with no bubblewrap, no proxy user and nothing stored."""
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: False)
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", (2, 1, 302))
    monkeypatch.setattr(amdx, "_deploy_sock_path_max", lambda: 4096)   # pytest's tmp paths are too long for sockets
    return reg


def _store_pinned(name="review-ring", mesh=MESH):
    p = pathlib.Path(amdx._mesh_pairing_key_path("reduced", mesh))
    amdx._mesh_store_key(str(p), PINNED_KEY, {"v": 1, "scopes": ["mesh:join"], "meshes": [mesh], "mesh_name": name},
                         amdx._state_home())
    return p


def test_tier_a_needs_bubblewrap_and_a_passed_canary(host, monkeypatch):
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)
    assert amdx._mesh_select_tier(la(), None)["tier"] == "sandbox"
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)      # a CLI whose canary hasn't passed offers no (a)
    assert amdx._mesh_select_tier(la(), None)["tier"] != "sandbox"


def test_the_shipped_cli_offers_no_tier_a_until_the_canary_passed():
    assert amdx.MESH_SANDBOX_CANARY is None


def test_no_tier_without_the_flag_is_refused_with_the_spec_text(host):
    _store_pinned()
    sel = amdx._mesh_select_tier(la(), None)
    assert sel["tier"] == "reduced" and not sel["ready"]
    refusal = amdx._mesh_launch_refusal(sel)
    assert refusal.startswith(amdx.MESH_TEXT_NO_TIER)
    assert f"\n  a4sx launch --mesh {MESH} --mesh-reduced-isolation" in refusal
    with pytest.raises(amdx.ConfigError, match="Mesh mode can't keep your agent away"):
        amdx._mesh_preflight(la(), None)


def test_reduced_needs_the_flag_and_a_key_pinned_to_exactly_this_mesh(host):
    with pytest.raises(amdx.ConfigError, match=re.escape(f"needs a key that works only for «{MESH}»")):
        amdx._mesh_preflight(la(mesh_reduced_isolation=True), None)
    _store_pinned(mesh=OTHER)
    with pytest.raises(amdx.ConfigError, match="a mesh key for another mesh"):
        amdx._mesh_preflight(la(mesh_reduced_isolation=True), None)


def test_reduced_with_flag_key_and_a_clean_store_is_ready_with_the_warning(host):
    _store_pinned()
    sel = amdx._mesh_preflight(la(mesh_reduced_isolation=True), None)
    assert sel["tier"] == "reduced" and sel["ready"] and sel["reason"].startswith("Reduced isolation for «review-ring»")
    assert sel["key"].endswith(f"pinned/{MESH}.key") and sel["registry"] == f"http://{host.base}"


@pytest.mark.parametrize("what", ["session", "old-session", "apikey", "key_ref", "pairing"])
def test_reduced_refuses_while_any_other_credential_is_stored(host, what, tmp_path):
    _store_pinned()
    cfg = None
    if what == "session":
        pathlib.Path(amdx.SESSION_FILE).write_text(SESSION)
    elif what == "old-session":
        os.makedirs(amdx.OLD_CFG_DIR)
        pathlib.Path(amdx.OLD_CFG_DIR, "session").write_text(SESSION)
    elif what == "apikey":
        pathlib.Path(amdx.APIKEY_FILE).write_text("sk-x")
    elif what == "key_ref":
        f = tmp_path / "upstream.key"
        f.write_text("x")
        cfg = {"reasoning": {"key_ref": f"file:{f}"}}
    else:
        amdx._mesh_store_key(amdx._mesh_pairing_key_path("sandbox"), PAIRING_KEY,
                             {"scopes": ["mesh:join"], "binding": "pairing"}, amdx._state_home())
    with pytest.raises(amdx.ConfigError) as e:
        amdx._mesh_preflight(la(mesh_reduced_isolation=True), cfg)
    assert "Reduced isolation needs a key that works only for «review-ring», and no other a4sx sign-in" in str(e.value)
    assert "found:" in str(e.value)
    fix = {"session": "a4sx logout", "old-session": "a4sx logout --all", "apikey": "a4sx logout --all",
           "key_ref": "a4sx config set reasoning.key_ref env:", "pairing": "a4sx mesh unpair"}[what]
    # 0.12.1: every refusal names the exact command that fixes it
    assert "To fix it, run these in your own terminal" in str(e.value) and f"\n  {fix}" in str(e.value)


def test_a_config_key_never_turns_reduced_isolation_on(host, capsys):
    _store_pinned()
    cfg = amdx._validate_config({"version": 1, "mesh": {"reduced_isolation": True}})
    with pytest.raises(amdx.ConfigError, match="Mesh mode can't keep"):
        amdx._mesh_preflight(la(), cfg)
    assert "mesh.reduced_isolation is ignored" in out_of(capsys)


def test_mesh_refuses_no_sandbox(host):
    with pytest.raises(amdx.ConfigError, match="--mesh can't be combined with --no-sandbox"):
        amdx._mesh_preflight(la(no_sandbox=True), None)


def test_a_bad_mesh_id_is_refused(host):
    with pytest.raises(amdx.ConfigError, match="takes a mesh id"):
        amdx._mesh_preflight(la(mesh="../etc"), None)


def test_tier_b_when_every_check_passes(host, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_uid_checks", lambda cfg: ({"user": "a4sx-proxy", "uid": 999, "gid": 999,
                                                               "supervisor": "systemd"}, []))
    sel = amdx._mesh_preflight(la(), {"mesh": {"proxy_user": "a4sx-proxy"}})
    assert sel["tier"] == "uid" and sel["ready"]


def test_a_failing_tier_b_with_saved_sign_ins_is_refused_with_the_uid_text(host):
    pathlib.Path(amdx.SESSION_FILE).write_text(SESSION)
    cfg = {"mesh": {"proxy_user": "root"}}           # root fails check 1 as well
    with pytest.raises(amdx.ConfigError) as e:
        amdx._mesh_preflight(la(mesh_reduced_isolation=True), cfg)
    assert amdx.MESH_TEXT_UID_CREDS in str(e.value) and "your a4sx account session" in str(e.value)


def test_a_failing_tier_b_falls_to_reduced_only_with_the_flag_and_says_why(host, capsys):
    _store_pinned()
    cfg = {"mesh": {"proxy_user": "root"}}
    with pytest.raises(amdx.ConfigError, match="Mesh mode can't keep"):
        amdx._mesh_preflight(la(), cfg)                       # removing (b) never silently moves a host to (c)
    sel = amdx._mesh_preflight(la(mesh_reduced_isolation=True), cfg)
    assert sel["tier"] == "reduced" and sel["ready"]
    assert "separate-user isolation is not available: the proxy user must be neither root nor you" in out_of(capsys)


def test_uid_checks_cover_the_user_the_supervisor_and_the_store(host, monkeypatch, tmp_path):
    info, problems = amdx._mesh_uid_checks({"mesh": {"proxy_user": "root"}})
    assert info is None and "the proxy user must be neither root nor you" in problems
    info, problems = amdx._mesh_uid_checks({"mesh": {"proxy_user": "no-such-user-a4sx"}})
    assert info is None and "does not exist" in problems[0]
    assert amdx._mesh_uid_checks(None) == (None, ["no proxy user is set up (mesh.proxy_user)"])
    monkeypatch.setattr(amdx, "MESH_UID_SOCKET", str(tmp_path / "none.sock"))
    monkeypatch.setattr(amdx, "MESH_UID_SUDO_CMD", str(tmp_path / "none"))
    info, problems = amdx._mesh_uid_checks({"mesh": {"proxy_user": "nobody"}})
    assert any("no supervisor" in p for p in problems)


def test_writable_supervisor_paths_fail_the_check(tmp_path):
    d = tmp_path / "run"
    d.mkdir(mode=0o777)
    os.chmod(d, 0o777)
    problems: list = []
    assert not amdx._mesh_owned_safe(str(d), (0, os.getuid()), "supervisor run dir", problems, want_dir=True,
                                     check_parents=False)
    assert any("writable by your user" in p for p in problems)


def test_preflight_json_for_the_extension(host, capsys):
    assert amdx.cmd_launch_mesh_preflight(la(json=True), None) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["tier"] == "reduced" and d["ready"] is False and "needs a key" in d["reason"]
    _store_pinned()
    amdx.cmd_launch_mesh_preflight(la(json=True), None)
    d = json.loads(capsys.readouterr().out)
    assert d["ready"] is True and d["needs_flag"] is True and d["reason"].startswith("Reduced isolation for")
    assert "keyring" in d["limits"]


def test_preflight_is_read_only(host, capsys):
    before = sorted(str(p) for p in host.home.rglob("*"))
    amdx.cmd_launch_mesh_preflight(la(json=True), None)
    assert sorted(str(p) for p in host.home.rglob("*")) == before and host.calls == []


def test_the_shipped_ipc_proxy_has_mesh_mode_and_an_older_one_is_refused(tmp_path):
    assert amdx._mesh_proxy_supports(str(ROOT / "cli" / "ipc_proxy.py")) is True
    old = tmp_path / "ipc_proxy.py"
    old.write_text("import sys\nsys.exit(2)\n")                 # a proxy from before mesh mode
    assert amdx._mesh_proxy_supports(str(old)) is False
    assert "has no mesh mode yet" in amdx.MESH_TEXT_NO_PROXY_MESH


# ---- launch: settings layer, key hand-over, re-checks -------------------------------------------------------
def test_tier_a_settings_read_deny_the_key_root_state_tree_and_credentials(host, tmp_path):
    st = pathlib.Path(amdx._state_home()) / "a4sx"
    for d in ("agents/alice/state", "bin", "harness/bob/claude", "harness/alice/claude", "keys"):
        (st / d).mkdir(parents=True, exist_ok=True)
    keyref = tmp_path / "up.key"
    overlay = st / "harness" / "alice" / "claude"
    path = amdx._ipc_settings(str(overlay), "alice", "isl-abc123", 5555, "sec", True, cwd=str(tmp_path / "proj"),
                              mesh={"tier": "sandbox"}, cfg={"reasoning": {"key_ref": f"file:{keyref}"}})
    s = json.loads(pathlib.Path(path).read_text())
    deny_read = s["sandbox"]["filesystem"]["denyRead"]
    for p in (st / "keys", st / "agents", st / "bin", st / "harness" / "bob", pathlib.Path(amdx.SESSION_FILE),
              pathlib.Path(amdx.APIKEY_FILE), keyref, st / "keys" / "mesh-join.key"):
        assert str(p) in deny_read, p
    assert not any(d == str(overlay) or str(overlay).startswith(d + "/") for d in deny_read)
    rules = s["permissions"]["deny"]
    assert f"Read(/{st / 'keys'}/**)" in rules and f"Read(/{amdx.SESSION_FILE})" in rules
    assert s["env"][amdx.MESH_SESSION_ENV] == "1"
    sb = s["sandbox"]
    assert sb["enabled"] and sb["failIfUnavailable"] and sb["allowUnsandboxedCommands"] is False
    assert str(st / "keys") in sb["filesystem"]["denyWrite"]          # writes stay denied as before
    # #1860 review: an entry of the state tree may be a file (cells.json): both rule forms for every entry
    (st / "cells.json").write_text("{}")
    s = json.loads(pathlib.Path(amdx._ipc_settings(str(overlay), "alice", "isl-abc123", 5555, "sec", True,
                                                   mesh={"tier": "sandbox"})).read_text())
    cells = st / "cells.json"
    for r in (f"Read(/{cells})", f"Read(/{cells}/**)", f"Edit(/{cells})", f"Edit(/{cells}/**)"):
        assert r in s["permissions"]["deny"], r
    plain = json.loads(pathlib.Path(amdx._ipc_settings(str(overlay), "alice", "isl-abc123", 5555, "sec", True)).read_text())
    # without a mesh only the person's Claude Code login is read-denied (every overlay launch, #1860 review)
    assert plain["sandbox"]["filesystem"]["denyRead"]
    # … and, since #2143 (A), the agent host's connection-token file (also denied outside a mesh)
    assert all(p.endswith(".credentials.json") or p == amdx._agent_host_token_path()
               for p in plain["sandbox"]["filesystem"]["denyRead"])
    assert amdx.MESH_SESSION_ENV not in plain["env"]


def test_the_auto_approve_mcp_setting_is_refused(host, tmp_path, monkeypatch):
    proj = tmp_path / "proj" / ".claude"
    proj.mkdir(parents=True)
    (proj / "settings.json").write_text(json.dumps({"enableAllProjectMcpServers": True}))
    assert "refuses enableAllProjectMcpServers" in amdx._mesh_auto_mcp_setting(str(tmp_path / "proj"))
    assert amdx._mesh_auto_mcp_setting(str(tmp_path)) is None


def _pre(tier, key, name="review-ring"):
    return {"name": "alice", "cfg": None,
            "mesh": {"tier": tier, "mesh_id": MESH, "key": str(key) if key else None, "mesh_name": name,
                     "registry": "https://session-exchange.com"}}


def test_the_key_reaches_the_proxy_as_an_fd_never_in_argv_or_env(host, capsys):
    key = _store_pinned()
    holder: dict = {}
    argv, fds, tick = amdx._mesh_launch_parts(_pre("reduced", key), ["py", "proxy", "run"], "/x/settings.json", holder)
    try:
        assert len(fds) == 1 and argv[argv.index("--mesh-key-fd") + 1] == str(fds[0])
        assert os.readlink(f"/proc/self/fd/{fds[0]}") == str(key)
        assert not os.get_inheritable(fds[0])          # only Popen(pass_fds=) hands it to the proxy
        assert PINNED_KEY not in " ".join(argv)
        assert argv[argv.index("--mesh") + 1] == MESH and argv[argv.index("--mesh-tier") + 1] == "reduced"
        assert "Reduced isolation for «review-ring»" in out_of(capsys)   # the warning on every start
        assert tick is not None
    finally:
        for fd in fds:
            os.close(fd)
    env = {"A4SX_SESSION": SESSION, "AGENT_MDX_SESSION": SESSION, "AGENT_MDX_API_KEY": "x", "PATH": "/bin"}
    amdx._mesh_harness_env_scrub(env)
    assert env == {"PATH": "/bin"}


def test_a_proxy_that_inherits_the_fd_can_read_the_key_and_argv_has_none(host, tmp_path):
    key = _store_pinned()
    fd = amdx._mesh_open_key_fd(str(key))
    try:
        r = subprocess.run([sys.executable, "-c", f"import os,sys; print(os.read({fd}, 200).decode().strip())"],
                           pass_fds=(fd,), capture_output=True, text=True, timeout=30)
    finally:
        os.close(fd)
    assert r.stdout.strip() == PINNED_KEY


def test_a_key_file_others_can_read_is_not_handed_over(host):
    key = _store_pinned()
    os.chmod(key, 0o640)
    with pytest.raises(amdx.ConfigError, match="mode 600"):
        amdx._mesh_open_key_fd(str(key))


def test_a_missing_key_is_refused_with_the_pair_hint(host):
    with pytest.raises(amdx.ConfigError, match="mesh pair"):
        amdx._mesh_launch_parts(_pre("sandbox", amdx._mesh_pairing_key_path("sandbox")), [], "/s", {})


def test_the_reduced_recheck_ends_mesh_mode_when_a_sign_in_appears(host, capsys):
    key = _store_pinned()

    class P:
        terminated = False

        def poll(self):
            return None

        def terminate(self):
            P.terminated = True
    holder = {"proxy": P()}
    tick = amdx._mesh_recheck(None, str(key), holder, report=False, every_s=0)
    tick()
    assert not P.terminated
    pathlib.Path(amdx.SESSION_FILE).write_text(SESSION)
    tick()
    # #2080: never over Claude Code's screen: to the session and the launch log, printed once Claude Code exits
    assert P.terminated and amdx.MESH_TEXT_STOPPED not in out_of(capsys)
    ((head, more),) = holder["notices"].blocks
    assert head == amdx.MESH_TEXT_STOPPED and more[-1].startswith("then start the session again")


def _fake_supervisor(path, answer):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    got: dict = {}

    def serve():
        try:
            _serve()
        except (OSError, IndexError, ValueError):
            pass

    def _serve():
        c, _ = srv.accept()
        msg, fds, _f, _a = socket.recv_fds(c, 1024, 1)
        got["hello"] = msg
        sess = socket.socket(fileno=fds[0])
        line = b""
        while not line.endswith(b"\n"):
            line += sess.recv(4096)
        got["request"] = json.loads(line)
        sess.sendall(json.dumps(answer).encode() + b"\n")
        line = b""
        sess.settimeout(10)
        try:
            while not line.endswith(b"\n"):
                chunk = sess.recv(4096)
                if not chunk:
                    break
                line += chunk
        except OSError:
            pass
        got["report"] = line
        c.close()
        sess.close()
        srv.close()
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return got, t


def test_tier_b_session_request_names_only_mesh_and_name_and_reports_the_recheck(host, monkeypatch, tmp_path):
    sock_path = str(tmp_path / "sup.sock")
    monkeypatch.setattr(amdx, "MESH_UID_SOCKET", sock_path)
    got, t = _fake_supervisor(sock_path, {"ok": True, "tier": "uid"})
    sel = {"mesh_id": MESH, "uid": {"uid": os.getuid(), "supervisor": "systemd"}}
    sess, child = amdx._mesh_uid_session(sel, "alice")
    assert child is None
    holder = {"session": sess}
    amdx._mesh_recheck(None, None, holder, report=True, every_s=0)()
    sess.close()
    t.join(10)
    assert got["hello"] == b"a4sx-mesh/0.1\n"
    assert got["request"] == {"t": "session", "v": "a4sx-mesh/0.1", "mesh_id": MESH, "name": "alice",
                              "client_version": amdx.__version__}
    assert json.loads(got["report"]) == {"t": "credcheck", "ok": True}


def test_tier_b_refuses_a_supervisor_of_the_wrong_uid_or_a_refusing_proxy(host, monkeypatch, tmp_path):
    sock_path = str(tmp_path / "sup.sock")
    monkeypatch.setattr(amdx, "MESH_UID_SOCKET", sock_path)
    got, t = _fake_supervisor(sock_path, {"ok": True, "tier": "uid"})
    with pytest.raises(amdx.ConfigError, match="not by the proxy user"):
        amdx._mesh_uid_session({"mesh_id": MESH, "uid": {"uid": os.getuid() + 1, "supervisor": "systemd"}}, "alice")
    sock2 = str(tmp_path / "sup2.sock")
    monkeypatch.setattr(amdx, "MESH_UID_SOCKET", sock2)
    _fake_supervisor(sock2, {"ok": False, "reason": "pair not listed"})
    with pytest.raises(amdx.ConfigError, match="refused the session or has no mesh mode yet \\(pair not listed\\)"):
        amdx._mesh_uid_session({"mesh_id": MESH, "uid": {"uid": os.getuid(), "supervisor": "systemd"}}, "alice")


def test_the_launcher_sets_itself_non_dumpable():
    code = ("import importlib.util,ctypes,sys;s=importlib.util.spec_from_file_location('a',sys.argv[1]);"
            "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
            "assert m._mesh_set_nondumpable();print(ctypes.CDLL(None).prctl(3,0,0,0,0))")
    r = subprocess.run([sys.executable, "-c", code, str(CLI)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and r.stdout.strip() == "0", r.stderr


def test_launch_mesh_refuses_no_sandbox_before_any_sign_in(host, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    calls = []
    monkeypatch.setattr(amdx, "cmd_login", lambda *a, **k: calls.append("login"))
    a = types.SimpleNamespace(seed_only=False, set_api_key=None, preflight=False, mesh=MESH, ipc_proxy=None,
                              explain=False, no_sandbox=True, mesh_reduced_isolation=False, config=None)
    with pytest.raises(SystemExit, match="can't be combined with --no-sandbox"):
        amdx.cmd_launch(a)
    assert calls == [] and a.ipc_proxy == "on"


def test_launch_mesh_in_tier_c_needs_a_local_upstream(host, monkeypatch):
    _store_pinned()
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    monkeypatch.delenv("A4SX_SESSION")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    a = types.SimpleNamespace(seed_only=False, set_api_key=None, preflight=False, mesh=MESH, ipc_proxy=None,
                              explain=False, no_sandbox=False, mesh_reduced_isolation=True, config=None)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(a)
    msg = str(e.value.code)
    assert "can't use your a4sx launch profile" in msg
    assert "export ANTHROPIC_API_KEY=" in msg and "a4sx config set reasoning.upstream <URL>" in msg


def test_launch_preflight_without_mesh_is_an_error(host):
    a = types.SimpleNamespace(seed_only=False, set_api_key=None, preflight=True, mesh=None, config=None)
    with pytest.raises(SystemExit, match="--preflight goes with --mesh"):
        amdx.cmd_launch(a)


def test_config_accepts_mesh_proxy_user_only(host, capsys):
    assert amdx._validate_config({"version": 1, "mesh": {"proxy_user": "a4sx-proxy"}})["mesh"] == {"proxy_user": "a4sx-proxy"}
    with pytest.raises(amdx.ConfigError, match="mesh.proxy_user"):
        amdx._validate_config({"version": 1, "mesh": {"proxy_user": "../x"}})
    amdx._CONFIG_WARNED_OF[0] = ""   # once per config: an earlier test in this process may have read this one
    amdx._validate_config({"version": 1, "mesh": {"socket": "/tmp/x"}})
    assert "ignoring unknown key mesh.socket" in out_of(capsys)
    assert amdx._config_settable(["mesh", "proxy_user"]) and not amdx._config_settable(["mesh", "reduced_isolation"])


# ---- in-session refusals (§8.8 (a): "PR-6 pins the exact list with a test") ----------------------------------
def _top_level_commands():
    old = sys.argv
    seen = {}

    class Stop(Exception):
        pass

    def grab(self, *a, **k):
        seen["sub"] = self._subparsers
        raise Stop
    import argparse
    orig = argparse.ArgumentParser.parse_args
    argparse.ArgumentParser.parse_args = grab
    try:
        sys.argv = ["a4sx", "version"]
        with pytest.raises(Stop):
            amdx.main()
    finally:
        argparse.ArgumentParser.parse_args = orig
        sys.argv = old
    action = next(a for a in seen["sub"]._group_actions if isinstance(a, argparse._SubParsersAction))
    return set(action.choices)


def test_the_in_session_lists_cover_every_command_exactly(monkeypatch):
    monkeypatch.setenv(amdx.CHAT_BACKUP_ENV, "1")   # backup, backups, restore: off by default, on the lists all the same
    cmds = _top_level_commands()
    assert set(amdx.MESH_SESSION_BLOCKED) | set(amdx.MESH_SESSION_ALLOWED) == cmds
    assert not set(amdx.MESH_SESSION_BLOCKED) & set(amdx.MESH_SESSION_ALLOWED)
    assert set(amdx.MESH_SESSION_ALLOWED) == {"version", "completion", "config", "docs", "cell", "backup", "backups"}   # cell: 0.38.0
    for spec_listed in ("login", "logout", "push", "fetch", "acquire", "search", "list", "delete", "squash", "craft",
                        "tenants", "tokens", "router-token", "router-config", "update", "profile", "profiles",
                        "launch", "mesh"):
        assert spec_listed in amdx.MESH_SESSION_BLOCKED


@pytest.mark.parametrize("argv,blocked,sg", [
    (["mesh", "list"], True, False), (["login"], True, False), (["mesh", "flows"], True, False),
    (["config", "set", "ipc.name", "x"], False, False), (["config", "set", "ipc.name", "x"], True, True),
    (["launch"], True, False), (["workspaces"], True, False), (["config", "show"], False, False),
    (["completion"], False, False),
])
def test_inside_a_mesh_session_commands_refuse_with_one_message(monkeypatch, capsys, argv, blocked, sg):
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    if sg:
        monkeypatch.setenv("A4SX_SELF_GUARD", "1")
    else:
        monkeypatch.delenv("A4SX_SELF_GUARD", raising=False)
    monkeypatch.setattr(sys, "argv", ["a4sx", *argv])
    ran = []
    for fn in ("cmd_mesh_list", "cmd_login", "cmd_mesh_flows", "cmd_config", "cmd_launch", "cmd_tenants",
               "cmd_completion"):
        monkeypatch.setattr(amdx, fn, lambda a, fn=fn: ran.append(fn) or 0)
    rc = amdx.main()
    err = capsys.readouterr().err
    if blocked:
        assert rc == 1 and ran == [] and amdx.MESH_TEXT_IN_SESSION in err
    else:
        assert rc == 0 and ran and amdx.MESH_TEXT_IN_SESSION not in err


# ---- review follow-ups (#1695) ------------------------------------------------------------------------------
@pytest.mark.parametrize("var", ["A4SX_SESSION", "AGENT_MDX_SESSION", "A4SX_API_KEY",
                                 "AGENT_MDX_API_KEY", "AGENT_MDX_UPSTREAM_KEY", "EMIT_TOKEN_FILE"])
def test_tier_b_is_refused_while_a_credential_is_in_the_environment(host, monkeypatch, var):
    monkeypatch.delenv("A4SX_SESSION", raising=False)
    monkeypatch.setenv(var, "x")
    found = amdx._mesh_stored_credentials(None, include_env=True)
    assert found == [f"{var} in the environment — fix: `unset {var}`"]
    assert amdx._mesh_stored_credentials(None) == []           # (c) counts the store, the env is never used
    info, problems = amdx._mesh_uid_checks({"mesh": {"proxy_user": "nobody"}})
    assert info is None and any(f"{var} in the environment" in p for p in problems)


def test_every_env_credential_prefix_is_covered():
    for p in amdx.ENV_PREFIXES:
        for k in ("SESSION", "API_KEY", "UPSTREAM_KEY"):
            assert p + k in amdx._mesh_env_cred_vars()


def test_tier_c_launch_uses_no_session_from_the_environment(host, capsys, monkeypatch):
    monkeypatch.setenv("AGENT_MDX_SESSION", SESSION)
    a = la(mesh_reduced_isolation=True)
    a.mesh_sel = {"tier": "reduced"}
    assert amdx._mesh_strict(a) and amdx._mesh_local_token(a) == ""
    err = out_of(capsys)
    assert "not using A4SX_SESSION, AGENT_MDX_SESSION" in err and SESSION not in err
    a.mesh_sel = {"tier": "sandbox"}
    assert not amdx._mesh_strict(a)
    env = {k: "x" for k in amdx._mesh_env_cred_vars()}
    env["HOME"] = "/h"
    amdx._mesh_harness_env_scrub(env)
    assert env == {"HOME": "/h"}


def test_tier_c_launch_never_sends_a_session_or_env_key_upstream(host, monkeypatch, tmp_path):
    """Drive cmd_launch in local mode, tier (c): no token reaches the router or the profile fetch, and the
    upstream key is not A4SX_API_KEY / EMIT_TOKEN_FILE."""
    _store_pinned()
    monkeypatch.setenv("A4SX_API_KEY", "ge_emit_from_env")
    tok = tmp_path / "emit"
    tok.write_text("ge_emit_from_file")
    monkeypatch.setenv("EMIT_TOKEN_FILE", str(tok))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-upstream")
    cfgp = tmp_path / "config.json"
    cfgp.write_text(json.dumps({"version": 1, "reasoning": {"upstream": "https://up.example"}}))
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    seen = {}

    def stop(a, cfg, rp, cp, flags=None):
        raise SystemExit("stop-at-ipc-preflight")
    monkeypatch.setattr(amdx, "_ipc_preflight", stop)
    real_resolve = amdx._resolve_launch

    def resolve(a, cfg):
        seen["token_env"] = amdx._env("SESSION")
        return real_resolve(a, cfg)
    monkeypatch.setattr(amdx, "_resolve_launch", resolve)
    a = types.SimpleNamespace(seed_only=False, set_api_key=None, preflight=False, mesh=MESH, ipc_proxy=None,
                              explain=False, no_sandbox=False, mesh_reduced_isolation=True, config=str(cfgp),
                              harness=None, reasoning_proxy=None, model=None, upstream=None, router_tenant=None,
                              profile=None, agent_as="alice", session=None, passthrough=[], trust_base=False,
                              from_compact=False)
    with pytest.raises(SystemExit, match="stop-at-ipc-preflight"):
        amdx.cmd_launch(a)
    assert host.calls == []                                     # no server call carried any env session
    assert amdx._mesh_strict(a) and seen["token_env"] == ""
    for k in ("A4SX_SESSION", "A4SX_API_KEY", "EMIT_TOKEN_FILE"):
        assert k not in os.environ                              # nothing later in the launch can pick them up


def test_a_stored_key_that_cannot_be_written_is_revoked(reg, monkeypatch, capsys):
    _pair_server(reg, {"status": "ok", "token": PAIRING_KEY, "token_type": "library", "scopes": ["mesh:join"],
                       "binding": "pairing"})

    def boom(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(amdx, "_mesh_store_key", boom)
    with pytest.raises(SystemExit, match="could not store the mesh key .*it was revoked on the server"):
        amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier=None, rotate=False))
    rv = [c.auth for c in reg.calls if c.path == "/library/keys/self/revoke"]
    assert rv == [f"Bearer {PAIRING_KEY}"]
    assert PAIRING_KEY not in out_of(capsys)


def test_the_sidecar_is_not_left_behind_when_the_key_write_fails(reg, monkeypatch):
    _pair_server(reg, {"status": "ok", "token": PAIRING_KEY, "token_type": "library", "scopes": ["mesh:join"],
                       "binding": "pairing"})
    real = amdx._ipc_write_private

    def fail_on_key(path, text):
        if path.endswith(".key"):
            raise OSError(5, "I/O error")
        return real(path, text)
    monkeypatch.setattr(amdx, "_ipc_write_private", fail_on_key)
    with pytest.raises(SystemExit, match="could not store the mesh key"):
        amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier=None, rotate=False))
    keys = reg.home / "state" / "a4sx" / "keys"
    assert not (keys / "mesh-join.key").exists() and not (keys / "mesh-join.json").exists()


def test_pairing_output_strips_control_characters_from_server_strings(reg, capsys):
    reg.on("POST", "/auth/cli/start", (200, {"code": "dc_1", "user_code": "AB\x1b[2JCD", "login_url":
                                              f"http://{reg.base}/auth/cli/choose?code=dc_1\x1b]0;pwned\x07",
                                              "expires_in": 60}))
    reg.on("GET", r"/auth/cli/poll\?code=dc_1", (200, {"status": "ok", "token": PAIRING_KEY, "token_type": "library",
                                                       "scopes": ["mesh:join"], "binding": "pairing"}))
    assert amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier=None, rotate=False)) == 0
    text = out_of(capsys)
    assert "\x1b" not in text and "\x07" not in text and "AB[2JCD" in text


def test_a_failed_pairing_start_message_is_cleaned(reg, capsys):
    reg.on("POST", "/auth/cli/start", (503, {"error": {"code": "warming", "message": "busy\x1b[2J now"}}))
    with pytest.raises(SystemExit, match="nothing was stored"):
        amdx.cmd_mesh_pair(ns(base=None, pinned=None, tier=None, rotate=False))
    text = out_of(capsys)
    assert "\x1b" not in text and "busy[2J now" in text


def test_the_confirm_link_shown_is_rebuilt_not_echoed(reg, capsys):
    # urlsplit drops tab/CR/LF, so an answer can pass the shape check and still carry them: show the rebuilt link
    reg.on("POST", f"/meshes/{MESH}/invites", reg.needs_signin(f"http://{reg.base}/meshes/con\nfirm/{CFI}"))
    rc = amdx.cmd_mesh_invite(ns(mesh=MESH, list=False, revoke=None, max_uses=None, expires=None, email=None,
                                 role=None, note=None))
    clean = f"http://{reg.base}/meshes/confirm/{CFI}"
    assert rc == amdx.MESH_EXIT_NEEDS_BROWSER and reg.opened == [clean]
    text = out_of(capsys)
    assert f"\n  {clean}\n" in text and "con\nfirm" not in text


def test_server_strings_in_mesh_output_carry_no_escape_sequences(reg, capsys):
    evil = {**CARD, "name": "ring\x1b[31m", "description": "d\x1b]8;;http://x\x07", "protocol": "p\r\n"}
    reg.on("GET", f"/meshes/{MESH}", (200, evil))
    assert amdx.cmd_mesh_show(ns(mesh=MESH)) == 0
    reg.on("GET", rf"/meshes/{MESH}/members\?.*", (200, {"members": [{"member_id": "mbr_1", "display_name": "x\x1b[2J",
                                                                       "role": "member", "status": "active"}]}))
    assert amdx.cmd_mesh_members(ns(mesh=MESH, status=None)) == 0
    text = out_of(capsys)
    assert "\x1b" not in text and "\x07" not in text and "\r" not in text


@pytest.mark.parametrize("reply,mesh", [
    ({"meshes": None, "scope": {"meshes": [MESH]}, "binding": "pairing"}, None),        # null hides a pin
    ({"binding": None, "scope": {"binding": "pairing"}}, None),
    ({"binding": "pairing", "scope": {"binding": "pairing", "meshes": [MESH]}}, None),  # pin only inside scope
    ({"meshes": [MESH], "scope": {"meshes": [OTHER]}}, MESH),                            # conflicting pins
    ({"meshes": None}, MESH),
    ({"meshes": [MESH], "binding": None}, MESH),
])
def test_null_or_conflicting_pins_are_invalid(reply, mesh):
    r = {"token": PAIRING_KEY, "token_type": "library", "scopes": ["mesh:join"], **reply}
    assert amdx._mesh_pair_reply_ok(r, mesh) is False


def test_matching_pins_in_both_places_are_fine():
    r = {"token": PINNED_KEY, "token_type": "library", "scopes": ["mesh:join"], "meshes": [MESH],
         "scope": {"meshes": [MESH]}}
    assert amdx._mesh_pair_reply_ok(r, MESH) is True


def test_sudo_is_called_by_its_verified_absolute_path(monkeypatch, tmp_path):
    assert amdx.MESH_SUDO == "/usr/bin/sudo"
    src = (ROOT / "cli" / "amdx.py").read_text()
    assert 'Popen(["sudo"' not in src and 'run(["sudo"' not in src and 'which("sudo")' not in src
    fake = tmp_path / "sudo"
    fake.write_text("#!/bin/sh\nexit 0\n")
    os.chmod(fake, 0o755)
    monkeypatch.setattr(amdx, "MESH_SUDO", str(fake))
    problems: list = []
    assert not amdx._mesh_sudo_ok(problems)                    # not setuid (and tmp dirs are not root-only)
    os.chmod(fake, 0o4777)
    problems = []
    assert not amdx._mesh_sudo_ok(problems) and any("writable by your user" in p for p in problems)
    monkeypatch.setattr(amdx, "MESH_SUDO", str(tmp_path / "missing"))
    assert not amdx._mesh_sudo_rule_fixed("/x")


# ---- pnp G7: `mesh invite --public` (a join link) ------------------------------------------------------------
def _inv(**kw):
    d = dict(mesh=MESH, list=False, revoke=None, max_uses=None, expires=None, email=None, role=None, note=None,
             public=False)
    d.update(kw)
    return ns(**d)


def test_invite_public_sends_public_and_hands_over_to_the_browser(reg, capsys):
    reg.on("POST", f"/meshes/{MESH}/invites", reg.needs_signin())
    rc = amdx.cmd_mesh_invite(_inv(public=True, max_uses=500, expires="60d", note="pnp launch"))
    assert rc == amdx.MESH_EXIT_NEEDS_BROWSER
    assert reg.calls[-1].body == {"public": True, "max_uses": 500, "expires_in_s": 60 * 86400, "note": "pnp launch"}


def test_without_public_the_body_never_says_public(reg, capsys):
    reg.on("POST", f"/meshes/{MESH}/invites", reg.needs_signin())
    amdx.cmd_mesh_invite(_inv(max_uses=2))
    assert "public" not in reg.calls[-1].body


@pytest.mark.parametrize("kw", [{"email": "a@b.example"}, {"role": "admin"}])
def test_a_join_link_is_never_bound_or_admin(reg, kw):
    with pytest.raises(SystemExit, match="can't take --email or --role admin. Nothing was created."):
        amdx.cmd_mesh_invite(_inv(public=True, **kw))
    assert reg.paths("POST") == []


def test_a_mesh_without_a_hub_gets_its_own_sentence(reg, capsys):
    reg.on("POST", f"/meshes/{MESH}/invites", (400, {"error": {"code": "bad_field", "message": "bad field",
                                                               "details": {"field": "public", "reason": "no_hub"}}}))
    assert amdx.cmd_mesh_invite(_inv(public=True)) == 1
    text = out_of(capsys)
    assert f"«{MESH}» has no hub right now, so it can't have a join link" in text and "Nothing was created." in text


def test_other_refusals_of_a_join_link_read_as_before(reg, capsys):
    reg.on("POST", f"/meshes/{MESH}/invites", (429, {"error": {"code": "join_link_limit",
                                                               "message": "«m» already has 3 join links. Revoke one first. "
                                                                          "Nothing was changed."}}))
    assert amdx.cmd_mesh_invite(_inv(public=True)) == 1
    assert "join_link_limit: «m» already has 3 join links." in out_of(capsys)
    reg.on("POST", f"/meshes/{MESH}/invites", (400, {"error": {"code": "bad_field", "message": "max_uses",
                                                               "details": {"field": "max_uses"}}}))
    assert amdx.cmd_mesh_invite(_inv(public=True, max_uses=9999)) == 1
    assert "create the invite failed: bad_field" in out_of(capsys)


def test_the_list_marks_join_links(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}/invites", (200, {"invites": [
        {"invite_id": "inv_1", "status": "active", "role": "member", "uses": 7, "max_uses": 5000,
         "expires_at": "2027-02-01T00:00:00Z", "public": True},
        {"invite_id": "inv_2", "status": "active", "role": "member", "uses": 0, "max_uses": 1,
         "expires_at": "2026-12-01T00:00:00Z", "public": "yes"}]}))
    assert amdx.cmd_mesh_invite(_inv(list=True)) == 0
    lines = out_of(capsys).splitlines()
    assert lines[0].endswith("  join link") and not lines[1].endswith("join link")


def test_the_parser_and_completion_know_public(tmp_path):
    out = _run(tmp_path, "mesh", "invite", "--help")
    assert out.returncode == 0 and "--public" in out.stdout and "a join link" in out.stdout
    assert "--note --public --list --revoke" in open(amdx.__file__).read()
