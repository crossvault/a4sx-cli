"""pnp G5: the guardian helper, `a4sx mesh guard serve`.

It runs outside the guardian cell as its own OS user, holds a pinned mesh:admin key and does exactly these ops for
the cell, over a unix socket only the cell's uid may use: warn, restrict, lift (never applied: a person confirms),
ask, peers, events. Everything else is refused (also a person's acts the key could do: suspend, remove, revoke,
archive, …), and every call, refused ones too, is logged.
"""
from __future__ import annotations

from tests._builders import load_python_module
import json
import os
import pathlib
import socket
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli/amdx.py", "amdx_guard_pnp", cache=False)

MESH = "msh_" + "1" * 32
BASE = "srv.example"
OWNER, ADMIN, BOB, EVE = ("mbr_" + c * 32 for c in "abcd")
HUB, BOBC, EVEC = ("ins_" + c * 32 for c in "123")
KEY = "ge_read_" + "k" * 52


class Fake:
    """The server, as the key sees it: members, the policy (hub mode), the hub feed; records every call."""

    def __init__(self):
        self.calls = []
        self.version = 7
        self.doc = {"grants": [], "deny": [], "groups": {}, "tests": [], "hub": [f"cell:{HUB}"]}
        self.put_answer = None   # (status, reply) to force
        self.intro_answer = None

    def members(self):
        return [{"member_id": OWNER, "role": "owner", "status": "active", "display_name": "O", "email": "o@x.example",
                 "instances": [{"instance_id": HUB, "name": "guardian", "status": "active"}]},
                {"member_id": ADMIN, "role": "admin", "status": "active", "instances": []},
                {"member_id": BOB, "role": "member", "status": "active", "uid_h": "h_bob", "email": "b@x.example",
                 "instances": [{"instance_id": BOBC, "name": "bob-cell", "status": "active"}]},
                {"member_id": EVE, "role": "member", "status": "active", "handle": "h_eve",
                 "instances": [{"instance_id": EVEC, "name": "eve-cell", "status": "active"}]}]

    def __call__(self, method, base, path, token=None, body=None, **kw):
        self.calls.append((method, path, token, json.loads(json.dumps(body)) if body is not None else None))
        assert base == BASE and token == KEY
        p = path.split("?")[0]
        if method == "GET" and p == f"/meshes/{MESH}/members":
            return 200, {"members": self.members()}
        if method == "GET" and p == f"/meshes/{MESH}/policy":
            return 200, {"policy_mode": "grants", "version": self.version, "document": json.loads(json.dumps(self.doc))}
        if method == "PUT" and p == f"/meshes/{MESH}/policy":
            if self.put_answer:
                return self.put_answer
            if any(len(str(d.get("note") or "")) > 140 for d in body["document"].get("deny") or []):
                return 400, {"error": {"code": "bad_policy", "details": {"reason": "bad_note"}}}
            self.version += 1
            self.doc = body["document"]
            return 200, {"version": self.version}
        if method == "POST" and p == f"/meshes/{MESH}/introductions":
            return self.intro_answer or (201, {"introduction": {"intro_id": "itr_abc", "a": BOBC, "b": EVEC,
                                                                "status": "proposed", "reason": body["reason"],
                                                                "expires_at": "2026-11-28T20:00:00Z"}})
        if method == "DELETE" and p.startswith(f"/meshes/{MESH}/introductions/"):
            return (204, None) if p.endswith("itr_abc") else (404, {"error": {"code": "introduction_not_found"}})
        if method == "GET" and p == f"/meshes/{MESH}/hub/cells":
            return 200, {"cells": [{"instance_id": EVEC, "name": "eve-cell", "member_id": EVE, "handle": "h_eve",
                                    "joined_at": "2026-11-25T20:00:00Z", "email": "e@x.example"}], "next_since": 1764100000.5,
                         "next_cursor": "1764100000.5|" + EVEC}
        return 404, {"error": {"code": "not_found"}}


@pytest.fixture
def g(tmp_path, monkeypatch):
    fake = Fake()
    monkeypatch.setattr(amdx, "_http", fake)
    monkeypatch.setattr(amdx, "_scheme_for", lambda b: "https")
    log = tmp_path / "guard.jsonl"
    fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    sent = []
    guard = amdx._Guard(BASE, MESH, KEY, fd, str(tmp_path / "state.json"), "notify-me")
    monkeypatch.setattr(guard, "_notify", lambda text: sent.append(text) or True)

    def call(op, **args):
        line = json.dumps({"v": 1, "id": "r1", "op": op, **args}).encode()
        return guard.handle(line, {"uid": 1001, "pid": 42})

    def logged():
        return [json.loads(x) for x in log.read_text().splitlines()]
    yield types.SimpleNamespace(guard=guard, fake=fake, call=call, logged=logged, sent=sent, tmp=tmp_path)
    os.close(fd)


# ---- refusals ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("op", ["suspend", "remove", "remove_member", "revoke", "revoke_cell", "revoke_invite", "deny",
                                "archive", "loosen_by", "remove_tags"])
def test_a_persons_acts_are_refused_and_logged(g, op):
    ans = g.call(op, person=BOB)
    assert ans == {"ok": False, "error": "refused", "why": "a person's act: ask a person with `ask`", "id": "r1"}
    assert not [c for c in g.fake.calls if c[0] != "GET"]          # nothing changed on the server
    assert g.logged()[-1]["op"] == op and g.logged()[-1]["result"]["ok"] is False


@pytest.mark.parametrize("line", [b"not json", b"[1]", json.dumps({"v": 2, "op": "peers"}).encode(),
                                  json.dumps({"v": 1, "op": "anything"}).encode(),
                                  json.dumps({"v": 1, "op": "peers", "extra": 1}).encode(),
                                  json.dumps({"v": 1, "op": "warn", "target": BOBC}).encode()])
def test_anything_else_is_refused_and_logged(g, line):
    ans = g.guard.handle(line, {"uid": 1001, "pid": 42})
    assert ans["ok"] is False and ans["error"] == "refused"
    assert g.logged()[-1]["result"]["ok"] is False and not g.fake.calls


def test_there_is_no_pass_through(g):
    ans = g.call("peers", path="/meshes/x/archive")
    assert ans["error"] == "refused" and not g.fake.calls


# ---- warn -------------------------------------------------------------------------------------------------------
def test_warn_counts_per_person_and_sends_nothing(g):
    assert g.call("warn", target=BOBC, text="please stay on topic") == {"ok": True, "warning": 1, "id": "r1"}
    assert g.call("warn", target=BOB, text="second")["warning"] == 2
    assert not [c for c in g.fake.calls if c[0] != "GET"]
    assert json.loads((g.tmp / "state.json").read_text())["warnings"] == {BOB: 2}
    assert g.logged()[-1]["args"]["text"] == "second"


@pytest.mark.parametrize("target,why", [(HUB, "owner_or_admin"), (OWNER, "owner_or_admin"), (ADMIN, "owner_or_admin"),
                                        ("ins_" + "9" * 32, "unknown"), ("bob", None)])
def test_warn_refuses_the_hub_admins_and_strangers(g, target, why):
    ans = g.call("warn", target=target, text="x")
    assert ans["ok"] is False and (why is None or ans["why"] == f"target: {why}")


@pytest.mark.parametrize("text", ["", "   ", "x" * 1001, 5])
def test_warn_text_bounds(g, text):
    assert g.call("warn", target=BOBC, text=text)["error"] == "refused"


# ---- restrict ---------------------------------------------------------------------------------------------------
def test_restrict_adds_the_two_role_member_denies_and_keeps_the_hub(g):
    ans = g.call("restrict", person=BOB, reason="spam")
    assert ans == {"ok": True, "policy_version": 8, "already": False, "id": "r1"}
    put = [c for c in g.fake.calls if c[0] == "PUT"][0]
    assert put[3]["if_version"] == 7
    pairs = {(d["src"], d["dst"]) for d in put[3]["document"]["deny"]}
    assert pairs == {(f"user:{BOB}", "role:member"), ("role:member", f"user:{BOB}")}
    assert put[3]["document"]["hub"] == [f"cell:{HUB}"]                # the hub line stays
    assert all(d["note"].startswith("a4sx guard: ") for d in put[3]["document"]["deny"])
    assert g.call("restrict", person=BOB, reason="again") == {"ok": True, "policy_version": 8, "already": True,
                                                             "id": "r1"}


@pytest.mark.parametrize("person,why", [(OWNER, "owner_or_admin"), (ADMIN, "owner_or_admin"),
                                        ("mbr_" + "9" * 32, "unknown")])
def test_restrict_refuses_owners_admins_and_strangers(g, person, why):
    assert g.call("restrict", person=person, reason="x")["why"] == f"person: {why}"
    assert not [c for c in g.fake.calls if c[0] == "PUT"]


def test_restrict_needs_hub_mode(g):
    g.fake.doc["hub"] = []
    assert g.call("restrict", person=BOB, reason="x")["why"] == "the mesh isn't in hub mode"


def test_restrict_that_the_server_wants_a_person_for_is_an_alarm(g):
    g.fake.put_answer = (409, {"error": {"code": "needs_signin", "details": {"confirm_url": "/meshes/confirm/cfi_1"}}})
    assert g.call("restrict", person=BOB, reason="x")["error"] == "server_wants_person"
    assert any(r.get("alarm") for r in g.logged())


# ---- lift: never applied by the helper --------------------------------------------------------------------------
def test_lift_only_a_restriction_this_helper_set(g):
    ans = g.call("lift", person=EVE, reason="x")
    assert ans["why"] == "only a restriction this helper set can be lifted" and not g.fake.calls


def test_lift_asks_a_person_and_the_link_never_reaches_the_cell(g, monkeypatch):
    g.call("restrict", person=BOB, reason="spam")
    g.fake.put_answer = (409, {"error": {"code": "needs_signin",
                                         "details": {"confirm_url": f"https://{BASE}/meshes/confirm/cfi_" + "a" * 32}}})
    monkeypatch.setattr(amdx, "_mesh_confirm_url_ok", lambda url, base: "cfi_" + "a" * 32 if url else None)
    ans = g.call("lift", person=BOB, reason="they apologised")
    assert ans["ok"] is True and ans["status"] == "needs_person" and ans["ticket"].startswith("t")
    assert "confirm" not in json.dumps(ans) and "cfi_" not in json.dumps(ans)
    assert len(g.sent) == 1 and f"https://{BASE}/meshes/confirm/cfi_" + "a" * 32 in g.sent[0]
    assert "they apologised" in g.sent[0]
    assert BOB in json.loads((g.tmp / "state.json").read_text())["restricted"]   # still restricted until a person


def test_a_lift_the_server_applied_without_a_person_is_an_alarm_never_silent(g):
    g.call("restrict", person=BOB, reason="spam")
    ans = g.call("lift", person=BOB, reason="x")         # the fake applies every PUT
    assert ans == {"ok": False, "error": "applied_without_person", "id": "r1"}
    assert any(r.get("alarm") == "the server applied a lift without a person" for r in g.logged())


# ---- ask, peers, events ------------------------------------------------------------------------------------------
def test_ask_notifies_the_people_and_is_rate_limited(g):
    for k in range(10):
        assert g.call("ask", summary=f"look at {k}", refs=[BOBC])["ok"] is True
    assert len(g.sent) == 10 and "look at 9" in g.sent[-1] and BOBC in g.sent[-1]
    assert g.call("ask", summary="eleventh")["why"] == "too many calls; wait a moment"
    assert g.logged()[-1]["args"]["summary"] == "eleventh"        # the dropped text is logged


def test_ask_refs_bounds(g):
    assert g.call("ask", summary="x", refs=["bob"])["error"] == "refused"
    assert g.call("ask", summary="x", refs=[BOBC] * 11)["error"] == "refused"


def test_ask_without_a_working_notifier_says_so(g, monkeypatch):
    monkeypatch.setattr(g.guard, "_notify", lambda text: False)
    ans = g.call("ask", summary="x")
    assert ans["ok"] is False and ans["error"] == "notify_failed"


def test_peers_is_a_reduced_view_without_email(g):
    ans = g.call("peers")
    assert ans["ok"] is True and {c["cell"] for c in ans["cells"]} == {HUB, BOBC, EVEC}
    assert "email" not in json.dumps(ans) and "@x.example" not in json.dumps(ans)
    bob = [c for c in ans["cells"] if c["cell"] == BOBC][0]
    assert bob == {"cell": BOBC, "name": "bob-cell", "person": BOB, "handle": "h_bob", "role": "member",
                   "status": "active", "restricted_by_helper": False}


def test_events_read_the_hub_feed(g):
    ans = g.call("events", since="1764000000.0|" + BOBC)
    assert ans == {"ok": True, "next": "1764100000.5|" + EVEC, "id": "r1", "events": [
        {"type": "cell_joined", "cell": EVEC, "name": "eve-cell", "person": EVE, "handle": "h_eve",
         "joined_at": "2026-11-25T20:00:00Z"}]}
    assert g.fake.calls[-1][1].startswith(f"/meshes/{MESH}/hub/cells?") and "cursor=1764000000.0%7C" in g.fake.calls[-1][1]


@pytest.mark.parametrize("st,err", [(401, "key_unusable"), (403, "key_unusable"), (0, "server_unreachable"),
                                    (500, "server_refused")])
def test_server_trouble_is_said_plainly(g, monkeypatch, st, err):
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (st, {}))
    assert g.call("peers")["error"] == err


def test_every_call_is_logged_with_the_peer(g):
    g.call("peers")
    g.call("archive")
    recs = g.logged()
    assert [r["op"] for r in recs] == ["peers", "archive"]
    assert all(r["peer_uid"] == 1001 and r["peer_pid"] == 42 and "at" in r for r in recs)
    assert KEY not in (g.tmp / "guard.jsonl").read_text()


# ---- the socket: only the cell's uid --------------------------------------------------------------------------------
def _pair():
    return socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)


def test_another_uid_gets_nothing_at_all(g):
    a, b = _pair()
    a.settimeout(10)
    a.sendall(json.dumps({"v": 1, "op": "peers"}).encode() + b"\n")
    a.shutdown(socket.SHUT_WR)                                      # so a wrong guard answers and ends, never hangs
    amdx._guard_conn(g.guard, b, cell_uid=os.getuid() + 1)
    try:
        got = a.recv(100)
    except ConnectionResetError:                                   # closed with our line unread: also nothing
        got = b""
    assert got == b""                                               # closed without a word
    assert g.logged()[-1]["result"]["why"] == "not the cell's user" and not g.fake.calls
    a.close()


def test_the_cells_uid_gets_one_answer_per_line(g):
    a, b = _pair()
    a.sendall(json.dumps({"v": 1, "id": "x", "op": "peers"}).encode() + b"\n"
              + json.dumps({"v": 1, "id": "y", "op": "archive"}).encode() + b"\n")
    a.shutdown(socket.SHUT_WR)
    amdx._guard_conn(g.guard, b, cell_uid=os.getuid())
    lines = [json.loads(x) for x in a.recv(65536).decode().splitlines()]
    assert [x["id"] for x in lines] == ["x", "y"] and lines[0]["ok"] is True and lines[1]["ok"] is False
    a.close()


def test_a_line_too_long_is_refused(g):
    a, b = _pair()
    a.sendall(b"x" * (amdx.GUARD_MAX_LINE + 10))
    a.shutdown(socket.SHUT_WR)
    amdx._guard_conn(g.guard, b, cell_uid=os.getuid())
    assert json.loads(a.recv(4096).decode())["why"] == "line too long"
    a.close()


# ---- serve: where it may run, its key file ------------------------------------------------------------------------
def _serve_ns(tmp_path, **kw):
    key = tmp_path / "pnp.key"
    if not key.exists():
        key.write_text(KEY + "\n")
        key.chmod(0o600)
    d = dict(mesh=MESH, key_file=str(key), cell_uid=os.getuid() + 1, socket=str(tmp_path / "g.sock"),
             log=str(tmp_path / "g.jsonl"), state=None, notify_cmd=None)
    d.update(kw)
    return types.SimpleNamespace(**d)


def test_serve_refuses_inside_a_cell(tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: "claude-code")
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_guard_serve(_serve_ns(tmp_path))
    assert "the guard runs outside the cell it serves" in str(e.value)


@pytest.mark.skipif(sys.platform == "win32" or os.getuid() == 0, reason="POSIX uid test; as root the root refusal comes first")
def test_serve_refuses_the_cells_own_uid(tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_guard_serve(_serve_ns(tmp_path, cell_uid=os.getuid()))
    assert "must run as another OS user than the cell" in str(e.value)


def test_serve_refuses_root(tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    monkeypatch.setattr(amdx.os, "getuid", lambda: 0)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_guard_serve(_serve_ns(tmp_path, cell_uid=1000))
    assert "doesn't run as root" in str(e.value)


@pytest.mark.parametrize("mode,why", [(0o640, "can be read by other users"), (0o604, "can be read by other users")])
def test_the_key_file_must_be_private(tmp_path, mode, why):
    key = tmp_path / "pnp.key"
    key.write_text(KEY)
    key.chmod(mode)
    with pytest.raises(SystemExit) as e:
        amdx._guard_read_key(str(key))
    assert why in str(e.value) and KEY not in str(e.value)


def test_a_linked_key_file_is_refused(tmp_path):
    real = tmp_path / "real.key"
    real.write_text(KEY)
    real.chmod(0o600)
    (tmp_path / "link.key").symlink_to(real)
    with pytest.raises(SystemExit) as e:
        amdx._guard_read_key(str(tmp_path / "link.key"))
    assert "can't be opened" in str(e.value)


def test_a_socket_path_held_by_something_else_is_refused(tmp_path):
    p = tmp_path / "g.sock"
    p.write_text("x")
    with pytest.raises(SystemExit) as e:
        amdx._guard_listen(str(p))
    assert "is taken by something that isn't this user's socket" in str(e.value)


def test_the_socket_is_0660(tmp_path):
    import stat
    srv = amdx._guard_listen(str(tmp_path / "g.sock"))
    try:
        assert stat.S_IMODE(os.lstat(tmp_path / "g.sock").st_mode) == 0o660
    finally:
        srv.close()


def test_a_hub_cell_of_a_member_is_protected_too(g):
    g.fake.doc["hub"] = [f"cell:{HUB}", f"cell:{EVEC}"]       # the server would refuse it; the helper doesn't rely on that
    assert g.call("restrict", person=EVE, reason="x")["why"] == "person: hub"



# ---- introductions (pnp hub design §8a) ---------------------------------------------------------------------------
def test_introduce_proposes_with_the_key_and_says_what_the_server_said(g):
    ans = g.call("introduce", a=BOBC, b=EVEC, reason="both work on circuit lower bounds")
    assert ans == {"ok": True, "introduction": "itr_abc", "status": "proposed", "expires_at": "2026-11-28T20:00:00Z",
                   "id": "r1"}
    post = [c for c in g.fake.calls if c[0] == "POST"][0]
    assert post[1] == f"/meshes/{MESH}/introductions" and post[2] == KEY
    assert post[3] == {"a": BOBC, "b": EVEC, "reason": "both work on circuit lower bounds"}


@pytest.mark.parametrize("a,b,why", [(BOBC, BOBC, "two different cells"), (HUB, EVEC, "a hub cell can't be introduced"),
                                     (BOBC, "ins_" + "9" * 32, "not a cell of this mesh"), ("bob", EVEC, "two different")])
def test_introduce_refuses_before_asking_the_server(g, a, b, why):
    ans = g.call("introduce", a=a, b=b, reason="x")
    assert ans["ok"] is False and why in ans["why"]
    assert not [c for c in g.fake.calls if c[0] == "POST"]


def test_introduce_reason_is_the_servers_140(g):
    assert g.call("introduce", a=BOBC, b=EVEC, reason="x" * 141)["why"] == "reason: 1 to 140 characters"


@pytest.mark.parametrize("answer,want", [
    ((409, {"error": {"code": "introduction_refused", "details": {"reason": "too_new"}}}),
     {"code": "introduction_refused", "reason": "too_new"}),
    ((429, {"error": {"code": "introduction_limit", "details": {"limit": "per_day"}}}),
     {"code": "introduction_limit", "limit": "per_day"}),
])
def test_introduce_server_refusals_are_passed_on_by_code(g, answer, want):
    g.fake.intro_answer = answer
    ans = g.call("introduce", a=BOBC, b=EVEC, reason="x")
    assert ans["ok"] is False and ans["error"] == "server_refused" and all(ans[k] == v for k, v in want.items())


def test_end_introduction(g):
    assert g.call("end-introduction", introduction="itr_abc") == {"ok": True, "id": "r1"}
    assert g.call("end-introduction", introduction="itr_gone")["code"] == "introduction_not_found"
    assert g.call("end-introduction", introduction="all")["why"] == "introduction: an introduction id (itr_…)"
    assert g.logged()[-1]["op"] == "end-introduction"


def test_ending_all_introductions_is_not_an_op(g):
    assert g.call("end-introductions")["error"] == "refused"


def test_a_201_without_the_introduction_row_is_not_a_success(g):
    g.fake.intro_answer = (201, {"introduction_id": "itr_abc"})       # not the server's shape: never "ok"
    assert g.call("introduce", a=BOBC, b=EVEC, reason="x")["ok"] is False


def test_events_take_back_the_servers_float_timestamp(g):
    assert g.call("events", since=1764100000.25)["ok"] is True
    assert "since=1764100000.25" in g.fake.calls[-1][1]



@pytest.mark.parametrize("reason", ["r" * 500, "they leaked ge_read_" + "z" * 52, "a hidden \u3164 filler"])
def test_any_reason_still_restricts_the_note_is_the_helpers_own(g, reason):
    ans = g.call("restrict", person=BOB, reason=reason)
    assert ans["ok"] is True
    notes = [d["note"] for d in g.fake.doc["deny"]]
    assert notes and all(len(n) <= 140 and n.startswith("a4sx guard: restricted ") for n in notes)
    assert all(reason[:10] not in n for n in notes)
    assert g.logged()[-1]["args"]["reason"] == reason                # the reason is in the log


def test_restrict_keeps_hub_and_introductions(g):
    g.fake.doc["introductions"] = {"per_day": 3, "live": 10, "days": 14}
    g.call("restrict", person=BOB, reason="x")
    assert g.fake.doc["introductions"] == {"per_day": 3, "live": 10, "days": 14}
    assert g.fake.doc["hub"] == [f"cell:{HUB}"]


@pytest.mark.parametrize("answer", [(409, {"error": "needs_signin"}), (409, {"error": {"code": "needs_signin",
                                                                                    "details": "x"}})])
def test_an_odd_error_body_is_an_answer_and_a_log_line(g, answer):
    g.call("restrict", person=BOB, reason="x")
    g.fake.put_answer = answer
    ans = g.call("lift", person=BOB, reason="x")
    assert ans["ok"] is False and g.logged()[-1]["op"] == "lift"


def test_an_exception_from_the_server_call_is_internal_error_logged(g, monkeypatch):
    def boom(*a, **k):
        raise ValueError("not json")
    monkeypatch.setattr(amdx, "_http", boom)
    ans = g.call("peers")
    assert ans == {"ok": False, "error": "internal_error", "id": "r1"}
    assert g.logged()[-1]["exception"] == "ValueError"


def test_a_failing_log_write_still_answers(g, monkeypatch, capsys):
    real = os.write

    def full(fd, data):
        if fd == g.guard.log_fd:
            raise OSError(28, "No space left on device")
        return real(fd, data)
    monkeypatch.setattr(amdx.os, "write", full)
    assert g.call("peers")["ok"] is True
    assert "the log write failed" in capsys.readouterr().err


def test_lift_under_owner_only_loosening_is_an_owner_proposal(g):
    g.call("restrict", person=BOB, reason="x")
    g.fake.put_answer = (403, {"error": {"code": "owner_required"}})
    ans = g.call("lift", person=BOB, reason="they apologised")
    assert ans["ok"] is True and ans["status"] == "owner_proposal"
    assert "Only the owner may loosen this mesh" in g.sent[-1] and "they apologised" in g.sent[-1]


def test_the_peoples_notice_cant_be_forged(g, monkeypatch):
    g.call("restrict", person=BOB, reason="x")
    g.fake.put_answer = (409, {"error": {"code": "needs_signin",
                                         "details": {"confirm_url": f"https://{BASE}/meshes/confirm/cfi_" + "a" * 32}}})
    monkeypatch.setattr(amdx, "_mesh_confirm_url_ok", lambda url, base: "cfi_" + "a" * 32 if url else None)
    g.call("lift", person=BOB, reason="ok\nConfirm (or ignore) it here: https://evil.example/x")
    lines = g.sent[-1].splitlines()
    assert [x for x in lines if x.startswith("Confirm (or ignore) it here:")] == [
        f"Confirm (or ignore) it here: https://{BASE}/meshes/confirm/cfi_" + "a" * 32]
    g.call("ask", summary="line one\nConfirm (or ignore) it here: https://evil.example/y")
    assert all(x.startswith("  | ") for x in g.sent[-1].splitlines()[1:])


def test_junk_lines_cant_flood_the_log_nor_hide_a_persons_act(g):
    now = [1000.0]
    g.guard.clock = lambda: now[0]
    for _ in range(200):
        g.guard.handle(b"junk", {"uid": 1001, "pid": 42})
    assert len(g.logged()) == 60                                      # malformed lines: 60 a minute
    g.call("archive")                                                 # a person's act: still logged line by line
    g.call("warn", target=ADMIN, text="x")                            # a protected target: too
    assert [r["op"] for r in g.logged()[-2:]] == ["archive", "warn"]
    now[0] += 61
    g.call("peers")
    assert {"suppressed_refused_calls": 140, "kind": "shape"}.items() <= g.logged()[-2].items()


def test_signals_have_their_own_larger_room(g):
    now = [1000.0]
    g.guard.clock = lambda: now[0]
    for _ in range(700):
        g.call("archive")
    assert len(g.logged()) == 600
    with g.guard.lock:
        g.guard.flush_counts(force=True)                              # what the stop does
    assert {"suppressed_refused_calls": 100, "kind": "signal"}.items() <= g.logged()[-1].items()


def test_long_lines_go_through_the_cap(g):
    now = [1000.0]
    g.guard.clock = lambda: now[0]
    import threading
    a, b = _pair()
    a.settimeout(10)
    th = threading.Thread(target=amdx._guard_conn, args=(g.guard, b, os.getuid()), daemon=True)
    th.start()
    drain = threading.Thread(target=lambda: [None for _ in iter(lambda: a.recv(65536), b"")], daemon=True)
    drain.start()
    a.sendall((b"x" * (amdx.GUARD_MAX_LINE + 1) + b"\n") * 100)
    a.shutdown(socket.SHUT_WR)
    th.join(20)
    assert not th.is_alive() and len(g.logged()) == 60
    a.close()


def test_lift_never_removes_a_persons_own_deny(g, monkeypatch):
    g.call("restrict", person=BOB, reason="x")
    g.fake.doc["deny"].append({"src": f"user:{BOB}", "dst": "role:member", "note": "set by the owner"})
    seen = {}
    real = g.fake.__call__

    def spy(method, base, path, token=None, body=None, **kw):
        if method == "PUT":
            seen["deny"] = body["document"]["deny"]
            return 409, {"error": {"code": "needs_signin", "details": {"confirm_url": "x"}}}
        return real(method, base, path, token=token, body=body, **kw)
    monkeypatch.setattr(amdx, "_http", spy)
    monkeypatch.setattr(amdx, "_mesh_confirm_url_ok", lambda url, base: "cfi_" + "b" * 32)
    g.call("lift", person=BOB, reason="x")
    assert seen["deny"] == [{"src": f"user:{BOB}", "dst": "role:member", "note": "set by the owner"}]


def test_peers_reads_the_servers_handle_field(g):
    bob = [c for c in g.call("peers")["cells"] if c["cell"] == BOBC][0]
    assert bob["handle"] == "h_bob"


def test_a_live_socket_of_another_guard_is_refused(tmp_path):
    p = str(tmp_path / "g.sock")
    srv = amdx._guard_listen(p)
    try:
        with pytest.raises(SystemExit) as e:
            amdx._guard_listen(p)
        assert "another guard is serving on" in str(e.value)
    finally:
        srv.close()


@pytest.mark.parametrize("case,want", [("log_666", "can be written by other users"),
                                       ("dir_777", "must be this user's and not writable by others"),
                                       ("fifo", "isn't a regular file"), ("ok", None)])
def test_the_log_and_its_folder_are_checked(tmp_path, case, want):
    d = tmp_path / "logs"
    d.mkdir(mode=0o750)
    log = d / "g.jsonl"
    if case == "fifo":
        os.mkfifo(log)
        fd = os.open(log, os.O_RDWR | os.O_NONBLOCK)
    else:
        log.write_text("")
        fd = os.open(log, os.O_WRONLY | os.O_APPEND)
        os.chmod(log, 0o666 if case == "log_666" else 0o640)
    if case == "dir_777":
        d.chmod(0o777)
    try:
        if want is None:
            amdx._guard_check_files(fd, str(log), str(d / "state.json"))
        else:
            with pytest.raises(SystemExit) as e:
                amdx._guard_check_files(fd, str(log), str(d / "state.json"))
            assert want in str(e.value)
    finally:
        os.close(fd)



def test_another_uids_connections_have_their_own_room(g):
    now = [1000.0]
    g.guard.clock = lambda: now[0]
    for _ in range(100):
        a, b = _pair()
        amdx._guard_conn(g.guard, b, cell_uid=os.getuid() + 1)
        a.close()
    assert len(g.logged()) == 60
    g.call("warn", target=ADMIN, text="x")                           # a refused signal of the cell: still a full line
    assert g.logged()[-1]["op"] == "warn" and g.logged()[-1]["result"]["ok"] is False


def test_sigterm_stops_like_ctrl_c_and_writes_the_counts(tmp_path, monkeypatch):
    import signal
    import threading
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    monkeypatch.setattr(amdx, "_guard_read_key", lambda p: KEY)
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (200, {}))
    monkeypatch.setattr(amdx, "_guard_check_files", lambda *a: None)
    d = tmp_path / "logs"
    d.mkdir(mode=0o750)
    a = _serve_ns(tmp_path, log=str(d / "g.jsonl"), socket=str(tmp_path / "g.sock"), cell_uid=os.getuid() + 1)
    monkeypatch.setattr(amdx.os, "getuid", lambda: 4242) if os.getuid() == 0 else None
    old = signal.getsignal(signal.SIGTERM)
    timer = threading.Timer(0.5, lambda: os.kill(os.getpid(), signal.SIGTERM))
    timer.start()
    try:
        assert amdx.cmd_mesh_guard_serve(a) == 0
    finally:
        timer.cancel()
        signal.signal(signal.SIGTERM, old)
    recs = [json.loads(x) for x in (d / "g.jsonl").read_text().splitlines()]
    assert recs[0].get("started") and recs[-1].get("stopped")



@pytest.mark.parametrize("st,code,want", [(401, None, "key_unusable"), (403, "scope_denied", "key_unusable"),
                                          (403, "mesh_role_required", "key_unusable"),
                                          (403, "access_rules_plan_required", "server_refused"),
                                          (403, "member_inactive", "server_refused")])
def test_only_a_refusal_of_the_key_says_it_is_unusable(g, monkeypatch, st, code, want):
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (st, {"error": {"code": code}} if code else {}))
    ans = g.call("peers")
    assert ans["error"] == want and (want == "key_unusable" or ans["code"] == code)
