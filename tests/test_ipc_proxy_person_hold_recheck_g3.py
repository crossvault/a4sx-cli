"""G3 (H1 spec review): `a4sx mesh held deliver N` re-checks the sender at the person's approval.

A message the person approves is never delivered when, since it was held, the sender lost the right to reach the
cell: its flow or grant was removed or a local deny added (`refused_rules`), the link it came on is gone (revoked, the
peer paused per spec §35, dropped) or its name now maps to another cell (`sender_gone`), or it expired. Each case on
two real proxies over a real mesh link (the #2130 fixtures), the person's decision made by the real CLI
(`cmd_mesh_held`) over the real PersonHold socket: nothing reaches Claude Code, the sender gets `refused` (`expired`
for the expiry), and the CLI takes its "Not delivered" path. The agent host's protocol keeps its one `refused`."""
from __future__ import annotations

import os
import pathlib
import socket
import sys
import time
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_cli_mesh_held_h1 as cli_h1  # noqa: E402
import test_ipc_proxy_delivery_2130 as d2130  # noqa: E402
import test_ipc_proxy_person_hold_h1 as h1  # noqa: E402

ipc, wait_for, MESH, amdx = d2130.ipc, d2130.wait_for, d2130.MESH, cli_h1.amdx
clean_store, short_tmp, reg, pair = d2130.clean_store, d2130.short_tmp, d2130.reg, d2130.pair   # fixtures

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the person hold is Linux only")

# H4 (v0.12.1 §34.9, §28.1): a sender announcing rcpt_person (this proxy does) hears the release re-check's reason
REFUSED_TEXT = "but when it was released this cell was no longer allowed"   # RCPT_TEXTS["refused_out_of_reach"]
WHY_RULES = "the sender is no longer allowed to reach this cell; the sender is told"
WHY_GONE = "the sender's cell left the mesh or was paused or replaced; the sender is told if it can still be reached"


def _person_hold(b, tmp):
    path = os.path.join(b.p.rt, "hold-g3.sock")
    b.p.host_hold = ipc.PersonHold(b.p, path)
    b.p.host_hold.start()
    kd = tmp / "keys-g3"
    kd.mkdir(mode=0o700)
    b.p.host_hold.publish(str(kd))
    return path, kd


@pytest.fixture
def person(monkeypatch, tmp_path):
    """The person's side: the proxy's caller check lets the test through (H1 tests it on its own), and the CLI finds
    bob's proxy (this process: the PersonHold serves from it, so SO_PEERCRED names it)."""
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: None)
    monkeypatch.setattr(amdx, "_cell_in_session", lambda: False)
    monkeypatch.setattr(amdx, "_hold_tty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")

    def attach(b):
        path, kd = _person_hold(b, tmp_path)
        monkeypatch.setattr(amdx, "_cell_cmd_target",
                            lambda name: {"label": "bob", "key_dir": str(kd), "proxy_pid": os.getpid()})
        return path
    return attach


def _approve():
    """`a4sx mesh held deliver 1`, answered yes: the CLI's exit text (or 0 on success)."""
    try:
        return amdx.cmd_mesh_held(types.SimpleNamespace(action="deliver", n=1, cell=None))
    except SystemExit as e:
        return str(e.code)


def _held_one(a, b, path, body):
    a.send("bob", body)
    items = wait_for(lambda: h1._ask(path, "list")["held"] or None)
    assert items and len(items) == 1
    return items[0]["id"], b.p.host_hold.held[items[0]["id"]]["mid"]


def _link_to(cell, name):
    rt = cell.p.routes.get(cell.p.by_name.get(name))
    return cell.p.links.get(rt["origin"]) if rt else None


def _refused_in(b, mid):
    """bob said `refused` for that message (sent over the link, or `rcpt_unsent` when no link to alice is left)."""
    return [e for e in b.events("outcome") if e.get("dir") == "in" and e.get("msg_id") == mid
            and e.get("status") == "refused"]


def _nothing_delivered(b, body, path):
    time.sleep(0.5)
    assert b.got(body) == []                                    # never in Claude Code
    assert h1._ask(path, "list")["held"] == []                  # and no longer held


# ---- the rules: refused_rules -----------------------------------------------------------------------------------------
def test_a_flow_removed_while_held_is_refused_rules(pair, person):
    a, b = pair()
    path = person(b)
    hid, mid = _held_one(a, b, path, "g3 flow body")
    with b.p.flows.lock:   # the static flow list emptied, as a reload of flows.json without it does
        b.p.flows.entries, b.p.flows.idx = [], ipc._index([])
    assert b.p.flow("alice", "bob") is None
    out = _approve()
    assert out == f"{amdx.PROG}: Not delivered: {WHY_RULES}."
    assert wait_for(lambda: [n for n in a.notices() if REFUSED_TEXT in n])
    assert _refused_in(b, mid) and [e for e in b.events("host_refused") if e["hid"] == hid]
    _nothing_delivered(b, "g3 flow body", path)


def test_a_local_deny_added_while_held_is_refused_rules(pair, person):
    a, b = pair()
    path = person(b)
    _hid, mid = _held_one(a, b, path, "g3 deny body")
    with b.p.flows.lock:   # a4sx mesh deny: the sender's mesh session may not reach this agent (the flow stays)
        b.p.flows.denies = [{"from_aid": b.p.by_name["alice"], "to_aid": b.p.aid}]
    assert _approve() == f"{amdx.PROG}: Not delivered: {WHY_RULES}."
    assert wait_for(lambda: [n for n in a.notices() if REFUSED_TEXT in n])
    assert _refused_in(b, mid)
    _nothing_delivered(b, "g3 deny body", path)


_G = [0]


def _boot_rules(short_tmp, reg, keys, name, peer_aid):
    _G[0] += 1
    d = short_tmp / f"g{_G[0]}"
    d.mkdir()
    c = d2130.Cell(d, name, peer_aid, flows=False)   # no local flows: only the mesh's access rules decide
    c.boot(reg, keys)
    return c


def _set_rules(reg, a, b, rev, bob_bits):
    ai, bi = a.p.mesh.iid, b.p.mesh.iid
    reg.set_grants(MESH, {"mode": "grants", "policy_rev": rev,
                          "cells": {ai: {"attended": True, "peers": {bi[4:]: 63}},
                                    bi: {"attended": True, "peers": {ai[4:]: bob_bits}}}})


@pytest.fixture
def rules_pair(short_tmp, reg):
    made = []

    def make():
        keys = str(short_tmp / "keys")
        ids = {n: ipc.MeshIdentity(ipc.mesh_key_dir(keys, n, MESH)) for n in ("alice", "bob")}
        reg.set_traffic(MESH, "open")
        a = _boot_rules(short_tmp, reg, keys, "alice", ids["bob"].aid)
        b = _boot_rules(short_tmp, reg, keys, "bob", ids["alice"].aid)
        made.extend([a, b])
        assert wait_for(lambda: a.p.by_name.get("bob") and b.p.by_name.get("alice"), timeout=60), "never paired"
        _set_rules(reg, a, b, 2, 63)
        assert wait_for(lambda: a.p.mesh.rules_now() and b.p.mesh.rules_now(), timeout=20)
        assert wait_for(lambda: (a.p.mirrors.get("bob") or {}).get("sock"), timeout=20)
        return a, b

    yield make
    for c in made:
        try:
            c.stop()
        except Exception:
            pass


def test_a_grant_removed_while_held_is_refused_rules(rules_pair, reg, person):
    a, b = rules_pair()
    path = person(b)
    hid, mid = _held_one(a, b, path, "g3 grant body")
    link = b.p.host_hold.held[hid]["link"]
    # bob's rules no longer let alice message it (`in` and `in_named` gone); `out` keeps the link (§26.6)
    bits = ipc.GRANT_OUT | ipc.GRANT_REPLY_TO
    _set_rules(reg, a, b, 3, bits)
    assert wait_for(lambda: ((b.p.mesh.rules_now() or {}).get("peers") or {}).get(a.p.mesh.iid[4:]) == bits,
                    timeout=20)
    assert link.alive and b.p.by_name.get("alice")                # the sender is still there: only the rules say no
    assert _approve() == f"{amdx.PROG}: Not delivered: {WHY_RULES}."
    assert wait_for(lambda: [n for n in a.notices() if REFUSED_TEXT in n])
    assert _refused_in(b, mid)
    _nothing_delivered(b, "g3 grant body", path)


# ---- the sender: sender_gone ------------------------------------------------------------------------------------------
def test_a_sender_revoked_while_held_is_sender_gone(pair, reg, person):
    a, b = pair()
    path = person(b)
    hid, mid = _held_one(a, b, path, "g3 revoked body")
    link = b.p.host_hold.held[hid]["link"]
    reg.revoke(MESH, "instance", a.p.mesh.iid)                    # removed from the mesh
    assert wait_for(lambda: not link.alive, timeout=20)
    assert _approve() == f"{amdx.PROG}: Not delivered: {WHY_GONE}."
    assert wait_for(lambda: _refused_in(b, mid))                  # said (unsent: no link to alice is left)
    _nothing_delivered(b, "g3 revoked body", path)


def test_a_sender_paused_while_held_is_sender_gone(pair, reg, person):
    """Spec §35.3: a pause writes an `instance` revocation entry and drops the cell's peer record."""
    a, b = pair()
    path = person(b)
    hid, mid = _held_one(a, b, path, "g3 paused body")
    link = b.p.host_hold.held[hid]["link"]
    with reg.cond:
        reg.records.pop((MESH, a.p.mesh.iid), None)
    reg.revoke(MESH, "instance", a.p.mesh.iid)
    assert wait_for(lambda: not link.alive, timeout=20)
    assert _approve() == f"{amdx.PROG}: Not delivered: {WHY_GONE}."
    assert wait_for(lambda: _refused_in(b, mid))
    _nothing_delivered(b, "g3 paused body", path)


def test_a_link_dropped_while_held_is_sender_gone(pair, person):
    a, b = pair()
    path = person(b)
    hid, mid = _held_one(a, b, path, "g3 dropped body")
    link = b.p.host_hold.held[hid]["link"]
    link.close("keepalive_timeout")                               # the link it came on is gone
    assert wait_for(lambda: not link.alive)
    assert _approve() == f"{amdx.PROG}: Not delivered: {WHY_GONE}."
    assert wait_for(lambda: _refused_in(b, mid))
    # once alice is linked again, the receipt goes over the new link (it's matched by the message id there)
    assert wait_for(lambda: [n for n in a.notices() if REFUSED_TEXT in n], timeout=30) or \
        [e for e in b.events("outcome") if e.get("msg_id") == mid and e.get("reason") == "rcpt_unsent"]
    _nothing_delivered(b, "g3 dropped body", path)


def test_a_name_now_naming_another_cell_is_sender_gone(pair, person):
    a, b = pair()
    path = person(b)
    _hid, mid = _held_one(a, b, path, "g3 moved body")
    with b.p.lock:   # another cell answers to "alice" now (moved or reused)
        b.p.by_name["alice"] = "I" + "x" * 43
    assert _approve() == f"{amdx.PROG}: Not delivered: {WHY_GONE}."
    assert wait_for(lambda: [n for n in a.notices() if REFUSED_TEXT in n])
    assert _refused_in(b, mid)
    _nothing_delivered(b, "g3 moved body", path)


def test_a_mirror_of_another_session_is_sender_gone(pair, person, monkeypatch):
    a, b = pair()
    path = person(b)
    _held_one(a, b, path, "g3 wrong mirror")
    real = b.p.ensure_mirror
    monkeypatch.setattr(b.p, "ensure_mirror", lambda n: {**real(n), "aid": "I" + "y" * 43})
    assert _approve() == f"{amdx.PROG}: Not delivered: {WHY_GONE}."
    _nothing_delivered(b, "g3 wrong mirror", path)


# ---- the clock: expired -----------------------------------------------------------------------------------------------
def test_a_message_expired_before_the_approval_is_not_delivered(pair, person):
    a, b = pair()
    path = person(b)
    hid, mid = _held_one(a, b, path, "g3 expired body")
    b.p.host_hold.held[hid]["until"] = 0.0                        # its time ran out; the tick hasn't run yet
    out = _approve()
    assert out.startswith(f"{amdx.PROG}: Not delivered: it is no longer held (it expired at")
    assert wait_for(lambda: [n for n in a.notices() if "held for its person's approval and no one decided" in n])
    assert [e for e in b.events("outcome") if e.get("msg_id") == mid and e.get("status") == "expired"]
    _nothing_delivered(b, "g3 expired body", path)


# ---- unchanged where nothing changed ----------------------------------------------------------------------------------
def test_an_unchanged_sender_is_still_delivered(pair, person):
    a, b = pair()
    path = person(b)
    _held_one(a, b, path, "g3 still fine")
    assert _approve() == 0
    assert wait_for(lambda: b.got("g3 still fine"))


def test_the_codes_are_the_person_holds_only(tmp_path):
    """The agent host's protocol (HostHold) keeps its one `refused`; PersonHold says which, else `refused`."""
    p, _said = d2130._stub(tmp_path)
    host_end, proxy_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    hh = ipc.HostHold(p, proxy_end.detach())
    assert [hh._refused(k) for k in ("rules", "gone", "other")] == ["refused"] * 3
    ph = ipc.PersonHold.__new__(ipc.PersonHold)
    assert [ph._refused(k) for k in ("rules", "gone", "other")] == ["refused_rules", "sender_gone", "refused"]
    hh.sock.close()
    host_end.close()


@pytest.mark.parametrize("err,why", [("refused_rules", WHY_RULES), ("sender_gone", WHY_GONE),
                                     ("refused", "the rules no longer let it in; the sender is told")])
def test_the_cli_says_each_code(err, why):
    assert amdx.HOLD_WHY[err] == why
