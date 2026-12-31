"""A full peer list that shrinks sharply right after a registry restart is held once: a
restarted registry serves a near-empty FULL list (`full: true`) until the cells re-publish, and the proxy used to drop
every record with it. Now, only with a restart signal (the warming gate opened again, or a peers poll got no answer,
within MESH_PEERS_WARM_RECENT_S) and more than half of our records missing, the missing records are kept, held for at
most one more full list (asked again without the cursor after peers_shrink_recheck_s) or peers_shrink_hold_s (330 s),
whichever comes first. A resync's full list (no restart, §26.6) is applied at once; a `removed` entry and a revocation
still apply at once."""
from __future__ import annotations

import pathlib
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import MESH, ipc, link_between, nodes, rec_of, wait_for  # noqa: E402,F401
from test_ipc_proxy_mesh import clean_store, reg  # noqa: E402,F401  (fixtures)

def future():
    """Ten minutes from NOW, read at each call: a constant taken at import expired in long suites (12-09: these tests
    ran >10 min after collection, every record was past expires_at, and the held peers were dropped as expired)."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 600))


def iid_of(c):
    return "ins_" + c * 32


def mk(c, **kw):
    return dict({"mesh_id": MESH, "instance_id": iid_of(c), "aid": "I" + c * 43, "name": "p" + c,
                 "pop_spki_s256": "A" * 43, "candidates": [], "relay_for_mesh": False, "seq": 1,
                 "expires_at": future()}, **kw)


def full(*cs, cursor="c", **kw):
    return dict({"peers": [mk(c) for c in cs], "removed": [], "cursor": cursor, "full": True}, **kw)


def diff(*cs, removed=(), cursor="c"):
    return {"peers": [mk(c) for c in cs], "removed": [{"mesh_id": MESH, "instance_id": iid_of(c)} for c in removed],
            "cursor": cursor}


def scripted(nodes, answers, **timing):
    a = nodes("alice", listen=False, start=False, wants=False, timing=timing)
    a.iid = "ins_" + "0" * 32
    a.token_claims = None
    paths = []

    def call(_m, path, **_k):
        paths.append(path)
        nxt = answers.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return 200, nxt
    a._call = call
    return a, paths


def cut():
    """No answer at all: the long-poll a registry restart cut (MeshError, status 0)."""
    e = ipc.MeshError("unreachable", "unreachable")
    e.status = 0
    return e


def poll_all(a, n):
    for _ in range(n):
        try:
            a.poll_peers()
        except ipc.MeshError:
            pass


def ev(a, kind):
    return a.host.ev(kind)


SIX = "123456"


# ---- the shrink rule ---------------------------------------------------------------------------------------------
def test_a_sharply_shrunk_full_list_is_held_and_the_real_one_restores(nodes):
    a, paths = scripted(nodes, [full(*SIX, cursor="b1.6"), cut(), full("1", cursor="b2.1"), diff("2", cursor="b2.2"),
                                full(*SIX, cursor="b2.6")])
    a.poll_peers()
    assert set(a.peers) == {iid_of(c) for c in SIX}
    poll_all(a, 2)                                   # the registry restarted: cut, then one record of six listed
    assert set(a.peers) == {iid_of(c) for c in SIX}  # the five missing are kept
    assert ev(a, "peers_full_shrink_held") == [{"held": 5, "had": 6, "listed": 1}]
    assert a.peers_hold["iids"] == {iid_of(c) for c in "23456"}
    assert a.peers_cursor == "b2.1"                  # the new run's cursor is taken
    a.poll_peers()                                   # a diff: "2" re-published, so it is live (no longer held)
    assert "since=b2.1" in paths[-1]
    assert a.peers_hold["iids"] == {iid_of(c) for c in "3456"}
    a.peers_hold["at"] -= a.timing["peers_shrink_recheck_s"]   # the re-check is due
    a.poll_peers()
    assert "since=" not in paths[-1]                 # asked without the cursor: a full list again
    assert set(a.peers) == {iid_of(c) for c in SIX} and a.peers_hold is None
    assert ev(a, "peers_full_shrink_rechecked") == [{"held": 4, "dropped": 0}]


def test_a_shrink_the_recheck_confirms_is_applied(nodes):
    a, paths = scripted(nodes, [full(*SIX), cut(), full("1"), full("1", "2")])
    poll_all(a, 3)
    assert len(a.peers) == 6
    a.peers_hold["at"] -= a.timing["peers_shrink_recheck_s"]
    a.poll_peers()                                   # the re-check: still shrunk, so it stands (never held twice)
    assert "since=" not in paths[-1]
    assert set(a.peers) == {iid_of("1"), iid_of("2")} and a.peers_hold is None
    assert ev(a, "peers_full_shrink_rechecked") == [{"held": 5, "dropped": 4}]


def test_the_hold_is_bounded_one_more_full_list_or_the_hold_time(nodes):
    # one more full list, even one asked before the re-check is due (a resume's): applied as it comes
    a, _ = scripted(nodes, [full(*SIX), cut(), full("1"), full()])
    poll_all(a, 3)
    assert len(a.peers) == 6
    a.poll_peers(wait=0)
    assert a.peers == {} and a.peers_hold is None
    # no answer to the re-check (the registry away again): the held records go after peers_shrink_hold_s
    b, _ = scripted(nodes, [full(*SIX), cut(), full("1")])
    poll_all(b, 3)
    b.prune_peers()
    assert len(b.peers) == 6                         # not yet
    b.peers_hold["at"] -= b.timing["peers_shrink_hold_s"]
    b.prune_peers()
    assert set(b.peers) == {iid_of("1")} and b.peers_hold is None
    assert ev(b, "peers_full_shrink_expired") == [{"dropped": 5}]


def test_a_long_poll_during_a_hold_never_waits_past_the_recheck(nodes):
    a, paths = scripted(nodes, [full(*SIX), cut(), full("1", cursor="x"), diff(cursor="y")],
                        peers_wait_s=25, peers_shrink_recheck_s=150.0)
    poll_all(a, 3)
    a.peers_hold["at"] -= 148
    a.poll_peers()
    assert "wait=2&" in paths[-1] and "since=x" in paths[-1]


def test_a_removed_entry_during_the_hold_applies_at_once(nodes):
    a, _ = scripted(nodes, [full(*SIX), cut(), full("1"), diff(removed="3")])
    poll_all(a, 4)
    assert iid_of("3") not in a.peers and iid_of("3") not in a.peers_hold["iids"]
    assert len(a.peers) == 5


def test_a_revoked_instance_never_stays_held(nodes):
    a, _ = scripted(nodes, [full(*SIX), cut(), full("1")])
    poll_all(a, 3)
    now = int(time.time())
    a.lists[MESH] = {"exp": now + 900, "seq": 2, "entries": [{"kind": "instance", "id": iid_of("4"), "at": now}],
                     "mesh_status": "active"}
    a._drop_revoked_held()
    assert iid_of("4") not in a.peers and len(a.peers) == 5
    assert ev(a, "peers_held_revoked") == [{"dropped": 1}]
    # any `instance` entry counts (a record carries no token iat): an old one from a pause the cell resumed from too
    a.lists[MESH]["entries"].append({"kind": "instance", "id": iid_of("5"), "at": now - 3600})
    a._drop_revoked_held()
    assert iid_of("5") not in a.peers and iid_of("6") in a.peers


def test_a_resync_full_list_without_a_restart_is_applied_at_once(nodes):
    """§26.6: the grants kill switch, the first preset->grants switch or a large view change answers a same-run cursor
    with `full: true` and no `removed`: every other name and address goes at once."""
    a, paths = scripted(nodes, [full(*SIX, cursor="b1.6"), full("1", cursor="b1.7")])
    a.poll_peers()
    a.poll_peers()
    assert "since=b1.6" in paths[-1]
    assert set(a.peers) == {iid_of("1")} and a.peers_hold is None and not ev(a, "peers_full_shrink_held")
    a2, _ = scripted(nodes, [full("1", "2", "3"), full()])   # a small mesh too
    a2.poll_peers()
    a2.poll_peers()
    assert a2.peers == {} and a2.peers_hold is None


def test_half_gone_after_a_restart_is_applied(nodes):
    b, _ = scripted(nodes, [full(*SIX), cut(), full("1", "2", "3")])   # half gone: no restart's signature
    poll_all(b, 3)
    assert len(b.peers) == 3 and b.peers_hold is None


def test_a_cut_long_ago_is_no_restart_signal(nodes):
    a, _ = scripted(nodes, [full(*SIX), cut(), full("1")])
    poll_all(a, 2)
    a.peers_cut_at -= ipc.MESH_PEERS_WARM_RECENT_S
    a.poll_peers()
    assert set(a.peers) == {iid_of("1")} and a.peers_hold is None


def test_a_due_recheck_never_drops_the_cursor_of_a_diff_poll(nodes):
    a, paths = scripted(nodes, [full(*SIX), cut(), full("1", cursor="x"), diff(removed="2", cursor="y")])
    poll_all(a, 3)
    a.peers_hold["at"] -= a.timing["peers_shrink_recheck_s"]
    a.poll_peers(wait=0, diff=True)                 # _tell_peer_gone's: its `removed` entry and why matter
    assert "since=x" in paths[-1]
    assert a.peers_hold is not None and iid_of("2") not in a.peers and len(a.peers) == 5


def test_overlapping_polls_join_one_hold(nodes):
    """Two polls sent with the old run's cursor both answer the restart's near-empty list: the later answer joins the
    hold the earlier one began (one event, the same start), never a second hold."""
    a, _ = scripted(nodes, [full(*SIX), cut()])
    poll_all(a, 2)
    gates = [threading.Event(), threading.Event()]
    inside = [threading.Event(), threading.Event()]
    order = []

    def call(_m, path, **_k):
        i = len(order)
        order.append(i)
        inside[i].set()
        assert gates[i].wait(10)
        return 200, full("1")
    a._call = call
    t1 = threading.Thread(daemon=True, target=a.poll_peers, kwargs={"wait": 0, "diff": True})
    t1.start()
    assert inside[0].wait(10)
    t2 = threading.Thread(daemon=True, target=a.poll_peers)
    t2.start()
    assert inside[1].wait(10)
    gates[0].set()
    t1.join(10)
    at = a.peers_hold["at"]
    time.sleep(0.05)
    gates[1].set()
    t2.join(10)
    assert len(ev(a, "peers_full_shrink_held")) == 1 and a.peers_hold["at"] == at
    assert len(a.peers) == 6 and not ev(a, "peers_full_shrink_rechecked")


def test_just_after_the_registry_warmed_a_small_mesh_is_held_too(nodes):
    a, _ = scripted(nodes, [full("1", "2"), full()])
    a.poll_peers()
    a.warm.warming(1.0)       # the registry said it was starting up ...
    a.warm.ok()               # ... and answers again
    a.poll_peers()
    assert len(a.peers) == 2 and ev(a, "peers_full_shrink_held") == [{"held": 2, "had": 2, "listed": 0}]


# ---- a registry restart, end to end (the fake registry's peer book is in memory, as the real one's) ---------------
def _restart_mesh(nodes, reg, recheck_s=3.0):
    """The registry restarts: its peer book starts empty and it answers 503 warming while it builds its state."""
    reg.full_lists = True
    timing = {"peers_shrink_recheck_s": recheck_s}
    a, b = nodes("alice", timing=timing), nodes("bob", timing=timing)
    for m, o in ((a, b), (b, a)):   # only each other: the stand-in records below have no way to dial
        orig = m.host.mesh_wants
        m.host.mesh_wants = (lambda aid, _o=o, _f=orig: _f(aid) if aid == _o.ident.aid else False)
    la = link_between(a, b)
    assert la is not None
    others = {c: mk(c) for c in "1234"}
    with reg.cond:
        for c, r in others.items():
            reg.records[(MESH, r["instance_id"])] = r
    assert wait_for(lambda: len(a.peers) == 5)
    saved = {k: dict(v) for k, v in reg.records.items()}
    reg.warming = True
    reg.restart()                                   # nobody re-published yet: alice's list is near-empty
    assert wait_for(lambda: a.host.ev("registry_warming"), 15), a.host.events[-20:]
    reg.warming = False
    assert wait_for(lambda: a.host.ev("peers_full_shrink_held"), 15), a.host.events[-20:]
    return a, b, la, saved


def test_a_registry_restart_keeps_the_records_and_the_links(nodes, reg):
    a, b, la, saved = _restart_mesh(nodes, reg)
    assert len(a.peers) == 5 and b.iid in a.peers and la.alive and a.direct.get(b.iid) is la
    with reg.cond:
        reg.records.update(saved)                   # the cells re-published: the real list
    assert wait_for(lambda: a.host.ev("peers_full_shrink_rechecked"), 15)
    assert a.peers_hold is None and len(a.peers) == 5 and la.alive


def test_a_registry_restart_a_confirmed_shrink_is_applied_on_the_recheck(nodes, reg):
    a, b, la, saved = _restart_mesh(nodes, reg)
    with reg.cond:
        reg.records.update({k: v for k, v in saved.items() if k[1] in (a.iid, b.iid)})   # only the real cells return
    assert wait_for(lambda: a.host.ev("peers_full_shrink_rechecked"), 15)
    assert set(a.peers) == {b.iid} and la.alive


def test_a_registry_restart_removal_and_revocation_apply_during_the_hold(nodes, reg):
    a, _b, _la, _saved = _restart_mesh(nodes, reg, recheck_s=60.0)
    with reg.cond:
        reg.gone[(MESH, iid_of("1"))] = None        # a leave: the next diff's `removed` entry
    reg.revoke(MESH, "instance", iid_of("2"))       # a revocation: the next revocation list
    assert wait_for(lambda: iid_of("1") not in a.peers and iid_of("2") not in a.peers, 8), a.host.events[-20:]
    assert a.peers_hold is not None and {iid_of("3"), iid_of("4")} <= set(a.peers)


def test_only_no_answer_counts_as_a_cut(nodes):
    """A refusal (a 429, a 403) on a peers poll is the registry answering: no restart signal, so a sharply shrunk
    resync full list after it is applied at once."""
    for st, code in ((429, "rate_limited"), (403, "forbidden")):
        e = ipc.MeshError(code, code)
        e.status = st
        a, _ = scripted(nodes, [full(*SIX), e, full("1")])
        poll_all(a, 3)
        assert a.peers_cut_at is None, st
        assert set(a.peers) == {iid_of("1")} and a.peers_hold is None and not ev(a, "peers_full_shrink_held"), st


def test_the_records_expire_from_the_call_not_from_the_import(monkeypatch):
    """Regression pin (12-09 suites): a record made after a long wait still expires 10 min after it was made."""
    late = time.time() + 3600
    monkeypatch.setattr(time, "time", lambda: late)
    exp = time.strptime(mk("1")["expires_at"], "%Y-%m-%dT%H:%M:%SZ")
    import calendar
    assert calendar.timegm(exp) > late
