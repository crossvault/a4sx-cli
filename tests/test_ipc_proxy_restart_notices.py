"""One registry restart, end to end: three real proxies, the registry away (warming: every route but
the JWKS answers 503) long enough for alice's own member token to run out. Alice says ONE pause and, once the registry
is back and her token fresh, ONE back; every per-peer close on either side is presence (muted by default)."""
from __future__ import annotations

import pathlib
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import clean_store, ipc, link_between, nodes, reg, wait_for  # noqa: E402,F401


def _record(m):
    said, reopened, lock = [], [], threading.Lock()

    def link_notice(link, code, presence=False):
        with lock:
            said.append((link.peer, code, presence))
    m.host.mesh_link_notice = link_notice
    m.host.mesh_reopened_notice = lambda key: reopened.append(key)
    return said, reopened


def test_a_registry_restart_says_one_pause_and_one_back(nodes, reg):
    a, b, c = nodes("alice"), nodes("bob"), nodes("carol")
    assert link_between(a, b) and link_between(a, c)
    said_a, back_a = _record(a)
    said_b, _ = _record(b)
    said_c, _ = _record(c)
    reg.warming = True                                       # the registry restarts: nothing renews
    a.token_claims = dict(a.token_claims, exp=int(time.time()) - 1)   # alice's own token ran out meanwhile
    assert wait_for(lambda: [k for k, _t in a.host.local if k == "revocation_stale"], timeout=5), a.host.local
    assert wait_for(lambda: b.iid not in a.direct and c.iid not in a.direct, timeout=5)
    time.sleep(0.35)                                         # another control tick: still the one notice
    assert [k for k, _t in a.host.local if k == "revocation_stale"] == ["revocation_stale"]
    ev = [e for e in a.host.ev("mesh_fail_closed")]
    assert len(ev) == 1 and ev[0]["why"] == "token_expired" and ev[0].get("mint") == "warming", ev
    # every per-peer close, on alice's side and on the peers' (alice's `close` frame), only says the registry was away
    closes = [x for x in said_a + said_b + said_c if x[1] in ("token_expired", "revocation_stale")]
    assert closes and all(p for _peer, _code, p in closes), closes
    assert not [x for x in said_a + said_b + said_c if not x[2]], (said_a, said_b, said_c)
    reg.warming = False                                      # back: alice mints, the pause ends once, links return
    assert wait_for(lambda: back_a == ["revocation_stale"], timeout=10), a.host.events[-15:]
    assert a.host.ev("mesh_fail_open") and a.own_ok() is None
    assert link_between(a, b, timeout=15) and link_between(a, c, timeout=15)
    time.sleep(0.2)
    assert back_a == ["revocation_stale"]                    # said once


def test_an_older_peer_with_a_message_in_flight_is_still_told(nodes, reg, monkeypatch):
    """#2178 stays: a close marked presence is still said when a message to that peer may be lost. (The notice
    logic only, through the real Proxy.mesh_link_notice; how a message to an older peer is tracked and swept is
    #2178's own tests.)"""
    a, b = nodes("alice"), nodes("bob")
    assert link_between(a, b)
    host = ipc.Proxy.__new__(ipc.Proxy)                        # the real notice logic, on a bare proxy
    host.presence_notices, host.mirrors, host.links, host.mesh = False, {}, {}, a
    host.lock, host.dstate, host.unconfirmed_gone = threading.Lock(), {}, {b.iid: time.monotonic()}
    events, notes = [], []
    host.event = lambda kind, **kw: events.append((kind, kw))
    host.mesh_local_notice = lambda key, text, *x, **k: notes.append(text)
    link = a.direct[b.iid]
    ipc.Proxy.mesh_link_notice(host, link, "token_expired", presence=True)
    assert notes and ipc.MESH_TEXT_PRESENCE_UNCONFIRMED in notes[0]
    host.unconfirmed_gone = {}
    notes.clear()
    ipc.Proxy.mesh_link_notice(host, link, "token_expired", presence=True)
    assert notes == [] and ("mesh_notice_presence_muted", {"peer": b.iid, "code": "token_expired"}) in events
