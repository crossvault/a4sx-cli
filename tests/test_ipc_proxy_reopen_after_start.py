"""After a long pause of the registry every cell closed mesh traffic (§4.7, no fresh list for 15 min) and the
proxies were open again 10 s later, but a Claude cell believed it closed for 7 more minutes. The causes, and what this
proves now:
- the first poll after the start long-polled 25 s (since=<seq>) for a list it needed at once: a stale or nearly stale
  own list is asked for with no hold, so the first good answer reopens;
- a 401 member_token_invalid (a request in flight with the old token) waited for the timed re-mint: the token sent is
  still ours: a new one now; replaced meanwhile: the poll goes again at once;
- the reopening had no event and no notice, and the "Paused until it's back" notice was read at the next turn, when it
  was already untrue: mesh_fail_open, an unread pause notice is taken back, a read one gets "back";
- `cell diagnose` said "traffic closed" for every mesh under access rules (the legacy field): it says whether messages
  flow or wait, and leaves the legacy field out where it means nothing."""
from __future__ import annotations

import json
import os
import pathlib
import sys
import time
import types

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import MESH, clean_store, ipc, nodes, reg, wait_for  # noqa: E402,F401

from tests.test_cli_launch_notices_2080 import _stub_proxy, amdx  # noqa: E402


# ---- the mesh mode (a real proxy against the fake registry) --------------------------------------------------------
def test_a_slow_registry_start_closes_and_the_first_good_list_reopens_at_once(nodes, reg):
    reg.list_ttl = 12                              # a 12 s list: the outage outlives it
    m = nodes("alice", timing={"revocations_wait_s": 5})   # a hold the old code would wait out (#2537 review S3)
    reopened = []
    m.host.mesh_reopened_notice = lambda key: reopened.append(key)
    assert m.own_ok() is None
    reg.warming = True
    assert wait_for(lambda: m.host.ev("mesh_fail_closed"), timeout=15), m.host.events
    assert m.own_ok() == "revocation_stale"
    reg.warming = False
    t0 = time.monotonic()
    assert wait_for(lambda: m.host.ev("mesh_fail_open"), timeout=10), m.host.events
    assert time.monotonic() - t0 < 3                # not after the 5 s hold the poll had before
    assert m.own_ok() is None and reopened == ["revocation_stale"]
    assert any(q.get("wait") == "0" and "since" not in q for q in reg.revocation_queries)


def test_a_nearly_stale_own_list_is_asked_for_without_a_hold(nodes):
    m = nodes("alice")
    seen = []
    real = m._call
    import threading
    me = threading.current_thread()

    def call(method, path, **kw):   # this test's own polls only (the proxy's loops poll too, on their threads)
        if "/revocations" in path and threading.current_thread() is me:
            seen.append(path)
        return real(method, path, **kw)
    m._call = call
    m.lists[MESH] = dict(m.lists[MESH], exp=time.time() + 1)
    m.poll_revocations()
    assert "wait=0" in seen[-1] and "since=" not in seen[-1]
    m.lists[MESH] = dict(m.lists[MESH], exp=time.time() + 600)
    m.poll_revocations(wait=1)
    assert "wait=1" in seen[-1] and "since=" in seen[-1]


def test_a_member_token_the_registry_refuses_is_replaced_at_once(nodes, reg):
    m = nodes("alice")
    old = m.token
    h, body, sig = old.split(".")
    claims = json.loads(ipc.mesh_b64u_decode(body))
    claims["aud"] = "msh_" + "9" * 32               # one the registry won't take (another mesh's)
    bad = f"{h}.{ipc.mesh_b64u(json.dumps(claims).encode())}.{sig}"
    m.token = bad
    err = None
    try:
        m.poll_revocations(wait=0)
    except ipc.MeshError as e:
        err = e
    assert err is not None and err.code == "member_token_invalid" and err.replaced is False, (err, m.host.events[-5:])
    assert m.host.ev("mesh_token_remint")
    assert wait_for(lambda: m.token not in (old, bad, None), timeout=5)   # minted at the next tick
    m.poll_revocations(wait=0)                      # the new one is taken


def test_a_refusal_of_a_token_already_replaced_asks_for_no_mint(nodes):
    m = nodes("alice")
    good = m.token
    real = m.reg.request

    def swapped(*a, **kw):   # the answer comes back after a new token was minted meanwhile
        m.token = good + "-new"
        return 401, {"error": {"code": "member_token_invalid", "message": "x"}}
    m.reg.request = swapped
    at = m.token_at
    try:
        with __import__("pytest").raises(ipc.MeshError) as e:
            m._call("GET", f"/meshes/{MESH}/revocations?wait=0")
        assert e.value.replaced is True
        assert m.token_at == at and not m.host.ev("mesh_token_remint")
    finally:
        m.reg.request, m.token = real, good


# ---- the notices (the proxy) --------------------------------------------------------------------------------------
def _proxy(tmp_path):
    p, got = _stub_proxy()
    d = tmp_path / "sn"
    d.mkdir(mode=0o700, parents=True)
    p.sender_dir = str(d)
    p.mesh_noticed = {}
    p.quiet_names = {}
    p.conf = {}
    p.mesh_local_notice = types.MethodType(ipc.Proxy.mesh_local_notice, p)
    p.mesh_reopened_notice = types.MethodType(ipc.Proxy.mesh_reopened_notice, p)
    return p, got, d


def _spool(d):
    return sorted(n for n in os.listdir(d) if n.startswith("info-"))


def test_an_unread_pause_notice_is_taken_back_when_it_reopens(tmp_path):
    p, got, d = _proxy(tmp_path)
    p.mesh_local_notice("revocation_stale", ipc.MESH_NOTICES["revocation_stale"])
    assert len(_spool(d)) == 1
    p.mesh_reopened_notice("revocation_stale")
    assert _spool(d) == [] and got == [] and any(k == "info_notice_withdrawn" for k, _ in p.events)


def test_a_read_pause_notice_gets_a_back_notice(tmp_path):
    p, got, d = _proxy(tmp_path)
    p.mesh_local_notice("revocation_stale", ipc.MESH_NOTICES["revocation_stale"])
    for n in _spool(d):   # the next turn read it (the hook takes it)
        os.unlink(d / n)
    p.mesh_reopened_notice("revocation_stale")
    back = [json.loads((d / n).read_text())["text"] for n in _spool(d)]
    assert back == ["[a4sx ipc-proxy notice] The registry is reachable again: messages flow again."]
    p.mesh_local_notice("revocation_stale", ipc.MESH_NOTICES["revocation_stale"])   # a new pause: said at once
    assert len(_spool(d)) == 2


def test_a_pause_never_said_gets_no_back_notice(tmp_path):
    p, got, d = _proxy(tmp_path)
    p.mesh_reopened_notice("revocation_stale")
    assert _spool(d) == [] and got == []


def test_a_grok_cell_hears_back_as_a_turn():
    assert ipc.grok_turn_notice({"harness": "grok"}, "revocation_back")


# ---- the diagnose ---------------------------------------------------------------------------------------------------
def _doc(**mesh):
    return {"v": 1, "agent": "a", "cli": amdx.__version__, "launch": {"cell": "a"},
            "meshes": [{"mesh_id": "msh_" + "1" * 32, "instance_id": "ins_" + "2" * 32, "peers": [],
                        "deliveries": [], **mesh}]}


def test_the_diagnose_says_paused_or_flowing_and_never_traffic_closed_under_access_rules():
    at = int(time.mktime((2026, 11, 28, 17, 21, 0, 0, 0, 0)) - time.timezone)
    grants = "\n".join(amdx._cell_diag_report(_doc(policy_mode="grants", traffic_legacy="closed", rules="ok",
                                                   list_fresh=False, list_at=at), None, True))
    assert "traffic" not in grants.split("peers")[0] and "rules ok" in grants
    assert "paused: no fresh list from the registry since 17:21Z (messages wait)" in grants
    flowing = "\n".join(amdx._cell_diag_report(_doc(policy_mode="grants", traffic_legacy="closed", rules="ok",
                                                    list_fresh=True, list_at=at), None, True))
    assert "messages flow" in flowing and "paused" not in flowing and "traffic closed" not in flowing
    preset = "\n".join(amdx._cell_diag_report(_doc(traffic="open", list_fresh=True), None, True))
    assert "traffic open" in preset                 # outside access rules it is the mesh's real setting


def test_a_partners_list_alone_never_ends_a_pause(nodes, reg):
    """#2537 review B1: our own list refused (e.g. a seq gone back), a partner's accepted: still paused, no reopen."""
    m = nodes("alice")
    n = len([kw for kw in m.host.ev("revocations_failed") if kw.get("code") == "warming"])
    reg.warming = True                              # the proxy's own polls apply no list from here on
    # a poll the registry held when it was set may still bring one: wait until a poll after it was refused (#2538 nit)
    assert wait_for(lambda: len([kw for kw in m.host.ev("revocations_failed") if kw.get("code") == "warming"]) > n,
                    timeout=15), m.host.events
    m.stale_noticed = True
    m.lists[MESH] = dict(m.lists[MESH], exp=time.time() - 1)
    reopened = []
    m.host.mesh_reopened_notice = lambda key: reopened.append(key)
    partner = "msh_" + "b" * 32
    m.link_tokens[partner] = ("h.e.s", time.time() + 600)
    real = ipc.mesh_verify_revocation_list

    def verify(jws, jwks, iss, aud, **kw):
        if aud == MESH:
            raise ipc.MeshVerifyError("revocation_stale")
        return {"aud": aud, "seq": 1, "exp": time.time() + 900, "entries": [], "feds": {}, "kids_revoked": [],
                "mesh_status": "active"}
    ipc.mesh_verify_revocation_list = verify
    try:
        tok = lambda aud: "h." + ipc.mesh_b64u(json.dumps({"aud": aud}).encode()) + ".s"
        m.apply_lists([tok(MESH), tok(partner)])
    finally:
        ipc.mesh_verify_revocation_list = real
        m.link_tokens.pop(partner, None)
        reg.warming = False
    assert m.stale_noticed and not m.host.ev("mesh_fail_open") and reopened == []


def test_refused_fresh_tokens_back_off_the_re_mint(nodes):
    """#2537 review S2: 10 s, then 20 s, ... up to 300 s while fresh tokens are refused; a token taken resets it.
    Without the proxy's own loops: a poll of theirs, sent before the refusals and answered between them, resets the gap too."""
    m = nodes("alice", start=False, listen=False)
    m.register()
    m.mint()
    real, asked = m.reg.request, []

    def refused(method, path, **kw):
        asked.append(path)
        return 401, {"error": {"code": "member_token_invalid", "message": "x"}}
    m.reg.request = refused
    try:
        gaps = []
        for _ in range(7):
            m.remint_asked = float("-inf")
            with __import__("pytest").raises(ipc.MeshError):
                m._call("GET", f"/meshes/{MESH}/revocations?wait=0")
            gaps.append(m.remint_gap)
        assert gaps == [20.0, 40.0, 80.0, 160.0, 300.0, 300.0, 300.0]
        assert len(asked) == 7                      # this test's own requests, nobody else's
    finally:
        m.reg.request = real
    m._call("GET", f"/meshes/{MESH}/revocations?wait=0")
    assert m.remint_gap == 10.0


def test_the_diagnose_says_flow_only_when_nothing_else_holds_messages():
    for extra in ({"rules": "unavailable", "policy_mode": "grants"}, {"traffic": "closed"},
                  {"publish": {"mesh_stopped": "cell_moved"}}):
        text = "\n".join(amdx._cell_diag_report(_doc(list_fresh=True, list_at=1, **extra), None, True))
        assert "messages flow" not in text, extra
    never = "\n".join(amdx._cell_diag_report(_doc(list_fresh=False), None, True))   # started during an outage
    assert "since ?" not in never and "paused: no list from the registry yet (messages wait)" in never
    for status in ("archived", "merged"):   # a signed list that says the mesh doesn't run any more
        text = "\n".join(amdx._cell_diag_report(_doc(list_fresh=True, list_at=1, mesh_status=status), None, True))
        assert "messages flow" not in text, status
