"""v0.12 §35.4 (P2, amended in #2631): the proxy of a cell its person paused.

- `403 cell_paused` from any registry call (a mint, a poll, a publish, ...): the server's text once, every link closed,
  and nothing more reaches the registry but one quiet mint per paused_poll_s..2x; the process and its queue stay;
- the resume: the next quiet mint works, the record goes out again, links come back, one line says so;
- the pause's own `instance` revocation entry is never told as "That session was removed from the mesh.", while a
  real removal still stops mesh mode and says it;
- `403 member_revoked` asks a re-mint under the re-mint backoff;
- Grok and Codex cells hear both notices as a turn; a browser cell's host is told to stop; no wake while paused."""
from __future__ import annotations

import pathlib
import sys
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _mesh_fake_registry import PAUSED_TEXT  # noqa: E402
from test_ipc_proxy_mesh import MESH, clean_store, ipc, link_between, nodes, reg, rec_of, wait_for  # noqa: E402,F401

POLL = {"paused_poll_s": 0.09, "revocations_wait_s": 1, "poll_floor_s": 0.05,
        "backoff_start_s": 0.05, "backoff_max_s": 0.2, "publish_gap_s": 0.05}
RESUMED = "«{}» was resumed; back in the mesh."


def _said(m):
    out = []
    m.say = out.append
    return out


def _keys(m):
    return [k for k, _t in list(m.host.local)]


@pytest.fixture(autouse=True)
def _fast_control_sleep(monkeypatch):
    def _sleep(self, s, wake=None):
        if wake is None and s == 1.0:
            s = 0.03
        end = time.monotonic() + s
        while not self.stopped and time.monotonic() < end and not (wake is not None and wake()):
            time.sleep(min(0.015, max(0.0, end - time.monotonic())))
    monkeypatch.setattr(ipc.MeshMode, "_sleep", _sleep)


def _settle_then_calls(reg, wait=0.28):
    """The paused cell's registry calls during `wait` s once the pause was taken (the loops already in flight end)."""
    time.sleep(0.10)
    n = len(reg.paused_calls)
    time.sleep(wait)
    if len(reg.paused_calls) == n:
        wait_for(lambda: len(reg.paused_calls) > n, timeout=2.0)
    return reg.paused_calls[n:]


def test_the_fallback_text():
    # The proxy's own text, only when the server sent none; it never names who paused
    assert ipc.MESH_TEXT_CELL_PAUSED == ("This cell is paused, so it can't connect to the mesh. It comes back by itself "
                                         "when it's resumed in the You tab of the mesh dashboard.")
    assert ipc.MESH_TEXT_CELL_RESUMED.format(name="alice") == "«alice» was resumed; back in the mesh."


def test_paused_at_the_start_waits_quietly_then_comes_up(nodes, reg):
    reg.mint_refuse = (403, "cell_paused")
    m = nodes("alice", start=False, timing=POLL)
    said = _said(m)
    m.start()
    assert wait_for(lambda: m.host.ev("mesh_cell_paused"), timeout=10), m.host.events
    n = len(reg.mints)
    time.sleep(0.28)
    assert len(reg.mints) - n <= 4                     # one quiet mint per 0.5..1 s, not a retry loop
    assert not m.host.ev("mesh_bootstrap_retry") and not m.stopped
    assert said == [ipc.MESH_TEXT_CELL_PAUSED]                      # no "retrying" line either
    assert m.host.local == [("mesh-cell-paused", ipc.MESH_TEXT_CELL_PAUSED)]
    reg.mint_refuse = None
    assert m.started.wait(10), m.host.events
    assert m.paused is None and m.host.ev("mesh_cell_resumed")
    assert ("mesh-cell-resumed", RESUMED.format("alice")) in m.host.local
    assert said[-1] == RESUMED.format("alice") and not m.host.ev("mesh_stopped")
    rec_of(reg, m)                                     # published right after


@pytest.mark.parametrize("what", ["mint", "poll", "publish", "link_tokens"])
def test_cell_paused_from_any_call_pauses_with_the_server_text(nodes, reg, what):
    m = nodes("alice", timing=POLL)
    said = _said(m)
    reg.paused.add(m.iid)                              # the registry's answer only (no entry): the call alone says it
    with pytest.raises(ipc.MeshError) as e:
        if what == "mint":
            m.mint()
        elif what == "poll":
            m.poll_revocations(wait=0)
        elif what == "publish":
            m._call("PUT", f"/meshes/{MESH}/peers/self", body={})
        else:
            m._call("GET", f"/meshes/{MESH}/link-tokens")
    assert e.value.code == "cell_paused" and str(e.value) == PAUSED_TEXT
    assert m.paused is not None and m.paused["text"] == PAUSED_TEXT and not m.stopped
    assert said == [PAUSED_TEXT] and m.host.local == [("mesh-cell-paused", PAUSED_TEXT)]
    assert len(m.host.ev("mesh_cell_paused")) == 1
    later = _settle_then_calls(reg)
    assert later and all(c == ("POST", "credential") for c in later), later   # the quiet mint, nothing else
    assert len(later) <= 4
    assert len(m.host.ev("mint_failed")) <= 1          # one event for the state, not one per quiet mint
    assert m.own_ok() == "leaving" and m.publish_if_due() is None


def test_a_server_text_is_sanitized_and_an_empty_one_falls_back(nodes):
    m = nodes("alice", timing=POLL)
    _said(m)
    m._enter_paused("cell_paused")
    assert m.paused["text"] == ipc.MESH_TEXT_CELL_PAUSED
    m.paused = None
    m._enter_paused(ipc.mesh_printable("Paused\x1b[31m now")[:200])
    assert "\x1b" not in m.paused["text"]


def test_a_pause_while_linked_closes_quietly_and_the_resume_links_again(nodes, reg):
    a = nodes("alice", timing=POLL)
    b = nodes("bob", timing=POLL)
    assert link_between(a, b)
    said = _said(a)
    reg.pause(a.iid)
    assert wait_for(lambda: a.host.ev("mesh_cell_paused"), timeout=10), a.host.events
    assert wait_for(lambda: not a.direct and not a.vias, timeout=5)
    keys = _keys(a)
    assert keys.count("mesh-cell-paused") == 1 and said == [PAUSED_TEXT], (keys, said)
    assert not any(k.endswith(":revoked") for k in keys), keys        # never "removed from the mesh"
    assert "revocation_stale" not in keys and not a.stopped
    later = _settle_then_calls(reg)
    assert all(c == ("POST", "credential") for c in later), later
    reg.resume(a.iid)
    assert wait_for(lambda: a.host.ev("mesh_cell_resumed"), timeout=10), a.host.events
    assert ("mesh-cell-resumed", RESUMED.format("alice")) in a.host.local
    assert said[-1] == RESUMED.format("alice")
    assert wait_for(lambda: a.own_ok() is None, timeout=5)
    rec_of(reg, a)                                      # the record is back
    assert link_between(a, b, timeout=15)               # and a link: what waited goes out on it
    assert not any(k.endswith(":revoked") for k in _keys(a)) and not a.stopped


def test_the_resume_asks_the_wakes_of_what_waited(nodes, reg):
    m = nodes("alice", timing=POLL)
    asked = []
    m.host.wake_waiting = lambda: asked.append(1)
    _said(m)
    reg.paused.add(m.iid)
    with pytest.raises(ipc.MeshError):
        m.mint()
    assert m.wake_now("aid_x") is None and m.wake("aid_x") is None      # no wake asked while paused
    reg.resume(m.iid)
    assert wait_for(lambda: asked, timeout=10), m.host.events


def test_a_real_removal_still_stops_and_says_removed(nodes, reg):
    a = nodes("alice", timing=POLL)
    b = nodes("bob", timing=POLL)
    assert link_between(a, b)
    reg.mint_refuse = (403, "instance_revoked")         # the instance is gone (not paused): the mint says so
    reg.revoke(MESH, "instance", a.iid)
    assert wait_for(lambda: a.stopped, timeout=15), a.host.events
    keys = _keys(a)
    assert f"{b.iid}:revoked" in keys and "mesh-cell-paused" not in keys, keys
    assert not a.host.ev("mesh_cell_paused")


def test_member_revoked_asks_a_re_mint_within_the_backoff(nodes):
    import threading
    m = nodes("alice")
    old, me, real = m.token, threading.current_thread(), m.reg.request
    refuse = [0]

    def request(*a, **kw):   # this test's own calls only (the loops run on their own threads)
        if refuse[0] and threading.current_thread() is me:
            refuse[0] -= 1
            return 403, {"error": {"code": "member_revoked", "message": "This session was removed from the mesh."}}
        return real(*a, **kw)
    m.reg.request = request
    refuse[0] = 1
    with pytest.raises(ipc.MeshError) as e:
        m.poll_revocations(wait=0)
    assert e.value.code == "member_revoked"
    assert [kw for kw in m.host.ev("mesh_token_remint") if kw.get("why") == "member_revoked"]
    assert wait_for(lambda: m.token not in (old, None), timeout=5)   # the next tick minted
    m.poll_revocations(wait=0)                           # the new token is taken
    n = len(m.host.ev("mesh_token_remint"))
    refuse[0] = 1
    with pytest.raises(ipc.MeshError):
        m.poll_revocations(wait=0)
    assert len(m.host.ev("mesh_token_remint")) == n     # inside the 10 s gap: not asked again
    assert not m.stopped and m.paused is None
    assert not any(k.endswith(":revoked") or k == "mesh-cell-paused" for k in _keys(m))


@pytest.mark.parametrize("harness", ["grok", "codex", "claude", None])
def test_each_harness_hears_the_pause_and_the_resume_quietly(harness):
    """A pause / resume never takes a turn (the guide v0.23 §19 list of turning notices is published and pinned): every
    harness gets the quiet notice, and the person the terminal line."""
    conf = {"harness": harness} if harness else {}
    for key in ("mesh-cell-paused", "mesh-cell-resumed"):
        assert ipc.grok_turn_notice(conf, key) is False


def test_a_browser_cells_host_is_told_to_stop(nodes, reg):
    m = nodes("alice", timing=POLL)
    _said(m)
    got = []
    m.host.browser_mesh_off = lambda code, text: got.append((code, text))
    reg.paused.add(m.iid)
    with pytest.raises(ipc.MeshError):
        m.poll_revocations(wait=0)
    assert got == [("cell_paused", PAUSED_TEXT)]


def test_the_pause_entry_read_before_any_refusal_is_never_told_as_removed(nodes, reg):
    """The long-poll the pause woke can bring the list with the pause's `instance` entry before any call is refused:
    the links close at once, "removed" waits for the mint, and the mint's cell_paused drops it."""
    a = nodes("alice", timing=POLL)
    b = nodes("bob", timing=POLL)
    assert link_between(a, b)
    _said(a)
    a.lists[MESH] = dict(a.lists[MESH], entries=[{"kind": "instance", "id": a.iid, "at": a.token_claims["iat"] + 1}])
    a.recheck_links()
    reg.paused.add(a.iid)                             # the registry refuses from here on (the mint that was asked, too)
    assert [kw for kw in a.host.ev("mesh_token_remint") if kw.get("why") == "instance_revoked_entry"], a.host.events
    assert [kw for kw in a.host.ev("mesh_link_refused") if kw.get("code") == "revoked"]
    assert wait_for(lambda: a.host.ev("mesh_cell_paused"), timeout=10), a.host.events
    time.sleep(0.08)
    assert not any(k.endswith(":revoked") for k in _keys(a)) and a.own_revoked_held == []


# ---- the peer side: what a peer of a paused cell is told ---------------------------------------------
def _gone_notices(m):
    got = []
    m.host.mesh_link_notice = lambda link, code, presence=False: got.append(
        (link.peer, code, getattr(link, "gone_why", None)))
    return got


@pytest.mark.parametrize("why,said", [("paused", "paused"), (None, "left"), ("revoked", "revoked"), ("unseen", "left")])
def test_a_peer_revoked_by_its_instance_entry_is_told_by_the_registrys_why(nodes, why, said):
    a = nodes("alice")
    b = nodes("bob")
    assert link_between(a, b)
    got = _gone_notices(b)
    info = b.direct[a.iid].info
    b.lists[MESH] = dict(b.lists[MESH], entries=[{"kind": "instance", "id": a.iid, "at": info["iat"] + 1}])
    if why != "unseen":                                  # the peer view already said why (or that it didn't)
        b.peer_gone_why[a.iid] = why
    b.recheck_links()
    assert wait_for(lambda: [g for g in got if g[0] == a.iid], timeout=5), got
    assert [g for g in got if g[0] == a.iid] == [(a.iid, "revoked", said)]


@pytest.mark.parametrize("why,text", [
    ("paused", "«alice» was paused; messages to it wait until it's resumed, up to the mesh's delivery time limit."),
    ("left", "«alice» left the mesh (removed or paused)."),
    ("revoked", "«alice» (aaaaaaaa): That session was removed from the mesh."),
    (None, "«alice» (aaaaaaaa): That session was removed from the mesh.")])
def test_the_peer_texts(why, text):
    import threading
    import types
    notes = []
    host = types.SimpleNamespace(mesh=None, mirrors={}, links={}, routes={}, lock=threading.RLock(),
                                 event=lambda *a, **k: None)
    host.mesh_local_notice = lambda key, t, *a, **k: notes.append(t)
    link = types.SimpleNamespace(peer="ins_" + "a" * 32, entry={"name": "alice"}, alive=False, gone_why=why)
    ipc.Proxy.mesh_link_notice(host, link, "revoked")
    assert notes == [text]


@pytest.mark.parametrize("removed_why,expect", [(True, "paused"), (False, "left")])
def test_a_pause_end_to_end_never_tells_the_peer_removed(nodes, reg, removed_why, expect):
    reg.removed_why = removed_why                        # False: an older registry (no `why` on the removed entry)
    a = nodes("alice", timing=POLL)
    b = nodes("bob", timing=POLL)
    assert link_between(a, b)
    got = _gone_notices(b)
    _said(a)
    reg.pause(a.iid)
    assert wait_for(lambda: a.iid not in b.direct, timeout=10)
    time.sleep(0.15)
    seen = [g for g in got if g[0] == a.iid and g[1] == "revoked"]
    assert seen and all(g[2] == expect for g in seen), got


def test_a_removal_the_registry_names_revoked_keeps_the_old_text(nodes, reg):
    a = nodes("alice")
    b = nodes("bob")
    assert link_between(a, b)
    got = _gone_notices(b)
    reg.mint_refuse = (403, "instance_revoked")
    reg.remove_instance(a.iid, why="revoked")
    assert wait_for(lambda: [g for g in got if g[0] == a.iid and g[1] == "revoked"], timeout=10), got
    time.sleep(0.08)
    assert all(g[2] == "revoked" for g in got if g[0] == a.iid and g[1] == "revoked"), got


# ---- #2649 review nits 2, 3, 5 ---------------------------------------------------------------------------------------
def test_a_start_while_paused_sends_one_request_per_quiet_poll(nodes, reg):
    reg.mint_refuse = (403, "cell_paused")
    m = nodes("alice", start=False, timing=POLL)
    _said(m)
    m.start()
    assert wait_for(lambda: m.host.ev("mesh_cell_paused"), timeout=10), m.host.events
    n = len(reg.calls)
    assert wait_for(lambda: len(reg.calls) > n, timeout=5)
    time.sleep(0.05)
    later = reg.calls[n:]
    assert later and all(c == ("POST", f"/meshes/{MESH}/credential") for c in later), later   # no re-registration
    reg.mint_refuse = None
    assert m.started.wait(10), m.host.events


def test_a_relay_refusal_pauses_too(nodes, monkeypatch):
    m = nodes("alice", timing=POLL)
    _said(m)
    m.relay_claim = lambda: {"port": 443}

    def refused(*a, **kw):
        e = ipc.MeshError("cell_paused", PAUSED_TEXT)
        e.status, e.details, e.retry_after, e.envelope = 403, {}, None, True
        raise e
    monkeypatch.setattr(ipc, "mesh_ws_connect", refused)
    with pytest.raises(ipc.MeshError):
        m._relay_ws("listen=1")
    assert m.paused is not None and m.paused["text"] == PAUSED_TEXT


def test_a_late_cell_paused_from_before_a_resume_is_ignored(nodes):
    m = nodes("alice", timing=POLL)
    _said(m)
    before = m.resumes
    m._enter_paused(PAUSED_TEXT, before)
    m._leave_paused(steps=False)                         # resumed while another request was on its way
    m._enter_paused(PAUSED_TEXT, before)                 # its late answer
    assert m.paused is None and m.host.ev("mesh_cell_paused_stale")
    assert len(m.host.ev("mesh_cell_paused")) == 1
    m._enter_paused(PAUSED_TEXT, m.resumes)              # a request sent after the resume: a new pause
    assert m.paused is not None
