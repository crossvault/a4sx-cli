"""ipc-proxy: the `via_failed` event is rate-limited per peer: at most one per
VIA_FAILED_EVENT_S, and the next one emitted says how many were suppressed in between."""
import pathlib

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_via_failed_rate_t", cache=False)


class Host:
    def __init__(self):
        self.events = []

    def event(self, kind, **kw):
        self.events.append((kind, kw))


def _mesh():
    m = object.__new__(ipc.MeshMode)          # no listener, no registry: only the event path is under test
    m.host = Host()
    return m


def test_many_failures_give_one_event_per_window_with_the_count(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(ipc, "_via_failed_clock", lambda: now[0])
    m = _mesh()
    w = ipc.VIA_FAILED_EVENT_S
    assert w == 60.0
    for _ in range(50):                        # a flapping peer, inside one window
        m.via_failed("ins_a", relay="ins_r", code="timeout")
        now[0] += 0.5
    evs = [kw for k, kw in m.host.events if k == "via_failed"]
    assert evs == [{"peer": "ins_a", "relay": "ins_r", "code": "timeout"}]
    now[0] = 1000.0 + w                        # the window is over: the next one goes out with the count
    m.via_failed("ins_a", relay="ins_r", code="via_refused", tls=True)
    evs = [kw for k, kw in m.host.events if k == "via_failed"]
    assert evs[1] == {"peer": "ins_a", "relay": "ins_r", "code": "via_refused", "tls": True, "suppressed": 49}
    for _ in range(10):                        # the second window: quiet again until it ends
        now[0] += 1
        m.via_failed("ins_a", relay="ins_r", code="timeout")
    assert len([1 for k, _ in m.host.events if k == "via_failed"]) == 2
    now[0] += w
    m.via_failed("ins_a", relay="ins_r", code="timeout")
    evs = [kw for k, kw in m.host.events if k == "via_failed"]
    assert len(evs) == 3 and evs[2]["suppressed"] == 10


def test_the_limit_is_per_peer_and_a_quiet_peer_has_no_count(monkeypatch):
    now = [5.0]
    monkeypatch.setattr(ipc, "_via_failed_clock", lambda: now[0])
    m = _mesh()
    m.via_failed("ins_a", relay="ins_r", code="timeout")
    m.via_failed("ins_b", relay="ins_r", code="timeout")      # another peer: its own window
    m.via_failed("ins_a", relay="ins_r", code="timeout")      # suppressed
    peers = [kw["peer"] for k, kw in m.host.events if k == "via_failed"]
    assert peers == ["ins_a", "ins_b"]
    now[0] += ipc.VIA_FAILED_EVENT_S
    m.via_failed("ins_b", relay="ins_r", code="timeout")      # nothing was suppressed for b: no count
    assert "suppressed" not in m.host.events[-1][1]


def test_open_via_reports_through_the_rate_limit():
    src = (ROOT / "cli" / "ipc_proxy.py").read_text(encoding="utf-8")
    assert src.count('self.event("via_failed"') == 1          # only inside MeshMode.via_failed itself
    assert src.count("self.via_failed(rec[\"instance_id\"]") == 5


def test_old_windows_are_pruned_whatever_their_count_and_a_peer_that_left_goes(monkeypatch):
    """Review L5: an entry older than 2x the window goes even with a pending count; a peer that left the roster goes
    at the next prune_peers-time prune; the peer just reported is kept even without a record (a via can name one)."""
    now = [0.0]
    monkeypatch.setattr(ipc, "_via_failed_clock", lambda: now[0])
    m = _mesh()
    w = ipc.VIA_FAILED_EVENT_S
    m.via_failed("ins_a", code="timeout")
    m.via_failed("ins_a", code="timeout")                     # a pending count of 1
    now[0] += 2 * w
    m.via_failed("ins_b", code="timeout")                     # emitted: prunes a's stale window, count and all
    assert set(m._via_failed_said) == {"ins_b"}
    m.via_failed("ins_a", code="timeout")                     # a fresh window: no stale count carried over
    assert "suppressed" not in m.host.events[-1][1]
    m.peers = {"ins_a": {}}                                   # b left the roster
    m._via_failed_prune()
    assert set(m._via_failed_said) == {"ins_a", "ins_b"}      # review N2: not within its window
    now[0] += w
    m._via_failed_prune()
    assert set(m._via_failed_said) == {"ins_a"}               # once the window is over: gone
    m.peers = {}
    m.via_failed("ins_c", code="timeout")                     # not in the roster, but just reported: kept
    assert set(m._via_failed_said) == {"ins_c"}               # a: out of the roster and a window old: gone


def test_two_peers_outside_the_roster_failing_in_turn_keep_their_windows(monkeypatch):
    """Review N2: each one's event used to prune the other's window, so the limit never applied to either."""
    now = [0.0]
    monkeypatch.setattr(ipc, "_via_failed_clock", lambda: now[0])
    m = _mesh()
    m.peers = {}                                              # e.g. while a full peer list is being refilled
    for _ in range(20):
        m.via_failed("ins_x", code="timeout")
        m.via_failed("ins_y", code="timeout")
        now[0] += 1
    assert [kw["peer"] for k, kw in m.host.events if k == "via_failed"] == ["ins_x", "ins_y"]


def test_prune_peers_drops_the_window_of_a_peer_that_left(monkeypatch):
    import threading
    import time
    now = [10.0]
    monkeypatch.setattr(ipc, "_via_failed_clock", lambda: now[0])
    m = _mesh()
    m.lock, m.timing, m.peers_hold = threading.Lock(), {}, None
    m.peers = {"ins_a": {"_until": time.time() + 600}, "ins_b": {"_until": time.time() - 1}}   # b's record expired
    m.via_failed("ins_a", code="timeout")
    m.via_failed("ins_b", code="timeout")
    now[0] += ipc.VIA_FAILED_EVENT_S                          # b's window is over (review N2: not sooner)
    m.prune_peers()
    assert set(m.peers) == {"ins_a"} and set(m._via_failed_said) == {"ins_a"}
