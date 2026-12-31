"""CLI 1.0.3: the pin's moving part (human-pin.json: failures, lock, suite floor, counters, the confirmed mark) that can't be
read or is damaged when the proxy starts.

Nothing is confirmed, pinned, approved or saved until it
could be read; a damaged file stays as it is until the person runs forget-pin. A missing file is an empty one, as before.
"""
from __future__ import annotations

import json
import threading

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")

from tests import test_ipc_proxy_me_pin_v0123 as T  # noqa: E402
from tests.test_ipc_proxy_me_pin_v0123 import KO, V2, WORDS, _chain, _client, _mp, ipc  # noqa: E402,F401
from tests.test_ipc_proxy_unread import held  # noqa: E402

MESH, MBR = V2["PQ-4"]["mesh_id"], V2["PQ-4"]["member_id"]
KEY = f"{MESH} {MBR}"
UNREAD = {"ok": False, "err": "pin_in_use"}
BAD = [b"", b"{", b"[]", b"null", b"\xff\xfe", b"{}", b'{"v": 2}', b'{"v": 1, "pins": []}', b'{"v": 1, "floors": 7}',
       b'{"v": 1, "pins": {"a": 1}}', b"[" * 100_000]


@pytest.fixture
def pinned(tmp_path):
    """A confirmed pin with one failure, a lock and a counter, and a new proxy that hasn't read its file yet."""
    hc, m, _p, _c = _client(tmp_path)
    assert hc.request({"op": "pin_check"})["ok"] and hc.request({"op": "pin_confirm", "words": list(WORDS)})["ok"]
    pin = hc.pins().pin(MESH, MBR)
    hc.pins().set_mark(MESH, MBR, "cred", 41, pin["pin_id"])
    hc.pins().update(MESH, MBR, fails=[int(V2["now"]) - 5], locked=True)
    path = tmp_path / ipc.HC_PIN_FILE
    hc, m, p, clk = _client(tmp_path)
    m.lists[MESH] = {"exp": clk.wall + 300, "entries": []}
    return hc, p, path, pin["pin_id"]


def store(path):
    return ipc.HcPinStore(str(path))


def refused(f, *a, **kw):
    with pytest.raises(ipc.HcRefused) as e:
        f(*a, **kw)
    return e.value.step


def said(p):
    return [kw for k, kw in p.events if k == "human_pin_unread"]


def test_while_it_cant_be_read_nothing_is_confirmed_pinned_or_saved_and_then_all_is_back(pinned):
    hc, p, path, pin_id = pinned
    before = path.read_bytes()
    root = store(path).root(MESH, MBR)
    with held(path):
        for req in ({"op": "pin_check"}, {"op": "pin_confirm", "words": list(WORDS)}, {"op": "fingerprint"},
                    {"op": "forget_pin"}):
            assert hc.request(req) == UNREAD
        assert refused(hc.fetch) == refused(hc.gate, V2["PQ-4"]["human_iid"]) == "pin_in_use"
        assert hc.pins().pin(MESH, MBR) is None and hc.pin_holds(pin_id) is None
        assert refused(hc.pins().put, MESH, MBR, _chain(), key_origin=KO) == "pin_in_use"
        assert refused(hc.pins().update, MESH, MBR, confirmed=True) == "pin_in_use"
        assert refused(hc.pins().add_fail, MESH, MBR, pin_id, 1, 60, 3) == "pin_in_use"
        assert said(p) == [{"path": str(path), "error": "PermissionError"}]
    assert path.read_bytes() == before and hc.pins().root(MESH, MBR) == root
    pin = hc.pins().pin(MESH, MBR)                      # the same proxy, no restart
    assert pin["confirmed"] and pin["locked"] and len(pin["fails"]) == 1 and pin["pin_id"] == pin_id
    assert hc.request({"op": "pin_check"}) == {"ok": False, "err": "locked"}
    assert hc.gate(V2["PQ-4"]["human_iid"]) and hc.pin_holds(pin_id) is True     # decisions count again
    assert len(said(p)) == 1


def test_the_floor_isnt_unknown_but_refused_while_it_cant_be_read(pinned):
    s = store(pinned[2])
    with held(pinned[2]):
        assert refused(s.floor, MESH, MBR) == "pin_in_use"
    assert s.floor(MESH, MBR) == ipc.HC_PQ1


def test_a_counter_is_neither_zero_nor_lost_while_it_cant_be_read(pinned):
    _hc, _p, path, pin_id = pinned
    s = store(path)
    with held(path):
        assert refused(s.mark, MESH, MBR, "cred") == "pin_in_use"
        assert refused(s.set_mark, MESH, MBR, "cred", 42, pin_id) == "pin_in_use"
    s = store(path)
    s.set_mark(MESH, MBR, "cred", 42, pin_id)            # the first use of a new proxy reads the file
    assert store(path).mark(MESH, MBR, "cred") == 42


def test_the_look_without_a_lock_reads_it_too(pinned):
    s = store(pinned[2])
    with held(pinned[2]):
        assert s.seen_id(MESH, MBR) is None
    got = []
    with s.lock:                                         # it never waits for a write
        t = threading.Thread(daemon=True, target=lambda: got.append(s.seen_id(MESH, MBR)))
        t.start()
        t.join(10)
    assert got == [pinned[3]]


def test_a_save_never_goes_over_a_file_that_wasnt_read(pinned):
    path = pinned[2]
    before, s = path.read_bytes(), store(path)
    s.doc = {"v": 1}
    assert refused(s._save) == "pin_in_use"
    assert path.read_bytes() == before


@pytest.mark.parametrize("bad", BAD, ids=range(len(BAD)))
def test_a_damaged_file_locks_until_forget_pin_and_then_a_new_pin_must_be_confirmed(pinned, bad):
    hc, p, path, old_id = pinned
    path.write_bytes(bad)
    mesh_said = []
    hc.mesh.say = mesh_said.append
    want = {"ok": False, "err": "pin_damaged", "text": ipc.HC_TEXT_PIN_DAMAGED.format(cell=hc.cell_name())}
    for _ in range(2):
        assert hc.request({"op": "pin_check"}) == hc.request({"op": "pin_confirm", "words": list(WORDS)}) == want
        assert hc.request({"op": "fingerprint"}) == want
        assert refused(hc.fetch) == refused(hc.gate, V2["PQ-4"]["human_iid"]) == "pin_damaged"
        assert hc.pins().pin(MESH, MBR) is None and hc.pin_holds(old_id) is not True and hc.seen_pin() is None
        for f, a in ((hc.pins().floor, ()), (hc.pins().mark, ("cred",)), (hc.pins().set_mark, ("cred", 9, old_id))):
            assert refused(f, MESH, MBR, *a) == "pin_damaged"
    assert path.read_bytes() == bad and mesh_said == [want["text"]]
    assert said(p) == [{"path": str(path), "error": "damaged"}]
    assert "forget-pin --cell" in want["text"]
    assert hc.request({"op": "forget_pin"})["ok"]
    assert json.loads(path.read_bytes())["v"] == 1 and hc.pin_holds(old_id) is False
    assert refused(hc.gate, V2["PQ-4"]["human_iid"]) == "unconfirmed"      # it pins the chain anew, unconfirmed
    new = hc.pins().pin(MESH, MBR)
    assert new["pin_id"] != old_id and not new["confirmed"] and hc.pin_holds(new["pin_id"]) is False
    assert hc.request({"op": "pin_check"})["ok"] and hc.request({"op": "pin_confirm", "words": list(WORDS)})["ok"]
    assert hc.pin_holds(new["pin_id"]) is True and store(path).pin(MESH, MBR)["confirmed"]


def test_forget_pin_of_a_damaged_file_that_cant_be_saved_stays_safe(pinned, monkeypatch):
    hc, _p, path, old_id = pinned
    path.write_bytes(b"{")

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    with monkeypatch.context() as m:
        m.setattr(ipc, "pf_write_private", full)
        assert hc.request({"op": "forget_pin"}) == UNREAD
    assert store(path).pin(MESH, MBR) is None and refused(store(path).floor, MESH, MBR) == "pin_damaged"
    assert hc.pin_holds(old_id) is False
    assert hc.request({"op": "forget_pin"})["ok"] and store(path).floor(MESH, MBR) is None


def test_a_missing_file_is_an_empty_one_as_before(pinned):
    hc, p, path, _id = pinned
    path.unlink()
    assert hc.pins().floor(MESH, MBR) is None and said(p) == []
    assert not hc.pins().pin(MESH, MBR)["confirmed"]
    assert hc.request({"op": "pin_check"}) == {"ok": False, "err": "rollback"}   # the pinned root is still there
    assert hc.request({"op": "forget_pin"})["ok"] and hc.request({"op": "pin_check"})["ok"]


def test_many_first_looks_at_once_lose_nothing(pinned):
    """The doc is read once: a slow first look never puts an older one over what another thread changed."""
    s, go = store(pinned[2]), threading.Barrier(12)

    def fail(i):
        go.wait()
        s.seen_id(MESH, MBR) if i % 2 else s.add_fail(MESH, MBR, pinned[3], V2["now"], 3600, 99)
    ts = [threading.Thread(daemon=True, target=fail, args=(i,)) for i in range(12)]
    [t.start() for t in ts]
    [t.join(10) for t in ts]
    assert len(s.pin(MESH, MBR)["fails"]) == 7 == len(store(pinned[2]).pin(MESH, MBR)["fails"])


def test_the_command_says_the_proxys_text(monkeypatch):
    from tests.test_cli_mesh_me_pin_h4 import amdx
    monkeypatch.setattr(amdx, "_hold_sock", lambda t: "s")
    monkeypatch.setattr(amdx, "_hold_ask", lambda *a: {"ok": False, "err": "pin_damaged", "text": "the text"})
    with pytest.raises(SystemExit) as e:
        amdx._me_pin_ask({"proxy_pid": 1}, "shop", {"op": "pin_check"})
    assert str(e.value).endswith(": the text")


def test_a_file_that_becomes_readable_during_the_fetch_isnt_taken_for_no_pin(pinned, monkeypatch):
    """The first look fails, the next one works: the chain is never checked without the pin it has to extend."""
    s, n = pinned[0].pins(), []
    real = s._ready

    def ready():
        n.append(1)
        if len(n) == 1:
            raise ipc.HcPinUnread("pin_in_use")
        real()
    monkeypatch.setattr(s, "_ready", ready)
    assert refused(pinned[0].fetch) == "pin_in_use"
    assert pinned[0].fetch() and pinned[0].pin_holds(pinned[3]) is True


def test_a_look_that_waited_for_another_ones_read_doesnt_read_again(pinned, monkeypatch):
    s, opened = store(pinned[2]), []
    lock = s.reading

    class First:
        def __enter__(self):
            s.reading = lock
            assert s.floor(MESH, MBR)                    # another thread was first
            return lock.__enter__()

        def __exit__(self, *a):
            return lock.__exit__(*a)
    s.reading = First()
    monkeypatch.setattr(ipc, "open", lambda p, *a, **kw: opened.append(p) or open(p, *a, **kw), raising=False)
    assert s.mark(MESH, MBR, "cred") == 41
    assert opened.count(str(pinned[2])) == 1


def test_a_slow_first_look_never_wipes_failures_counted_meanwhile(pinned, monkeypatch):
    """One thread has read the old file and isn't done yet; another one adds three failures. They and the lock stay."""
    path, pin_id, wait = pinned[2], pinned[3], 30
    store(path).update(MESH, MBR, fails=[], locked=False)
    s, lock = store(path), threading.RLock()
    has_read, go_on, other_there = threading.Event(), threading.Event(), threading.Event()

    class Lock:
        def __enter__(self):
            if threading.current_thread() is counts:
                other_there.set()                        # it is about to wait for the slow look
            return lock.__enter__()

        def __exit__(self, *a):
            return lock.__exit__(*a)

    real = json.load

    def slow_load(f, *a, **kw):
        doc = real(f, *a, **kw)
        if threading.current_thread() is looks:
            has_read.set()
            assert go_on.wait(wait)
        return doc

    def count():
        for i in range(3):
            s.add_fail(MESH, MBR, pin_id, V2["now"] + i, 3600, 3)
        other_there.set()                                # nothing held it up
    looks = threading.Thread(daemon=True, target=s.seen_id, args=(MESH, MBR))
    counts = threading.Thread(daemon=True, target=count)
    s.reading = Lock()
    monkeypatch.setattr(ipc.json, "load", slow_load)
    looks.start()
    assert has_read.wait(wait)
    counts.start()
    assert other_there.wait(wait)
    go_on.set()
    looks.join(wait)
    counts.join(wait)
    assert not looks.is_alive() and not counts.is_alive()
    s.set_mark(MESH, MBR, "cred", 42, pin_id)            # the next save
    for x in (s, store(path)):
        pin = x.pin(MESH, MBR)
        assert len(pin["fails"]) == 3 and pin["locked"] is True
