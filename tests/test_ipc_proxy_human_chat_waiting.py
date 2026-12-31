"""A chat line of the person belongs to the confirmed pin it was opened under (§34.3, §34.19.6): the hand-over looks at
the pin as it is at that moment, `forget-pin` answers how many lines it dropped, and an approval that is tried again
belongs to its pin in the same way (§34.9).

One HumanCellClient as cell A of the shared vectors (the fixtures of the C1 tests, no worker threads), and for the
approvals the two real proxies of the H4 tests.
"""
from __future__ import annotations

import pathlib
import sys
import threading
import types

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import test_ipc_proxy_human_chat_c1 as c1  # noqa: E402

ipc, h4 = c1.ipc, c1.h4
cell = c1.cell   # fixture: cell A of the vectors, chat on, P's pin confirmed, no worker threads
if h4 is not None:
    clean_store, short_tmp, reg, pair, human = c1.clean_store, c1.short_tmp, c1.reg, c1.pair, c1.human   # fixtures
MESH, P, DEV = c1.MESH, c1.P, c1.DEV


def _forget(c):
    got = c.hs.request({"op": "forget_pin"})
    assert got["ok"] is True
    return got


def _pin_again(c, confirmed=True):
    c.hs.fetch()
    if confirmed:
        c.hs.pins().update(MESH, P, confirmed=True)


def _wait_one(c, name="f1", text="a line"):
    """One line from device `name` that the harness couldn't take yet."""
    c.p.harness_up = False
    fr = c1.dev_frame(name, c1.msg(text))
    c1.send(c, fr)
    assert len(c.hs.waiting) == 1 and c.p.delivered == []
    return fr


def _reasons(c):
    return [e["reason"] for e in c.p.of("chat_refused")]


CHANGES = {"forgotten": _forget,
           "forgotten, seen again": lambda c: (_forget(c), _pin_again(c, confirmed=False)),
           "replaced": lambda c: (_forget(c), _pin_again(c)),
           "not confirmed": lambda c: c.hs.pins().update(MESH, P, confirmed=False)}


@pytest.mark.parametrize("name", ["f1", "f3"])                  # with the person's authority, and read-only
@pytest.mark.parametrize("change", CHANGES)
def test_a_waiting_line_needs_the_pin_it_came_with(cell, change, name):
    c = cell
    _wait_one(c, name)
    CHANGES[change](c)
    c.p.harness_up = True
    c1.tick(c)
    assert c.p.delivered == [] and c.hs.waiting == [] and _reasons(c) == ["unconfirmed"]


def test_an_unchanged_pin_hands_the_line_over(cell):
    c = cell
    _wait_one(c)
    c.p.harness_up = True
    c1.tick(c)
    assert len(c.p.delivered) == 1 and _reasons(c) == []


@pytest.mark.parametrize("again", [False, True])
def test_the_pin_counts_as_it_is_after_the_fetch(cell, monkeypatch, again):
    c = cell
    _wait_one(c)
    real, answers = c.hs.fetch, []

    def fetch():
        if not answers:
            answers.append(_forget(c))
            if again:
                real()
                c.hs.pins().update(MESH, P, confirmed=True)
        return real()
    monkeypatch.setattr(c.hs, "fetch", fetch)
    c.hs.chain = None
    c.p.harness_up = True
    c1.tick(c)
    assert answers == [{"ok": True, "dropped": 1}] and c.p.delivered == [] and _reasons(c) == ["unconfirmed"]


def test_the_pin_counts_as_it_is_right_before_the_hand_over(cell, monkeypatch):
    c = cell
    real, answers = c.p.ensure_mirror, []
    monkeypatch.setattr(c.p, "ensure_mirror", lambda name: answers.append(_forget(c)) or real(name))
    c1.send(c, c1.dev_frame("f1", c1.msg("a line")))            # its first hand-over: it never waited
    assert answers == [{"ok": True, "dropped": 1}] and c.p.delivered == [] and c.hs.waiting == []


def test_a_line_already_being_handed_over_is_named(cell, monkeypatch):
    c = cell
    monkeypatch.setattr(ipc, "HC_FORGET_WAIT_S", 0.05)
    real, answers = c.p.deliver, []
    monkeypatch.setattr(c.p, "deliver", lambda *a, **kw: answers.append(_forget(c)) or real(*a, **kw))
    c1.send(c, c1.dev_frame("f1", c1.msg("a line")))
    assert answers == [{"ok": True, "arriving": 1}] and len(c.p.delivered) == 1


def test_a_line_the_harness_didnt_take_counts_again(cell):
    c = cell
    c.p.took = False
    c1.send(c, c1.dev_frame("f1", c1.msg("a line")))
    assert len(c.hs.waiting) == 1 and _forget(c) == {"ok": True, "dropped": 1}


def test_a_line_is_counted_once_and_an_expired_one_not_at_all(cell):
    c = cell
    _wait_one(c)
    c1.send(c, c1.dev_frame("f1", c1.msg("a short one"), exp=c1.NOW + 60))
    c.clock[0] = c1.NOW + 61
    assert _forget(c) == {"ok": True, "dropped": 1}
    assert len(c.hs.waiting) == 2 and _forget(c) == {"ok": True}      # the chat worker hasn't looked yet


def test_a_line_queued_for_the_chat_worker_counts_too(cell):
    c = cell
    _wait_one(c)
    fr = c1.dev_frame("f1", c1.msg("the next line"))
    c.hs.open_and_dispatch(c1.HIID, fr)                         # opened, the chat worker hasn't taken it
    assert c.hs.chat_frames.qsize() == 1
    assert _forget(c) == {"ok": True, "dropped": 2}
    c.p.harness_up = True
    c1.pump(c)
    assert c.p.delivered == [] and c.hs.waiting == [] and _reasons(c) == ["unconfirmed"] * 2


def test_the_answer_without_waiting_lines_is_as_before(cell):
    assert _forget(cell) == {"ok": True}
    assert _forget(cell) == {"ok": True}


def test_lines_are_dropped_while_the_harness_and_the_registry_are_away(cell):
    c = cell
    _wait_one(c)
    c.fm.lists, c.fm.up = {}, False
    assert _forget(c) == {"ok": True, "dropped": 1}
    c.hs.run_waiting()
    assert c.hs.waiting == [] and _forget(c) == {"ok": True}


def test_the_device_gets_the_refusal_once_the_pin_is_confirmed(cell):
    """Nothing is sealed without a confirmed pin (§34.3), so the `refused` waits for one."""
    c = cell
    fr = _wait_one(c)
    c1.tick(c)
    assert [a["status"] for a in c1.acks(c, "f1")] == ["waiting"]
    _forget(c)
    c1.tick(c)
    assert c1.acks(c, "f1") == []
    _pin_again(c)
    c1.tick(c)
    assert [(a["of"], a["status"]) for a in c1.acks(c, "f1")] == [(fr["msg_id"], "refused")]


def _restarted(c, tmp_path):
    p = c1.FakeProxy()
    hs = ipc.HumanCellClient(p, {"human_chat": True, "human_key_origin": c1.KOH,
                                 "human_mds": str(tmp_path / "snapshot.json")})
    hs._mesh, hs.clock = c.fm, c.hs.clock
    hs._oworker = hs._cworker = hs._dworker = "test"
    return types.SimpleNamespace(hs=hs, p=p, fm=c.fm, clock=c.clock)


def test_a_restart_brings_no_line_back(cell, tmp_path):
    """The lines live in memory only: no file of the cell has one, and a new process has none, also when the device
    sends the same frame again under a newly confirmed pin."""
    c = cell
    text = "only-in-memory-7f3a"
    fr = _wait_one(c, text=text)
    c1.tick(c)
    files = [f for f in tmp_path.rglob("*") if f.is_file()]
    assert files and not [f for f in files if text.encode() in f.read_bytes()]
    assert _forget(c) == {"ok": True, "dropped": 1}
    n = _restarted(c, tmp_path)
    c1.tick(n)
    c1.send(n, fr)
    assert n.hs.waiting == [] and n.p.delivered == []
    _pin_again(n)
    c1.send(n, fr)
    c1.tick(n)
    assert n.hs.waiting == [] and n.p.delivered == [] and "replay" in c1.refused(n)


def test_a_forget_that_cant_be_saved_names_no_number_and_hands_nothing_over(cell, monkeypatch):
    c = cell
    _wait_one(c)

    def no():
        raise OSError(28, "no space")
    monkeypatch.setattr(c.hs.pins(), "_save", no)
    assert c.hs.request({"op": "forget_pin"}) == {"ok": False, "err": "pin_in_use"} and c.hs.chain is not None
    c.p.harness_up = True
    c.hs.run_waiting()
    assert c.p.delivered == [] and c.hs.waiting == []
    monkeypatch.undo()
    assert _forget(c) == {"ok": True, "dropped": 1}                  # said by the next one that ends well


def test_a_forget_that_changes_nothing_drops_nothing(cell, monkeypatch):
    c = cell
    _wait_one(c)

    def busy(*a, **kw):
        raise ipc.HcPinBusy()
    with monkeypatch.context() as m:
        m.setattr(c.hs.pins(), "forget", busy)
        assert c.hs.request({"op": "forget_pin"}) == {"ok": False, "err": "pin_in_use"}
    c.p.harness_up = True
    c1.tick(c)
    assert len(c.p.delivered) == 1 and _forget(c) == {"ok": True}


# --- hand-overs that began before ------------------------------------------------------------------------------------

def _thread(fn):
    out = []
    t = threading.Thread(target=lambda: out.append(fn()), daemon=True)
    t.start()
    return t, out


@pytest.mark.parametrize("took,answer", [(True, {"ok": True}), (False, {"ok": True, "dropped": 1})])
def test_forget_pin_answers_when_the_hand_over_has_ended(cell, monkeypatch, took, answer):
    c = cell
    inside, go, real = threading.Event(), threading.Event(), c.p.deliver

    def slow(*a, **kw):
        inside.set()
        return go.wait(10) and took and real(*a, **kw)
    monkeypatch.setattr(c.p, "deliver", slow)
    t, _ = _thread(lambda: c1.send(c, c1.dev_frame("f1", c1.msg("a line"))))
    assert inside.wait(5)
    f, got = _thread(lambda: _forget(c))
    f.join(0.3)
    assert got == [] and c.hs.lock.acquire(timeout=1)                 # it waits outside the lock
    c.hs.lock.release()
    go.set()
    f.join(5)
    t.join(5)
    assert got == [answer] and len(c.p.delivered) == took


@pytest.mark.parametrize("late", [False, True])
def test_a_line_is_named_as_dropped_or_as_arriving_never_as_both(cell, monkeypatch, late):
    """The hand-over ends without the line: while forget-pin counts, or after it named the line."""
    c = cell
    monkeypatch.setattr(ipc, "HC_FORGET_WAIT_S", 0.05 if late else 10)
    inside, go = threading.Event(), threading.Event()
    monkeypatch.setattr(c.p, "deliver", lambda *a, **kw: inside.set() or (go.wait(10) and False))
    t, _ = _thread(lambda: c1.send(c, c1.dev_frame("f1", c1.msg("a line"))))
    assert inside.wait(5)
    if late:
        assert _forget(c) == {"ok": True, "arriving": 1}
        go.set()
    else:
        f, got = _thread(lambda: _forget(c))
        f.join(0.2)
        go.set()
        f.join(5)
        assert got == [{"ok": True, "dropped": 1}]
    t.join(5)
    assert c.hs.on_way == {} and _forget(c) == {"ok": True}
    c1.tick(c)
    assert c.p.delivered == [] and c.hs.waiting == [] and _reasons(c) == ["unconfirmed"]


def test_a_line_that_ends_right_at_the_count_is_named_once(cell, monkeypatch):
    c = cell
    monkeypatch.setattr(ipc, "HC_FORGET_WAIT_S", 0.05)
    _wait_one(c)
    it, = c.hs.waiting
    key = (it["dev"], it["msg_id"])
    c.hs.claim(key, it["pin_id"])
    ev = c.hs.on_way[key][0]
    real, seen = ev.set, []
    monkeypatch.setattr(ev, "set", lambda: (seen.append(c.hs.lock._is_owned()), real()))
    monkeypatch.setattr(ev, "wait", lambda _s: c.hs.unclaim(key))
    assert _forget(c) == {"ok": True, "dropped": 1} and seen == [True]
    assert _forget(c) == {"ok": True}


@pytest.mark.parametrize("meanwhile", ["runs", "ended", "unread"])
def test_no_hand_over_begins_in_step_with_a_forget(cell, monkeypatch, meanwhile):
    """A forget that began or ended after the look at the pin, or a pin that can't be read: it keeps its place."""
    c = cell
    pin_id = c.hs.pins().pin(MESH, P)["pin_id"]

    def look(_pin_id):
        c.hs.pin_ending += meanwhile == "runs"
        c.hs.pin_gen += meanwhile == "ended"
        return None if meanwhile == "unread" else True
    monkeypatch.setattr(c.hs, "pin_holds", look)
    with pytest.raises(ipc.HcRefused) as e:
        c.hs.claim("k", pin_id)
    assert e.value.step == "wait" and c.hs.on_way == {}


def test_nothing_is_decided_about_a_pin_while_a_forget_runs(cell, monkeypatch):
    c = cell
    pin_id, real, seen = c.hs.pins().pin(MESH, P)["pin_id"], c.hs.pins().forget, []

    def forget(*a, **kw):
        real(*a, **kw)
        seen.append(c.hs.pin_holds(pin_id))
    monkeypatch.setattr(c.hs.pins(), "forget", forget)
    _forget(c)
    assert seen == [None] and c.hs.pin_holds(pin_id) is False


def test_an_open_line_that_ran_out_is_cleared_by_the_next_one(cell):
    c = cell
    c.hs.chat_open[("d", "old")] = {"exp": c1.NOW - 1, "pin_id": "x"}
    _wait_one(c)
    assert [k[0] for k in c.hs.chat_open] == [DEV["f1"]]


def test_a_line_in_the_chat_workers_hands_counts_too(cell, monkeypatch):
    c = cell
    real, answers = c.hs.chat_peer_refusal, []
    monkeypatch.setattr(c.hs, "chat_peer_refusal", lambda *a, **kw: answers.append(_forget(c)) or real(*a, **kw))
    c1.send(c, c1.dev_frame("f1", c1.msg("a line")))
    assert answers == [{"ok": True, "dropped": 1}] and c.p.delivered == []


@pytest.mark.parametrize("end", ["inbox", "refused", "gone", "expired"])
def test_no_line_stays_open_after_its_end(cell, end):
    c = cell
    _wait_one(c)
    assert len(c.hs.chat_open) == 1
    if end == "refused":
        c.fm.lists[MESH]["entries"] = [{"kind": "instance", "id": c1.HIID, "at": 1}]
    elif end == "gone":
        c.fm.humans = {}
    elif end == "expired":
        c.clock[0] += 901
    c.p.harness_up = True
    c.hs.run_waiting()
    assert c.hs.waiting == [] and c.hs.chat_open == {} and c.hs.on_way == {}


def test_a_slow_write_of_the_pin_file_doesnt_hold_up_the_listen_thread(cell, monkeypatch):
    c = cell
    inside, go, real = threading.Event(), threading.Event(), c.hs.pins()._save
    monkeypatch.setattr(c.hs.pins(), "_save", lambda: inside.set() or go.wait(10) and real())
    f, got = _thread(lambda: _forget(c))
    assert inside.wait(5)
    n, _ = _thread(lambda: c.hs.on_notice({"t": "sealed", "from_instance": c1.HIID,
                                          "frame": c1.dev_frame("f1", c1.msg("a line"))}))
    n.join(3)
    listened = not n.is_alive()
    go.set()
    f.join(5)
    assert listened and got == [{"ok": True}]


# --- a pin file that can't be read for a moment, and the pin a frame arrived under ------------------------------------

def _unreadable(monkeypatch):
    real, bad = ipc.os.open, [True]

    def op(path, *a, **kw):
        if bad[0] and "-root-" in str(path):
            raise OSError(24, "too many open files")
        return real(path, *a, **kw)
    monkeypatch.setattr(ipc.os, "open", op)
    return bad


@pytest.mark.parametrize("waited", [False, True])
def test_a_line_keeps_its_place_while_the_pin_cant_be_read(cell, monkeypatch, waited):
    c = cell
    if waited:
        _wait_one(c)
        c.p.harness_up = True
    else:
        c.hs.open_and_dispatch(c1.HIID, c1.dev_frame("f1", c1.msg("a line")))
    bad = _unreadable(monkeypatch)
    c1.pump(c)
    c.hs.run_waiting()
    assert c.p.delivered == [] and len(c.hs.waiting) == 1 and _reasons(c) == []
    bad[0] = False
    c.hs.run_waiting()
    assert len(c.p.delivered) == 1


def test_a_damaged_pin_file_refuses_waiting_and_new_lines_alike(cell):
    c = cell
    _wait_one(c)
    pathlib.Path(c.hs.pins().root_path(MESH, P)).write_text("{")
    c.p.harness_up = True
    c.hs.run_waiting()
    assert c.p.delivered == [] and _reasons(c) == ["unconfirmed"]


@pytest.mark.parametrize("again", [False, True])
def test_a_frame_belongs_to_the_pin_it_arrived_under(cell, again):
    c = cell
    c.hs.on_notice({"t": "sealed", "from_instance": c1.HIID, "frame": c1.dev_frame("f1", c1.msg("a line"))})
    if again:
        _forget(c)
        _pin_again(c)
    c1.pump(c)
    assert len(c.p.delivered) == (not again) and c1.refused(c) == (["pin_mismatch"] if again else [])


@pytest.mark.parametrize("again", [False, True])
def test_a_frame_that_arrived_before_any_confirmation_is_opened_under_the_pin_of_then(cell, again):
    c = cell
    c.hs.pins().update(MESH, P, confirmed=False)
    c.hs.on_notice({"t": "sealed", "from_instance": c1.HIID, "frame": c1.dev_frame("f1", c1.msg("a line"))})
    if again:
        _forget(c)
        c.hs.fetch()
    c.hs.pins().update(MESH, P, confirmed=True)
    c1.pump(c)
    assert len(c.p.delivered) == 1


def _noting(monkeypatch, hs):
    """The pin ids the notes of a device's AEAD were meant for."""
    real, seen = hs.pins().update, []

    def update(*a, expect=None, **kw):
        if "aead" in kw:
            seen.append(expect and expect[0])
        return real(*a, expect=expect, **kw)
    monkeypatch.setattr(hs.pins(), "update", update)
    return seen


def test_a_devices_aead_is_noted_for_the_pin_it_was_opened_under(cell, monkeypatch):
    c = cell
    seen = _noting(monkeypatch, c.hs)
    c1.send(c, c1.dev_frame("f1", c1.msg("a line")))
    pin = c.hs.pins().pin(MESH, P)
    assert seen == [pin["pin_id"]] and pin["aead"] == {DEV["f1"]: "aes256gcm"}


def test_what_is_noted_about_a_device_goes_only_to_its_pin(cell):
    c = cell
    pins, old = c.hs.pins(), c.hs.pins().pin(MESH, P)
    pins.set_mark(MESH, P, "cred", 7, old["pin_id"])
    assert pins.mark(MESH, P, "cred") == 7
    _forget(c)
    _pin_again(c)
    pins.set_mark(MESH, P, "cred", 9, old["pin_id"])
    assert pins.update(MESH, P, expect=(old["pin_id"], c.hs._pin_root(old)), aead={"d": "x"}) is None
    new = pins.pin(MESH, P)
    assert new["marks"] == {} and new["aead"] == {}


# --- an approval that is tried again (§34.9) --------------------------------------------------------------------------

def _approved_while_away(h, monkeypatch, text):
    req = h4._held_request(h, text)
    real = h.b.p.harness
    monkeypatch.setattr(h.b.p, "harness", lambda *a, **kw: None)
    h.hc.on_frame(h4.HIID, h.d3.decision(req))
    assert [e["err"] for e in h.b.events("decision_not_executed")] == ["offline"], h4._refused(h)
    monkeypatch.setattr(h.b.p, "harness", real)
    return req


@c1.e2e
@pytest.mark.parametrize("again", [False, True])
def test_an_approval_waits_only_under_its_pin(human, monkeypatch, again):
    """The message stays held, and the person's terminal can still decide it."""
    h = human
    _approved_while_away(h, monkeypatch, "waiting body one")
    assert h.hc.request({"op": "forget_pin"}) == {"ok": True}
    if again:
        h.hc.fetch()
        h.hc.pins().update(h4.MESH, h4.MEMBER, confirmed=True)
    h.fm.frames.clear()
    rec, = h.hc.requests.values()
    asked = rec["msg_id"]
    h.hc.retry_approved()
    h.hc.retry_approved()
    assert rec["msg_id"] != asked
    assert len(h.b.events("approval_lapsed")) == 1 and h.b.got("waiting body one") == []
    h.hc.tick()                                                      # the person is asked again, once it can be
    assert [r["t"] for r in h.d3.inbox()].count("approval_request") == again
    hid, = h.b.p.host_hold.held
    assert h.b.p.host_hold.deliver(hid) is None
    assert h4.wait_for(lambda: h.b.got("waiting body one"))


@c1.e2e
def test_an_approval_under_an_unchanged_pin_is_tried_again(human, monkeypatch):
    h = human
    _approved_while_away(h, monkeypatch, "waiting body two")
    h.hc.retry_approved()
    assert h4.wait_for(lambda: h.b.got("waiting body two")) and h.b.events("approval_lapsed") == []


@c1.e2e
def test_a_decision_counts_only_under_the_pin_at_its_end(human, monkeypatch):
    h = human
    req = h4._held_request(h, "waiting body three")
    real = h.hc.c.check_decision

    def check(*a, **kw):
        out = real(*a, **kw)
        assert h.hc.request({"op": "forget_pin"})["ok"]
        return out
    monkeypatch.setattr(h.hc.c, "check_decision", check)
    h.hc.on_frame(h4.HIID, h.d3.decision(req))
    assert h4._refused(h) == ["unconfirmed"] and len(h.b.p.host_hold.held) == 1
    assert h.b.events("decision_accepted") == []


@c1.e2e
def test_an_approval_waits_while_the_pin_cant_be_read(human, monkeypatch):
    h = human
    _approved_while_away(h, monkeypatch, "waiting body four")
    bad = _unreadable(monkeypatch)
    h.hc.retry_approved()
    assert h.b.events("approval_lapsed") == [] and h.b.got("waiting body four") == []
    bad[0] = False
    h.hc.retry_approved()
    assert h4.wait_for(lambda: h.b.got("waiting body four"))


@c1.e2e
def test_an_approvals_pin_counts_right_before_the_hand_over(human, monkeypatch):
    h = human
    _approved_while_away(h, monkeypatch, "waiting body five")
    real, answers = h.b.p.ensure_mirror, []
    monkeypatch.setattr(h.b.p, "ensure_mirror",
                        lambda name: answers.append(h.hc.request({"op": "forget_pin"})) or real(name))
    h.hc.retry_approved()
    assert answers == [{"ok": True}] and len(h.b.p.host_hold.held) == 1 and len(h.b.events("approval_lapsed")) == 1
    assert h.b.got("waiting body five") == []


@c1.e2e
def test_forget_pin_names_a_release_that_is_still_on_its_way(human, monkeypatch):
    h = human
    monkeypatch.setattr(h4.ipc, "HC_FORGET_WAIT_S", 0.05)
    _approved_while_away(h, monkeypatch, "waiting body six")
    hid, = h.b.p.host_hold.held
    real, answers = h.b.p.deliver, []

    def deliver(*a, **kw):
        h.hc.execute(hid, "deliver", "another try")                  # a second try meanwhile finds no message
        answers.append(h.hc.request({"op": "forget_pin"}))
        return real(*a, **kw)
    monkeypatch.setattr(h.b.p, "deliver", deliver)
    h.hc.retry_approved()
    assert answers == [{"ok": True, "arriving": 1}] and h4.wait_for(lambda: h.b.got("waiting body six"))
    assert h.hc.on_way == {}


@c1.e2e
def test_a_decisions_aead_is_noted_for_the_pin_it_was_opened_under(human, monkeypatch):
    h = human
    req, seen = h4._held_request(h, "waiting body nine"), _noting(monkeypatch, h.hc)
    h.hc.on_frame(h4.HIID, h.d3.decision(req))
    assert seen == [h.hc.pins().pin(h4.MESH, h4.MEMBER)["pin_id"]]


@c1.e2e
def test_an_older_request_that_arrives_doesnt_count_for_the_new_one(human, monkeypatch):
    h = human
    real = h.hc.post

    def post(*a, **kw):
        got = real(*a, **kw)
        for rec in h.hc.requests.values():
            rec["msg_id"] = "a new one"
        return got
    monkeypatch.setattr(h.hc, "post", post)
    h4._held_request(h, "waiting body ten")
    assert [r["sent"] for r in h.hc.requests.values()] == [set()] and h.hc.backlog


@c1.e2e
def test_a_lapse_leaves_a_newer_approval_alone(human, monkeypatch):
    h = human
    _approved_while_away(h, monkeypatch, "waiting body seven")
    rec, = h.hc.requests.values()
    h.hc.lapse(rec["hid"], "an older pin")
    assert rec["approved"] == "deliver" and h.b.events("approval_lapsed") == []


@c1.e2e
@pytest.mark.parametrize("chat", [False, True, "opened"])
def test_a_queued_decision_belongs_to_the_pin_it_arrived_under(human, monkeypatch, chat):
    h = human
    req = h4._held_request(h, "waiting body eight")
    h.hc.chat_on, h.hc._fworker, h.hc._dworker, h.hc._oworker = chat, "test", "test", "test"
    if chat == "opened":                                             # not known at its arrival, but when it was opened
        h.hc.open_and_dispatch(h4.HIID, h.d3.decision(req))
    else:
        h.hc.on_notice({"t": "sealed", "from_instance": h4.HIID, "frame": h.d3.decision(req)})
    if chat is True:
        h.hc.open_and_dispatch(*h.hc.intake_q.popleft()[:2])
    run, q = (h.hc.on_opened_decision, h.hc.decisions) if chat else (h.hc.on_frame, h.hc.frames)
    assert q.qsize() == 1
    assert h.hc.request({"op": "forget_pin"})["ok"]
    h.hc.fetch()
    h.hc.pins().update(h4.MESH, h4.MEMBER, confirmed=True)
    run(*q.get_nowait())
    assert h4._refused(h) == ["pin_mismatch"] and len(h.b.p.host_hold.held) == 1


# --- the rules and the clock while something waits (§26.6, §4.7) ------------------------------------------------------

@c1.e2e
@pytest.mark.parametrize("when", ["at the check", "after a claim"])
def test_the_rules_at_the_release_decide_about_an_approval(human, monkeypatch, when):
    """What they refuse isn't handed over, and nothing of it stays on its way."""
    h = human
    _approved_while_away(h, monkeypatch, "waiting body eleven")
    if when == "after a claim":                                      # a hand-over that didn't get through came first
        with monkeypatch.context() as mp:
            mp.setattr(h.b.p, "deliver", lambda *a, **kw: False)
            h.hc.retry_approved()
        assert h.b.events("decision_not_executed")[-1]["err"] == "harness_unreachable" and h.hc.on_way == {}
    with monkeypatch.context() as mp:
        mp.setattr(h.b.p, "flow", lambda _src, _dst: None)
        h.hc.retry_approved()
    assert h.b.events("decision_not_executed")[-1]["err"] == "refused_rules"
    assert h.hc.on_way == {} and h.hc.requests == {} and h.b.p.host_hold.held == {}
    h.hc.retry_approved()                                            # allowed again: it is over all the same
    assert h.b.got("waiting body eleven") == [] and h.hc.request({"op": "forget_pin"}) == {"ok": True}


def test_the_rules_at_the_hand_over_decide_about_a_line(cell, monkeypatch):
    c = cell
    c.p.took = False                                                 # claimed once, and not taken
    c1.send(c, c1.dev_frame("f1", c1.msg("a line")))
    assert len(c.hs.waiting) == 1 and c.hs.on_way == {}
    c.p.took, c.fm.rules = True, {"mode": "grants"}
    monkeypatch.setattr(ipc, "grants_refusal", lambda *_a: "not_granted")
    c1.tick(c)
    assert c.p.delivered == [] and c.hs.waiting == [] and _reasons(c) == ["not_granted"]
    assert c.hs.on_way == {} and c.hs.chat_open == {} and _forget(c) == {"ok": True}


def _clock_back(monkeypatch, mod, fm):
    """The list as it was stored with the right clock, and the clock to set back."""
    clock = h4.SetBack()
    monkeypatch.setattr(mod, "time", clock)
    monkeypatch.setattr(mod, "_mv_time", clock)
    fm.lists = {fm.mesh_id: {**fm.lists[fm.mesh_id], "_clk": mod.mesh_clocks()[:2]}}
    return clock


@c1.e2e
def test_a_line_waits_while_the_clock_is_set_back(cell, monkeypatch):
    c = cell
    clock = _clock_back(monkeypatch, ipc, c.fm)
    _wait_one(c)
    c.p.harness_up, clock.back = True, 300
    c1.tick(c)
    assert c.p.delivered == [] and len(c.hs.waiting) == 1 and _reasons(c) == [] and c.hs.on_way == {}
    clock.back = 0
    c1.tick(c)
    assert len(c.p.delivered) == 1 and c.hs.waiting == []


@c1.e2e
def test_an_approval_waits_while_the_clock_is_set_back(human, monkeypatch):
    h = human
    clock = _clock_back(monkeypatch, h4.ipc, h.fm)
    _approved_while_away(h, monkeypatch, "waiting body twelve")
    clock.back = 300
    h.hc.retry_approved()
    assert h.b.got("waiting body twelve") == [] and len(h.b.p.host_hold.held) == 1 and h.hc.on_way == {}
    assert [r["approved"] for r in h.hc.requests.values()] == ["deliver"] and h.b.events("approval_lapsed") == []
    clock.back = 0
    h.hc.retry_approved()
    assert h4.wait_for(lambda: h.b.got("waiting body twelve"))
