"""The server restarts while a question is open (§34.21.1). It has forgotten the cell's mode, so its list lacks the person's You cell
until the cell's next record. The question stays open meanwhile, nothing counts, and it ends if the You cell is really gone."""
from __future__ import annotations

import json
import types

import pytest

from tests.test_ipc_proxy_human_chat_c1 import HIID, MESH, P, cell, ipc, pump  # noqa: F401
from tests.test_ipc_proxy_mesh import ipc as mesh_ipc
from tests.test_ipc_proxy_mesh import nodes, reg, short_tmp  # noqa: F401
from tests.test_ipc_proxy_person_questions_answer import NO, Q, YES, YES1, YES3, an, connected_again, give, status  # noqa: F401
from tests.test_ipc_proxy_person_questions_mode import qc  # noqa: F401
from tests.test_ipc_proxy_person_questions_send import ac, got, up  # noqa: F401

OTHER = "ins_" + "9" * 32


# --- the session: what a missing You cell does to an open question ---------------------------------------------------------
class Server:
    """What MeshMode says of the server's lists, as the tests below prove it of the real one."""

    def __init__(self, c):
        self.c, self.humans, self.gap = c, dict(c.fm.humans), False
        c.fm.human_gap = lambda: self.gap
        c.hs.check_open()

    def restarts(self):
        self.gap, self.c.fm.humans = True, {}
        self.c.hs.check_open()

    def lists(self, humans):
        self.gap, self.c.fm.humans = False, humans
        self.c.hs.check_open()
        self.c.hs.tick()
        pump(self.c)


@pytest.fixture
def server(an):  # noqa: F811
    return Server(an)


def test_a_restart_ends_nothing_and_then_the_yes_counts(an, server):
    server.restarts()
    an.hs.tick()
    assert status(an) == "waiting"
    server.lists(server.humans)
    assert status(an) == "waiting"
    give(an, YES)
    assert status(an) == "answered"


@pytest.mark.parametrize("a,how", [(YES, "answered"), (NO, "no")])
def test_an_answer_in_the_gap_counts_only_when_the_you_cell_is_back(an, server, a, how):
    server.restarts()
    give(an, a)
    an.hs.tick()
    assert status(an) == "waiting" and not an.p.of("answer_accepted") + an.p.of("answer_refused")
    server.lists(server.humans)
    assert status(an) == how and len(an.p.of("answer_accepted")) == 1


def test_an_answer_that_was_open_already_waits_too(an, server, monkeypatch):
    """The You cell goes missing between the opening of the answer and its check."""
    real = an.hs.on_answer

    def late(*a):
        monkeypatch.setattr(an.hs, "on_answer", real)
        server.restarts()
        return real(*a)
    monkeypatch.setattr(an.hs, "on_answer", late)
    give(an, YES)
    assert status(an) == "waiting" and not an.p.of("answer_refused")
    server.lists(server.humans)
    assert status(an) == "answered"


def results(c, name):
    return [(b["status"], b.get("reason")) for b in got(c, name) if b["t"] == "decision_result"]


def bad(a):
    """The same answer with a signature that doesn't fit."""
    b = json.loads(a["body_jcs"])
    b["presence"]["signature"] = b["presence"]["signature"][:-4] + "AAAA"
    return ipc.hc_jcs(b).decode()


def test_only_the_first_answer_of_a_device_that_waited_is_checked(an, server):
    server.restarts()
    give(an, YES, body=bad(YES), msg_id="B" * 21 + "A")
    give(an, YES)                                                # would count alone
    server.lists(server.humans)
    assert status(an) == "waiting" and len(an.p.of("answer_refused")) == 2 and an.p.of("answer_refused")[1]["reason"] == "internal"
    give(an, YES3)                                               # one that didn't wait is checked as always
    assert status(an) == "answered"


def test_the_next_gap_starts_anew(an, server):
    for a, kw in ((YES, {"body": bad(YES), "msg_id": "B" * 21 + "A"}), (YES, {})):   # one device
        assert status(an) == "waiting"
        server.restarts()
        give(an, a, **kw)
        server.lists(server.humans)
    assert status(an) == "answered"


def test_another_devices_answer_that_waited_is_checked_after_it(an, server):
    server.restarts()
    give(an, YES, body=bad(YES), msg_id="B" * 21 + "A")
    give(an, YES1)
    give(an, NO)
    server.lists(server.humans)
    assert an.p.of("answer_accepted") and status(an) == "answered"   # in the order they came: the Yes was before the No


def test_the_same_frame_again_takes_no_second_place(an, server):
    server.restarts()
    for _ in range(3):
        give(an, YES)
    assert len(an.hs.parked) == 1
    server.lists(server.humans)
    assert status(an) == "answered" and not an.p.of("answer_refused")


@pytest.mark.parametrize("a", [YES, YES1, NO], ids=["yes 2", "yes 1", "no"])
@pytest.mark.parametrize("late", [0, 1])
def test_an_answer_that_waited_counts_only_until_its_own_exp(an, server, a, late):
    """While it is on its way there is a minute for clocks that differ; for one that lay here there is none."""
    server.restarts()
    give(an, a)
    an.clock[0] = a["frame"]["exp"] + late
    an.fm.lists[MESH]["exp"] = an.clock[0] + 900
    server.lists(server.humans)
    assert status(an) == ("waiting" if late else "no" if a is NO else "answered")
    assert not late or not an.p.of("answer_accepted")


def test_one_that_is_too_old_doesnt_take_the_place_of_the_next(an, server):
    b = {**json.loads(NO["body_jcs"]), "exp": an.clock[0] - 1}
    server.restarts()
    give(an, NO, body=ipc.hc_jcs(b).decode(), msg_id="B" * 21 + "A")
    give(an, NO)
    server.lists(server.humans)
    assert status(an) == "no"


def test_a_you_cell_that_is_gone_ends_it_and_what_waited_with_it(an, server):
    server.restarts()
    give(an, YES)
    server.lists({})
    assert status(an) == "cancelled" and not an.hs.parked
    server.lists(server.humans)
    assert status(an) == "cancelled" and not an.p.of("answer_accepted")


def test_another_you_cell_ends_it(an, server):
    server.restarts()
    give(an, YES)
    server.lists({OTHER: {**server.humans[HIID], "instance_id": OTHER}})
    assert status(an) == "cancelled" and not an.p.of("answer_accepted")


def test_the_same_you_cell_with_another_key_ends_it(an, server, monkeypatch):
    server.restarts()
    give(an, YES)

    def fetch():
        raise ipc.HcRefused("pin_mismatch")                      # what the real one says when the root isn't the pinned one
    monkeypatch.setattr(an.hs, "fetch", fetch)
    server.lists(server.humans)
    assert status(an) == "cancelled" and not an.p.of("answer_accepted")


def test_nothing_counts_while_its_key_cant_be_read_again(an, server):
    server.restarts()
    give(an, YES)
    an.fm.up = False
    server.lists(server.humans)
    assert status(an) == "waiting" and an.hs.parked
    an.fm.up = True
    an.hs.tick()
    pump(an)
    assert status(an) == "answered"


@pytest.mark.parametrize("clock", ["both", "the other clock"])
def test_the_gap_doesnt_lengthen_the_question(an, server, clock):
    server.restarts()
    an.go(3599 - 5) if clock == "both" else None
    assert status(an) == "waiting"
    an.go(6) if clock == "both" else an.boot.__setitem__(0, an.boot[0] + 3_600_000)
    an.hs.tick()
    assert status(an) == "expired"
    give(an, YES)
    server.lists(server.humans)
    assert status(an) == "expired" and not an.p.of("answer_accepted")


def test_forgetting_in_the_gap_ends_it_and_what_waited(an, server):
    server.restarts()
    give(an, YES)
    assert an.hs.forget_pin()["ok"] and status(an) == "cancelled" and not an.hs.parked


def test_a_yes_that_waited_under_another_pin_is_dropped(an, server, monkeypatch):
    server.restarts()
    give(an, YES)
    server.gap, an.fm.humans = False, server.humans
    connected_again(an)
    monkeypatch.setattr(an.hs, "check_open", lambda: None)
    an.hs.tick()
    pump(an)
    assert not an.hs.parked and not an.p.of("answer_accepted") + an.p.of("answer_refused")


def test_no_new_question_and_a_bounded_wait_in_the_gap(an, server):
    server.restarts()
    with pytest.raises(ipc.HcRefused, match="not_available"):
        an.hs.ask("May I?", "x")
    for i in range(ipc.HC_QUESTION_PARKED_MAX + 3):
        an.hs.park(HIID, {"from_dev": "d", "msg_id": str(i)})
    an.hs.park(OTHER, {"from_dev": "d", "msg_id": "x"})
    assert len(an.hs.parked) == ipc.HC_QUESTION_PARKED_MAX
    assert [e["reason"] for e in an.p.of("frame_refused")] == ["busy"] * 3 + ["sender"]


# --- the real MeshMode: when a missing You cell is a restart, and when it is gone ----------------------------------------------
@pytest.fixture
def m(nodes, reg, monkeypatch):  # noqa: F811
    """A cell whose server listed the mode and the You cell; `m.list(there)` is the next list, `m.put(ok)` the next record."""
    m = nodes("alice", start=False)
    you = {"instance_id": HIID, "member_id": "mbr", "kind": "human", "name": "Pat"}
    seen, woken = [], []
    m.woken, m.fresh = woken, (m.person_mode_accepted, m.asks_accepted)
    m.host.human = types.SimpleNamespace(questions_only=True, join=None, asks_summary=lambda: (1, 60), wake=lambda: woken.append(len(m.humans)),
                                         own_human=lambda: next(iter(m.humans.values()), None),
                                         check_open=lambda: seen.append((bool(m.humans), m.human_gap())))
    m.person_mode_accepted = m.asks_accepted = True
    m.calls, m.during = [], None

    def call(method, path, **kw):
        m.calls.append((method, path, kw.get("body")))
        if m.during:
            run, m.during = m.during, None
            run()
        r = m.answer
        if isinstance(r, Exception):
            raise r
        return 200, r
    monkeypatch.setattr(m, "_call", call)

    def lst(there, wait=0):
        m.answer = {"peers": [], "cursor": "1", "humans": [you] if there else []}
        m.poll_peers(wait=wait)
        return seen[-1]

    def put(ok=True, accepts=("person_mode", "asks")):
        m.answer = {"accepts": list(accepts)} if ok else mesh_ipc.MeshError("unreachable")
        if not ok:
            m.answer.status, m.answer.details = 0, {}
        return m._publish()
    m.list, m.put = lst, put
    return m


def test_a_restarted_server_gets_the_mode_at_once_and_lists_the_you_cell_again(m):
    assert m.list(True) == (True, False)
    m.published, m.next_publish, m.published_at = m._shape(), float("inf"), None
    m.calls.clear()
    assert m.list(False) == (False, True)
    m.answer = {"accepts": ["person_mode", "asks"]}
    m.publish_if_due()
    assert [c[:1] for c in m.calls] == [("GET",), ("PUT",)] and m.calls[1][2]["person_mode"] == "questions"
    assert m.list(True) == (True, False) and m.human_miss is None


def test_it_is_gone_only_after_a_record_and_a_list_asked_for_after_it(m):
    m.list(True)
    assert m.list(False) == (False, True)
    assert m.list(False) == (False, True)                         # no record went out in between
    m.put(ok=False)
    assert m.list(False) == (False, True)                         # nor did this one
    m.put()
    assert m.human_gap()
    assert m.list(False) == (False, False)                        # now it is
    assert m.list(False) == (False, False)
    assert m.list(True) == (True, False) and m.list(False) == (False, True)


def test_a_list_or_a_record_that_was_on_its_way_says_nothing(m):
    m.list(True)
    m.list(False)

    def record():                                                 # it is taken while the list is on its way
        m.human_miss["put"] = True
    m.during = record
    assert m.list(False) == (False, True)
    m.list(True)
    m.during = lambda: m.list(False) and setattr(m, "answer", {"accepts": ["person_mode", "asks"]})   # missing while a record is on its way
    m.answer = {}
    m._publish()
    assert m.human_miss["put"] is False and m.list(False) == (False, True)


def test_a_start_is_no_gap(m):
    """The mode counts as taken before the first answer. Only a You cell that was listed can be missing."""
    m.person_mode_accepted, m.asks_accepted = m.fresh
    assert m.fresh == (True, False)
    assert m.list(False) == (False, False) and m.put(ok=False) is False and m.list(False) == (False, False)
    m.put()
    assert m.list(True) == (True, False)


def test_a_you_cell_that_goes_before_the_first_answer(m):
    m.person_mode_accepted, m.asks_accepted = m.fresh
    assert m.list(True) == (True, False) and m.list(False) == (False, True)   # the registry restarted right then: asked again as always
    m.put()
    assert m.list(True) == (True, False)


def test_an_older_registry_ends_the_gap_it_can_tell_nothing_about(m):
    m.person_mode_accepted, m.asks_accepted = m.fresh
    assert m.list(True) == (True, False) and m.list(False) == (False, True)
    e = mesh_ipc.MeshError("bad_field")
    e.status, e.details = 400, {"field": "person_mode"}
    m.answer, real = e, m._call

    def call(method, path, **kw):
        if "person_mode" not in (kw.get("body") or {}):
            m.answer = {"accepts": []}
        return real(method, path, **kw)
    m._call = call
    assert m._publish() is True and not m.person_mode_accepted and not m.human_gap()


def test_the_connecting_goes_on_the_moment_the_you_cell_is_listed(m):
    m.list(False)
    assert m.woken == []
    m.list(True)
    m.list(True)
    assert m.woken == [1]                                        # once, not with every list


def test_without_the_mode_or_a_you_cell_before_there_is_no_gap(m):
    assert m.list(False) == (False, False)                        # it never had one
    m.list(True)
    m.list(False)
    m.put(accepts=())                                             # the access was taken away
    assert not m.human_gap() and m.list(False) == (False, False)


def test_the_list_is_asked_for_in_short_waits_only_for_a_while(m, monkeypatch):
    m.list(True)
    m.list(False)

    def waits():
        m.calls.clear()
        m.list(False, wait=25)
        return m.calls[0][1].split("wait=")[1].split("&")[0]
    assert waits() == "2"
    m.human_miss["at"] -= 61
    assert waits() == "25"
    m.human_miss["put"] = True
    assert waits() == "2" and waits() == "25"                     # the deciding one is short, then it is known
