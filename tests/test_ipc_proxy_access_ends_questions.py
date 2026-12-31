"""Taking a person's access away, or signing out everywhere, ends the open questions of their cells for good (§34.21.1): the
registry's count `ends` tells the cell, in the peer list and with the chain that is fetched before every answer."""
from __future__ import annotations

import pytest

from tests.test_ipc_proxy_human_chat_c1 import HIID, cell, ipc  # noqa: F401
from tests.test_ipc_proxy_person_questions_answer import NO, YES, an, give, status  # noqa: F401
from tests.test_ipc_proxy_person_questions_mode import qc  # noqa: F401
from tests.test_ipc_proxy_person_questions_send import ASK, ac  # noqa: F401


class Registry:
    """The registry's word on the person's count: `lists(n)` is the next peer list, `n` what the chain says."""

    def __init__(self, c, monkeypatch):
        self.c, self.n, self.gap, self.view, real = c, None, False, dict(c.fm.humans[HIID]), c.fm._call

        def call(method, path, **kw):
            st, r = real(method, path, **kw)
            return st, {**r, "ends": self.n} if path.endswith("/chain") and self.n is not None else r
        monkeypatch.setattr(c.fm, "_call", call)
        c.fm.human_gap = lambda: self.gap

    def lists(self, n):
        self.c.fm.humans = {HIID: {**self.view, **({} if n is None else {"ends": n})}}
        self.c.hs.check_open()

    def lists_nobody(self):
        self.c.fm.humans = {}
        self.c.hs.check_open()


@pytest.fixture
def reg(an, monkeypatch):  # noqa: F811
    """`an`'s open question, asked under the count 0."""
    r = Registry(an, monkeypatch)
    r.n = 0
    an.q["ends"] = 0
    r.lists(0)
    an.hs.fetch()
    assert status(an) == "waiting"
    return r


def why(c):
    return [e["reason"] for e in c.p.of("answer_refused")]


def test_the_same_count_changes_nothing_and_the_yes_counts(an, reg):
    reg.lists(0)
    give(an, YES)
    assert status(an) == "answered"


def test_the_list_with_another_count_ends_it_and_no_yes_counts(an, reg):
    reg.n = 1
    reg.lists(1)
    assert status(an) == "cancelled"
    give(an, YES)
    assert status(an) == "cancelled" and why(an) == ["hold_id"] and not an.p.of("answer_accepted")


@pytest.mark.parametrize("a", [YES, NO], ids=["yes", "no"])
def test_the_chain_fetched_for_an_answer_ends_it_before_the_list_says_so(an, reg, a):
    reg.n = 1
    give(an, a)
    assert status(an) == "cancelled" and why(an) == ["hold_id"] and not an.p.of("answer_accepted")


def test_a_yes_that_waited_while_the_access_was_away_doesnt_count_when_it_is_back(an, reg):
    reg.gap = True
    reg.lists_nobody()
    give(an, YES)
    an.hs.tick()
    assert status(an) == "waiting"
    reg.gap, reg.n = False, 1
    reg.lists(1)
    an.hs.tick()
    assert status(an) == "cancelled" and not an.p.of("answer_accepted")


def test_a_lower_count_ends_it_too(an, reg):
    """A registry restored from a backup may have gone back: only the same count is the same access."""
    reg.lists(2)
    an.hs.ask(**ASK)
    reg.lists(1)
    assert not an.hs.questions


def test_a_question_asked_afterwards_stays_open_also_with_an_old_list(an, reg):
    reg.n = 1
    an.hs.fetch()                                        # the chain says it first
    assert status(an) == "cancelled"
    new = an.hs.ask(**ASK)
    an.hs.check_open()                                   # the last list, once more, still with the old count
    assert new in an.hs.questions
    reg.lists(1)
    an.hs.fetch()
    assert new in an.hs.questions


def test_an_older_registry_says_no_count_and_all_is_as_before(an, monkeypatch):
    r = Registry(an, monkeypatch)
    assert an.q["ends"] is None
    r.lists(None)
    an.hs.fetch()
    give(an, YES)
    assert status(an) == "answered"


def test_a_registry_that_begins_to_say_the_count_ends_what_was_asked_without_one(an, monkeypatch):
    """Nobody can tell whether the access was ended meanwhile. The next question has a count and stays."""
    r = Registry(an, monkeypatch)
    r.lists(0)
    assert status(an) == "cancelled"
    new = an.hs.ask(**ASK)
    r.lists(None)                                        # rolled back for one answer: no news
    r.lists(0)
    assert new in an.hs.questions


@pytest.mark.parametrize("bad", ["1", True, 1.0, None, [1]])
def test_a_count_that_is_no_whole_number_is_no_count(an, reg, bad):
    reg.n = bad
    reg.lists(bad)
    an.hs.fetch()
    assert status(an) == "waiting"


def test_an_older_proxy_takes_the_new_field():
    """What the proxy checks of a listed human cell lets a field through that it doesn't know."""
    v = {"instance_id": HIID, "kind": "human", "member_id": "m", "name": "Pat"}
    assert ipc.hc_human_view_ok(v) and ipc.hc_human_view_ok({**v, "ends": 3, "a_later_field": 1})
