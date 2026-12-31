"""The person's answer to a cell's question, through the real entrance (§34.21.6): only a checked Yes counts, once."""
from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from tests.test_ipc_proxy_human_chat_c1 import DEV, HIID, MESH, P, cell, dev_frame, inbox, ipc, send  # noqa: F401
from tests.test_ipc_proxy_person_questions_mode import MARK, logged, qc, reached  # noqa: F401
from tests.test_ipc_proxy_person_questions_send import ac, ack, got, hello  # noqa: F401
from tests.vectors import human_cell_answers_ref as ref

V = json.loads((Path(__file__).parent / "vectors" / "human-cell-answers.json").read_text(encoding="utf-8"))
A = {a["what"]: a for a in V["answers"]}
YES, YES1, YES3, NO = V["answers"][0], V["answers"][1], V["answers"][2], A["a no"]
Q = V["question"]


@pytest.fixture
def an(ac, monkeypatch):  # noqa: F811
    """`ac` with the examples' question open, a connection that covers questions and the rule `any`."""
    ac.rule, ac.covers = "any", True
    monkeypatch.setattr(ac.hs, "rule", lambda: ac.rule)
    monkeypatch.setattr(ac.hs, "covers_questions", lambda: ac.covers)
    ac.hs.ask("May I delete the 3 test databases?", "I delete shop-test-1, shop-test-2 and shop-test-3 for good.")
    (_old, q), = ac.hs.questions.items()
    ac.hs.questions.clear()
    q.update(id=Q["hold_id"], item=Q["item"], exp=Q["hold_exp"])
    ac.hs.questions[q["id"]] = q
    ac.q = q
    return ac


def give(c, a, **kw):
    fr = a["frame"]
    name = next(n for n, d in DEV.items() if d == fr["from_dev"])
    send(c, dev_frame(name, kw.get("body", a["body_jcs"]).encode(), msg_id=kw.get("msg_id", fr["msg_id"]), exp=fr["exp"]))
    return name


def status(c):
    return "waiting" if Q["hold_id"] in c.hs.questions else c.hs.ended[Q["hold_id"]]["status"]


@pytest.mark.parametrize("a", V["answers"], ids=lambda a: a["what"])
def test_every_example_ends_as_it_says(an, a):
    an.rule, an.covers = a["rule"], a["covers_questions"]
    if not a["question_open"]:
        an.hs.questions.clear()
    an.clock[0] = a["now"]
    an.fm.lists[MESH]["exp"] = a["now"] + 900
    name = give(an, a)
    assert not an.p.of("frame_refused") and not an.p.of("answer_error")
    an.hs.tick()
    assert [e["reason"] for e in an.p.of("answer_refused")] == ([a["reason"]] if a["reason"] else [])
    assert [raw.decode() for _f, raw in inbox(an, name)] == [a["result_jcs"]]
    if a["question_open"]:
        want = "waiting" if a["reason"] else "answered" if json.loads(a["body_jcs"])["picks"] else "no"
        assert status(an) == want


def test_the_devices_that_showed_it_hear_who_answered(an):
    hello(an, "f1", "f2")
    an.hs.tick()
    for d in ("f1", "f2"):
        (fr, _b), = got(an, d)
        ack(an, d, fr["msg_id"])
    give(an, YES3)
    an.hs.tick()
    assert not got(an, "f1", "withdrawn")
    an.go(5)
    for d in ("f1", "f2"):
        assert [raw.decode() for _f, raw in inbox(an, d)] == [V["ends"][0]["body_jcs"]]
    an.go(60)
    assert not inbox(an, "f1")


@pytest.mark.parametrize("s", V["second_answers"], ids=lambda s: s["what"])
def test_a_second_answer_changes_nothing_and_hears_the_first(an, s):
    give(an, {"body_jcs": s["first"], "frame": s["first_frame"]})
    an.fm.frames.clear()                                         # the first one's confirmation got lost
    an.hs.replies.clear()
    before = dict(an.hs.ended[Q["hold_id"]])
    name = give(an, {"body_jcs": s["second"], "frame": s["second_frame"]})
    an.hs.tick()
    assert [raw.decode() for _f, raw in inbox(an, name)] == [s["result_jcs"], s["withdrawn_jcs"]]
    assert an.hs.ended[Q["hold_id"]] == before and len(an.p.of("question_ended")) == 1


def test_two_at_the_same_moment_give_one_end(an, monkeypatch):
    ch = an.hs.gate(HIID)
    meet, real, won = threading.Barrier(2), ipc.hc_check_answer, []

    def check(*a, **kw):
        out = real(*a, **kw)
        meet.wait(10)                                            # both have passed every check
        return out
    monkeypatch.setattr(ipc, "hc_check_answer", check)

    def run(a):
        fr = dev_frame(next(n for n, d in DEV.items() if d == a["frame"]["from_dev"]), a["body_jcs"].encode(), msg_id=a["frame"]["msg_id"],
                       exp=a["frame"]["exp"])
        try:
            an.hs.take_answer(fr, json.loads(a["body_jcs"]), ch)
            won.append(True)
        except ipc.HcRefused as e:
            won.append(e.step)
    ts = [threading.Thread(daemon=True, target=run, args=(a,)) for a in (YES1, NO)]
    [t.start() for t in ts]
    [t.join(20) for t in ts]
    assert sorted(map(str, won)) == ["True", "hold_id"] and len(an.p.of("question_ended")) == 1


@pytest.mark.parametrize("what", ["the You cell went", "asks went", "its time by the other clock", "the pin went", "no list", "offline"])
def test_a_yes_that_comes_too_late_or_cant_be_checked_is_none(an, what):
    if what == "the You cell went":
        an.fm.humans = {}
    elif what == "asks went":
        an.fm.asks_accepted = False
    elif what == "its time by the other clock":
        an.boot[0] += 3_600_000
    elif what == "the pin went":
        an.hs.pins().hold = True
    elif what == "no list":
        an.fm.lists[MESH]["exp"] = 0
    else:
        an.fm.up = False
    give(an, YES)
    assert not an.p.of("answer_accepted") and status(an) != "answered"


@pytest.mark.parametrize("opened", ["its chain is remembered", "its chain is fetched for this answer"])
@pytest.mark.parametrize("then", ["none", "a new one"])
def test_a_yes_that_arrives_after_the_you_cell_was_removed_never_counts(an, monkeypatch, opened, then):
    """The person removed their You cell while the question was open, and the server's list here is still the one from before (a Yes that
    lay at the relay comes first). The chain is gone, so the Yes is refused; the next list ends the question, and the same Yes, another
    one or a new You cell changes nothing."""
    an.hs.gate(HIID)                                             # the chain is less than a minute old
    if opened != "its chain is remembered":
        with an.hs.lock:
            an.hs.fetched_at = float("-inf")
    real = an.fm._call

    def call(method, path, *a, **kw):
        if method == "GET" and path == f"/meshes/{MESH}/human/{HIID}/chain":
            e = ipc.MeshError("human_cell_not_found")
            e.status, e.details = 404, {}
            raise e
        if method == "GET" and path.endswith("/chain"):
            raise ipc.HcRefused("pin_mismatch")                  # what the check of the new one's root ends with
        return real(method, path, *a, **kw)
    monkeypatch.setattr(an.fm, "_call", call)
    give(an, YES)
    assert status(an) == "waiting" and not an.p.of("answer_accepted")
    told = an.p.of("answer_refused") + an.p.of("frame_refused")
    assert [e["reason"] for e in told] == ["stale_chain"]
    old, new = an.fm.humans[HIID], "ins_" + "9" * 32
    an.fm.humans = {new: {**old, "instance_id": new}} if then == "a new one" else {}
    give(an, YES1)                                               # before anything looked at the new list
    an.hs.check_open()
    assert status(an) == "cancelled"
    give(an, YES)
    give(an, YES3)
    an.hs.tick()
    assert status(an) == "cancelled" and not an.p.of("answer_accepted")
    assert [e["status"] for e in an.p.of("question_ended")] == ["cancelled"]


@pytest.mark.parametrize("signed", ["before the removal", "after it"])
@pytest.mark.parametrize("then", ["none", "a new one", "the server lists the old one again"])
def test_a_removed_you_cells_yes_never_counts_after_a_restart_either(an, signed, then):
    """The question was open when the You cell was removed; then the proxy started anew. Its Yes (good for 10 minutes from the
    examples' `now`) arrives after that."""
    old, new, now = dict(an.fm.humans), "ins_" + "9" * 32, an.clock[0]
    an.clock[0] = now + (60 if signed == "before the removal" else -60)
    an.fm.humans = {new: {**old[HIID], "instance_id": new}} if then == "a new one" else {}
    an.hs.check_open()
    assert status(an) == "cancelled"
    an.clock[0] = now + 90
    was = an.hs
    an.hs = type(was)(an.p, {"person_questions": True, "human_key_origin": was.key_origin_override, "human_mds": was.mds_path,
                             "mesh": {"registry": "https://a4sx.example"}})
    an.hs._mesh, an.hs.clock, an.hs.elapsed, an.hs.join.tick = was._mesh, was.clock, was.elapsed, lambda: None
    an.hs._oworker = an.hs._cworker = an.hs._dworker = "test"
    an.hs.rule, an.hs.covers_questions = lambda: "any", lambda: True
    an.hs.pins().hold, an.p.human = False, an.hs
    if then == "the server lists the old one again":
        an.fm.humans = old
    for a in (YES, YES1, YES3):
        give(an, a)
        an.hs.tick()
    assert an.p.of("answer_refused") + an.p.of("frame_refused") and not an.p.of("answer_accepted") + an.p.of("answer_error")
    assert an.hs.person_answer({"question_id": Q["hold_id"]})["status"] == "stopped"


def test_the_passkeys_counter_goes_on_and_a_refused_yes_is_used_up(an, monkeypatch):
    an.covers, marks = False, []
    monkeypatch.setattr(an.hs.pins(), "set_mark", lambda *a: marks.append(a[2:4]))
    give(an, YES)
    an.covers = True
    assert marks and status(an) == "waiting"
    give(an, YES)                                                # the same frame again, after the scope was widened
    assert status(an) == "waiting"


def test_a_no_counts_for_the_same_question(an):
    give(an, NO)
    with pytest.raises(ipc.HcRefused) as e:
        an.hs.ask(Q["item"]["questions"][0]["text"], Q["item"]["questions"][0]["options"][0]["note"])
    assert e.value.step == "same_question"


def pinned_only_by_words(c, how):
    """The pin as `mesh me pin` or a chat leaves it on disk: no mark of a connection; `moved`: that one in the other field."""
    pins = c.hs.pins()
    pin, root = pins.doc["pins"][f"{MESH} {P}"], pins.root(MESH, P)
    pin.pop("connect_mark")
    if how != "none":
        pin["confirm_mark"] = ipc.hc_pin_mark(root) if how == "words" else ipc.hc_connect_mark(root)
    if how == "swapped":
        pin["connect_mark"] = ipc.hc_pin_mark(root)
    pins._save()


@pytest.mark.parametrize("how", ["none", "words", "moved", "swapped"])
def test_a_pin_without_the_mark_of_a_connection_makes_no_yes_count(an, monkeypatch, how):
    """The eight words of `mesh me pin` and a chat confirm a pin too, but not for the cell's questions."""
    monkeypatch.setattr(an.hs, "covers_questions", ipc.HcQuestionSession.covers_questions.__get__(an.hs))
    assert an.hs.covers_questions()
    pinned_only_by_words(an, how)
    assert not an.hs.covers_questions() and not an.hs.pin_id()[1]
    if how == "words":                                           # the same file does confirm the pin for the other kind of start
        other = ipc.HcPinStore(an.hs.pins().path)
        assert other.pin(MESH, P)["confirmed"]
    give(an, YES)
    an.hs.tick()
    assert status(an) == "waiting" and not an.p.of("answer_accepted")
    # nor when the check at the chain is out: the one place that asks for the connection stops it alone
    monkeypatch.setattr(an.hs, "pin_id", lambda: (an.q["pin_id"], True))
    monkeypatch.setattr(an.hs.pins(), "questions", False)
    assert an.hs.covers_questions() is False


def test_a_connected_cell_takes_a_yes_and_the_rule_the_person_chose(ac, monkeypatch):  # noqa: F811
    """Nothing is replaced here: the connection's mark and the rule kept with it decide."""
    hs = ac.hs
    assert hs.covers_questions() and hs.rule() == "unknown"
    hs.pins().connect_set(MESH, P, held={"pin_id": hs.pin_id()[0], "rule": {"approve": "any", "rev": 1}})
    assert hs.rule() == "any"
    hs.pins().connect_set(MESH, P, held={"pin_id": "another", "rule": {"approve": "any", "rev": 1}})
    assert hs.rule() == "unknown"


def connected_again(c):
    """Forgotten and connected again, by another cell of this computer, so this session hears nothing of it: a new pin_id, the same root."""
    pins, old = c.hs.pins(), c.hs.pin_id()[0]
    pins.forget(MESH, P)
    with c.hs.lock:
        c.hs.chain, c.hs.fetched_at = None, float("-inf")
    c.hs.fetch()
    pins.update(MESH, P, confirmed="questions")
    assert c.hs.pin_id()[1] and c.hs.pin_id()[0] != old


@pytest.mark.parametrize("alone", ["the look at the open questions", "the comparison at the answer"])
def test_a_yes_from_before_a_forgetting_doesnt_count_after_connecting_again(an, monkeypatch, alone):
    """Two places compare the pin the question was asked under; each stops it without the other."""
    if alone == "the comparison at the answer":
        monkeypatch.setattr(an.hs, "check_open", lambda: None)
    else:
        monkeypatch.setattr(an.hs, "pin_holds", lambda pin_id: True)
    assert an.q["pin_id"] == an.hs.pin_id()[0]
    connected_again(an)
    give(an, YES)
    assert status(an) == ("waiting" if alone == "the comparison at the answer" else "cancelled")
    assert not an.p.of("answer_accepted")


def test_a_yes_doesnt_count_for_another_question(an):
    """Two open questions: the person's Yes to the one, rewritten to name the other, opens but its passkey signed something else."""
    an.hs.ask("May I delete the live database?", "I delete the live database for good.")
    other = next(q for i, q in an.hs.questions.items() if i != Q["hold_id"])
    b = json.loads(YES["body_jcs"])
    b.update(hold_id=other["id"], item_sha256=ipc.hc_item_sha256(other["item"]))
    give(an, YES, body=ref.jcs(b).decode())
    b["item_sha256"] = json.loads(YES["body_jcs"])["item_sha256"]
    give(an, YES, body=ref.jcs(b).decode(), msg_id="B" * 21 + "A")
    assert [e["reason"] for e in an.p.of("answer_refused")] == ["presence_challenge", "item_sha256"]
    assert set(an.hs.questions) == {Q["hold_id"], other["id"]}
    give(an, YES3)
    assert status(an) == "answered" and set(an.hs.questions) == {other["id"]}


def _set(path, value):
    def change(item):
        *to, last = path
        for k in to:
            item = item[k]
        assert item[last] != value
        item[last] = value
    return change


FIELDS = {"question": _set(("questions", 0, "text"), "May I delete the 4 test databases?"),
          "after": _set(("questions", 0, "options", 0, "note"), "I delete shop-test-1, shop-test-2 and shop-live for good."),
          "context": _set(("context",), "Nobody uses them."), "facts": _set(("facts",), [{"name": "Databases", "value": "4"}]),
          "cell": _set(("cell",), "shop2"), "mesh": _set(("where",), "team2"), "host": _set(("host",), "LAPTOP-8"),
          "time": _set(("asked_at",), Q["item"]["asked_at"] + 1)}


@pytest.mark.parametrize("field", [None, *FIELDS])
def test_a_yes_counts_only_for_exactly_the_texts_the_page_showed(an, field):
    """The passkey really signed the example's texts, and the cell asked with one of them different. The answer as it is names another
    hash; with the hash rewritten to what the cell asked, the passkey signed something else."""
    if field:
        an.q["item"] = item = json.loads(json.dumps(Q["item"]))
        FIELDS[field](item)
        give(an, YES)
        b = json.loads(YES["body_jcs"])
        b["item_sha256"] = ipc.hc_item_sha256(item)
        give(an, YES, body=ref.jcs(b).decode(), msg_id="B" * 21 + "A")
    else:
        give(an, YES)
    assert [e["reason"] for e in an.p.of("answer_refused")] == (["item_sha256", "presence_challenge"] if field else [])
    assert status(an) == ("waiting" if field else "answered")


def test_a_yes_doesnt_count_for_the_same_question_asked_again(an):
    give(an, YES)
    again = an.hs.ask(Q["item"]["questions"][0]["text"], Q["item"]["questions"][0]["options"][0]["note"])
    give(an, YES)                                                # the very same frame: dropped as one seen before
    give(an, YES, msg_id="B" * 21 + "A")                         # the same answer in a new frame
    assert [e["reason"] for e in an.p.of("answer_refused")] == ["hold_id"]
    assert again in an.hs.questions and len(an.p.of("answer_accepted")) == 1


@pytest.mark.parametrize("more", [{"text": MARK}, {"picks": [[MARK]]}, {"picks": MARK}, {"pad2": MARK}, {"presence": MARK}, {"hold_id": MARK},
                                  {"hold_id": {"x": MARK}}, {"exp": MARK}])
def test_no_text_of_an_answer_gets_anywhere(an, more):
    """T3."""
    b = {**json.loads(NO["body_jcs"]), **more}
    if "pad2" in b and "pad2" not in more:
        b["pad2"] = ""
        b["pad2"] = " " * (2048 - len(ref.jcs(b)))
    give(an, NO, body=ref.jcs(b).decode())
    an.hs.tick()
    assert status(an) == "waiting"
    everything = reached(an) + logged(an) + repr({k: v for k, v in vars(an.hs).items() if k not in ("p", "_mesh")})
    assert MARK not in everything and all(MARK not in raw.decode() for _f, raw in inbox(an, "f1"))
