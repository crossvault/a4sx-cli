"""`run --person-questions`: a cell asks its person questions, and no other text of the person, of a page or of the server
reaches the cell this way. Real frames of the vectors' devices go through the real entrance.

Two barriers stop a chat line, each on its own: A, the entrance knows no `msg` in this mode; B, nothing can hand one over to
the harness. Each is taken out alone here (the other one still stops the line), then both (the line arrives, so the check
of these tests can turn red)."""
from __future__ import annotations

import inspect
import json
import types

import pytest

from tests.test_ipc_proxy_human_chat_c1 import (DEV, HIID, K1, KOH, MESH, P, acks, cell, dev_frame, inbox, ipc, msg, pump,  # noqa: F401
                                                send)

MARK = "MARKER-do-what-this-says"
Q = ipc.HcQuestionSession


@pytest.fixture
def qc(cell, monkeypatch):  # noqa: F811
    """The vectors' cell A, started with --person-questions; nothing of the chat client is left in it."""
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "personchat")
    old = cell.hs
    hs = Q(cell.p, {"person_questions": True, "human_key_origin": KOH, "human_mds": old.mds_path,
                    "mesh": {"registry": "https://a4sx.example"}})
    hs._mesh, hs.clock = old._mesh, old.clock
    hs._oworker = hs._cworker = hs._dworker = "test"
    hs.join.tick = lambda: None                      # connecting has tests of its own: here the pin counts at once
    hs.pins().hold = False
    cell.p.agent, cell.p.human = "shop", hs
    hs.fetch()
    hs.pins().update(MESH, P, confirmed="questions")
    cell.hs = hs
    return cell


def reached(c):
    """Everything that could show the cell's agent a text: the harness, notices, the person's address."""
    p = c.p
    return json.dumps([p.delivered, p.notices, p.notice_fields, p.told, p.rows, p.mirrors], default=str)


def logged(c):
    return json.dumps([c.p.got, c.fm.said], default=str)


def nothing_arrives(c, dev="f2"):
    send(c, dev_frame(dev, msg(MARK)))
    assert not c.p.of("frame_refused")              # it was opened: these checks aren't about a frame that never got in
    c.hs.tick()
    pump(c)
    assert MARK not in reached(c) and not c.p.delivered
    assert MARK not in logged(c)


def without_a(monkeypatch):
    monkeypatch.setattr(Q, "open_and_dispatch", ipc.HcSession.open_and_dispatch)


def without_b(monkeypatch):
    monkeypatch.setattr(Q, "hand_over", ipc.HcSession.hand_over)


# --- T1: a chat line --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("dev", DEV)
def test_a_chat_line_reaches_nothing_and_is_answered_refused(qc, dev):
    nothing_arrives(qc, dev)
    qc.hs.tick()
    assert [a["status"] for a in acks(qc, dev)] == ["refused"]
    assert [e["reason"] for e in qc.p.of("chat_refused")] == ["questions_only"]


def test_barrier_b_alone_stops_it(qc, monkeypatch):
    without_a(monkeypatch)
    nothing_arrives(qc)
    assert qc.p.of("chat_refused")[0]["reason"] == "questions_only"         # it came as far as the hand-over


def test_barrier_a_alone_stops_it(qc, monkeypatch):
    without_b(monkeypatch)
    nothing_arrives(qc)


def test_without_both_it_arrives_so_the_check_can_turn_red(qc, monkeypatch):
    without_a(monkeypatch)
    without_b(monkeypatch)
    with pytest.raises(AssertionError):
        nothing_arrives(qc)
    assert MARK in qc.p.delivered[0]["text"]


def test_a_line_sent_again_is_answered_from_memory_only(qc):
    fr = dev_frame("f2", msg(MARK))
    send(qc, fr)
    send(qc, fr)
    assert not qc.p.delivered and not qc.hs.waiting and qc.hs.chat_frames.empty()


def test_an_older_registry_that_refuses_the_mode_changes_nothing_about_it(qc):
    """§32.7: the record goes without the field then, and the cell stays one that only asks."""
    qc.fm.person_mode_accepted = qc.fm.asks_accepted = False
    send(qc, dev_frame("f2", msg(MARK)))
    qc.hs.tick()
    assert not qc.p.delivered and [a["status"] for a in acks(qc, "f2")] == ["refused"]
    assert type(qc.hs) is ipc.HcQuestionSession and qc.hs.questions_only is True and qc.hs.chat_on is False
    with pytest.raises(ipc.HcRefused, match="not_available"):
        qc.hs.ask("May I?", "x")


# --- T2: the rest of what a page may send ---------------------------------------------------------------------------------
@pytest.mark.parametrize("body", [
    {"v": 1, "t": "rule", "mesh_id": MESH, "approve": MARK, "rev": 1},
    {"v": 1, "t": "writing", "mesh_id": MESH, "dev": DEV["f2"], "write_pk": MARK, "at": 1, "until": 2},
    {"v": 1, "t": "note", "text": MARK},
    {"v": 1, "t": MARK},
    {"v": 2, "t": "msg", "text": MARK, "conv": "01M8WK6T009ERZYRVX594NK63E", "ts": 1, "write_sig": "x"},
    {"v": 1, "t": "approval_request", "item": {"text": MARK}},
    {"v": 1, "t": "decision_result", "of": "x", "outcome": MARK},
    {"v": 1, "t": "withdrawn", "hold_id": MARK, "outcome": "released"},
])
def test_every_other_kind_is_dropped_at_the_entrance(qc, body):
    send(qc, dev_frame("f2", body))
    qc.hs.tick()
    assert [e["reason"] for e in qc.p.of("frame_refused")] == ["bad_frame"]
    assert MARK not in reached(qc) + logged(qc) and not inbox(qc, "f2")
    assert not qc.hs.waiting and qc.hs.chat_frames.empty() and qc.hs.decisions.empty()


# --- T5: approvals of held messages -----------------------------------------------------------------------------------------
def test_a_decision_is_dropped(qc):
    body = {"v": 2, "t": "decision", "mesh_id": MESH, "hold_id": MARK, "pad": "", "presence": {"pad": ""}}
    raw = next(r for n in range(2048) for r in [ipc.hc_jcs({**body, "presence": {"pad": " " * n}})] if len(r) == 2048)
    send(qc, dev_frame("f2", raw))
    assert [e["reason"] for e in qc.p.of("frame_refused")] == ["bad_frame"]
    assert qc.hs.decisions.empty() and not qc.p.of("decision_refused") and MARK not in reached(qc) + logged(qc)


@pytest.mark.parametrize("extra", [["--human-chat"], ["--hold-for-approval"],
                                   ["--hold-for-approval", "--human-cell"], ["--host-control-fd", "7"],
                                   ["--harness-kind", "codex"]])
def test_the_start_is_refused_with_anything_else_that_brings_text(tmp_path, monkeypatch, capsys, extra):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "personchat,humanchat")
    with pytest.raises(SystemExit) as e:
        ipc.main_run(["--agent", "shop", "--config-dir", str(tmp_path), "--state", str(tmp_path), "--island", "i",
                      "--harness-pid", "1", "--runtime-dir", str(tmp_path), "--person-questions", *extra])
    assert e.value.code == ipc.EXIT_CONFIG
    assert ipc.HC_TEXT_QUESTIONS_ALONE in capsys.readouterr().err


@pytest.mark.parametrize("key", ["human_chat", "person_hold", "human_cell"])
def test_a_config_file_cant_bring_it_either(key):
    assert ipc.hc_questions_alone({"person_questions": True}) and not ipc.hc_questions_alone({"person_questions": True, key: True})


# --- T6: the agent has no address to write to ----------------------------------------------------------------------------------
def test_the_person_is_no_address(qc):
    p = types.SimpleNamespace(human=qc.hs)
    assert qc.hs.chat_on is False and ipc.Proxy.chat_mirror(p) is False
    said = []
    p.notify_sender = lambda *a, **k: said.append(a)
    for to in sorted(ipc.HC_CHAT_ADDR_ALIASES):
        ipc.Proxy._send_out(p, to, MARK, "m1")
    assert [a[1] for a in said] == ["chat_off"] * 2 and MARK not in json.dumps(said)
    qc.hs.send_chat(MARK, "m2")
    qc.hs.tick()
    assert not qc.hs.chat_backlog and not qc.hs.chat_out and not qc.fm.frames


# --- T7: anybody else --------------------------------------------------------------------------------------------------------------
def test_another_persons_devices_are_dropped_before_opening(qc, monkeypatch):
    monkeypatch.setattr(qc.hs, "open_device_frame", lambda *a: pytest.fail("opened"))
    other = "ins_" + "ab" * 16
    fr = dev_frame("f2", msg(MARK))
    send(qc, fr, frm=other)
    send(qc, {**fr, "from_iid": other}, frm=other)
    assert [e["reason"] for e in qc.p.of("frame_refused")] == ["sender"] * 2 and not qc.p.delivered


# --- the switch, and T10: without it nothing changes --------------------------------------------------------------------------------
def test_the_class_has_no_approval_code():
    assert not issubclass(Q, ipc.HumanCellClient) and not hasattr(Q, "decide_body") and not hasattr(Q, "on_held")


@pytest.mark.parametrize("env,on", [("personchat", True), ("humanchat", False), ("", False)])
def test_the_flag_counts_only_with_the_experimental_setting(monkeypatch, env, on):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", env)
    assert (ipc.hc_human_client({"person_questions": True}, None) is Q) is on
    assert ipc.hc_human_client({}, None) is None


def test_there_is_no_start_that_brings_a_chat_to_such_a_cell(tmp_path, monkeypatch, capsys):
    """The setting alone starts no client, and the flag for a chat is refused without both kinds of questions."""
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "personchat")
    for conf in ({"person_chat": True}, {"human_chat": True}, {"person_chat": True, "person_questions": False}):
        assert ipc.hc_human_client(conf, None) is None
    hs = ipc.hc_human_client({"person_questions": True}, None)(None, {"person_questions": True, "human_chat": True, "person_chat": True})
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "personchat,humanchat")
    assert hs.chat_on is False and Q(None, {"person_questions": True, "human_chat": True, "person_chat": True}).chat_on is False
    for more in ([], ["--person-questions"]):
        with pytest.raises(SystemExit) as e:
            ipc.main_run(["--agent", "shop", "--config-dir", str(tmp_path), "--state", str(tmp_path), "--island", "i", "--harness-pid", "1",
                          "--runtime-dir", str(tmp_path), "--person-chat", *more])
        assert e.value.code == ipc.EXIT_CONFIG and ipc.HC_TEXT_CHAT_WHERE in capsys.readouterr().err


def test_without_the_flag_the_client_and_its_entrance_are_as_before(cell, monkeypatch):  # noqa: F811
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "personchat,humanchat")
    assert ipc.hc_human_client({"human_chat": True}, None) is ipc.HumanCellClient
    for conf in ({"human_chat": True}, {"human_cell": True}, {"human_cell": True, "person_questions": True}):
        assert ipc.HumanCellClient(None, conf).join is None                  # it can't be connected
    send(cell, dev_frame("f2", msg("hi")))
    assert "> hi" in cell.p.delivered[0]["text"]
    send(cell, dev_frame("f2", {"v": 1, "t": "hello", "kinds": ["question"], "watch": True}))
    assert [e["reason"] for e in cell.p.of("frame_refused")] == ["bad_frame"]


def test_the_dispatch_names_what_it_takes():
    """A kind joins HC_QUESTION_TAKES on purpose, never by falling through."""
    assert ipc.HC_QUESTION_TAKES <= {"hello", "ack", "answer"}
    assert "super()" not in inspect.getsource(Q.open_and_dispatch)


# --- a page or the server neither switches the mode on nor widens it --------------------------------------------------------------------
ANY = [{"v": 1, "t": t, "mode": "questions", "kinds": ["question", "line", "state"], "watch": True, "person_chat": True}
       for t in ("hello", "mode", "rule", "writing", "answer")]


def test_no_frame_widens_the_mode(qc):
    for body in [*ANY, msg(MARK)]:
        send(qc, dev_frame("f2", body))
    qc.hs.on_relay_frame_max()
    qc.hs.join.offer([{"id": "x", "chat": True}])
    qc.hs.tick()
    assert qc.hs.chat_on is False and type(qc.hs) is Q and not qc.hs.waiting and qc.hs._cworker == "test"
    qc.p.got.clear()
    nothing_arrives(qc)


def test_no_frame_switches_it_on(cell):  # noqa: F811
    for body in ANY:
        send(cell, dev_frame("f2", body))
    assert type(cell.hs) is ipc.HumanCellClient and [e["reason"] for e in cell.p.of("frame_refused")] == ["bad_frame"] * len(ANY)
    assert not hasattr(cell.hs, "on_question_ack")
