"""A deployed cell keeps its conversation over a restart of the computer (cli/amdx.py: session.json in the cell's
folder, written as soon as Claude Code names its session; the next start resumes it), against the fake Claude Code
(tests/fake_claude_stream.py, `strict`: it writes transcripts and refuses to resume one that isn't there)."""
from __future__ import annotations

import json
import os
import pathlib
import signal
import subprocess
import sys
import threading
import time

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests import _deploy_conversation_runner as runner  # noqa: E402
from tests import _short_tmp  # noqa: E402
from tests.test_local_mode_p2_launch import amdx  # noqa: E402

SID = "11111111-2222-4333-8444-555555555555"


def wait_for(cond, timeout=20.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        got = cond()
        if got:
            return got
        time.sleep(0.02)
    raise AssertionError("timed out")


def rows(p):
    """The whole lines of a record (a kill may leave a half one)."""
    out = []
    for x in p.read_text(encoding="utf-8").splitlines() if p.exists() else []:
        try:
            out.append(json.loads(x))
        except ValueError:
            pass
    return out


class Box:
    """One cell's folder, the fake's folder and its starts."""

    def __init__(self, tmp, monkeypatch):
        self.fake, self.work = tmp / "fake", tmp / "work"
        self.fake.mkdir()
        self.work.mkdir()
        (self.fake / "strict").write_text("")
        self.d = tmp / "cell"
        amdx.pf_makedirs_private(str(self.d))
        self.mp = monkeypatch
        self.cell()
        runner.stand_ins(amdx, lambda n, v: monkeypatch.setattr(amdx, n, v))
        monkeypatch.setenv("FAKE_CLAUDE_DIR", str(self.fake))
        monkeypatch.setattr(amdx._cs_random, "random", lambda: 0.0)   # no backoff waits
        self.drv = self.t = self.rc = None

    def cell(self, **kw):
        doc = {"v": 1, "name": "reviewer", "mesh_id": "msh_1", "mesh_name": "Team", "instance_id": "ins_a",
               "created": "2026-12-23T10:00:00Z", "definer": "Dana", "account": "x", "model_access": "profile",
               "workdir": str(self.work), **kw}
        amdx._ipc_write_private(str(self.d / amdx.DEPLOY_CELL_FILE), json.dumps(doc))

    def start(self):
        got = {}

        def go():
            got["rc"] = runner.run(amdx, self.d, lambda drv: got.setdefault("drv", drv))
        self.t = threading.Thread(target=go, daemon=True)
        self.t.start()
        self.drv = wait_for(lambda: got.get("drv"))
        wait_for(lambda: self.drv.proc is not None or self.drv.spawns > 1)
        return self

    def turn(self, text):
        n = self.drv.turns
        self.drv.submit_turn(text)
        wait_for(lambda: self.drv.turns > n)

    def stop(self):
        self.drv.stop()
        self.t.join(20)
        assert not self.t.is_alive()

    def spawns(self):
        return rows(self.fake / "spawns.jsonl")

    def resumed(self):
        return [s["argv"][s["argv"].index("--resume") + 1] if "--resume" in s["argv"] else None for s in self.spawns()]

    def turns(self):
        return rows(self.fake / "turns.jsonl")

    def saved(self):
        p = self.d / amdx.DEPLOY_SESSION_FILE
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None

    def log(self):
        return (self.d / amdx.DEPLOY_LOG_FILE).read_text(encoding="utf-8-sig")

    def said(self):
        """How often the log says that a new conversation was started, and whether the status keeps it."""
        n = self.log().count(amdx.DEPLOY_TEXT_NEW_CONVERSATION.split("{")[0]) if (
            self.d / amdx.DEPLOY_LOG_FILE).exists() else 0
        st = json.loads((self.d / amdx.DEPLOY_STATUS_FILE).read_text(encoding="utf-8"))
        return n, isinstance(st.get("new_conversation"), dict)

    def transcripts(self):
        return list((self.d / "claude" / "projects").glob("*/*.jsonl"))


@pytest.fixture
def box(monkeypatch):
    b = Box(pathlib.Path(_short_tmp.short_tmp()), monkeypatch)   # short: the transcript's path holds the work folder's
    yield b
    if b.t is not None and b.t.is_alive():
        b.stop()


def _kill(pid):
    try:
        os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))   # Windows: TerminateProcess
    except OSError:
        pass


@pytest.mark.parametrize("first", [False, True])
def test_everything_killed_at_once_and_the_next_start_goes_on(box, first):
    """A power cut: the runner and Claude Code end in the middle of a turn, nothing gets to save anything. `first`: in
    the very first turn, right after Claude Code named its session."""
    p = subprocess.Popen([sys.executable, str(ROOT / "tests" / "_deploy_conversation_runner.py"), str(box.d),
                          str(box.fake)], stdin=subprocess.PIPE, cwd=str(ROOT), env=dict(os.environ))
    try:
        if not first:
            p.stdin.write(b"remember the word pear\n")
            p.stdin.flush()
            wait_for(lambda: list(box.fake.glob("session-*.json")), 60)
        p.stdin.write(b"work on it !slow=120\n")
        p.stdin.flush()
        wait_for(lambda: [t for t in box.turns() if "!slow" in t["text"]], 60)
        wait_for(box.saved)
    finally:
        _kill(p.pid)
        for s in box.spawns():
            _kill(s["pid"])
        p.wait(20)
        p.stdin.close()
    sid = box.saved()["session_id"]
    assert sid == box.turns()[0]["sid"]
    box.start()
    box.turn("which word?")
    assert box.resumed() == [None, sid] and box.turns()[-1]["sid"] == sid
    assert json.loads((box.fake / f"session-{sid}.json").read_text()) == (
        [] if first else ["remember the word pear"]) + ["which word?"]
    assert box.said() == (0, False)


def test_the_session_is_saved_before_the_first_answer_and_the_next_start_resumes(box):
    box.start()
    assert box.saved() is None                                     # Claude Code names it with the first turn
    box.drv.submit_turn("one !slow=0.7")
    got = wait_for(box.saved)
    assert box.drv.turns == 0 and got["session_id"] == box.drv.session_id
    wait_for(lambda: box.drv.turns == 1)
    box.stop()
    box.start()
    box.turn("two")
    assert box.resumed() == [None, got["session_id"]] and box.saved() == got and box.said() == (0, False)


@pytest.mark.parametrize("what", ["removed", "empty", "zeros"])
def test_a_transcript_that_is_gone_starts_a_new_conversation_and_says_so(box, what):
    """zeros: what a hard stop can leave of a file that was never flushed."""
    box.start()
    box.turn("one")
    box.stop()
    old = box.saved()["session_id"]
    f, = box.transcripts()
    f.unlink() if what == "removed" else f.write_bytes(b"" if what == "empty" else b"\0" * 5000)
    box.start()
    box.turn("two")
    assert box.resumed() == [None, None] and box.saved()["session_id"] == box.drv.session_id != old
    assert box.said() == (1, True)
    box.stop()
    assert box.said() == (1, True)                                 # kept over a change of state
    box.start()
    box.turn("three")
    assert box.resumed()[-1] == box.saved()["session_id"] and box.said() == (1, False)   # this one went on


@pytest.mark.parametrize("how", ["stderr", "result"])
def test_a_refused_resume_starts_a_new_conversation_and_loses_no_message(box, how):
    box.start()
    box.turn("one")
    box.stop()
    old = box.saved()["session_id"]
    (box.fake / "refuse_resume").write_text(how)
    box.start()
    box.turn("two")
    assert box.resumed() == [None, old, None] and box.drv.session_id != old
    assert box.saved()["session_id"] == box.drv.session_id == box.turns()[-1]["sid"]
    assert box.said() == (1, True) and box.drv.turn_errors == 0
    assert [t["text"] for t in box.turns()] == ["one", "two"]


def test_a_resume_that_only_ends_claude_code_is_given_up_but_not_at_once(box):
    box.start()
    box.turn("one")
    box.stop()
    old = box.saved()["session_id"]
    (box.fake / "refuse_resume").write_text("exit")
    box.start()
    box.turn("two")
    n = amdx.CSTREAM_RESUME_TRIES
    assert box.resumed() == [None] + [old] * n + [None] and box.said() == (1, True)
    assert box.saved()["session_id"] != old


def test_a_claude_code_that_doesnt_start_at_all_keeps_the_conversation(box):
    """Too little memory after the start, say: every start ends, with and without --resume. The old one goes on."""
    box.start()
    box.turn("one")
    box.stop()
    old = box.saved()["session_id"]
    (box.fake / "die_starts").write_text(str(amdx.CSTREAM_RESUME_TRIES + 2))
    box.start()
    box.turn("two")
    assert box.resumed()[-1] == old and None in box.resumed()[1:] and box.saved()["session_id"] == old
    assert box.said() == (0, False)


@pytest.mark.parametrize("taken_up, tries", [(True, 3), (False, amdx.CSTREAM_RESUME_TRIES + 3)])
def test_a_message_that_always_ends_claude_code_is_still_dropped(box, taken_up, tries):
    """The conversation stays, and the queue goes on. `taken_up`: this run already had a turn in that conversation."""
    box.start()
    box.turn("one")
    if not taken_up:
        box.stop()
        box.start()
    old = box.saved()["session_id"]
    box.drv.submit_turn("bad !crash-before-always")
    box.turn("two")
    assert [t["text"] for t in box.turns()].count("bad !crash-before-always") == 1 + tries
    assert box.turns()[-1]["sid"] == old == box.saved()["session_id"] and box.said() == (0, False)


@pytest.mark.parametrize("bad", [b"", b'{"v": 1, "session_id": "1111', b"\0" * 200, b"[]", b'"x"',
                                 b'{"v": 1, "session_id": "--x y"}', b'{"v": 1, "session_id": 7}'])
def test_a_broken_state_file_starts_a_new_conversation(box, bad):
    amdx._ipc_write_private(str(box.d / amdx.DEPLOY_SESSION_FILE), "x")
    (box.d / amdx.DEPLOY_SESSION_FILE).write_bytes(bad)
    box.start()
    box.turn("one")
    assert box.resumed() == [None] and box.saved()["session_id"] == box.drv.session_id and box.said() == (1, True)


def test_a_state_file_is_replaced_whole_and_a_failed_write_stops_nothing(box, monkeypatch):
    box.start()
    box.turn("one")
    box.stop()
    old = box.saved()
    real = os.replace

    def torn(a, b, *k, **kw):
        if os.path.basename(str(b)) == amdx.DEPLOY_SESSION_FILE:
            raise OSError("the power went before the rename")
        return real(a, b, *k, **kw)
    monkeypatch.setattr(os, "replace", torn)
    cell = json.loads((box.d / amdx.DEPLOY_CELL_FILE).read_text())
    amdx._deploy_session_save(str(box.d), cell, SID)
    assert box.saved() == old                                      # the old one, whole, not half a new one
    assert not [n for n in os.listdir(box.d) if n.startswith(amdx.DEPLOY_SESSION_FILE + ".")]


@pytest.mark.parametrize("other", [{"instance_id": "ins_b"}, {"created": "2026-12-24T10:00:00Z"}])
def test_another_cell_with_the_same_name_starts_fresh(box, other):
    """Also when the removal was cut short and left the old cell's session and transcript in the folder."""
    box.start()
    box.turn("one")
    box.stop()
    old = box.saved()["session_id"]
    box.cell(**other)
    box.start()
    box.turn("two")
    assert box.resumed() == [None, None] and box.saved()["session_id"] != old
    assert box.said() == (0, False)                                # its first conversation: nothing was lost


def test_a_removed_cell_leaves_no_session(box, monkeypatch):
    box.start()
    box.turn("one")
    box.stop()
    monkeypatch.setattr(amdx, "_deploy_chain_real", lambda *a: True)
    amdx._deploy_remove_files(str(box.d), None)
    assert not (box.d / amdx.DEPLOY_SESSION_FILE).exists()


def test_the_status_says_it_in_one_line(box, monkeypatch, capsys):
    box.start()
    box.turn("one")
    box.stop()
    box.transcripts()[0].unlink()
    box.start()
    box.stop()
    cell = json.loads((box.d / amdx.DEPLOY_CELL_FILE).read_text())
    monkeypatch.setattr(amdx, "_deploy_not_elevated", lambda: None)
    monkeypatch.setattr(amdx, "_deploy_pin_state_home", lambda: None)
    monkeypatch.setattr(amdx, "_deploy_find", lambda a: ({"account": "x"}, str(box.d), cell))
    monkeypatch.setattr(amdx, "_deploy_task_info", lambda n: {"ok": False})
    import types
    assert amdx.cmd_cell_status(types.SimpleNamespace(name="reviewer", json=False)) == 0
    lead = amdx.DEPLOY_TEXT_NEW_CONVERSATION.split("{")[0]
    head = capsys.readouterr().out.split("last lines of its log:")[0]
    assert len([x for x in head.splitlines() if x.startswith(lead)]) == 1
