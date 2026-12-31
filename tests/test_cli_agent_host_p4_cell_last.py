"""AHP phase 4: a stored cell opened in `a4sx agent-host` continues its last conversation (as a terminal
`a4sx launch --cell` does since 0.31.10), or starts a new one when the person picks that.

The record is the one the launch keeps (cell-last-session.json: the session id and its folder) with its transcript in
the cell's overlay; the fake launch (tests/ahp_fake_cell.py) logs its argv and folder. Checked: the Conversation
field (continue by default, its title and short id), the launch with `-- --resume <id>` in that folder and the
first turn's note, "New conversation", no field without a record (or its transcript), the refusal while a program
has that conversation open, and the record kept up to date by the host's own sessions.
"""
from __future__ import annotations

from tests._builders import load_python_module
import itertools
import json
import os
import pathlib
import subprocess
import sys
import time
import uuid

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from ahp_ws_client import Client  # noqa: E402

amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_agent_host_p4_cell_last", cache=False)

FAKE = ROOT / "tests" / "ahp_fake_cell.py"
CELLS = [{"name": "alpha", "instance_id": "ins_alpha", "mesh_id": "msh_test", "mesh_name": "testmesh", "dup": False}]


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude"))
    monkeypatch.setenv("AHP_FAKE_DIR", str(tmp_path))
    real = amdx._agent_host_launch_argv
    monkeypatch.setattr(amdx, "_agent_host_launch_argv", lambda cell, fd, opts: [
        sys.executable, str(FAKE), *real(cell, fd, opts)[2:]])
    h = amdx._AhpHost(amdx._agent_host_token_store(), {"launch_flags": []}, str(tmp_path), lambda t: None,
                      cells=lambda: [dict(c) for c in CELLS], start_timeout=5.0)
    _addr, port = h.listen("127.0.0.1", 0)
    h.port, h.dir = port, tmp_path
    yield h
    h.stop()
    h.tok.remove()


def _record(tmp_path, title="Fixing the parser"):
    sid = str(uuid.uuid4())
    folder = tmp_path / "work"
    folder.mkdir(exist_ok=True)
    amdx._cell_last_put("alpha", "ins_alpha", sid, str(folder))
    d = tmp_path / "state" / "a4sx" / "harness" / "alpha" / "claude" / "projects" / amdx._project_dir_name(str(folder))
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{sid}.jsonl").write_text(json.dumps({"type": "user", "cwd": str(folder), "message": {"content": "hi"}}) +
                                    "\n" + json.dumps({"type": "ai-title", "aiTitle": title}) + "\n")
    return sid, folder


def _client(h):
    c = Client(h.port, h.tok.token())
    assert "result" in c.init()
    return c


def _argv(h):
    p = h.dir / "argv-alpha.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def _go(h, uri):
    """0.59.0: opening a session never starts it, its first message does (test_cli_agent_host_one_row_0570); these
    tests of a running session start it directly, as that first message would."""
    with h.lock:
        x = h.by_uri.get(uri)
        if x is not None:
            if uri in x.drafts:   # a New Session draft: its first prompt makes it the row
                h.promote_draft(x, x.drafts[uri]["chat"])
            x.start()


def _open(c, h, uri, cfg):
    r = c.request("createSession", {"channel": uri, "provider": "a4sx-cell", "config": cfg})
    if "error" in r:
        return r
    s = c.request("subscribe", {"channel": uri})["result"]["snapshot"]["state"]
    c.request("subscribe", {"channel": s["defaultChat"]})
    _go(h, uri)
    if h.by_uri.get(uri) is not None:   # 0.59.0: a draft's own chat is an alias; the session's chat too
        c.request("subscribe", {"channel": h.by_uri[uri].chat_uri})
    if s["lifecycle"] == "creating":
        c.wait(lambda e: e["channel"] == uri and e["action"]["type"] in ("session/ready", "session/creationFailed"))
    return h.by_uri[uri]


def test_the_conversation_field_offers_the_last_one_first(host, tmp_path):
    sid, _ = _record(tmp_path)
    c = _client(host)
    r = c.request("resolveSessionConfig", {"channel": "ahp-root://", "config": {"cell": "ins_alpha"}})["result"]
    conv = r["schema"]["properties"]["conversation"]
    assert conv["title"] == "Conversation" and conv["enum"] == ["last", "new"]
    assert conv["enumLabels"] == [f"Continue its last conversation («Fixing the parser», {sid[:8]})", "New conversation"]
    assert r["values"]["conversation"] == "last"


def test_opening_the_cell_continues_its_last_conversation_in_its_folder(host, tmp_path):
    sid, folder = _record(tmp_path)
    c = _client(host)
    s = _open(c, host, "ahp-session:/l-1", {"cell": "ins_alpha"})
    a = _argv(host)[0]
    assert a["cwd"] == str(folder) and a["argv"][-len(amdx.AHP_CLAUDE_ARGS) - 2:-len(amdx.AHP_CLAUDE_ARGS)] == [
        "--resume", sid]
    assert s.first_note == amdx.AGENT_HOST_TEXT_CELL_LAST_NOTE.format(
        name="alpha", what="«Fixing the parser» ", sid=sid[:8], folder=folder, history=amdx.AHP_HISTORY_SLOT)
    # its earlier turn is in the chat (from the cell's own transcript in its overlay), not just said to exist
    deadline = time.time() + 5
    while not host.snapshot(s.chat_uri, start=False)["state"]["turns"] and time.time() < deadline:
        time.sleep(0.05)
    turns = host.snapshot(s.chat_uri, start=False)["state"]["turns"]
    assert [t["message"]["text"] for t in turns] == ["hi"] and s.history_note() == amdx.AGENT_HOST_HISTORY_ALL


def test_without_a_config_the_default_cell_continues_too(host, tmp_path):
    sid, _ = _record(tmp_path)
    c = _client(host)
    s = _open(c, host, "ahp-session:/l-0", None)
    assert "--resume" in _argv(host)[0]["argv"] and amdx.AGENT_HOST_TEXT_CELL_LAST_NOTE.split("{")[0] in s.first_note


def test_new_conversation_starts_fresh(host, tmp_path):
    _record(tmp_path)
    c = _client(host)
    s = _open(c, host, "ahp-session:/l-2", {"cell": "ins_alpha", "conversation": "new"})
    assert "--resume" not in _argv(host)[0]["argv"] and s.first_note is None


def test_no_record_or_no_transcript_no_field_and_a_fresh_start(host, tmp_path):
    c = _client(host)
    r = c.request("resolveSessionConfig", {"channel": "ahp-root://", "config": {"cell": "ins_alpha"}})["result"]
    assert "conversation" not in r["schema"]["properties"]
    amdx._cell_last_put("alpha", "ins_alpha", str(uuid.uuid4()), str(tmp_path))   # its transcript is gone
    r = c.request("resolveSessionConfig", {"channel": "ahp-root://", "config": {"cell": "ins_alpha"}})["result"]
    assert "conversation" not in r["schema"]["properties"]


def test_the_last_conversation_open_elsewhere_is_refused(host, tmp_path):
    sid, _ = _record(tmp_path)
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", "--resume", sid])
    try:
        if not os.path.isdir("/proc"):
            sess_dir = tmp_path / "claude" / "sessions"
            sess_dir.mkdir(parents=True, exist_ok=True)
            (sess_dir / f"{sleeper.pid}.json").write_text(
                json.dumps({"pid": sleeper.pid, "sessionId": sid}), encoding="utf-8")
        deadline = time.monotonic() + 5.0
        while amdx._ahp_session_open_pid(sid) != sleeper.pid and time.monotonic() < deadline:
            time.sleep(0.02)
        c = _client(host)
        r = _open(c, host, "ahp-session:/l-3", {"cell": "ins_alpha"})
        assert r["error"] == {"code": -32003, "message": amdx.AGENT_HOST_TEXT_CELL_LAST_OPEN.format(
            name="alpha", what="«Fixing the parser» ", sid=sid[:8], pid=sleeper.pid)}
        assert not _argv(host)
    finally:
        sleeper.kill()
        sleeper.wait()


def test_a_host_session_of_the_cell_becomes_its_last_conversation(host, tmp_path, monkeypatch):
    new = str(uuid.uuid4())
    monkeypatch.setenv("AHP_FAKE_SID", new)
    c = _client(host)
    s = _open(c, host, "ahp-session:/l-4", {"cell": "ins_alpha"})
    tid = "t-1"
    c.dispatch(s.chat_uri, {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                            "message": {"text": "hi", "origin": {"kind": "user"}}})
    c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] == "chat/turnComplete")
    assert amdx._cell_last_get("alpha", "ins_alpha") == {"sid": new, "cwd": os.path.realpath(str(tmp_path))}


def test_right_after_closing_a_resumed_cell_it_continues_and_waits_for_the_stop(host, tmp_path, monkeypatch):
    """0.53: refused with AGENT_HOST_TEXT_CELL_LAST_STOPPING (never "open elsewhere"). 0.59.0 (rig N5: Delete, then a
    click at once): this host's own session that is still stopping is waited for, and the conversation goes on."""
    sid, _ = _record(tmp_path)
    c = _client(host)
    s = _open(c, host, "ahp-session:/st-1", {"cell": "ins_alpha"})
    monkeypatch.setattr(s, "stop", lambda why="": None)   # it takes its time to stop
    c.request("disposeSession", {"channel": "ahp-session:/st-1"})
    time.sleep(0.05)
    r = c.request("createSession", {"channel": "ahp-session:/st-2", "provider": "a4sx-cell",
                                    "config": {"cell": "ins_alpha"}})
    assert r["result"] is None
    new = host.by_uri["ahp-session:/st-2"]
    assert new is not s and new.after is s and new.cell.get("resume") == sid and not new.started
    s._kill()


def test_0451_a_last_conversation_whose_folder_is_gone_starts_new_and_says_why(host, tmp_path):
    sid, folder = _record(tmp_path)
    folder.rmdir()   # the folder it ran in was deleted (or moved) since
    c = _client(host)
    r = c.request("resolveSessionConfig", {"channel": "ahp-root://", "config": {"cell": "ins_alpha"}})["result"]
    assert "conversation" not in r["schema"]["properties"]
    s = _open(c, host, "ahp-session:/l-gone", {"cell": "ins_alpha"})
    assert "--resume" not in _argv(host)[0]["argv"]
    assert s.first_note == amdx.AGENT_HOST_TEXT_CELL_LAST_FOLDER_GONE.format(name="alpha", sid=sid[:8], folder=folder)
    assert s.first_note == (f"This is a new conversation of «alpha»: its last conversation ({sid[:8]}) ran in {folder}, "
                            "which no longer exists, and Claude Code continues a conversation only in the folder it "
                            "ran in. To continue that one, restore the folder and open a new session of «alpha» "
                            "again.")


# ---- 0.45.1 (Windows): a failed start is never final ------------------------------------------------------
URI, CHAT = "ahp-session:/a4sx-cell-ins_alpha", "ahp-chat:/a4sx-cell-ins_alpha"


def _failing(host, tmp_path, monkeypatch, guard=0.0):
    monkeypatch.setattr(amdx, "AHP_RETRY_GUARD_S", guard)
    refuse = tmp_path / "refuse"
    refuse.write_text("")
    monkeypatch.setenv("AHP_FAKE_REFUSE_FILE", str(refuse))
    c = _client(host)
    s = c.request("subscribe", {"channel": URI})["result"]["snapshot"]["state"]
    assert s["lifecycle"] == "creating"
    c.request("subscribe", {"channel": CHAT})
    _prompt(c, "start")   # #2309: opening the canonical row starts nothing; its first message starts it
    env = c.wait(lambda e: e["channel"] == URI and e["action"]["type"] == "session/creationFailed", what="failed")
    assert "nobody has accepted that for this cell on this computer yet — run it once" in \
        env["action"]["error"]["message"]   # whole, and « » — intact
    return c, refuse


def _launches(h):
    p = h.dir / "refused-alpha.jsonl"
    return len(_argv(h)) + (len(p.read_text().splitlines()) if p.exists() else 0)


_TURN_SEQ = itertools.count(1)


def _prompt(c, text):
    return c.dispatch(CHAT, {"type": "chat/turnStarted", "turnId": f"t-{next(_TURN_SEQ)}-{time.monotonic_ns()}",
                             "startedAt": amdx._ahp_now(), "message": {"text": text, "origin": {"kind": "user"}}})


def test_0451_a_failed_start_is_started_again_by_the_next_prompt(host, tmp_path, monkeypatch):
    c, refuse = _failing(host, tmp_path, monkeypatch)
    refuse.unlink()                    # the fix: the question answered in a terminal
    seq = _prompt(c, "hello")
    env = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the echo")
    assert "rejectionReason" not in env   # #2309 G2: the message that retries the start goes along
    tid = env["action"]["turnId"]
    note = c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] == "chat/responsePart",
                  what="the note")["action"]["part"]["content"]
    assert note.startswith("«alpha» couldn't start before (") and note.endswith(
        "a4sx is starting it again now, and your message goes to it once it runs. If it fails again, this session "
        "says why.")
    c.wait(lambda e: e["channel"] == URI and e["action"]["type"] == "session/ready", what="ready after the retry")
    c.wait(lambda e: e["channel"] == CHAT and e["action"].get("turnId") == tid and
           e["action"]["type"] == "chat/turnComplete", what="the retried message's answer")
    assert _launches(host) == 2 and host.by_uri[URI].tries == 2 and host.by_uri[CHAT] is host.by_uri[URI]
    seq = _prompt(c, "hello again")    # now it goes through, in the same session
    c.wait(lambda e: e["channel"] == CHAT and e["action"]["type"] == "chat/turnComplete", what="the answer")


def test_0451_opening_a_failed_session_again_starts_nothing_its_next_prompt_does(host, tmp_path, monkeypatch):
    """0.45.1 started a failed session again when it was opened; 0.59.0 (P0, "every click starts and kills the
    cell"): opening a failed one again starts nothing, the next prompt does (as in the test above); #2309: opening
    never starts a cell at all."""
    c, refuse = _failing(host, tmp_path, monkeypatch)
    refuse.unlink()
    s = c.request("subscribe", {"channel": URI})["result"]["snapshot"]["state"]   # VS Code: open it again
    assert s["lifecycle"] == "failed"
    time.sleep(0.08)
    assert _launches(host) == 1
    _prompt(c, "again")
    c.wait(lambda e: e["channel"] == URI and e["action"]["type"] == "session/ready", what="ready after the prompt")
    assert _launches(host) == 2


def test_0451_close_and_reopen_through_create_session_starts_it(host, tmp_path, monkeypatch):
    c, refuse = _failing(host, tmp_path, monkeypatch)
    refuse.unlink()
    assert "error" not in c.request("disposeSession", {"channel": URI})
    assert "error" not in c.request("createSession", {"channel": URI, "provider": "a4sx-cell"})
    c.request("subscribe", {"channel": URI})
    c.request("subscribe", {"channel": CHAT})
    _prompt(c, "back")   # 0.59.0: the first message of the new session starts it
    c.wait(lambda e: e["channel"] == URI and e["action"]["type"] == "session/ready", what="ready after create")


def test_0451_a_retry_that_fails_again_says_why_and_never_loops(host, tmp_path, monkeypatch):
    c, refuse = _failing(host, tmp_path, monkeypatch, guard=60.0)
    seq = _prompt(c, "hello")          # within the guard: no new launch, the reason and when
    env = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the rejection")
    assert env["rejectionReason"].startswith("«alpha» isn't running (") and \
        "a4sx just tried to start it; send your message again in 60 seconds" in env["rejectionReason"]
    c.request("subscribe", {"channel": URI})
    time.sleep(0.1)
    assert _launches(host) == 1      # neither the prompt nor the reopen started another launch
    monkeypatch.setattr(amdx, "AHP_RETRY_GUARD_S", 0.0)
    seq = _prompt(c, "hello")          # past the guard, still refused: tried again, and it says why again
    c.wait(lambda e: e["channel"] == URI and e["action"]["type"] == "session/creationFailed"
           and host.by_uri[URI].tries == 2, what="the second failure")


def test_0451_stop_counts_only_sessions_that_still_ran(host, tmp_path, monkeypatch):
    c, _refuse = _failing(host, tmp_path, monkeypatch, guard=60.0)   # started, failed: nothing runs
    assert host.stop() == 0


def test_0451_a_start_records_its_claude_for_status_and_still_starts(host, tmp_path, monkeypatch):
    import types
    saved = {}
    monkeypatch.setattr(amdx, "_claude_host_version", lambda p: "2.1.329")   # never the real `claude --version`
    host.status = types.SimpleNamespace(save=lambda **kw: saved.update(kw), error=lambda t: None)
    c = _client(host)
    c.request("subscribe", {"channel": URI})
    _go(host, URI)
    c.wait(lambda e: e["channel"] == URI and e["action"]["type"] == "session/ready", what="ready")
    assert "claude" in saved and set(saved["claude"]) == {"path", "why", "at", "version"}
    assert set(saved["claude_cells"]) == {"alpha"}
    host.status = None


def test_0451_a_retry_never_starts_a_second_launch_of_a_running_cell(host, tmp_path, monkeypatch):
    c, refuse = _failing(host, tmp_path, monkeypatch)
    refuse.unlink()
    failed = host.by_uri[URI]
    other = amdx._AhpCell(host, dict(failed.cell), "ahp-session:/other-1")   # the cell runs in another session
    other.started = other.ready = True
    host.by_iid["ins_alpha"] = other
    seq = _prompt(c, "hello")
    env = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the rejection")
    assert env["rejectionReason"] == amdx.AGENT_HOST_TEXT_CELL_RUNNING.format(
        name="alpha", uri="ahp-session:/other-1", title=other.session["title"])
    assert "error" not in c.request("subscribe", {"channel": URI})   # 0.59.0: opening a failed one starts nothing
    time.sleep(0.08)
    assert _launches(host) == 1
    host.by_iid["ins_alpha"] = failed
    other.ready, other.ended = False, "test"


# ---- a test (Windows, 0.47.2): a cell opened from the SESSION LIST continued nothing ---------------------
# VS Code opens a listed cell by subscribing to its canonical uri; that path never looked up the last conversation,
# so the cell started a new one: no --resume, no earlier turns, no note.
def _open_listed(c, h):
    s = c.request("subscribe", {"channel": URI})["result"]["snapshot"]["state"]
    c.request("subscribe", {"channel": CHAT})
    _go(h, URI)
    if s["lifecycle"] == "creating":
        c.wait(lambda e: e["channel"] == URI and e["action"]["type"] in ("session/ready", "session/creationFailed"),
               what="the start")
    return h.by_uri[URI]


def test_a_cell_opened_from_the_list_continues_its_last_conversation(host, tmp_path):
    sid, folder = _record(tmp_path)
    c = _client(host)
    s = _open_listed(c, host)
    a = _argv(host)[0]
    assert a["cwd"] == str(folder) and a["argv"][-len(amdx.AHP_CLAUDE_ARGS) - 2:-len(amdx.AHP_CLAUDE_ARGS)] == [
        "--resume", sid]
    deadline = time.time() + 5   # its earlier turn is in the chat, from the cell's own transcript
    while not host.snapshot(CHAT, start=False)["state"]["turns"] and time.time() < deadline:
        time.sleep(0.05)
    assert [t["message"]["text"] for t in host.snapshot(CHAT, start=False)["state"]["turns"]] == ["hi"]
    assert s.first_note == amdx.AGENT_HOST_TEXT_CELL_LAST_NOTE.format(
        name="alpha", what="«Fixing the parser» ", sid=sid[:8], folder=folder, history=amdx.AHP_HISTORY_SLOT)


def test_a_cell_opened_from_the_list_without_a_last_conversation_starts_fresh(host, tmp_path):
    c = _client(host)
    s = _open_listed(c, host)
    assert "--resume" not in _argv(host)[0]["argv"] and s.first_note is None


def test_opening_a_listed_cell_that_already_runs_starts_nothing_more(host, tmp_path):
    sid, _folder = _record(tmp_path)
    c = _client(host)
    s = _open_listed(c, host)
    c2 = _client(host)   # a second window, or VS Code opening it again
    assert _open_listed(c2, host) is s
    assert c.request("subscribe", {"channel": URI})["result"]["snapshot"]["state"]["lifecycle"] == "ready"
    time.sleep(0.08)
    assert len(_argv(host)) == 1 and _argv(host)[0]["argv"].count("--resume") == 1


def test_a_listed_cell_whose_last_conversation_is_open_elsewhere_is_refused(host, tmp_path, monkeypatch):
    sid, _folder = _record(tmp_path)
    monkeypatch.setattr(amdx, "_ahp_session_open_pid", lambda s: 4242 if s == sid else None)
    c = _client(host)
    r = c.request("subscribe", {"channel": URI})
    assert r["error"]["code"] == -32003 and "is open in another program right now (process 4242)" in r["error"]["message"]
    assert not _argv(host)


def test_a_windows_record_is_found_with_its_transcript(host, tmp_path, monkeypatch):
    """Windows semantics: the record's cwd is C:\\…, Claude Code's project folder for it C--Users-…; the lookup
    finds it (ntpath rules for an absolute path, the project-folder name, the glob fallback)."""
    import ntpath
    sid = str(uuid.uuid4())
    win = "C:\\Users\\bob\\work"
    orig_ntpath_isabs = ntpath.isabs
    monkeypatch.setattr(amdx.os.path, "isabs", lambda p: orig_ntpath_isabs(p) or p.startswith("/"))
    real_isdir = os.path.isdir
    monkeypatch.setattr(amdx.os.path, "isdir", lambda p: p == win or real_isdir(p))
    monkeypatch.setattr(host, "cwd", win)
    amdx._cell_last_put("alpha", "ins_alpha", sid, win)
    assert amdx._cell_last_get("alpha", "ins_alpha") == {"sid": sid, "cwd": win}
    d = tmp_path / "state" / "a4sx" / "harness" / "alpha" / "claude" / "projects" / "C--Users-bob-work"
    assert amdx._project_dir_name(win) == "C--Users-bob-work"
    d.mkdir(parents=True)
    (d / f"{sid}.jsonl").write_text(json.dumps({"type": "user", "cwd": win, "message": {"content": "hi"}}) + "\n")
    last = host._cell_last({"name": "alpha", "instance_id": "ins_alpha"})
    assert last["sid"] == sid and last["cwd"] == win and last["file"].endswith(os.path.join("C--Users-bob-work", f"{sid}.jsonl"))
    pre = host._cell_last_lookup({"cell": "ins_alpha"})
    cell, note = host._with_last(dict(CELLS[0]), pre)
    assert cell["resume"] == sid and cell["cwd"] == win and note.startswith("This session continues «alpha»'s last")


def test_a_canonical_create_session_with_new_conversation_starts_fresh(host, tmp_path):
    _record(tmp_path)
    c = _client(host)
    r = c.request("createSession", {"channel": URI, "provider": "a4sx-cell",
                                    "config": {"cell": "ins_alpha", "conversation": "new"}})
    assert r["result"] is None
    _open_listed(c, host)
    assert "--resume" not in _argv(host)[0]["argv"]


def test_a_chat_uri_subscribed_first_resumes_too(host, tmp_path):
    sid, folder = _record(tmp_path)
    c = _client(host)
    c.request("subscribe", {"channel": CHAT})
    c.request("subscribe", {"channel": URI})
    assert host.by_uri[URI].cell.get("resume") == sid
    time.sleep(0.08)
    assert not _argv(host)   # #2309: neither subscribe starts it
    _prompt(c, "go")          # its first message does
    c.wait(lambda e: e["channel"] == URI and e["action"]["type"] == "session/ready", what="ready")
    a = _argv(host)
    assert len(a) == 1 and "--resume" in a[0]["argv"] and a[0]["cwd"] == str(folder)


def test_initial_subscriptions_resume_the_listed_cell(host, tmp_path):
    sid, _folder = _record(tmp_path)
    c = Client(host.port, host.tok.token())
    r = c.init(subs=(URI, CHAT))["result"]
    assert [t["message"]["text"] for t in r["snapshots"][2]["state"]["turns"]] == ["hi"]   # before any start
    time.sleep(0.1)
    assert not _argv(host) and r["snapshots"][1]["state"]["title"].endswith(amdx.AGENT_HOST_IDLE_SUFFIX)   # #2309
    _prompt(c, "go")   # the first message starts it, on its last conversation
    c.wait(lambda e: e["channel"] == URI and e["action"]["type"] == "session/ready", what="ready")
    a = _argv(host)
    assert len(a) == 1 and a[0]["argv"][-len(amdx.AHP_CLAUDE_ARGS) - 2:-len(amdx.AHP_CLAUDE_ARGS)] == ["--resume", sid]


def test_a_host_restart_then_vscode_restores_the_cell_row_resumes_it(host, tmp_path):
    """The owner's daily case: the host restarts, VS Code reconnects with the rows it had open (the cell's canonical
    uris); the new host serves that cell's row with its earlier turns (0.59.0: already in the reconnect's snapshot),
    not running (#2309: a restored row never starts a cell), and its first message starts it on its last
    conversation, once."""
    sid, folder = _record(tmp_path)
    c = Client(host.port, host.tok.token())
    r = c.request("reconnect", {"channel": "ahp-root://", "clientId": "vscode-1", "lastSeenServerSeq": 4711,
                                "subscriptions": ["ahp-root://", URI, CHAT]})["result"]
    assert r["type"] == "snapshot" and {s["resource"] for s in r["snapshots"]} >= {URI, CHAT}
    chat = next(s for s in r["snapshots"] if s["resource"] == CHAT)["state"]
    assert [t["message"]["text"] for t in chat["turns"]] == ["hi"]   # in the snapshot already
    row = next(s for s in r["snapshots"] if s["resource"] == URI)["state"]
    time.sleep(0.1)
    assert not _argv(host) and row["title"].endswith(amdx.AGENT_HOST_IDLE_SUFFIX)   # not running: type to start
    _prompt(c, "back")
    c.wait(lambda e: e["channel"] == URI and e["action"]["type"] == "session/ready", what="ready")
    a = _argv(host)
    assert len(a) == 1 and a[0]["argv"][-len(amdx.AHP_CLAUDE_ARGS) - 2:-len(amdx.AHP_CLAUDE_ARGS)] == ["--resume", sid]
    # #2415: wait for the resumed session's "back" turn to complete, then pin the whole list: the restored earlier
    # turn first, not duplicated by the resume, then "back" in the restored row's own chat (no timing window left).
    def texts():
        return [t["message"]["text"] for t in host.snapshot(CHAT, start=False)["state"]["turns"]]
    deadline = time.time() + 30
    while len(texts()) < 2 and time.time() < deadline:
        time.sleep(0.05)
    assert texts() == ["hi", "back"]


def test_a_restored_row_whose_conversation_is_open_elsewhere_stays_missing(host, tmp_path, monkeypatch):
    sid, _folder = _record(tmp_path)
    monkeypatch.setattr(amdx, "_ahp_session_open_pid", lambda s: 4242 if s == sid else None)
    c = Client(host.port, host.tok.token())
    r = c.request("reconnect", {"channel": "ahp-root://", "clientId": "vscode-1", "lastSeenServerSeq": 4711,
                                "subscriptions": [URI]})["result"]
    assert r["type"] == "snapshot" and not r["snapshots"] and not _argv(host)


def test_a_reconnect_after_a_blip_never_restores_a_row_closed_on_this_host(host, tmp_path):
    """Not a restart: the same host, a connection blip right after VS Code closed the cell's row. The stale
    subscription must not start the cell again."""
    _record(tmp_path)
    c = _client(host)
    _open_listed(c, host)
    assert c.request("disposeSession", {"channel": URI}).get("error") is None
    n = len(_argv(host))
    c2 = Client(host.port, host.tok.token())
    r = c2.request("reconnect", {"channel": "ahp-root://", "clientId": "vscode-1", "lastSeenServerSeq": 1,
                                 "subscriptions": [URI, CHAT]})["result"]
    time.sleep(0.08)
    assert len(_argv(host)) == n   # never started again by it
    # 0.59.0 (VM run): the row is back at once as the cell's own session, not started (VS Code's open editor keeps
    # working on it; a message there or a click starts it)
    if r["type"] == "snapshot":
        snap = next((x for x in r["snapshots"] if x["resource"] == URI), None)
        assert snap is None or snap["state"]["title"].endswith(amdx.AGENT_HOST_IDLE_SUFFIX)


def test_a_reconnect_in_range_that_serves_a_restored_row_answers_with_a_snapshot(host, tmp_path):
    _record(tmp_path)
    c = Client(host.port, host.tok.token())
    r = c.request("reconnect", {"channel": "ahp-root://", "clientId": "vscode-1", "lastSeenServerSeq": host.seq,
                                "subscriptions": [URI]})["result"]
    assert r["type"] == "snapshot" and any(s["resource"] == URI for s in r["snapshots"])


# ---- #2289 item 3: the conversation follows the cell between the agent host and `launch --cell` ------------------
def _host_turn(host, uri, sid, monkeypatch, init_cwd=None):
    """A host session of the cell, its first message: Claude's system/init -> the record."""
    monkeypatch.setenv("AHP_FAKE_SID", sid)
    if init_cwd is not None:
        monkeypatch.setenv("AHP_FAKE_INIT_CWD", init_cwd)
    c = _client(host)
    s = _open(c, host, uri, {"cell": "ins_alpha", "conversation": "new"})
    c.dispatch(s.chat_uri, {"type": "chat/turnStarted", "turnId": "t-1", "startedAt": amdx._ahp_now(),
                            "message": {"text": "hi", "origin": {"kind": "user"}}})
    c.wait(lambda e: e["action"].get("turnId") == "t-1" and e["action"]["type"] == "chat/turnComplete")
    return c, s


def _decide(a_kw=None):
    import types
    a = types.SimpleNamespace(**{"mesh_cell": {"name": "alpha", "instance_id": "ins_alpha"}, "new_session": False,
                                 "session": None, "passthrough": [], "harness": None, **(a_kw or {})})
    amdx._cell_resume_decide(a, "alpha", True)
    sid = amdx._cell_resume_apply(a, [])
    amdx._cell_resume_say(a)
    return a, sid


def test_2289_the_host_records_then_launch_cell_from_another_folder_resumes(host, tmp_path, monkeypatch, capsys):
    """The probe's case (a), the issue's walkthrough: a session in the VS Code row (the host's folder A), the cell
    stopped, then `a4sx launch --cell alpha` in a herdr pane (folder B): the same conversation, in A."""
    sid = str(uuid.uuid4())
    (tmp_path / "vscode-workspace").mkdir()
    host.cwd = str(tmp_path / "vscode-workspace")   # the VS Code window's folder
    _host_turn(host, "ahp-session:/x-1", sid, monkeypatch)
    a_dir = os.path.realpath(str(tmp_path / "vscode-workspace"))
    assert amdx._cell_last_get("alpha", "ins_alpha") == {"sid": sid, "cwd": a_dir}
    d = tmp_path / "state" / "a4sx" / "harness" / "alpha" / "claude" / "projects" / amdx._project_dir_name(a_dir)
    d.mkdir(parents=True, exist_ok=True)   # Claude Code files it under A's folder name
    (d / f"{sid}.jsonl").write_text(json.dumps({"type": "ai-title", "aiTitle": "Port the API"}) + "\n")
    b_dir = tmp_path / "herdr-pane"
    b_dir.mkdir()
    monkeypatch.chdir(b_dir)
    monkeypatch.setattr(amdx, "_cell_profile_ask", lambda q: pytest.fail(f"asked: {q}"))
    capsys.readouterr()
    a, got = _decide()
    assert got == sid and a.passthrough[:2] == ["--resume", sid] and os.getcwd() == a_dir
    err = capsys.readouterr().err
    assert amdx.CELL_TEXT_BACKFILL_UNSURE not in err and "starting a new session" not in err
    assert err.startswith(f"a4sx: resuming «Port the API» (session {sid[:8]}) in ")


def test_2289_launch_cell_records_then_the_host_continues_in_that_folder(host, tmp_path, monkeypatch):
    """The probe's case (b), the reverse: `launch --cell` in folder B records it; the VS Code row continues it in B."""
    sid = str(uuid.uuid4())
    b_dir = tmp_path / "herdr-pane"
    b_dir.mkdir()
    monkeypatch.chdir(b_dir)
    b = os.path.realpath(str(b_dir))
    ov = tmp_path / "state" / "a4sx" / "harness" / "alpha" / "claude"
    (ov / "projects" / amdx._project_dir_name(b)).mkdir(parents=True)
    (ov / "projects" / amdx._project_dir_name(b) / f"{sid}.jsonl").write_text(
        json.dumps({"type": "user", "cwd": b, "message": {"content": "hi"}}) + "\n")
    amdx._cell_last_tick({"sid": sid}, str(ov), "alpha", "ins_alpha")()
    assert amdx._cell_last_get("alpha", "ins_alpha") == {"sid": sid, "cwd": b}
    monkeypatch.chdir(tmp_path)
    c = _client(host)
    s = _open(c, host, "ahp-session:/x-2", {"cell": "ins_alpha"})
    assert s is not None
    a = _argv(host)[-1]
    assert a["cwd"] == b and a["argv"][a["argv"].index("--resume") + 1] == sid


def test_2289_the_host_records_the_folder_claude_reports(host, tmp_path, monkeypatch):
    """The record names the folder Claude Code reports in system/init (where it files the transcript); one that
    isn't an existing absolute folder falls back to the folder the host started the launch in."""
    there = tmp_path / "reported"
    there.mkdir()
    sid = str(uuid.uuid4())
    _host_turn(host, "ahp-session:/x-3", sid, monkeypatch, init_cwd=str(there))
    assert amdx._cell_last_get("alpha", "ins_alpha") == {"sid": sid, "cwd": os.path.realpath(str(there))}
    assert amdx._ahp_init_cwd({"cwd": str(tmp_path / "gone")}, str(tmp_path)) == os.path.realpath(str(tmp_path))
    assert amdx._ahp_init_cwd({"cwd": "relative"}, str(tmp_path)) == os.path.realpath(str(tmp_path))
    assert amdx._ahp_init_cwd({"cwd": str(there) + "\x1b[2J"}, str(tmp_path)) == os.path.realpath(str(tmp_path))
    assert amdx._ahp_init_cwd({}, str(tmp_path)) == os.path.realpath(str(tmp_path))


def test_2300_only_the_first_init_of_a_claude_names_the_folder(host, tmp_path, monkeypatch):
    """Claude Code's cwd follows a Bash `cd`, and system/init comes again after set_model or set_permission_mode:
    only the first init of each Claude process names the folder, and only the host's start folder or one inside it."""
    sub = tmp_path / "sub"
    sub.mkdir()
    sid = str(uuid.uuid4())
    _c, s = _host_turn(host, "ahp-session:/x-4", sid, monkeypatch, init_cwd=str(sub))
    start = os.path.realpath(str(tmp_path))
    assert amdx._cell_last_get("alpha", "ins_alpha") == {"sid": sid, "cwd": os.path.realpath(str(sub))}
    elsewhere = tmp_path.parent / (tmp_path.name + "-other")
    elsewhere.mkdir()
    sid2 = str(uuid.uuid4())
    s.on_claude({"type": "system", "subtype": "init", "session_id": sid2, "cwd": str(elsewhere)})   # a later one
    assert amdx._cell_last_get("alpha", "ins_alpha") == {"sid": sid2, "cwd": os.path.realpath(str(sub))}
    # the rules of the first one: outside the start folder, a protected dir, a link: the start folder
    assert amdx._ahp_init_cwd({"cwd": str(elsewhere)}, str(tmp_path)) == start
    state = os.path.join(amdx._state_home(), "a4sx", "agents")
    os.makedirs(state, exist_ok=True)
    assert amdx._ahp_init_cwd({"cwd": state}, str(tmp_path)) == start   # inside tmp_path, but the a4sx state dir
    try:
        (tmp_path / "via").symlink_to(elsewhere)
    except OSError as e:
        if getattr(e, "winerror", None) == 1314:
            pytest.skip(f"Windows symlink privilege unavailable (WinError 1314): {e}")
        raise
    assert amdx._ahp_init_cwd({"cwd": str(tmp_path / "via")}, str(tmp_path)) == start
