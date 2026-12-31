"""CLI 0.59.0 (P0, VS Code 1.147's Agents window): one row per stored cell, aliases, lazy starts, Delete, history.

VS Code 1.147 keeps the session rows it saw by their exact uri, creates a session eagerly when New Session opens,
disposes it when the draft goes, sends chat/truncated before a send, and never asks for older turns. So the host:
- lists one row per stored cell: its canonical uri until a New Session's first prompt takes the cell
  (root/sessionRemoved of the canonical row, the New Session's uri listed from then on), the canonical uri again
  after a host restart;
- serves every other uri of a cell's session (canonical, a uri it had, a New Session draft, a4sx-cell:/…) as that same
  session (never -32003 for the cell's own session), and sends that session's actions to the clients of each;
#2309 (replaces 0.59.0's revised C, where opening or restoring the
  canonical row started its cell): no subscribe, initialize or reconnect starts a cell (VS Code 1.147 sends the same
  subscribe for a clicked row and a restored one); its first message does, on the cell's row or a New Session draft
  (shown at once, sent to Claude once it runs, ended with the start's reason when the start fails), and a New
  Session of a running cell joins its session (the same Claude conversation; "New conversation" is phase 4's other
  session);
- says " · not running — type to start" in the title exactly while a session doesn't run;
- answers Delete (disposeSession) of any uri of a stored cell with null, and stops a cell only with its last view;
- applies chat/truncated, gives a transcript's turns the same ids at every read, and puts the last conversation's
  turns in the chat before anything starts;
- takes session/configChanged before a session starts;
- setup-vscode's token write turns chat.remoteAgentHostsEnabled on too.
"""
from __future__ import annotations

import json
import time
import uuid

import pytest

from tests.ahp_ws_client import Client
from tests.test_cli_agent_host_p2 import (CELLS, _client, _ended, _log, _state, _uri, amdx, host)  # noqa: F401
from tests.test_cli_agent_host_windows_host import winhost  # noqa: F401

U1, U2 = "ahp-session:/0f3c2a1e-0000-4000-8000-000000000001", "ahp-session:/0f3c2a1e-0000-4000-8000-000000000002"
SUFFIX = amdx.AGENT_HOST_IDLE_SUFFIX


def _rows(c):
    return [(i["resource"], i["title"]) for i in c.request("listSessions", {"channel": "ahp-root://"})["result"]["items"]]


def _alpha_rows(c):
    return [r for r, t in _rows(c) if t.startswith("alpha ")]


def _notes(c, method):
    return [e["params"] for e in c.events if e.get("method") == method]


def _launched(h, name="alpha"):
    return [a for a in _log(h, "argv", name)]


def _send(c, chat, text):
    tid = f"t-{time.monotonic_ns()}"
    seq = c.dispatch(chat, {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                            "message": {"text": text, "origin": {"kind": "user"}}})
    return tid, seq


def _end(c, chat, tid, timeout=20):
    return c.wait(lambda e: e["channel"] == chat and e["action"].get("turnId") == tid and e["action"]["type"] in (
        "chat/turnComplete", "chat/error", "chat/turnCancelled"), timeout=timeout, what="turn end")


def _create(c, uri, cfg=None):
    return c.request("createSession", {"channel": uri, "provider": "a4sx-cell",
                                       **({"config": cfg} if cfg is not None else {})})


def _chat_of(c, uri):
    return c.request("subscribe", {"channel": uri})["result"]["snapshot"]["state"]["defaultChat"]


def _until(h, uri, pred, secs=15):
    end, st = time.time() + secs, None
    while time.time() < end:
        st = h.snapshot(uri)["state"]
        if pred(st):
            return st
        time.sleep(0.02)
    raise AssertionError(f"{uri}: {st}")


def _ready(h, uri):
    return _until(h, uri, lambda s: s["lifecycle"] == "ready")


def _turned(c, chat, text):
    tid, _ = _send(c, chat, text)
    return _end(c, chat, tid)["action"]["type"]


def _start(c, h, name="alpha", text="hi"):
    """#2309: a stored cell's row opened and its first message sent (only that starts it); answered, ready."""
    c.request("subscribe", {"channel": _uri(name)})
    c.request("subscribe", {"channel": _uri(name, "chat")})
    assert _turned(c, _uri(name, "chat"), text) == "chat/turnComplete"
    return _ready(h, _uri(name))


def _record(tmp_path, monkeypatch, name="alpha", iid="ins_alpha", prompts=("hi",)):
    """A stored cell's last conversation on this host (cell-last-session.json + its transcript in the overlay)."""
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude"))
    sid = str(uuid.uuid4())
    folder = tmp_path / "work"
    folder.mkdir(exist_ok=True)
    amdx._cell_last_put(name, iid, sid, str(folder))
    d = tmp_path / "state" / "a4sx" / "harness" / name / "claude" / "projects" / amdx._project_dir_name(str(folder))
    d.mkdir(parents=True, exist_ok=True)
    lines = []
    for p in prompts:
        lines += [{"type": "user", "cwd": str(folder), "message": {"content": p}},
                  {"type": "assistant", "message": {"content": [{"type": "text", "text": f"answer to {p}"}]}}]
    lines.append({"type": "ai-title", "aiTitle": "Fixing the parser"})
    (d / f"{sid}.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
    return sid, folder, d / f"{sid}.jsonl"


# ---- A: one row per stored cell ---------------------------------------------------------------------------------
def test_one_row_per_cell_through_new_session_first_prompt_and_a_restart(host):
    c = _client(host)
    assert _alpha_rows(c) == [_uri("alpha")]
    assert dict(_rows(c))[_uri("alpha")] == "alpha (testmesh)" + SUFFIX   # not running: the row says so
    assert _create(c, U1, {"cell": "ins_alpha"})["result"] is None   # VS Code's eager create of New Session
    assert _alpha_rows(c) == [_uri("alpha")]                          # a draft: no row of its own yet
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    assert _turned(c, chat, "hi") == "chat/turnComplete"             # its first prompt: the draft is the row now
    c.drain(0.3)
    assert {"channel": "ahp-root://", "session": _uri("alpha")} in _notes(c, "root/sessionRemoved")
    assert U1 in [n["summary"]["resource"] for n in _notes(c, "root/sessionAdded")]
    assert _alpha_rows(c) == [U1] and len(_launched(host)) == 1
    assert any(n["session"] == U1 and n["changes"].get("title") == "alpha (testmesh)"
               for n in _notes(c, "root/sessionSummaryChanged"))       # it runs: the suffix is gone
    host.stop()   # a restart (a new host on the same state): the canonical row again
    h2 = amdx._AhpHost(amdx._AgentHostTokenMemory(), {"launch_flags": []}, str(host.dir), lambda t: None,
                       cells=lambda: [dict(x) for x in CELLS], start_timeout=2.0)
    h2.port, h2.dir = h2.listen("127.0.0.1", 0)[1], host.dir
    try:
        c2 = _client(h2)
        assert _alpha_rows(c2) == [_uri("alpha")] and len(_rows(c2)) == len(CELLS)
    finally:
        h2.stop()


def test_listing_never_shows_two_uris_for_one_session(host):
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})   # the canonical row opened (#2309: it starts nothing)
    _create(c, U1, {"cell": "alpha"})                    # a New Session of it: a draft, joined
    c.request("subscribe", {"channel": _uri("alpha")})
    assert _alpha_rows(c) == [_uri("alpha")]
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    assert _turned(c, chat, "hi") == "chat/turnComplete"   # the first message starts the cell
    assert _alpha_rows(c) == [U1]
    assert sorted(r for r, _t in _rows(c)) == sorted([U1, *[_uri(x["name"]) for x in CELLS[1:]]])


# ---- B: aliases -------------------------------------------------------------------------------------------------
def test_aliases_join_the_session_and_never_say_it_runs_elsewhere(host):
    c = _client(host)
    assert _create(c, U1, {"cell": "ins_alpha"})["result"] is None
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    _turned(c, chat, "hi")
    s = host.by_uri[U1]
    for ch in (_uri("alpha"), _uri("alpha", "chat")):   # the canonical row and its chat: the same session
        r = c.request("subscribe", {"channel": ch})
        assert "error" not in r, r
        assert r["result"]["snapshot"]["resource"] == ch and host.by_uri[ch] is s
    snap = c.request("subscribe", {"channel": _uri("alpha")})["result"]["snapshot"]["state"]
    assert snap["defaultChat"] == s.chat_uri and host.by_uri[chat] is s
    assert [t["message"]["text"] for t in
            c.request("subscribe", {"channel": _uri("alpha", "chat")})["result"]["snapshot"]["state"]["turns"]] == ["hi"]
    assert _create(c, _uri("alpha"))["result"] is None              # createSession of an alias: joined
    assert _create(c, U1, {"cell": "alpha"})["result"] is None
    assert len(_launched(host)) == 1


def test_a_cell_uri_new_session_is_the_same_session_and_its_prompt_makes_it_the_row(host):
    """VS Code creates under a4sx-cell:/<id> after a failed eager create: a draft of the cell's one session too."""
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    s = host.by_uri[U1]
    alt = "a4sx-cell:/" + U1.split("/", 1)[1]
    assert _create(c, alt, {"cell": "alpha"})["result"] is None
    assert host.by_uri[alt] is s and _alpha_rows(c) == [_uri("alpha")]
    chat = _chat_of(c, alt)
    c.request("subscribe", {"channel": chat})
    assert _turned(c, chat, "hi") == "chat/turnComplete"
    assert _alpha_rows(c) == [alt] and host.by_uri[U1] is s
    assert c.request("subscribe", {"channel": U1})["result"]["snapshot"]["resource"] == U1


def test_session_actions_reach_the_clients_of_an_alias(host):
    c, other = _client(host), _client(host)
    _create(c, U1, {"cell": "alpha"})
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    other.request("subscribe", {"channel": U1})                        # another client's view of the draft
    tid, _ = _send(c, chat, "hi")
    _end(c, chat, tid)
    other.wait(lambda e: e["channel"] == U1 and e["action"]["type"] == "session/ready", what="ready")
    other.request("subscribe", {"channel": _uri("alpha")})           # the old row: an alias now
    seq = other.dispatch(_uri("alpha"), {"type": "session/titleChanged", "title": "renamed"})
    other.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq and "rejectionReason" not in e)
    c.wait(lambda e: e["channel"] == U1 and e["action"] == {"type": "session/titleChanged", "title": "renamed"},
           what="the rename on the row's own uri")
    assert host.by_uri[U1].session["title"] == "renamed"


# ---- C (#2309): opening or restoring a row starts nothing; the first message starts the cell, once ---------------
def test_a_new_session_draft_starts_nothing_before_its_first_prompt(host):
    c = _client(host)
    assert _create(c, U1, {"cell": "alpha"})["result"] is None
    st = c.request("subscribe", {"channel": U1})["result"]["snapshot"]["state"]
    c.request("subscribe", {"channel": st["defaultChat"]})
    assert st["defaultChat"] != host.by_uri[U1].chat_uri                # the draft's own chat (its prompt says so)
    time.sleep(0.15)
    assert not list(host.dir.glob("argv-*.jsonl"))
    st = host.snapshot(U1)["state"]
    assert st["status"] == amdx.AHP_ST_IDLE and st["lifecycle"] == "creating" and st["title"].endswith(SUFFIX)
    assert host.root["activeSessions"] == 0


def test_opening_or_restoring_the_canonical_row_never_starts_its_cell_its_first_message_does_once(host):
    """#2309 (on Windows: a reopened Agents window started a cell that ran on another computer): a
    subscribe (a click or a restored row: VS Code 1.147 sends the same), initialize's initialSubscriptions and
    reconnect only serve the row, not running; its first message starts it, once, and that message reaches Claude."""
    c, c2 = _client(host), _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    c3 = Client(host.port, host.tok.token())
    c3.init(subs=(_uri("alpha"), _uri("alpha", "chat")))
    c4 = Client(host.port, host.tok.token())
    c4.request("reconnect", {"channel": "ahp-root://", "clientId": "c4", "lastSeenServerSeq": 0,
                             "subscriptions": [_uri("alpha")]})
    time.sleep(0.15)
    run = host.by_uri[_uri("alpha")]
    assert not _launched(host) and not run.started and host.root["activeSessions"] == 0
    assert host.snapshot(_uri("alpha"))["state"]["title"] == "alpha (testmesh)" + SUFFIX   # how to start it
    assert [r for r in _rows(c) if r[0] == _uri("alpha")] == [(_uri("alpha"), "alpha (testmesh)" + SUFFIX)]
    said = len(host.said)
    tid, seq = _send(c, _uri("alpha", "chat"), "hello")                # the person's first message
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    assert _end(c, _uri("alpha", "chat"), tid)["action"]["type"] == "chat/turnComplete"
    st = _ready(host, _uri("alpha"))
    assert not st["title"].endswith(SUFFIX)                            # never on a running cell
    assert [m["message"]["content"][0]["text"] for m in _log(host, "stdin") if m.get("type") == "user"] == \
        ["hello"]                                                      # delivered once it runs, once
    assert any("starting it for its first message" in x for x in host.said[said:])
    assert not any("its row was opened" in x for x in host.said)
    c.request("subscribe", {"channel": _uri("alpha")})                 # a reopen, another window, a New Session
    c2.request("subscribe", {"channel": _uri("alpha")})
    _create(c2, U1, {"cell": "alpha"})
    c5 = Client(host.port, host.tok.token())
    c5.init(subs=(_uri("alpha"), _uri("alpha", "chat")))
    time.sleep(0.12)
    assert len(_launched(host)) == 1 and host.by_uri[U1] is run and run.launch_alive()   # joined, never twice
    assert _turned(c, _uri("alpha", "chat"), "hi") == "chat/turnComplete"


def test_a_failed_canonical_start_is_not_started_again_by_opening_it(host):
    c = _client(host)
    c.request("subscribe", {"channel": _uri("refuse-one")})
    c.request("subscribe", {"channel": _uri("refuse-one", "chat")})
    assert _turned(c, _uri("refuse-one", "chat"), "hi") == "chat/error"   # #2309: its first message starts it
    _until(host, _uri("refuse-one"), lambda s: s["lifecycle"] == "failed")
    assert host.snapshot(_uri("refuse-one"))["state"]["title"].endswith(SUFFIX)   # not running: said again
    for _ in range(3):
        c.request("subscribe", {"channel": _uri("refuse-one")})
    time.sleep(0.12)
    assert len(_launched(host, "refuse-one")) == 1                     # nothing loops; the next prompt retries


def test_a_failed_start_still_being_stopped_says_so_and_the_next_message_retries(host, monkeypatch):
    """#2309 review: a start that timed out while its launch is still being killed: "send it again in a moment",
    never "this session can't start it again"."""
    monkeypatch.setattr(amdx, "AHP_RETRY_GUARD_S", 0.0)
    c = _client(host)
    c.request("subscribe", {"channel": _uri("refuse-one")})
    c.request("subscribe", {"channel": _uri("refuse-one", "chat")})
    assert _turned(c, _uri("refuse-one", "chat"), "hi") == "chat/error"
    s = host.by_uri[_uri("refuse-one")]
    assert s.done_ev.wait(15)
    s.done_ev.clear()   # as while its launch is still being killed
    try:
        _tid, seq = _send(c, _uri("refuse-one", "chat"), "again")
        why = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)["rejectionReason"]
        assert why == amdx.AGENT_HOST_TEXT_STILL_STOPPING.format(name="refuse-one", why=s.ended)
        assert why.endswith(", and its launch is still being stopped. Send your message again in a moment and a4sx "
                            "starts «refuse-one» again; this message wasn't sent")
    finally:
        s.done_ev.set()
    tid, seq = _send(c, _uri("refuse-one", "chat"), "again")   # #2309 G2: it retries, and the message goes along
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    assert _end(c, _uri("refuse-one", "chat"), tid)["action"]["type"] == "chat/error"   # refuse-one fails again


@pytest.mark.parametrize("how", ["initialize", "reconnect"])
def test_a_restart_restores_the_canonical_row_not_running_and_its_first_message_starts_it(host, how):
    """#2309: VS Code's restore after a host restart (initialize's initialSubscriptions, or reconnect's subscriptions)
    serves the row, not running, and starts nothing (before: revised C started it); the first message starts it."""
    host.stop()
    h2 = amdx._AhpHost(amdx._AgentHostTokenMemory(), {"launch_flags": []}, str(host.dir), lambda t: None,
                       cells=lambda: [dict(x) for x in CELLS], start_timeout=2.0)
    h2.port, h2.dir = h2.listen("127.0.0.1", 0)[1], host.dir
    try:
        c = Client(h2.port, h2.tok.token())
        if how == "initialize":
            c.init(subs=(_uri("alpha"), _uri("alpha", "chat")))
        else:
            r = c.request("reconnect", {"channel": "ahp-root://", "clientId": "vscode", "lastSeenServerSeq": 99,
                                        "subscriptions": [_uri("alpha"), _uri("alpha", "chat")]})["result"]
            assert r["type"] == "snapshot"
        time.sleep(0.15)
        assert not _launched(h2) and not h2.by_uri[_uri("alpha")].started
        assert h2.snapshot(_uri("alpha"))["state"]["title"] == "alpha (testmesh)" + SUFFIX
        assert _turned(c, _uri("alpha", "chat"), "back") == "chat/turnComplete"
        _ready(h2, _uri("alpha"))
        assert len(_launched(h2)) == 1
    finally:
        h2.stop()


def test_the_first_prompt_of_a_draft_starts_the_cell_and_is_answered(host):
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    assert not _launched(host)
    tid, seq = _send(c, chat, "hello there")
    echo = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the echo")   # shown at once
    assert "rejectionReason" not in echo and echo["action"]["turnId"] == tid
    assert _end(c, chat, tid)["action"]["type"] == "chat/turnComplete"
    turn = next(t for t in host.snapshot(chat)["state"]["turns"] if t["id"] == tid)
    assert "".join(p.get("content", "") for p in turn["responseParts"] if p["kind"] == "markdown") == \
        "echo: hello there"
    assert len(_launched(host)) == 1
    assert [m["message"]["content"][0]["text"] for m in _log(host, "stdin") if m.get("type") == "user"] == \
        ["hello there"]


def test_a_first_prompt_whose_start_fails_ends_with_the_reason_and_the_row_says_not_running(host):
    c = _client(host)
    _create(c, U1, {"cell": "refuse-one"})
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    tid, seq = _send(c, chat, "hi")
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    end = _end(c, chat, tid)
    assert end["action"]["type"] == "chat/error"
    assert end["action"]["part"]["error"]["message"] == amdx.AGENT_HOST_TEXT_LAUNCH_REFUSED.format(
        name="refuse-one", why="refusing to start the cell refuse-one: it is already running on this host (its "
        "launch has pid 4242). Stop the running one first, then start it again. Nothing was started.")
    assert host.snapshot(U1)["state"]["title"] == "refuse-one (testmesh)" + SUFFIX


def _resume_argv(monkeypatch):
    """The launch line as the real one has it: `-- --resume <id>` when the session continues a conversation."""
    import sys
    from tests.test_cli_agent_host_p2 import FAKE
    monkeypatch.setattr(amdx, "_agent_host_launch_argv", lambda cell, fd, opts: [
        sys.executable, str(FAKE), "launch", "--cell", cell["name"], amdx.AGENT_HOST_FD_FLAG, str(fd),
        *([amdx.AGENT_HOST_ATTACH_FLAG, str(opts["attach_fd"])] if opts.get("attach_fd") is not None else []),
        "--", *(["--resume", cell["resume"]] if cell.get("resume") else []), *amdx.AHP_CLAUDE_ARGS])


def test_a_cell_that_ends_starts_again_at_its_next_message_on_the_same_conversation(host, monkeypatch):
    """#2309 (reopen, type, go on): the cell ends (its Claude Code exits); its row says so and how to go on;
    reopening it starts nothing; the next message starts it again, once, with --resume of the conversation it ran,
    and that message reaches Claude once it runs. A second message while it starts launches nothing more."""
    _resume_argv(monkeypatch)
    sid = str(uuid.uuid4())
    monkeypatch.setenv("AHP_FAKE_SID", sid)   # the conversation's id, as Claude Code's init says it
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    assert _turned(c, _uri("alpha", "chat"), "hi") == "chat/turnComplete"   # #2309: the first message starts it
    first = host.by_uri[_uri("alpha")]
    assert first.sid == sid
    tid, _ = _send(c, _uri("alpha", "chat"), "EXIT")   # the fake's Claude Code exits
    err = _end(c, _uri("alpha", "chat"), tid)["action"]
    assert err["type"] == "chat/error"
    text = err["part"]["error"]["message"]
    assert text.startswith("«alpha» stopped: its launch ended (exit code 5)") and text.endswith(
        ". Your next message here starts it again, on this conversation")
    st = _until(host, _uri("alpha"), lambda s: s["title"] == "alpha (testmesh)" + amdx.AGENT_HOST_STOPPED_SUFFIX)
    assert amdx.AGENT_HOST_STOPPED_SUFFIX == " · stopped — type to start it again" and st["title"].endswith(
        " · stopped — type to start it again")
    assert first.done_ev.wait(15)
    c.request("subscribe", {"channel": _uri("alpha")})                 # reopened: nothing starts
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    time.sleep(0.1)
    assert len(_launched(host)) == 1 and host.by_uri[_uri("alpha")] is first
    tid, seq = _send(c, _uri("alpha", "chat"), "go on")                # the next message: started again
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    _tid2, seq2 = _send(c, _uri("alpha", "chat"), "and again")         # typed again while it starts
    assert c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq2)["rejectionReason"] == \
        amdx.AGENT_HOST_TEXT_STILL_STARTING.format(name="alpha")
    assert _end(c, _uri("alpha", "chat"), tid)["action"]["type"] == "chat/turnComplete"
    n = host.by_uri[_uri("alpha")]
    assert n is not first and host.by_uri[_uri("alpha", "chat")] is n
    argv = [a["argv"] for a in _launched(host)]
    assert len(argv) == 2 and "--resume" not in argv[0] and argv[1][argv[1].index("--resume") + 1] == sid
    texts = [m["message"]["content"][0]["text"] for m in _log(host, "stdin") if m.get("type") == "user"]
    assert texts == ["hi", "EXIT", "go on"]                            # each once, "and again" never sent
    shown = [t["message"]["text"] for t in host.snapshot(_uri("alpha", "chat"))["state"]["turns"]]
    assert shown == ["hi", "EXIT", "go on"]                            # the earlier turns kept, never twice
    assert not host.snapshot(_uri("alpha"))["state"]["title"].endswith(amdx.AGENT_HOST_STOPPED_SUFFIX)


def test_an_ended_cell_is_never_started_again_while_another_session_of_it_runs(host):
    """#2309: the restart never makes a second launch of a cell (here another session of it runs meanwhile)."""
    c = _client(host)
    _start(c, host)
    first = host.by_uri[_uri("alpha")]
    tid, _ = _send(c, _uri("alpha", "chat"), "EXIT")
    _end(c, _uri("alpha", "chat"), tid)
    assert first.done_ev.wait(15)
    other = amdx._AhpCell(host, dict(first.cell), "ahp-session:/other-1")
    other.started = other.ready = True
    host.by_iid["ins_alpha"] = other
    try:
        _tid, seq = _send(c, _uri("alpha", "chat"), "go on")
        assert c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)["rejectionReason"] == \
            amdx.AGENT_HOST_TEXT_CELL_RUNNING.format(name="alpha", uri="ahp-session:/other-1",
                                                    title=other.session["title"])
        time.sleep(0.1)
        assert len(_launched(host)) == 1
    finally:
        host.by_iid["ins_alpha"] = first
        other.ready, other.ended = False, "test"


def _until_true(pred, secs):
    """pred() becomes truthy within `secs` (a condition poll, never a fixed sleep): its value, else None."""
    end = time.time() + secs
    while time.time() < end:
        v = pred()
        if v:
            return v
        time.sleep(0.02)
    return None


def _config(c, uri, cfg):
    seq = c.dispatch(uri, {"type": "session/configChanged", "config": cfg})
    return c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the config echo")


def _ran_and_ended(c, h, chat=None):
    """#2309 helpers: alpha started by a message on `chat` (default: its row's), then its Claude Code exits."""
    chat = chat or _uri("alpha", "chat")
    if chat == _uri("alpha", "chat"):
        c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": chat})
    assert _turned(c, chat, "hi") == "chat/turnComplete"
    first = h.by_uri[chat]
    tid, _ = _send(c, chat, "EXIT")
    assert _end(c, chat, tid)["action"]["type"] == "chat/error"
    assert first.done_ev.wait(15)
    return first


def test_a_message_then_delete_of_a_restarted_cell(host):
    c = _client(host)
    first = _ran_and_ended(c, host)
    assert _turned(c, _uri("alpha", "chat"), "go on") == "chat/turnComplete"   # started again
    n = host.by_uri[_uri("alpha")]
    assert n is not first and len(_launched(host)) == 2
    assert c.request("disposeSession", {"channel": _uri("alpha")})["result"] is None   # Delete: it stops
    assert n.done_ev.wait(15) and not n.launch_alive()
    _one_row_back(c, host)
    assert len(_launched(host)) == 2


def test_a_message_while_the_old_launch_still_stops_waits_for_it(host):
    c = _client(host)
    first = _ran_and_ended(c, host)
    first.idle_ev.clear()   # its stop's sweep still goes on
    tid, seq = _send(c, _uri("alpha", "chat"), "go on")
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    n = host.by_uri[_uri("alpha")]
    assert n is not first and n.started and n.proc is None   # its start waits for the old one's sweep (n.after)
    assert not _until_true(lambda: _launched(host)[1:], 0.5)           # never next to the old one
    first.idle_ev.set()
    assert _end(c, _uri("alpha", "chat"), tid)["action"]["type"] == "chat/turnComplete"
    assert len(_launched(host)) == 2


def test_the_host_stopping_during_a_restart_ends_it(host, monkeypatch):
    c = _client(host)
    _ran_and_ended(c, host)
    monkeypatch.setenv("AHP_FAKE_START_DELAY", "1.2")   # the new start takes a while
    host.start_timeout = 15.0
    first = host.by_uri[_uri("alpha")]
    _tid, seq = _send(c, _uri("alpha", "chat"), "go on")
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    n = host.by_uri[_uri("alpha")]
    assert n is not first and not n.ready
    _until(host, _uri("alpha"), lambda s: n.launch_alive(), secs=10)
    host.stop()
    assert n.done_ev.wait(15) and not n.launch_alive()
    assert len(_launched(host)) == 2


def test_a_restart_from_a_uuid_row_keeps_that_row(host):
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    chat = _chat_of(c, U1)
    first = _ran_and_ended(c, host, chat)
    assert first.uri == U1
    assert _turned(c, chat, "go on") == "chat/turnComplete"
    n = host.by_uri[U1]
    assert n is not first and n.uri == U1 and _alpha_rows(c) == [U1] and len(_launched(host)) == 2


def test_a_draft_s_first_message_on_an_ended_cell_applies_its_own_choice(host, tmp_path, monkeypatch):
    """#2309 review: a New Session draft of a cell that ran and ended: its first message starts the cell as the draft
    picked it ("New conversation": a new one, not the old one) and its uri is the row; a joined draft continues."""
    _resume_argv(monkeypatch)
    sid, _folder, _t = _record(tmp_path, monkeypatch)
    c = _client(host)
    assert _create(c, U1, {"cell": "alpha", "conversation": "new"})["result"] is None   # before the cell runs
    nchat = _chat_of(c, U1)
    c.request("subscribe", {"channel": nchat})
    first = _ran_and_ended(c, host)                                           # its row ran (its last conversation), ended
    assert first.cell.get("resume") == sid and U1 in first.drafts
    # VS Code sends the draft's config right before its first message: accepted, never "already runs"
    assert "rejectionReason" not in _config(c, U1, {"cell": "alpha", "conversation": "new"})
    assert not first.drafts[U1].get("blocked")
    assert _turned(c, nchat, "fresh") == "chat/turnComplete"
    argv = [a["argv"] for a in _launched(host)]
    assert len(argv) == 2 and argv[0][argv[0].index("--resume") + 1] == sid and "--resume" not in argv[1]
    assert host.by_uri[U1].uri == U1 and _alpha_rows(c) == [U1]


def test_a_joined_draft_s_first_message_on_an_ended_cell_continues_it(host, tmp_path, monkeypatch):
    _resume_argv(monkeypatch)
    sid, _folder, _t = _record(tmp_path, monkeypatch)
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    assert _turned(c, _uri("alpha", "chat"), "hi") == "chat/turnComplete"
    first = host.by_uri[_uri("alpha")]
    assert _create(c, U2, {"cell": "alpha"})["result"] is None       # joins the running cell
    dchat = _chat_of(c, U2)
    c.request("subscribe", {"channel": dchat})
    tid, _ = _send(c, _uri("alpha", "chat"), "EXIT")
    _end(c, _uri("alpha", "chat"), tid)
    assert first.done_ev.wait(15) and U2 in first.drafts
    assert "rejectionReason" not in _config(c, U2, {"cell": "alpha"})   # as VS Code sends it first
    assert _turned(c, dchat, "go on") == "chat/turnComplete"
    argv = [a["argv"] for a in _launched(host)]
    assert len(argv) == 2 and argv[1][argv[1].index("--resume") + 1] == sid
    assert host.by_uri[U2].uri == U2 and _alpha_rows(c) == [U2]


def test_a_joined_draft_that_picks_a_new_conversation_after_the_cell_ended(host, tmp_path, monkeypatch):
    """#2309 review: VS Code's configChanged with "New conversation" on a draft of a cell that ran and ended: the
    pick is kept (nothing runs to join, never CELL_NO_ATTACH), and its first message starts a new conversation."""
    _resume_argv(monkeypatch)
    sid, _folder, _t = _record(tmp_path, monkeypatch)
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    assert _turned(c, _uri("alpha", "chat"), "hi") == "chat/turnComplete"
    first = host.by_uri[_uri("alpha")]
    assert _create(c, U2, {"cell": "alpha"})["result"] is None       # joins the running cell
    dchat = _chat_of(c, U2)
    c.request("subscribe", {"channel": dchat})
    tid, _ = _send(c, _uri("alpha", "chat"), "EXIT")
    _end(c, _uri("alpha", "chat"), tid)
    assert first.done_ev.wait(15)
    assert "rejectionReason" not in _config(c, U2, {"cell": "alpha", "conversation": "new"})
    assert U2 in first.drafts and not first.drafts[U2].get("blocked")
    assert _turned(c, dchat, "fresh") == "chat/turnComplete"
    argv = [a["argv"] for a in _launched(host)]
    assert len(argv) == 2 and argv[0][argv[0].index("--resume") + 1] == sid and "--resume" not in argv[1]
    assert host.by_uri[U2].uri == U2 and _alpha_rows(c) == [U2]


def test_a_harness_outliving_its_launch_is_never_another_program(host, monkeypatch):
    """#2309 review: the old launch's own Claude Code still has the conversation open while its stop goes on: never
    CELL_LAST_OPEN for that; the restart waits for the stop instead."""
    sid = str(uuid.uuid4())
    monkeypatch.setenv("AHP_FAKE_SID", sid)
    c = _client(host)
    first = _ran_and_ended(c, host)
    first.harness_pid = 4242
    first.idle_ev.clear()
    monkeypatch.setattr(amdx, "_ahp_session_open_pid", lambda s: 4242 if s == sid else None)
    tid, seq = _send(c, _uri("alpha", "chat"), "go on")
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    assert not _until_true(lambda: _launched(host)[1:], 0.5)
    first.idle_ev.set()
    assert _end(c, _uri("alpha", "chat"), tid)["action"]["type"] == "chat/turnComplete"
    assert len(_launched(host)) == 2


def test_the_old_launch_s_claude_code_is_excluded_by_its_pid_once_its_stop_is_over(host, monkeypatch):
    """#2309 review: its stop is done (nothing to wait for), and the open pid is the old launch's own Claude Code: the
    pid exclusion itself lets the restart go ahead."""
    sid = str(uuid.uuid4())
    monkeypatch.setenv("AHP_FAKE_SID", sid)
    c = _client(host)
    first = _ran_and_ended(c, host)
    assert first.idle_ev.wait(15) and first.done_ev.is_set()
    first.harness_pid = 4242
    monkeypatch.setattr(amdx, "_ahp_session_open_pid", lambda s: 4242 if s == sid else None)
    assert _turned(c, _uri("alpha", "chat"), "go on") == "chat/turnComplete"
    assert len(_launched(host)) == 2


def test_a_claude_code_the_stop_couldnt_end_refuses_the_restart(host, monkeypatch):
    """#2309 review: a Claude Code of the old launch that survived its stop (`survived`) is never this host's own: the
    restart is refused with CELL_LAST_OPEN, never a launch next to it."""
    sid = str(uuid.uuid4())
    monkeypatch.setenv("AHP_FAKE_SID", sid)
    c = _client(host)
    first = _ran_and_ended(c, host)
    assert first.idle_ev.wait(15)
    first.harness_pid, first.survived = 4242, [4242]
    monkeypatch.setattr(amdx, "_ahp_session_open_pid", lambda s: 4242 if s == sid else None)
    _tid, seq = _send(c, _uri("alpha", "chat"), "go on")
    assert c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)["rejectionReason"] == \
        amdx.AGENT_HOST_TEXT_CELL_LAST_OPEN.format(name="alpha", what="", sid=sid[:8], pid=4242)
    assert len(_launched(host)) == 1 and host.by_uri[_uri("alpha")] is first


def test_a_program_that_opens_the_conversation_while_the_old_stop_goes_on_stops_the_start(host, monkeypatch):
    """#2309 review: the restart waits for the old launch's stop; an outside `claude --resume <id>` that appears
    meanwhile is found when the wait is over (off the lock): the start ends with CELL_LAST_OPEN, nothing launched."""
    sid = str(uuid.uuid4())
    monkeypatch.setenv("AHP_FAKE_SID", sid)
    c = _client(host)
    first = _ran_and_ended(c, host)
    first.idle_ev.clear()   # its sweep still goes on
    tid, seq = _send(c, _uri("alpha", "chat"), "go on")
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    monkeypatch.setattr(amdx, "_ahp_session_open_pid", lambda s: 9999 if s == sid else None)   # opened elsewhere
    first.idle_ev.set()
    err = _end(c, _uri("alpha", "chat"), tid)["action"]
    assert err["type"] == "chat/error" and err["part"]["error"]["message"] == \
        amdx.AGENT_HOST_TEXT_CELL_LAST_OPEN.format(name="alpha", what="", sid=sid[:8], pid=9999)
    assert len(_launched(host)) == 1


def test_a_draft_s_new_conversation_on_a_failed_start_is_applied_at_its_retry(host, tmp_path, monkeypatch):
    """#2309 review: VS Code's configChanged with "New conversation" on a draft of a cell whose start failed: never
    CELL_NO_ATTACH; the pick is kept, and the draft's first message retries the start as picked (no --resume)."""
    _resume_argv(monkeypatch)
    sid, _folder, _t = _record(tmp_path, monkeypatch)
    monkeypatch.setattr(amdx, "AHP_RETRY_GUARD_S", 0.0)
    host.start_timeout = 0.5
    monkeypatch.setenv("AHP_FAKE_START_DELAY", "1.2")   # the start times out (0.5 s)
    c = _client(host)
    assert _create(c, U1, {"cell": "alpha", "conversation": "new"})["result"] is None   # before the cell runs
    nchat = _chat_of(c, U1)
    c.request("subscribe", {"channel": nchat})
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    tid, _ = _send(c, _uri("alpha", "chat"), "start")   # its row's message: the start fails
    assert _end(c, _uri("alpha", "chat"), tid)["action"]["type"] == "chat/error"
    first = host.by_uri[_uri("alpha")]
    assert first.done_ev.wait(10) and _until_true(lambda: host.retryable(first), 15)
    monkeypatch.delenv("AHP_FAKE_START_DELAY")
    host.start_timeout = 15.0
    assert "rejectionReason" not in _config(c, U1, {"cell": "alpha", "conversation": "new"})
    assert U1 in first.drafts and not first.drafts[U1].get("blocked")
    assert _turned(c, nchat, "fresh") == "chat/turnComplete"
    argv = [a["argv"] for a in _launched(host)]
    assert len(argv) == 2 and argv[0][argv[0].index("--resume") + 1] == sid and "--resume" not in argv[1]
    n = host.by_uri[U1]
    assert n is not first and n.uri == U1 and n.tries == 2 and _alpha_rows(c) == [U1]


def _failed_start_with_draft(c, host, monkeypatch, conv, guard=0.0):
    """alpha's row started by a message, which fails (the start times out); a draft U1 made before, with `conv`."""
    monkeypatch.setattr(amdx, "AHP_RETRY_GUARD_S", guard)
    host.start_timeout = 0.5
    monkeypatch.setenv("AHP_FAKE_START_DELAY", "1.2")   # the start times out (0.5 s)
    assert _create(c, U1, {"cell": "alpha", "conversation": conv})["result"] is None
    nchat = _chat_of(c, U1)
    c.request("subscribe", {"channel": nchat})
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    tid, _ = _send(c, _uri("alpha", "chat"), "start")
    assert _end(c, _uri("alpha", "chat"), tid)["action"]["type"] == "chat/error"
    first = host.by_uri[_uri("alpha")]
    assert first.done_ev.wait(10) and first.idle_ev.wait(15) and U1 in first.drafts
    monkeypatch.delenv("AHP_FAKE_START_DELAY")
    host.start_timeout = 15.0
    return first, nchat


def test_the_draft_retry_keeps_the_retry_guard(host, tmp_path, monkeypatch):
    _resume_argv(monkeypatch)
    _record(tmp_path, monkeypatch)
    c = _client(host)
    first, nchat = _failed_start_with_draft(c, host, monkeypatch, "new", guard=60.0)
    assert "rejectionReason" not in _config(c, U1, {"cell": "alpha", "conversation": "new"})
    _tid, seq = _send(c, nchat, "fresh")   # within the guard: no launch, the reason and when
    why = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)["rejectionReason"]
    assert why.startswith("«alpha» isn't running (") and "a4sx just tried to start it; send your message again in" in why
    assert len(_launched(host)) == 1 and host.by_uri[_uri("alpha")] is first


def test_a_failed_start_draft_with_its_last_conversation_gets_the_usual_retry(host, tmp_path, monkeypatch):
    """#2309 review: a draft whose configChanged picks "Last conversation" has no cell of its own any more: its first
    message is the usual retry (retry_failed: the reason, and the cell starting again on its last conversation)."""
    _resume_argv(monkeypatch)
    sid, _folder, _t = _record(tmp_path, monkeypatch)
    c = _client(host)
    first, nchat = _failed_start_with_draft(c, host, monkeypatch, "new")
    assert _until_true(lambda: host.retryable(first), 15)
    assert "rejectionReason" not in _config(c, U1, {"cell": "alpha", "conversation": "last"})
    assert first.draft_pick(nchat) is None
    tid, seq = _send(c, nchat, "again")
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    note = amdx.AGENT_HOST_TEXT_RETRYING.format(name="alpha", why=_ahp_text_of(first.ended))   # #2309 G2: in its turn
    assert c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] == "chat/responsePart" and
                  e["action"]["part"].get("content") == note)
    n = host.by_uri[_uri("alpha")]
    _ready(host, _uri("alpha"))
    assert _end(c, nchat, tid)["action"]["type"] == "chat/turnComplete"
    argv = [a["argv"] for a in _launched(host)]
    assert len(argv) == 2 and all(a[a.index("--resume") + 1] == sid for a in argv)
    assert n is not first and n.tries == 2 and U1 in n.drafts


def _ahp_text_of(t):
    return amdx._ahp_text(t, 4000)


def test_a_restart_never_carries_a_take_back_answer(host):
    """#2309 review (with #2315): a take-back answer holds for one start only; a restart never copies it on."""
    c = _client(host)
    first = _ran_and_ended(c, host)
    first.cell = {**first.cell, "take_back": True}
    with host.lock:
        n = host.restart_ended(first, None, first.sid)
    assert "take_back" not in n.cell and n.cell["instance_id"] == first.cell["instance_id"]
    with host.lock:
        n.ended = "test"
        n.done_ev.set()


def test_a_queued_message_while_the_cell_starts_says_it_is_still_starting(host, monkeypatch):
    """#2309 (rig): VS Code 1.147 sends a second message while a turn runs as chat/pendingMessageSet. While the first
    message's start goes on it gets the still-starting text (as a turn would); once the cell runs, the queue refusal.
    Nothing is queued or sent either way."""
    monkeypatch.setenv("AHP_FAKE_START_DELAY", "1.5")
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    tid, seq0 = _send(c, _uri("alpha", "chat"), "hello")   # the first message starts it
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq0)

    def pending(text):
        seq = c.dispatch(_uri("alpha", "chat"), {"type": "chat/pendingMessageSet", "kind": "queued",
                                                 "id": f"p-{time.monotonic_ns()}",
                                                 "message": {"text": text, "origin": {"kind": "user"}}})
        return c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the answer")
    s = host.by_uri[_uri("alpha")]
    assert s.started and not s.ready
    env = pending("and this")
    assert env["rejectionReason"] == amdx.AGENT_HOST_TEXT_STILL_STARTING.format(name="alpha") == (
        "«alpha» is still starting; wait a moment and send it again. Its Claude Code hasn't answered yet, so this "
        "message wasn't sent; if the start fails, this session says why.")
    assert _end(c, _uri("alpha", "chat"), tid)["action"]["type"] == "chat/turnComplete"
    env = pending("and that")
    assert env["rejectionReason"] == amdx.AGENT_HOST_TEXT_QUEUED.format(name="alpha") == (
        "the a4sx agent host doesn't queue messages yet: «alpha» takes one message at a time. Wait until its turn ends "
        "(or cancel it), then send this again; it wasn't sent")
    texts = [m["message"]["content"][0]["text"] for m in _log(host, "stdin") if m.get("type") == "user"]
    assert texts == ["hello"] and "pendingMessages" not in host.snapshot(_uri("alpha", "chat"))["state"]


def test_a_view_another_session_replaced_says_where_to_go_on(host):
    """#2309 review: an ended session reached through a uri whose session was replaced meanwhile answers
    AGENT_HOST_TEXT_STALE_VIEW, never a NOT_READY that contradicts its reason."""
    c = _client(host)
    first = _ran_and_ended(c, host)
    alias = "ahp-chat:/a4sx-" + uuid.uuid4().hex
    with host.lock:
        first.chat_aliases.add(alias)
        host.by_uri[alias] = first
        other = amdx._AhpCell(host, dict(first.cell))
        host.by_uri[first.chat_uri] = other   # its chat is another session's now
    c.request("subscribe", {"channel": alias})
    _tid, seq = _send(c, alias, "go on")
    why = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)["rejectionReason"]
    assert why == amdx.AGENT_HOST_TEXT_STALE_VIEW.format(name="alpha") == (
        "«alpha» isn't running in this view of it any more: open «alpha»'s row in the Sessions list and send your "
        "message there; this message wasn't sent")
    assert len(_launched(host)) == 1


def test_a_restart_is_refused_while_the_cell_is_held_or_its_conversation_is_open_elsewhere(host, monkeypatch):
    sid = str(uuid.uuid4())
    monkeypatch.setenv("AHP_FAKE_SID", sid)
    c = _client(host)
    first = _ran_and_ended(c, host)
    assert first.sid == sid
    monkeypatch.setattr(amdx, "_ahp_session_open_pid", lambda s: 4242 if s == sid else None)
    _tid, seq = _send(c, _uri("alpha", "chat"), "go on")             # another program has the conversation open
    assert c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)["rejectionReason"] == \
        amdx.AGENT_HOST_TEXT_CELL_LAST_OPEN.format(name="alpha", what="", sid=sid[:8], pid=4242)
    assert len(_launched(host)) == 1 and host.by_uri[_uri("alpha")] is first
    monkeypatch.setattr(amdx, "_ahp_session_open_pid", lambda s: None)
    monkeypatch.setattr(amdx, "_ahp_cell_holder", lambda cell: {"what": "a4sx's launch", "pid": "unverified"})
    tid, _ = _send(c, _uri("alpha", "chat"), "go on")                 # a launch of the cell runs outside the host
    err = _end(c, _uri("alpha", "chat"), tid)["action"]
    assert err["type"] == "chat/error"
    st = _until(host, _uri("alpha"), lambda s: s["title"].endswith(amdx.AGENT_HOST_HELD_SUFFIX))
    assert st["title"] == "alpha (testmesh)" + amdx.AGENT_HOST_HELD_SUFFIX and len(_launched(host)) == 1


def test_a_new_session_of_a_running_cell_joins_it_and_new_conversation_is_another_session(host):
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    run = host.by_uri[_uri("alpha")]
    _turned(c, _uri("alpha", "chat"), "first")   # #2309: the first message starts it
    assert _create(c, U1, {"cell": "alpha", "conversation": "last"})["result"] is None
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    assert host.by_uri[U1] is run
    assert [t["message"]["text"] for t in c.request("subscribe", {"channel": chat})["result"]["snapshot"]["state"][
        "turns"]] == ["first"]                                         # the same Claude conversation
    assert _turned(c, chat, "second") == "chat/turnComplete"
    assert len(_launched(host)) == 1 and _alpha_rows(c) == [U1]
    # phase 4, explicit: "New conversation" of a running cell is another session of it (its own Claude Code)
    assert _create(c, U2, {"cell": "alpha", "conversation": "new"})["result"] is None
    two = host.by_uri[U2]
    assert two.attached and two.run is run


def test_an_unused_new_session_that_is_disposed_starts_nothing_and_says_nothing(host):
    c = _client(host)
    assert _create(c, U1, {"cell": "alpha"})["result"] is None
    c.request("subscribe", {"channel": U1})
    said = len(host.said)
    assert c.request("disposeSession", {"channel": U1})["result"] is None
    c.drain(0.5)
    assert not _launched(host) and host.said[said:] == []
    assert U1 not in host.by_uri and _alpha_rows(c) == [_uri("alpha")]
    assert {"channel": "ahp-root://", "session": U1} in _notes(c, "root/sessionRemoved")


def test_the_default_cell_of_an_unused_new_session_is_forgotten_with_it(host):
    """Review of 0.59.0: the draft's note ("No cell was picked…") is the draft's, never the cell's own row's."""
    c = _client(host)
    _create(c, U1)   # no config: the default cell, said in its first turn
    s = host.by_uri[U1]
    assert s.name == "alpha" and amdx.AGENT_HOST_DEFAULT_WHY["first"].format(n=len(CELLS)) in s.drafts[U1]["note"]
    assert s.first_note is None
    c.request("disposeSession", {"channel": U1})
    assert U1 not in host.by_uri and not s.drafts and not s.started
    c.request("subscribe", {"channel": _uri("alpha")})   # then the row is clicked, and its first message sent
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    assert host.by_uri[_uri("alpha")] is s
    tid, _ = _send(c, _uri("alpha", "chat"), "hello")
    _end(c, _uri("alpha", "chat"), tid)
    turn = next(t for t in host.snapshot(_uri("alpha", "chat"))["state"]["turns"] if t["id"] == tid)
    said = " ".join(p.get("content", "") for p in turn["responseParts"] if isinstance(p.get("content"), str))
    assert "No cell was picked for this session" not in said


# ---- D: Delete ------------------------------------------------------------------------------------------------------
def test_delete_of_any_uri_of_a_stored_cell_is_null(host):
    c = _client(host)
    assert c.request("disposeSession", {"channel": _uri("alpha")})["result"] is None        # not served at all
    _create(c, U2, {"cell": "slow-one"})
    assert c.request("disposeSession", {"channel": _uri("slow-one")})["result"] is None     # served, not started
    _create(c, U1, {"cell": "alpha"})
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    _turned(c, chat, "hi")
    run = host.by_uri[U1]
    alt = "ahp-session:/0f3c2a1e-0000-4000-8000-0000000000aa"
    _create(c, alt, {"cell": "alpha"})                                                  # another New Session: a view
    assert c.request("disposeSession", {"channel": alt})["result"] is None             # not the row: only it goes
    assert host.by_uri.get(U1) is run and run.launch_alive() and alt not in host.by_uri
    assert c.request("disposeSession", {"channel": U1})["result"] is None              # the row: it stops
    assert run.done_ev.wait(15) and U1 not in host.by_uri
    assert c.request("disposeSession", {"channel": U1})["result"] is None              # a uuid that was its row
    r = c.request("disposeSession", {"channel": "ahp-session:/never-a-cell"})
    assert r["error"]["code"] == -32001
    c.drain(0.3)
    removed = [n["session"] for n in _notes(c, "root/sessionRemoved")]
    for u in (alt, U1):
        assert u in removed
    # a deleted canonical row is back at once under its own uri (VM run): root/sessionAdded, not running
    assert any(n["summary"]["resource"] == _uri("slow-one") and n["summary"]["title"].endswith(SUFFIX)
               for n in _notes(c, "root/sessionAdded"))


def _one_row_back(c, h):
    """After Delete of a row: exactly one row of alpha, its canonical uri, not running."""
    c.drain(0.3)
    rows = [(r, t) for r, t in _rows(c) if t.startswith("alpha ")]
    assert rows == [(_uri("alpha"), "alpha (testmesh)" + SUFFIX)]
    assert any(n["summary"]["resource"] == _uri("alpha") and n["summary"]["title"].endswith(SUFFIX)
               for n in _notes(c, "root/sessionAdded"))


def test_delete_of_the_row_ends_every_view_and_the_row_comes_back(host, tmp_path, monkeypatch):
    """Delete of a cell's row stops it and ends every view of it (a draft, the
    old canonical row), and the canonical row is back at once, not running; a click shows the conversation and
    (#2309) its next message resumes it."""
    sid, _folder, _t = _record(tmp_path, monkeypatch)
    c, other = _client(host), _client(host)
    _create(c, U1, {"cell": "alpha"})
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    _turned(c, chat, "hi")
    run = host.by_uri[U1]
    other.request("subscribe", {"channel": _uri("alpha")})   # an open view: the old canonical row
    _create(other, U2, {"cell": "alpha"})                    # and an unused New Session of it
    dchat = _chat_of(other, U2)
    other.request("subscribe", {"channel": dchat})
    assert c.request("disposeSession", {"channel": U1})["result"] is None
    assert run.done_ev.wait(15) and not run.launch_alive()
    for u in (U1, U2, dchat, chat):
        assert u not in host.by_uri
    removed = [n["session"] for n in _notes(c, "root/sessionRemoved")]
    assert U1 in removed and U2 in removed
    other.wait(lambda e: e["channel"] == dchat and e["action"]["type"] == "chat/responsePart" and
               e["action"]["part"].get("content") == amdx.AGENT_HOST_TEXT_ROW_DELETED.format(name="alpha"),
               what="the draft's view is told")
    assert amdx.AGENT_HOST_TEXT_ROW_DELETED.format(name="alpha") == (   # #2309: typing starts it, never a click
        "«alpha» was stopped: its row was deleted in the Sessions list, which ends this session and every other view of "
        "it. Type a message in «alpha»'s row in the Sessions list to start it again (where this chat is still open, a "
        "message here does that too): it continues its last conversation, so nothing is lost.")
    _one_row_back(c, host)
    # a click on the row: its history, not running (#2309); its next message starts it on its last conversation
    snap = c.request("subscribe", {"channel": _uri("alpha", "chat")})["result"]["snapshot"]["state"]
    c.request("subscribe", {"channel": _uri("alpha")})
    assert "hi" in [t["message"]["text"] for t in snap["turns"]]
    time.sleep(0.12)
    assert len(_launched(host)) == 1 and host.snapshot(_uri("alpha"))["state"]["title"].endswith(SUFFIX)
    assert _turned(c, _uri("alpha", "chat"), "again") == "chat/turnComplete"
    _ready(host, _uri("alpha"))
    k = host.by_uri[_uri("alpha")]
    assert k is not run and k.cell.get("resume") == sid and len(_launched(host)) == 2


def test_after_delete_the_open_editor_goes_on_where_it_is(host, tmp_path, monkeypatch):
    """VM run (VS Code 1.147): VS Code keeps the open editor on the canonical session and chat after Delete and
    doesn't subscribe again. The row comes back not running (never "stopped" from the old session's late end), and a
    message typed in that editor starts the cell on its last conversation and is answered."""
    import sys
    from tests.test_cli_agent_host_p2 import FAKE
    monkeypatch.setattr(amdx, "_agent_host_launch_argv", lambda cell, fd, opts: [   # as the real one: --resume
        sys.executable, str(FAKE), "launch", "--cell", cell["name"], amdx.AGENT_HOST_FD_FLAG, str(fd),
        *([amdx.AGENT_HOST_ATTACH_FLAG, str(opts["attach_fd"])] if opts.get("attach_fd") is not None else []),
        "--", *(["--resume", cell["resume"]] if cell.get("resume") else []), *amdx.AHP_CLAUDE_ARGS])
    sid, _folder, _t = _record(tmp_path, monkeypatch)
    c = _client(host)   # the one VS Code window: subscribed to the canonical session and chat throughout
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    assert _turned(c, _uri("alpha", "chat"), "say hi") == "chat/turnComplete"   # #2309: it starts the cell
    old = host.by_uri[_uri("alpha")]
    mark = len(c.events)
    assert c.request("disposeSession", {"channel": _uri("alpha")})["result"] is None   # Delete… on its row
    assert old.done_ev.wait(15)
    time.sleep(0.15)   # the old session's end (and its sweep) are over
    c.drain(0.12)
    later = c.events[mark:]
    added = [e["params"]["summary"] for e in later if e.get("method") == "root/sessionAdded"]
    assert [a["title"] for a in added if a["resource"] == _uri("alpha")] == ["alpha (testmesh)" + SUFFIX]
    stopped = amdx.AGENT_HOST_STOPPED_SUFFIX
    assert not any(e.get("method") == "root/sessionSummaryChanged" and e["params"]["session"] == _uri("alpha")
                   and str(e["params"]["changes"].get("title", "")).endswith(stopped) for e in later)
    assert not any(e.get("method") == "action" and e["params"]["channel"] == _uri("alpha") and
                   str(e["params"]["action"].get("title", "")).endswith(stopped) for e in later)
    assert host.snapshot(_uri("alpha"))["state"]["title"] == "alpha (testmesh)" + SUFFIX
    texts = [t["message"]["text"] for t in host.snapshot(_uri("alpha", "chat"))["state"]["turns"]]
    assert texts[:2] == ["hi", "say hi"]   # the editor's turns are kept (its history, then what was said)
    assert _alpha_rows(c) == [_uri("alpha")]
    tid, seq = _send(c, _uri("alpha", "chat"), "say hi after delete")   # no new subscribe, as VS Code
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    assert _end(c, _uri("alpha", "chat"), tid)["action"]["type"] == "chat/turnComplete"
    argv = [a["argv"] for a in _launched(host)]
    assert len(argv) == 2 and all(a[a.index("--resume") + 1] == sid for a in argv)
    assert _alpha_rows(c) == [_uri("alpha")]


def test_after_delete_of_a_new_conversation_no_turn_is_shown_twice(host, tmp_path, monkeypatch):
    """Review 4: the deleted session wasn't continuing a recorded conversation (the cell's first one, or "New
    conversation"); the session after Delete continues the one it just recorded, with the editor's turns kept, and
    its start never adds that transcript's turns on top of them."""
    import sys
    from tests.test_cli_agent_host_p2 import FAKE
    monkeypatch.setattr(amdx, "_agent_host_launch_argv", lambda cell, fd, opts: [
        sys.executable, str(FAKE), "launch", "--cell", cell["name"], amdx.AGENT_HOST_FD_FLAG, str(fd),
        *([amdx.AGENT_HOST_ATTACH_FLAG, str(opts["attach_fd"])] if opts.get("attach_fd") is not None else []),
        "--", *(["--resume", cell["resume"]] if cell.get("resume") else []), *amdx.AHP_CLAUDE_ARGS])
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    old = host.by_uri[_uri("alpha")]
    assert _turned(c, _uri("alpha", "chat"), "hi") == "chat/turnComplete"   # #2309: it starts the cell
    assert old.hist is None and not old.cell.get("resume")   # a new conversation
    sid, _f, _t = _record(tmp_path, monkeypatch, prompts=("hi",))   # as Claude Code wrote it, and recorded
    assert c.request("disposeSession", {"channel": _uri("alpha")})["result"] is None
    assert old.done_ev.wait(15)
    n = host.by_uri[_uri("alpha")]
    assert n.cell.get("resume") == sid and n.hist is not None
    assert [t["message"]["text"] for t in n.chat["turns"] if t["message"]["origin"]["kind"] == "user"] == ["hi"]
    tid, _ = _send(c, _uri("alpha", "chat"), "after")
    assert _end(c, _uri("alpha", "chat"), tid)["action"]["type"] == "chat/turnComplete"
    time.sleep(0.1)
    texts = [t["message"]["text"] for t in host.snapshot(_uri("alpha", "chat"))["state"]["turns"]
             if t["message"]["origin"]["kind"] == "user"]
    assert texts == ["hi", "after"]   # never "hi" twice (its transcript's copy on top of the kept one)
    assert len(_launched(host)) == 2


def test_the_row_that_comes_back_is_announced_after_the_delete_answer(host):
    """VM run: VS Code's Delete awaits disposeSession, THEN removes its cached row; a root/sessionAdded sent before our
    answer was undone. On the same connection the answer comes first, then the canonical row's sessionAdded."""
    c = _client(host)
    _start(c, host)   # #2309: a running cell (its first message starts it)
    c.drain(0.3)
    c.next_id += 1
    mid = c.next_id
    c.send({"jsonrpc": "2.0", "id": mid, "method": "disposeSession", "params": {"channel": _uri("alpha")}})
    frames, end = [], time.time() + 10
    while time.time() < end and not any(f.get("method") == "root/sessionAdded" for f in frames):
        m = c._recv(5)
        if m is not None:
            frames.append(m)
    answer = next(n for n, f in enumerate(frames) if f.get("id") == mid)
    added = next(n for n, f in enumerate(frames) if f.get("method") == "root/sessionAdded"
                 and f["params"]["summary"]["resource"] == _uri("alpha"))
    assert frames[answer].get("result", 1) is None and answer < added
    assert frames[added]["params"]["summary"]["title"] == "alpha (testmesh)" + SUFFIX
    assert not any(f.get("method") == "root/sessionRemoved" and f["params"]["session"] == _uri("alpha")
                   for f in frames[answer:])   # nothing after the answer takes the row away again


def test_delete_of_the_row_with_a_restored_uuid_open(host, tmp_path, monkeypatch):
    sid, _folder, _t = _record(tmp_path, monkeypatch)
    host.persist = True
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    _turned(c, chat, "hi")
    host.stop()
    h2 = _host2(host)
    try:
        c2 = Client(h2.port, h2.tok.token())
        before = len(_launched(h2))
        c2.init(subs=(U1, chat))   # restored: joins the cell's session (its canonical row's), not started (#2309)
        run = h2.by_uri[_uri("alpha")]
        assert h2.by_uri[U1] is run
        time.sleep(0.12)
        assert len(_launched(h2)) == before and not run.started
        c2.request("subscribe", {"channel": _uri("alpha", "chat")})   # a message on its row starts it
        assert _turned(c2, _uri("alpha", "chat"), "go") == "chat/turnComplete"
        _ready(h2, _uri("alpha"))
        assert c2.request("disposeSession", {"channel": _uri("alpha")})["result"] is None   # the row
        assert run.done_ev.wait(15) and U1 not in h2.by_uri and U1 not in h2._smap()
        _one_row_back(c2, h2)
        st = c2.request("subscribe", {"channel": _uri("alpha")})["result"]["snapshot"]["state"]
        assert st["title"] == "alpha (testmesh)" + SUFFIX                 # #2309: opened, not started
        assert _turned(c2, _uri("alpha", "chat"), "again") == "chat/turnComplete"   # its next message starts it
        _ready(h2, _uri("alpha"))
        assert h2.by_uri[_uri("alpha")].cell.get("resume") == sid
    finally:
        h2.stop()
    h3 = _host2(host)   # and a later restart never brings the deleted uuid back
    try:
        assert _client(h3).request("subscribe", {"channel": U1})["error"]["code"] == -32001
    finally:
        h3.stop()


def test_closing_a_draft_or_alias_view_keeps_the_cell_running(host):
    c = _client(host)
    _start(c, host)
    run = host.by_uri[_uri("alpha")]
    _create(c, U1, {"cell": "alpha"})
    assert c.request("disposeSession", {"channel": U1})["result"] is None    # a draft, not the row
    assert run.launch_alive() and host.by_uri[_uri("alpha")] is run
    assert _turned(c, _uri("alpha", "chat"), "still there") == "chat/turnComplete"


def test_a_stale_view_that_the_list_dropped_never_keeps_a_deleted_cell_running(host):
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})   # the canonical row was open, then New Session took it
    _create(c, U1, {"cell": "alpha"})
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    _turned(c, chat, "hi")   # #2309: the first message starts it
    run = host.by_uri[U1]
    assert run.uri == U1
    assert c.request("disposeSession", {"channel": U1})["result"] is None
    assert run.done_ev.wait(15) and not run.launch_alive()


def test_a_deleted_canonical_row_is_started_again_by_its_next_message_not_by_a_click(host):
    c = _client(host)
    _start(c, host)
    first = host.by_uri[_uri("alpha")]
    assert c.request("disposeSession", {"channel": _uri("alpha")})["result"] is None
    assert first.done_ev.wait(15)
    deadline = time.time() + 15
    while time.time() < deadline:   # right after the stop, its conversation may still be said to be stopping
        r = c.request("subscribe", {"channel": _uri("alpha")})
        if "result" in r:
            break
        time.sleep(0.03)
    time.sleep(0.12)
    assert len(_launched(host)) == 1 and not host.by_uri[_uri("alpha")].started   # #2309: the click starts nothing
    assert _turned(c, _uri("alpha", "chat"), "again") == "chat/turnComplete"
    _ready(host, _uri("alpha"))
    assert host.by_uri[_uri("alpha")] is not first and len(_launched(host)) == 2


# ---- E: history and actions ---------------------------------------------------------------------------------------
def test_chat_truncated_is_applied_and_echoed(host):
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})
    chat = _uri("alpha", "chat")
    c.request("subscribe", {"channel": chat})
    first, _ = _send(c, chat, "one")   # #2309: the first message starts it
    _end(c, chat, first)
    second, _ = _send(c, chat, "two")
    _end(c, chat, second)
    assert [t["id"] for t in host.snapshot(chat)["state"]["turns"]] == [first, second]
    seq = c.dispatch(chat, {"type": "chat/truncated", "turnId": first})
    echo = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the echo")
    assert "rejectionReason" not in echo and echo["origin"]["clientId"] == "test-client"
    assert [t["id"] for t in host.snapshot(chat)["state"]["turns"]] == [first]
    seq = c.dispatch(chat, {"type": "chat/truncated"})
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    st = host.snapshot(chat)["state"]
    assert st["turns"] == [] and "activeTurn" not in st and "turnsNextCursor" not in st
    seq = c.dispatch(chat, {"type": "chat/truncated", "turnId": 7})
    assert c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)["rejectionReason"] == \
        amdx.AGENT_HOST_TEXT_MALFORMED.format(type="chat/truncated", why="turnId must be a turn's id, or left out")
    assert _turned(c, chat, "three") == "chat/turnComplete"   # Claude's own context is untouched: the cell goes on


def test_the_reducer_of_chat_truncated():
    st = {"turns": [{"id": "a"}, {"id": "b"}, {"id": "c"}], "activeTurn": {"id": "d"}, "turnsNextCursor": "4"}
    assert amdx._ahp_chat_reduce(st, {"type": "chat/truncated", "turnId": "b"}) == {
        "turns": [{"id": "a"}, {"id": "b"}], "turnsNextCursor": "4"}
    assert amdx._ahp_chat_reduce(st, {"type": "chat/truncated"}) == {"turns": []}
    assert amdx._ahp_chat_reduce(st, {"type": "chat/truncated", "turnId": "zz"})["turns"] == st["turns"]


def test_history_turn_ids_are_the_same_at_every_read(tmp_path, monkeypatch):
    _sid, _folder, path = _record(tmp_path, monkeypatch, prompts=("one", "two", "three"))
    a, b = amdx._ahp_history_read(str(path)), amdx._ahp_history_read(str(path))
    ids = [t["id"] for t in a["turns"]]
    assert ids == [t["id"] for t in b["turns"]] and len(set(ids)) == 3
    assert all(i.startswith(amdx._ahp_history_prefix(str(path))) for i in ids)
    assert [int(i.rsplit("-", 1)[1]) for i in ids] == a["starts"]   # the byte offset of each turn's first line
    other = tmp_path / "other.jsonl"
    other.write_text(path.read_text())
    assert amdx._ahp_history_prefix(str(other)) != amdx._ahp_history_prefix(str(path))


def test_the_last_conversation_is_in_the_snapshot_before_any_launch(host, tmp_path, monkeypatch):
    sid, folder, path = _record(tmp_path, monkeypatch, prompts=("first question", "second question"))
    c = _client(host)
    assert _create(c, U1, {"cell": "alpha"})["result"] is None   # a draft: nothing starts
    st = c.request("subscribe", {"channel": U1})["result"]["snapshot"]["state"]
    assert st["status"] == amdx.AHP_ST_IDLE and st["title"] == "alpha (testmesh)" + SUFFIX
    chat = c.request("subscribe", {"channel": st["defaultChat"]})["result"]["snapshot"]["state"]
    assert [t["message"]["text"] for t in chat["turns"]] == ["first question", "second question"]
    ids = [t["id"] for t in chat["turns"]]
    assert not _launched(host) and host.by_uri[U1].cell.get("resume") == sid
    # the canonical row's snapshot has them too, and a second host (a restart) the same ids
    host.stop()
    h2 = amdx._AhpHost(amdx._AgentHostTokenMemory(), {"launch_flags": []}, str(host.dir), lambda t: None,
                       cells=lambda: [dict(x) for x in CELLS], start_timeout=2.0)
    h2.port, h2.dir = h2.listen("127.0.0.1", 0)[1], host.dir
    try:
        c2 = _client(h2)
        again = c2.request("subscribe", {"channel": _uri("alpha", "chat")})["result"]["snapshot"]["state"]
        assert [t["id"] for t in again["turns"]] == ids
    finally:
        h2.stop()


def test_config_changed_of_a_draft_moves_it_to_another_cell(host):
    c = _client(host)
    assert _create(c, U1, {"cell": "ins_alpha"})["result"] is None
    alpha = host.by_uri[U1]
    c.request("subscribe", {"channel": U1})
    seq = c.dispatch(U1, {"type": "session/configChanged", "config": {"cell": "ins_slowone"}})
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    s = host.by_uri[U1]
    assert s is not alpha and s.name == "slow-one" and U1 in s.drafts and U1 not in alpha.drafts
    rows = dict(_rows(c))
    assert _uri("alpha") in rows and _uri("slow-one") in rows and U1 not in rows   # one row each, no draft row
    assert not list(host.dir.glob("argv-*.jsonl"))


def test_a_draft_switched_to_a_plain_session_sends_its_first_message_there(host):
    """Review 2 (BLOCK): VS Code sends configChanged and the first message without waiting; the draft becomes the
    kind picked (as createSession with that config), and the message goes there, never to the default cell."""
    c = _client(host)
    _create(c, U1)                     # eager create: the default cell, alpha
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    seq = c.dispatch(U1, {"type": "session/configChanged", "config": {"cell": "a4sx-plain"}})
    tid, seq2 = _send(c, chat, "hello")   # at once, as VS Code does
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq2)
    s = host.by_uri[U1]
    assert s.plain and s.chat_uri == chat and host.by_uri[chat] is s
    assert _end(c, chat, tid)["action"]["type"] == "chat/turnComplete"
    assert _log(host, "argv", "plain") and not _launched(host)        # a plain session ran, alpha never
    assert U1 not in host.by_uri[_uri("alpha")].drafts if _uri("alpha") in host.by_uri else True


def test_a_draft_switched_to_a_new_cell_that_cant_be_set_up_refuses_its_first_message(host, monkeypatch):
    monkeypatch.setattr(amdx, "_ahp_my_meshes", lambda *a, **k: ("signin", None))   # not signed in
    c = _client(host)
    _create(c, U1)
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    seq = c.dispatch(U1, {"type": "session/configChanged", "config": {"cell": "a4sx-new-cell", "mesh": "msh_x"}})
    why = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)["rejectionReason"]
    assert why == amdx._ahp_signin_text("signin", None, amdx.AGENT_HOST_LABEL_NEW_CELL)
    _tid, seq2 = _send(c, chat, "hello")
    assert c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq2)["rejectionReason"] == \
        amdx.AGENT_HOST_TEXT_DRAFT_KIND_FAILED.format(label="«New cell…»", why=why, name="alpha")
    time.sleep(0.1)
    assert not list(host.dir.glob("argv-*.jsonl"))                     # nothing started for it
    seq = c.dispatch(U1, {"type": "session/configChanged", "config": {"cell": "alpha"}})   # back to a cell: fine
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    assert _turned(c, chat, "now alpha") == "chat/turnComplete"


def test_a_started_session_refused_another_kind_names_it_as_the_cell_field_does(host):
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    _turned(c, chat, "hi")
    seq = c.dispatch(U1, {"type": "session/configChanged", "config": {"cell": "a4sx-plain"}})
    assert c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)["rejectionReason"] == \
        amdx.AGENT_HOST_TEXT_CONFIG_KIND.format(name="alpha", other="«Plain session»")


def test_config_changed_of_a_draft_to_a_running_cell_joins_it(host):
    c = _client(host)
    _start(c, host)
    _create(c, U2, {"cell": "slow-one"})
    c.request("subscribe", {"channel": U2})
    seq = c.dispatch(U2, {"type": "session/configChanged", "config": {"cell": "alpha"}})
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    assert host.by_uri[U2] is host.by_uri[_uri("alpha")] and len(_launched(host)) == 1


def test_config_changed_on_a_started_session(host):
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    _turned(c, chat, "hi")
    seq = c.dispatch(U1, {"type": "session/configChanged", "config": {"cell": "alpha", "conversation": "last"}})
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)   # a no-op
    seq = c.dispatch(U1, {"type": "session/configChanged", "config": {"cell": "ins_slowone"}})
    assert c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)["rejectionReason"] == \
        amdx.AGENT_HOST_TEXT_CONFIG_STARTED.format(name="alpha", other="«slow-one»")
    assert host.by_uri[U1].name == "alpha"


def test_config_changed_on_a_cells_own_row_keeps_the_cell(host):
    """A cell's canonical row that hasn't started (a draft made its session; the row itself was never opened, since
    opening it starts the cell) keeps its cell."""
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    st = host.by_uri[_uri("alpha")]
    with host.lock:
        assert host.config_changed(st, {"cell": "slow-one"}, None, _uri("alpha")) == \
            amdx.AGENT_HOST_TEXT_CONFIG_ROW.format(name="alpha", other="«slow-one»")
    assert st.name == "alpha" and host.by_uri[U1] is st and not st.started


# ---- setup-vscode: VS Code shows no remote agent host without chat.remoteAgentHostsEnabled -------------------------
def test_the_token_write_turns_remote_agent_hosts_on_too():
    addr = "ws://127.0.0.1:8765"
    for enabled in ('', '"chat.remoteAgentHostsEnabled": false,\n  '):
        text = ('{\n  ' + enabled + '"chat.remoteAgentHosts": [\n    {"address": "' + addr + '", "name": "a4sx cells", '
                '"connectionToken": "old"}\n  ]\n}\n')
        info = {}
        new, what = amdx._vscode_plan(text, addr, "new-token", ensure=False, info=info)
        v = json.loads(new)
        assert what == "updated" and v[amdx.VSCODE_KEY_HOSTS][0]["connectionToken"] == "new-token"
        if enabled:   # the person's own false stays (review of 0.59.0), and the host start says so
            assert v[amdx.VSCODE_KEY_ENABLED] is False and info == {"disabled": True}
        else:         # missing (a fresh profile): added
            assert v[amdx.VSCODE_KEY_ENABLED] is True and info == {}
    # no a4sx entry (never set up here, or removed by the person): a token write changes nothing at all
    text = '{\n  "chat.remoteAgentHostsEnabled": false\n}\n'
    assert amdx._vscode_plan(text, addr, "new-token", ensure=False) == (text, "gone")
    # setup itself (ensure) always did
    assert json.loads(amdx._vscode_plan("", addr, "t", ensure=True)[0])[amdx.VSCODE_KEY_ENABLED] is True
    assert amdx.AGENT_HOST_TEXT_VSCODE_DISABLED.format(editor="VS Code", path="~/x/settings.json") == (
        "VS Code: \"chat.remoteAgentHostsEnabled\" is not true in ~/x/settings.json, so VS Code shows no remote agent "
        "host, your cells included. a4sx leaves your setting as it is: set it to true there, or run `a4sx agent-host "
        "setup-vscode`, which sets it; the token was put there all the same")


# ---- rig N3: a New Session's uri after a host restart (the persisted session-cells map) ---------------------------
def _host2(h, persist=True, cls_kw=None):
    h2 = amdx._AhpHost(amdx._AgentHostTokenMemory(), {"launch_flags": []}, str(h.dir), lambda t: None,
                       cells=lambda: [dict(x) for x in CELLS], start_timeout=2.0, persist=persist, **(cls_kw or {}))
    h2.port, h2.dir = h2.listen("127.0.0.1", 0)[1], h.dir
    return h2


def _map_file():
    return amdx._agent_host_private_path(amdx.AGENT_HOST_SESSION_CELLS_FILE)


def test_a_restart_restores_a_new_sessions_uri_with_its_history(host, tmp_path, monkeypatch):
    sid, _folder, _t = _record(tmp_path, monkeypatch)
    host.persist = True
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    assert _turned(c, chat, "hello") == "chat/turnComplete"
    host.stop()
    import os
    import stat
    assert stat.S_IMODE(os.stat(_map_file()).st_mode) == 0o600
    saved = amdx._agent_host_private_read(amdx.AGENT_HOST_SESSION_CELLS_FILE)
    assert saved["v"] == 1 and saved["sessions"][U1]["iid"] == "ins_alpha" and saved["sessions"][U1]["chat"] == chat
    h2 = _host2(host)
    try:   # VS Code restores the editor it had open: the old uuid and its chat
        c2 = Client(h2.port, h2.tok.token())
        r = c2.init(subs=(U1, chat))["result"]
        assert [s_["resource"] for s_ in r["snapshots"]] == ["ahp-root://", U1, chat]   # never -32001
        turns = r["snapshots"][2]["state"]["turns"]
        assert "hi" in [t["message"]["text"] for t in turns]                      # its conversation's history
        time.sleep(0.12)
        assert h2.by_uri[U1] is h2.by_uri[_uri("alpha")] and len(_launched(h2)) == 1   # #2309: restored, not started
        assert h2.by_uri[U1].cell.get("resume") == sid
        assert _turned(c2, chat, "again") == "chat/turnComplete"   # its first prompt starts it; it is the row again
        assert len(_launched(h2)) == 1 + 1                                   # one here (and one before)
        assert _alpha_rows(_client(h2)) == [U1]
    finally:
        h2.stop()


def test_a_disposed_new_session_is_never_restored(host):
    host.persist = True
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    assert U1 in host._smap()
    assert c.request("disposeSession", {"channel": U1})["result"] is None
    assert U1 not in host._smap()
    host.stop()
    h2 = _host2(host)
    try:
        c2 = _client(h2)
        r = c2.request("subscribe", {"channel": U1})
        assert r["error"]["code"] == -32001 and not _launched(h2)
    finally:
        h2.stop()


def test_the_disposed_set_wins_over_the_map(host):
    host.persist = True
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    host._smap()[U1] = {"iid": "ins_alpha", "chat": None, "at": time.time()}   # as if written by another run
    c.request("disposeSession", {"channel": U1})
    host.smap[U1] = {"iid": "ins_alpha", "chat": None, "at": time.time()}
    assert host._smap_entry(U1) is None and c.request("subscribe", {"channel": U1})["error"]["code"] == -32001


def test_a_stale_entry_of_a_forgotten_cell_is_ignored_and_dropped(host):
    amdx._agent_host_private_write(amdx.AGENT_HOST_SESSION_CELLS_FILE, {"v": 1, "sessions": {
        U1: {"iid": "ins_gone", "chat": "ahp-chat:/a4sx-feed", "at": 1.0},
        U2: {"iid": "ins_alpha", "chat": None, "at": 2.0}}})
    h2 = _host2(host)
    try:
        c = _client(h2)
        assert c.request("subscribe", {"channel": U1})["error"]["code"] == -32001   # never another cell
        assert U1 not in h2._smap() and U2 in h2._smap()
        assert c.request("subscribe", {"channel": "ahp-chat:/a4sx-feed"})["error"]["code"] == -32001
    finally:
        h2.stop()


def test_a_corrupted_or_foreign_map_is_ignored(host):
    for bad in ({"v": 2, "sessions": {U1: {"iid": "ins_alpha", "at": 1}}}, {"v": 1, "sessions": [1]},
                {"v": 1, "sessions": {U1: {"iid": "../x", "at": 1}, "javascript:x": {"iid": "ins_alpha", "at": 1}}}):
        assert amdx._AhpHost._smap_clean(bad) == {}
    import os
    p = _map_file()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write("{not json")
    os.chmod(p, 0o600)
    h2 = _host2(host)
    try:
        assert h2._smap() == {} and _client(h2).request("subscribe", {"channel": U1})["error"]["code"] == -32001
    finally:
        h2.stop()


def test_the_map_keeps_the_newest_64(host):
    host.persist = True
    c = _client(host)
    uris = [f"ahp-session:/0f3c2a1e-0000-4000-8000-{n:012d}" for n in range(70)]
    for u in uris:
        _create(c, u, {"cell": "alpha"})
    host.flush_session_map()
    saved = amdx._agent_host_private_read(amdx.AGENT_HOST_SESSION_CELLS_FILE)["sessions"]
    assert len(saved) == amdx.AHP_SESSION_MAP_MAX == 64 and set(saved) == set(uris[-64:])


def test_without_persist_nothing_is_written(host):
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    host.flush_session_map()
    import os
    assert not os.path.exists(_map_file())


def test_a_phase4_session_is_not_recorded_so_a_restart_never_joins_it_to_the_main_conversation(host):
    """Review 2: a "New conversation" session (phase 4, its own Claude Code) isn't in the map, whichever way it came
    (createSession, or a draft that became it); after a restart its uri is unknown (VS Code drops it), never the
    cell's main conversation in its place."""
    host.persist = True
    c = _client(host)
    _start(c, host)
    assert _until_true(lambda: host.by_iid["ins_alpha"].attach_ok, 10)   # #3090: the launcher's "main" too
    assert _create(c, U2, {"cell": "alpha", "conversation": "new"})["result"] is None   # phase 4 at once
    assert _create(c, U1, {"cell": "alpha"})["result"] is None                           # a draft, joined ...
    assert U1 in host._smap()
    c.request("subscribe", {"channel": U1})
    seq = c.dispatch(U1, {"type": "session/configChanged", "config": {"cell": "alpha", "conversation": "new"}})
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    assert host.by_uri[U1].attached and host.by_uri[U2].attached                         # ... and then phase 4
    assert U1 not in host._smap() and U2 not in host._smap() and U1 not in host.alias_iid
    host.stop()
    h2 = _host2(host)
    try:
        c2 = _client(h2)
        for u in (U1, U2):
            assert c2.request("subscribe", {"channel": u})["error"]["code"] == -32001
    finally:
        h2.stop()


def test_a_draft_moved_to_another_cell_is_recorded_as_that_cells(host):
    host.persist = True
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    c.request("subscribe", {"channel": U1})
    assert host._smap()[U1]["iid"] == "ins_alpha"
    seq = c.dispatch(U1, {"type": "session/configChanged", "config": {"cell": "slow-one"}})
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    assert host._smap()[U1]["iid"] == "ins_slowone" and host.alias_iid[U1] == "ins_slowone"


def test_a_map_chat_that_is_not_a_drafts_own_is_dropped():
    clean = amdx._AhpHost._smap_clean({"v": 1, "sessions": {
        U1: {"iid": "ins_alpha", "chat": _uri("slow-one", "chat"), "at": 1.0},     # another cell's canonical chat
        U2: {"iid": "ins_alpha", "chat": "ahp-chat:/anything", "at": 1.0},
        "ahp-session:/ok": {"iid": "ins_alpha", "chat": "ahp-chat:/a4sx-" + "0" * 32, "at": 1.0}}})
    assert list(clean) == ["ahp-session:/ok"]


def test_restoring_a_uuid_its_chat_and_the_canonical_row_together_starts_nothing_and_a_message_launches_once(host):
    host.persist = True
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    assert _turned(c, chat, "hello") == "chat/turnComplete"
    host.stop()
    before = len(_launched(host))
    h2 = _host2(host)
    try:
        c2 = Client(h2.port, h2.tok.token())
        r = c2.init(subs=(U1, chat, _uri("alpha"), _uri("alpha", "chat")))["result"]
        assert [s_["resource"] for s_ in r["snapshots"]] == ["ahp-root://", U1, chat, _uri("alpha"),
                                                             _uri("alpha", "chat")]
        c3 = _client(h2)
        c3.request("subscribe", {"channel": U1})
        c3.request("subscribe", {"channel": _uri("alpha")})
        time.sleep(0.12)
        assert len(_launched(h2)) == before and len(_alpha_rows(c3)) == 1   # #2309: a restore starts nothing
        assert _turned(c2, _uri("alpha", "chat"), "go") == "chat/turnComplete"
        _ready(h2, _uri("alpha"))
        c3.request("subscribe", {"channel": U1})
        time.sleep(0.1)
        assert len(_launched(h2)) - before == 1 and len(_alpha_rows(c3)) == 1
    finally:
        h2.stop()


def test_an_older_copy_of_the_map_is_never_written_after_a_newer_one(host):
    host.persist = True
    c = _client(host)
    _create(c, U1, {"cell": "alpha"})
    host.flush_session_map()
    written = []
    real = amdx._agent_host_private_write
    try:
        amdx._agent_host_private_write = lambda name, data: written.append(dict(data["sessions"]))
        host.flush_session_map()                 # nothing new since the last write: not written again
        assert written == []
        with host.lock:
            host.smap_written = host.smap_gen + 5   # as if a newer copy had been written meanwhile
        host.flush_session_map()
        assert written == []
        with host.lock:
            host.smap_written = 0
            host._remember_session(U2, host.by_uri[U1], None)
        host.flush_session_map()
        assert written and U2 in written[-1]
    finally:
        amdx._agent_host_private_write = real


def test_root_config_changed_is_echoed_and_changes_nothing(host):
    c = _client(host)
    root = json.dumps(host.root, sort_keys=True)
    seq = c.dispatch("ahp-root://", {"type": "root/configChanged", "config": {"x": 1}})
    env = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the echo")
    assert env["channel"] == "ahp-root://" and "rejectionReason" not in env
    assert json.dumps(host.root, sort_keys=True) == root


# ---- review of 0.59.0 (the probes, as tests) ------------------------------------------------------------------------
def test_a_draft_that_joined_a_failed_start_is_kept_by_the_retry(host, monkeypatch):
    monkeypatch.setattr(amdx, "AHP_RETRY_GUARD_S", 0.0)
    host.start_timeout = 0.5
    monkeypatch.setenv("AHP_FAKE_START_DELAY", "1.2")   # the start times out (0.5 s)
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    _send(c, _uri("alpha", "chat"), "start")   # #2309: its row's first message starts it
    assert _create(c, U1, {"cell": "alpha"})["result"] is None   # while it starts: a draft of it
    first = host.by_uri[_uri("alpha")]
    assert U1 in first.drafts
    dchat = _chat_of(c, U1)
    c.request("subscribe", {"channel": dchat})
    _until(host, _uri("alpha"), lambda s: s["lifecycle"] == "failed")
    assert first.done_ev.wait(10)
    end = time.time() + 15
    while not host.retryable(first) and time.time() < end:
        time.sleep(0.02)
    host.start_timeout = 15.0
    monkeypatch.delenv("AHP_FAKE_START_DELAY")
    tid, seq = _send(c, dchat, "retry please")   # the draft's first prompt retries the start, and goes along (G2)
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    n = host.by_uri[_uri("alpha")]
    assert n is not first and U1 in n.drafts and host.by_uri[U1] is n and host.by_uri[dchat] is n
    _ready(host, _uri("alpha"))
    assert _end(c, dchat, tid)["action"]["type"] == "chat/turnComplete"
    assert _turned(c, dchat, "now") == "chat/turnComplete"
    c.drain(0.3)
    assert U1 in [x["summary"]["resource"] for x in _notes(c, "root/sessionAdded")] and _alpha_rows(c) == [U1]


def test_new_conversation_picked_on_a_joined_draft_is_another_session(host):
    c = _client(host)
    _start(c, host)
    run = host.by_uri[_uri("alpha")]
    assert _create(c, U1, {"cell": "alpha"})["result"] is None   # joined the running cell
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    seq = c.dispatch(U1, {"type": "session/configChanged", "config": {"cell": "alpha", "conversation": "new"}})
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    two = host.by_uri[U1]
    assert two.attached and two.run is run and two.chat_uri == chat and U1 not in run.drafts
    _until(host, U1, lambda s: s["lifecycle"] == "ready")
    assert _turned(c, chat, "x") == "chat/turnComplete"
    assert len(_launched(host)) == 1   # the cell's one launch; that session's own Claude Code is phase 4's


def test_a_stored_new_conversation_is_not_dropped_when_the_row_started_first(host):
    c = _client(host)
    assert _create(c, U1, {"cell": "alpha", "conversation": "new"})["result"] is None   # alpha not running yet
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    _start(c, host)   # meanwhile its row is opened and a message sent there: it starts (its last one)
    run = host.by_uri[_uri("alpha")]
    _tid, seq = _send(c, chat, "hi")
    assert c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)["rejectionReason"] == \
        amdx.AGENT_HOST_TEXT_DRAFT_NEW_CONV.format(name="alpha")
    two = host.by_uri[U1]
    assert two.attached and two.run is run and two.chat_uri == chat
    _until(host, U1, lambda s: s["lifecycle"] == "ready")
    assert _turned(c, chat, "hi") == "chat/turnComplete"


def test_an_unused_draft_with_new_conversation_leaves_the_row_on_its_last_one(host, tmp_path, monkeypatch):
    sid, _folder, _t = _record(tmp_path, monkeypatch)
    c = _client(host)
    assert _create(c, U1, {"cell": "alpha", "conversation": "new"})["result"] is None
    s = host.by_uri[U1]
    assert s.uri == _uri("alpha") and s.cell.get("resume") == sid   # the row's own conversation
    assert c.request("disposeSession", {"channel": U1})["result"] is None
    chat = c.request("subscribe", {"channel": _uri("alpha", "chat")})["result"]["snapshot"]["state"]
    c.request("subscribe", {"channel": _uri("alpha")})
    assert host.by_uri[_uri("alpha")] is s and s.first_note is not None and "continues" in s.first_note
    assert [t["message"]["text"] for t in chat["turns"]] == ["hi"]
    assert not s.started                                                   # #2309: opening it starts nothing
    assert _turned(c, _uri("alpha", "chat"), "go") == "chat/turnComplete"   # its first message does
    _ready(host, _uri("alpha"))
    assert host.by_uri[_uri("alpha")].cell.get("resume") == sid and host.by_uri[_uri("alpha")].started


def test_a_draft_moved_to_another_cell_leaves_no_note_on_the_first_cells_row(host):
    c = _client(host)
    _create(c, U1)   # eager create: the default, alpha
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    seq = c.dispatch(U1, {"type": "session/configChanged", "config": {"cell": "slow-one"}})
    assert "rejectionReason" not in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    tid, _ = _send(c, _uri("alpha", "chat"), "hello")   # #2309: the first message starts it
    _end(c, _uri("alpha", "chat"), tid)
    turn = next(t for t in host.snapshot(_uri("alpha", "chat"))["state"]["turns"] if t["id"] == tid)
    said = " ".join(p.get("content", "") for p in turn["responseParts"] if isinstance(p.get("content"), str))
    assert "No cell was picked for this session" not in said


def test_the_row_of_a_cell_whose_other_session_runs_never_says_not_running(host):
    c = _client(host)
    _start(c, host)
    # #3090: the launcher's "main" (attach_ok) and the ready are read by two threads: wait for both (a condition)
    assert _until_true(lambda: host.by_iid["ins_alpha"].attach_ok, 10)
    assert _create(c, U2, {"cell": "alpha", "conversation": "new"})["result"] is None   # phase 4
    two = host.by_uri[U2]
    _until(host, U2, lambda s: s["lifecycle"] == "ready")
    assert c.request("disposeSession", {"channel": _uri("alpha")})["result"] is None   # its row: the cell runs on
    c.request("subscribe", {"channel": _uri("alpha")})
    assert host.by_uri[_uri("alpha")] is two
    rows = _rows(c)
    assert [r for r, _t in rows if r == _uri("alpha")] == [] and not any(t.endswith(SUFFIX) for r, t in rows
                                                                         if t.startswith("alpha "))


def test_a_cell_held_outside_the_host_never_says_type_to_start(host, monkeypatch):
    monkeypatch.setattr(amdx, "_ahp_cell_holder", lambda cell: {"what": "a4sx's launch", "pid": "unverified"})
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})
    assert host.snapshot(_uri("alpha"))["state"]["title"] == "alpha (testmesh)" + SUFFIX   # not started yet
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    _send(c, _uri("alpha", "chat"), "hi")   # #2309: its first message starts it; the holder refuses that start
    st = _until(host, _uri("alpha"), lambda s: s["lifecycle"] == "failed")
    assert st["title"] == "alpha (testmesh)" + amdx.AGENT_HOST_HELD_SUFFIX
    assert not _launched(host)


def test_delete_of_the_row_while_an_unused_draft_is_open_ends_both(host):
    c = _client(host)
    _start(c, host)
    run = host.by_uri[_uri("alpha")]
    assert _create(c, U1, {"cell": "alpha"})["result"] is None
    c.request("subscribe", {"channel": U1})
    assert c.request("disposeSession", {"channel": _uri("alpha")})["result"] is None
    assert run.done_ev.wait(15) and not run.launch_alive() and U1 not in host.by_uri
    _one_row_back(c, host)
    assert c.request("disposeSession", {"channel": U1})["result"] is None   # VS Code drops the draft later: null


# ---- Windows semantics (pf_win patched; the spawn and job are mocked as in the Windows host tests) ----------------
def test_windows_a_draft_starts_nothing_and_its_first_prompt_starts_the_cell(winhost):
    c = _client(winhost)
    assert _create(c, U1, {"cell": "alpha"})["result"] is None
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    time.sleep(0.12)
    assert winhost.jobs["made"] == []   # nothing spawned by create or subscribe of a draft
    assert _turned(c, chat, "hi") == "chat/turnComplete"
    assert len(winhost.jobs["made"]) == 1


def test_windows_the_canonical_row_starts_at_its_first_message_once_and_an_alias_joins(winhost):
    c = _client(winhost)
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    time.sleep(0.12)
    assert winhost.jobs["made"] == []   # #2309: opening the row spawns nothing
    _start(c, winhost)
    _create(c, U1, {"cell": "alpha"})
    c.request("subscribe", {"channel": _uri("alpha")})
    assert winhost.by_uri[U1] is winhost.by_uri[_uri("alpha")]
    assert c.request("disposeSession", {"channel": U1})["result"] is None
    assert winhost.by_uri[_uri("alpha")].launch_alive() and len(winhost.jobs["made"]) == 1


def test_windows_a_restart_restores_a_new_sessions_uri(winhost, monkeypatch):
    """The map on Windows: the same flow; the private files' Windows ACL path is the helpers' (mocked here)."""
    files = {}
    monkeypatch.setattr(amdx, "_agent_host_private_write", lambda name, data: files.__setitem__(name, json.loads(
        json.dumps(data))))
    monkeypatch.setattr(amdx, "_agent_host_private_read", lambda name: files.get(name))
    winhost.persist = True
    c = _client(winhost)
    _create(c, U1, {"cell": "alpha"})
    chat = _chat_of(c, U1)
    c.request("subscribe", {"channel": chat})
    assert _turned(c, chat, "hi") == "chat/turnComplete"
    winhost.stop()
    assert files[amdx.AGENT_HOST_SESSION_CELLS_FILE]["sessions"][U1]["iid"] == "ins_alpha"
    made = len(winhost.jobs["made"])
    h2 = amdx._AhpHost(amdx._AgentHostTokenMemory(), {"launch_flags": []}, str(winhost.dir), lambda t: None,
                       cells=lambda: [dict(x) for x in CELLS], start_timeout=2.0, persist=True)
    h2.port = h2.listen("127.0.0.1", 0)[1]
    try:
        c2 = Client(h2.port, h2.tok.token())
        r = c2.init(subs=(U1, chat))["result"]
        assert [s_["resource"] for s_ in r["snapshots"]] == ["ahp-root://", U1, chat]
        time.sleep(0.12)
        assert len(winhost.jobs["made"]) == made and h2.by_uri[U1] is h2.by_uri[_uri("alpha")]   # #2309: no start
        assert _turned(c2, chat, "again") == "chat/turnComplete"   # its first message starts it
        assert len(winhost.jobs["made"]) == made + 1
    finally:
        h2.stop()
