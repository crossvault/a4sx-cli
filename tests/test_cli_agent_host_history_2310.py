"""Regression tests for #2310 (re-read transcript on start/reopen/attach) and #2293 item 1 (projects-move notice)."""
from __future__ import annotations

import json
import time
import uuid

from tests.test_cli_agent_host_one_row_0570 import (
    U1,
    _client,
    _create,
    _end,
    _record,
    _resume_argv,
    _send,
    _turned,
    _until,
    _state,  # noqa: F401
    _uri,
    amdx,
    host,  # noqa: F401
)


def _append_turn(path, folder, prompt: str, reply: str | None = None):
    """Simulate a turn made in a terminal or herdr appended to the cell's transcript JSONL."""
    rows = [
        {"type": "user", "cwd": str(folder), "message": {"content": prompt}},
        {"type": "assistant", "message": {"content": [{"type": "text", "text": reply or f"answer to {prompt}"}]}},
    ]
    with open(path, "a", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


def test_reopen_after_terminal_turn_shows_new_turn_once_in_order(host, tmp_path, monkeypatch):
    """#2310: idle/stopped cell row reopened (subscribe) after a terminal/herdr turn re-reads the transcript
    and shows the terminal turn once, in order, with no duplicates on repeated opens."""
    _sid, folder, path = _record(tmp_path, monkeypatch, prompts=("first in vscode",))
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})
    snap1 = c.request("subscribe", {"channel": _uri("alpha", "chat")})["result"]["snapshot"]["state"]
    assert [t["message"]["text"] for t in snap1["turns"]] == ["first in vscode"]

    # Terminal or herdr continues the same conversation and appends a turn to the transcript
    _append_turn(path, folder, "turn from terminal")

    # Reopening the row in VS Code re-reads the transcript
    snap2 = c.request("subscribe", {"channel": _uri("alpha", "chat")})["result"]["snapshot"]["state"]
    assert [t["message"]["text"] for t in snap2["turns"]] == ["first in vscode", "turn from terminal"]

    # Opening again with no new turns does not duplicate anything
    snap3 = c.request("subscribe", {"channel": _uri("alpha", "chat")})["result"]["snapshot"]["state"]
    assert [t["message"]["text"] for t in snap3["turns"]] == ["first in vscode", "turn from terminal"]
    assert len({t["id"] for t in snap3["turns"]}) == 2


def test_stop_then_terminal_turn_then_restart_shows_turns_in_order(host, tmp_path, monkeypatch):
    """#2310: VS Code row -> stop -> terminal turn in the same session -> next message starts the cell again:
    the terminal turn appears once, in order, before the new VS Code message."""
    _resume_argv(monkeypatch)
    sid, folder, path = _record(tmp_path, monkeypatch, prompts=("earlier prompt",))
    monkeypatch.setenv("AHP_FAKE_SID", sid)
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    assert _turned(c, _uri("alpha", "chat"), "hi from vscode") == "chat/turnComplete"
    first = host.by_uri[_uri("alpha")]
    assert first.sid == sid
    # Record the VS Code turn in the transcript just as real Claude Code does
    _append_turn(path, folder, "hi from vscode")

    # Stop the cell in VS Code
    tid, _ = _send(c, _uri("alpha", "chat"), "EXIT")
    assert _end(c, _uri("alpha", "chat"), tid)["action"]["type"] == "chat/error"
    _until(host, _uri("alpha"), lambda s: s["title"].endswith(amdx.AGENT_HOST_STOPPED_SUFFIX))
    assert first.done_ev.wait(15)

    # Now continue the same session in a terminal or herdr
    _append_turn(path, folder, "continued in terminal")

    # Next message in VS Code starts the cell again and shows the terminal turn before the new message
    assert _turned(c, _uri("alpha", "chat"), "back in vscode") == "chat/turnComplete"
    shown = [t["message"]["text"] for t in host.snapshot(_uri("alpha", "chat"))["state"]["turns"]]
    assert shown == ["earlier prompt", "hi from vscode", "continued in terminal", "back in vscode"]


def test_new_conversation_does_not_import_old_transcript(host, tmp_path, monkeypatch):
    """#2310: a New Session picking 'New conversation' never imports turns from the old transcript."""
    _sid, folder, path = _record(tmp_path, monkeypatch, prompts=("old turn",))
    c = _client(host)
    assert _create(c, U1, {"cell": "alpha", "conversation": amdx.AHP_CONV_NEW})["result"] is None
    st = c.request("subscribe", {"channel": U1})["result"]["snapshot"]["state"]
    chat = st["defaultChat"]
    c.request("subscribe", {"channel": chat})
    _append_turn(path, folder, "another old turn")
    assert _turned(c, chat, "fresh start") == "chat/turnComplete"
    shown = [t["message"]["text"] for t in host.snapshot(chat)["state"]["turns"]]
    assert shown == ["fresh start"]
    assert "old turn" not in shown and "another old turn" not in shown


def test_projects_move_stderr_notice_surfaced_in_chat_before_ready(host):
    """#2293 item 1: launcher projects-move notice on stderr before ready is surfaced as a host notice in chat,
    and ignored once the cell is ready so Claude Code output cannot spoof it."""
    c = _client(host)
    c.request("subscribe", {"channel": _uri("alpha")})
    c.request("subscribe", {"channel": _uri("alpha", "chat")})
    cell = host.by_uri[_uri("alpha")]
    msg = (
        f"{amdx.PROG}: moved this cell's 1 saved conversation from the cell's own Claude config "
        "into your own projects folder (/home/user/.claude/projects/work), because you now have one."
    )
    with host.lock:
        cell.ready = False
        cell._launch_notice_line(msg)
        # Unrelated stderr line is ignored
        cell._launch_notice_line("some random debug line")
    turns = host.snapshot(_uri("alpha", "chat"))["state"]["turns"]
    notice_texts = [
        p["content"]
        for t in turns
        for p in t.get("responseParts", [])
        if p.get("kind") == "systemNotification"
    ]
    assert any("moved this cell's 1 saved conversation" in n and "/home/user/.claude/projects/work" in n
               for n in notice_texts)
    assert not any("some random debug line" in n for n in notice_texts)

    # After ready, _read_stderr does not call _launch_notice_line (guarded by `if not self.ready:`),
    # and cap of 4 notices prevents flooding even before ready.
    with host.lock:
        for i in range(6):
            cell._launch_notice_line(f"{amdx.PROG}: moved {i} into your own projects folder (/tmp/{i})")
    assert cell.launch_notices_seen == 4
