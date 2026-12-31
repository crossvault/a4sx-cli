"""Targeted unit tests for cli/session_harnesses.py (T3-B).

Covers all 5 harnesses (Claude Code, Codex, OpenCode, Grok, Antigravity):
- Save/read + auto-detection
- restore_plain & restore_as_cell with fresh session IDs
- One-sentence limitation_note() per harness
- Running-chat guard (existing file, active ID, lock file, symlink, Windows NTFS PermissionError)
- Planted secret / key / token / sign-in / invite-code stripping across all 5 harnesses
- Cross-OS path encoding (Linux / macOS / Windows)
"""
from __future__ import annotations

import datetime as dt
import errno
import json
import os
from pathlib import Path
from unittest import mock

import pytest

from cli import session_harnesses as sh


# ---------------------------------------------------------------------------
# Fixtures: realistic native transcripts for all 5 harnesses
# ---------------------------------------------------------------------------

PLANTED_SECRETS = (
    "sk-ant-api03-PLANTEDSECRETKEY1234567890",
    "sk-proj-PLANTEDOPENAIKEY9876543210",
    "xai-PLANTEDXAIKEY11223344556677",
    "AIzaSyPLANTEDGOOGLEKEY1234567890ABCD",
    "ghp_PLANTEDGITHUBTOKEN12345678901234",
    "a4sx_inv_PLANTEDINVITE99887766",
    "eyJhbGciOiJIUzI1NiJ9.PLANTEDBEARER.SIG",
    "supersecret_session_cookie_998877",
)


def _make_claude_file(tmp_path: Path, *, with_secrets: bool = False) -> Path:
    secret_tail = ""
    if with_secrets:
        secret_tail = (
            f" key={PLANTED_SECRETS[0]} openai={PLANTED_SECRETS[1]} "
            f"invite={PLANTED_SECRETS[5]} Authorization: Bearer {PLANTED_SECRETS[6]}"
        )
    lines = [
        {
            "type": "user",
            "uuid": "u1",
            "sessionId": "11111111-1111-4111-8111-111111111111",
            "cwd": "/old/work/repo",
            "message": {"role": "user", "content": f"Hello Claude, check the build.{secret_tail}"},
        },
        {
            "type": "assistant",
            "uuid": "a1",
            "parentUuid": "u1",
            "sessionId": "11111111-1111-4111-8111-111111111111",
            "cwd": "/old/work/repo",
            "message": {"role": "assistant", "content": "Build is green."},
            **({"session_token": PLANTED_SECRETS[7]} if with_secrets else {}),
        },
    ]
    p = tmp_path / "11111111-1111-4111-8111-111111111111.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
    return p


def _make_codex_file(tmp_path: Path, *, with_secrets: bool = False) -> Path:
    secret_tail = f" token={PLANTED_SECRETS[1]} gh={PLANTED_SECRETS[4]}" if with_secrets else ""
    lines = [
        {
            "timestamp": "2026-12-25T10:00:00Z",
            "type": "session_meta",
            "payload": {
                "id": "22222222-2222-4222-8222-222222222222",
                "cwd": "/old/codex/repo",
                "cli_version": "0.141.0",
            },
        },
        {
            "timestamp": "2026-12-25T10:00:01Z",
            "type": "turn_context",
            "payload": {"cwd": "/old/codex/repo", "model": "o3"},
        },
        {
            "timestamp": "2026-12-25T10:00:02Z",
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "user",
                "content": [{"type": "input_text", "text": f"Fix parser bug.{secret_tail}"}],
            },
        },
        {
            "timestamp": "2026-12-25T10:00:05Z",
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "Fixed the parser bug."}],
            },
        },
    ]
    p = tmp_path / "rollout-2026-12-25T10-00-00-22222222-2222-4222-8222-222222222222.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
    return p


def _make_opencode_file(tmp_path: Path, *, with_secrets: bool = False) -> Path:
    secret_tail = f" invite={PLANTED_SECRETS[5]} key={PLANTED_SECRETS[3]}" if with_secrets else ""
    doc = {
        "info": {
            "id": "ses_019b1234abcd567890ABCDEFGH",
            "title": "Refactor auth",
            "directory": "/old/opencode/repo",
            "time": {"created": 1766656800000, "updated": 1766656900000},
        },
        "messages": [
            {
                "info": {
                    "id": "msg_019b1234abcd567890ABCDEFG1",
                    "sessionID": "ses_019b1234abcd567890ABCDEFGH",
                    "role": "user",
                },
                "parts": [
                    {
                        "id": "prt_019b1234abcd567890ABCDEFG1",
                        "sessionID": "ses_019b1234abcd567890ABCDEFGH",
                        "type": "text",
                        "text": f"Refactor the router.{secret_tail}",
                    }
                ],
            },
            {
                "info": {
                    "id": "msg_019b1234abcd567890ABCDEFG2",
                    "sessionID": "ses_019b1234abcd567890ABCDEFGH",
                    "role": "assistant",
                },
                "parts": [
                    {
                        "id": "prt_019b1234abcd567890ABCDEFG2",
                        "sessionID": "ses_019b1234abcd567890ABCDEFGH",
                        "type": "text",
                        "text": "Router refactored cleanly.",
                    }
                ],
            },
        ],
    }
    p = tmp_path / "opencode-export.json"
    p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return p


def _make_grok_dir(tmp_path: Path, *, with_secrets: bool = False) -> Path:
    secret_tail = f" xai={PLANTED_SECRETS[2]} inv={PLANTED_SECRETS[5]}" if with_secrets else ""
    sdir = tmp_path / "grok_sess"
    sdir.mkdir()
    lines = [
        {
            "timestamp": 1766656800,
            "method": "session/update",
            "params": {
                "sessionId": "33333333-3333-4333-8333-333333333333",
                "update": {
                    "sessionUpdate": "user_message_chunk",
                    "content": {"type": "text", "text": f"Check Grok tests.{secret_tail}"},
                },
            },
        },
        {
            "timestamp": 1766656805,
            "method": "session/update",
            "params": {
                "sessionId": "33333333-3333-4333-8333-333333333333",
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": "All Grok tests pass."},
                },
            },
        },
    ]
    (sdir / "updates.jsonl").write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
    (sdir / "chat_history.jsonl").write_text('{"raw":"never copy"}\n', encoding="utf-8")
    return sdir


def _make_agy_file(tmp_path: Path, *, with_secrets: bool = False) -> Path:
    secret_tail = f" google={PLANTED_SECRETS[3]} Bearer {PLANTED_SECRETS[6]}" if with_secrets else ""
    lines = [
        {
            "step_index": 0,
            "source": "SYSTEM",
            "type": "SYSTEM_MESSAGE",
            "status": "DONE",
            "created_at": "2026-12-25T10:00:00Z",
            "content": "Internal vendor system notice that must be dropped.",
        },
        {
            "step_index": 1,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-25T10:00:01Z",
            "content": f"Summarize the session module.{secret_tail}",
        },
        {
            "step_index": 2,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-25T10:00:02Z",
            "content": "Here is the summary of the session module.",
            "media": [{"mime_type": "image/png", "data": "BASE64_SHOULD_BE_STRIPPED", "uri": "file:///secret.png"}],
        },
    ]
    p = tmp_path / "transcript_full.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
    return p


# ---------------------------------------------------------------------------
# 1. Limitation notes & registry
# ---------------------------------------------------------------------------

def test_all_five_harnesses_registered_and_limitation_notes():
    assert set(sh.SUPPORTED_HARNESSES) == {
        "claude-code",
        "codex-cli",
        "opencode",
        "grok-build",
        "antigravity",
    }
    notes = sh.all_limitation_notes()
    assert notes["claude-code"] is None
    for hid in ("codex-cli", "opencode", "grok-build", "antigravity"):
        note = notes[hid]
        assert isinstance(note, str) and len(note) > 20
        assert note.endswith(".")
        # Concise plain-English note (1-2 short sentences, no jargon).
        assert note[:-1].count(". ") <= 1
        for banned in ("rollout file", "live conversation store", "provider prompt caches", "session ID"):
            assert banned not in note.lower()

    # Aliases resolve cleanly
    assert sh.normalize_harness_id("claude") == "claude-code"
    assert sh.normalize_harness_id("codex") == "codex-cli"
    assert sh.normalize_harness_id("grok") == "grok-build"
    assert sh.normalize_harness_id("agy") == "antigravity"
    with pytest.raises(sh.UnsupportedHarnessError):
        sh.normalize_harness_id("unknown-tool")


# ---------------------------------------------------------------------------
# 2. Save + Restore (plain & cell) for ALL 5 harnesses
# ---------------------------------------------------------------------------

def test_claude_code_save_and_restore_plain_and_cell(tmp_path: Path):
    src = _make_claude_file(tmp_path)
    snap = sh.save_session(src, title="Build check")
    assert snap.harness == "claude-code"
    assert snap.source_session_id == "11111111-1111-4111-8111-111111111111"

    home = tmp_path / "claude_home"
    dest = tmp_path / "workspace"
    dest.mkdir()

    res_plain = sh.restore_session(snap, dest, as_cell=False, harness_home=home)
    assert res_plain.mode == "plain"
    assert res_plain.session_id != snap.source_session_id
    assert res_plain.limitation_note is None
    assert res_plain.launch_command == ["claude", "--resume", res_plain.session_id]
    restored = Path(res_plain.restored_path)
    assert restored.is_file()
    assert restored.parent.name == sh.encode_claude_project_dir(str(dest.resolve()))
    recs = [json.loads(ln) for ln in restored.read_text(encoding="utf-8").splitlines()]
    assert all(r["sessionId"] == res_plain.session_id for r in recs)
    assert all(r["cwd"] == str(dest.resolve()) for r in recs)
    assert "Hello Claude, check the build." in recs[0]["message"]["content"]

    res_cell = sh.restore_session(snap, dest, as_cell=True, cell_name="worker-1", harness_home=home)
    assert res_cell.mode == "cell"
    assert res_cell.cell_name == "worker-1"
    assert res_cell.session_id != res_plain.session_id
    assert res_cell.launch_command == ["a4sx", "launch", "--cell", "worker-1", "--", "--resume", res_cell.session_id]
    assert Path(res_cell.restored_path).is_file()


def test_codex_save_and_restore_plain_and_cell(tmp_path: Path):
    src = _make_codex_file(tmp_path)
    snap = sh.save_session(src)
    assert snap.harness == "codex-cli"
    assert snap.source_session_id == "22222222-2222-4222-8222-222222222222"

    home = tmp_path / "codex_home"
    dest = tmp_path / "codex_ws"
    dest.mkdir()
    fixed_now = dt.datetime(2026, 12, 26, 8, 15, 0, tzinfo=dt.timezone.utc)

    res_plain = sh.restore_session(snap, dest, as_cell=False, harness_home=home, now=fixed_now)
    assert res_plain.session_id != snap.source_session_id
    assert res_plain.limitation_note == sh.LIMITATION_NOTES["codex-cli"]
    assert res_plain.launch_command == ["codex", "resume", res_plain.session_id]
    p = Path(res_plain.restored_path)
    assert p.is_file()
    assert p.name.startswith("rollout-2026-12-26T08-15-00-")
    assert p.parent == home / "sessions" / "2026" / "12" / "26"
    recs = [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines()]
    assert recs[0]["payload"]["id"] == res_plain.session_id
    assert recs[0]["payload"]["cwd"] == str(dest.resolve())
    assert [r["type"] for r in recs] == ["session_meta", "response_item", "response_item"]

    res_cell = sh.restore_session(snap, dest, as_cell=True, cell_name="codex-cell", harness_home=home, now=fixed_now)
    assert res_cell.mode == "cell"
    assert res_cell.launch_command == ["a4sx", "launch", "--harness", "codex", "--cell", "codex-cell", "--", "resume", res_cell.session_id]


def test_opencode_save_and_restore_plain_and_cell(tmp_path: Path):
    src = _make_opencode_file(tmp_path)
    snap = sh.save_session(src)
    assert snap.harness == "opencode"
    assert snap.source_session_id == "ses_019b1234abcd567890ABCDEFGH"

    home = tmp_path / "opencode_home"
    dest = tmp_path / "oc_ws"
    dest.mkdir()

    res_plain = sh.restore_session(snap, dest, as_cell=False, harness_home=home)
    assert res_plain.session_id.startswith("ses_")
    assert res_plain.session_id != snap.source_session_id
    assert res_plain.limitation_note == sh.LIMITATION_NOTES["opencode"]
    assert res_plain.launch_command == ["opencode", "import", res_plain.restored_path]
    doc = json.loads(Path(res_plain.restored_path).read_text(encoding="utf-8"))
    assert doc["info"]["id"] == res_plain.session_id
    assert doc["info"]["directory"] == str(dest.resolve())
    assert doc["messages"][0]["info"]["sessionID"] == res_plain.session_id
    assert doc["messages"][0]["parts"][0]["sessionID"] == res_plain.session_id

    res_cell = sh.restore_session(snap, dest, as_cell=True, cell_name="oc-cell", harness_home=home)
    assert res_cell.mode == "cell"
    assert res_cell.launch_command == ["a4sx", "launch", "--harness", "opencode", "--cell", "oc-cell"]
    assert res_cell.handoff_path == res_cell.restored_path


def test_grok_save_and_restore_plain_and_cell(tmp_path: Path):
    src_dir = _make_grok_dir(tmp_path)
    snap = sh.save_session(src_dir)
    assert snap.harness == "grok-build"
    assert snap.source_session_id == "33333333-3333-4333-8333-333333333333"

    home = tmp_path / "grok_home"
    dest = tmp_path / "grok_ws"
    dest.mkdir()

    res_plain = sh.restore_session(snap, dest, as_cell=False, harness_home=home)
    assert res_plain.session_id != snap.source_session_id
    assert res_plain.limitation_note == sh.LIMITATION_NOTES["grok-build"]
    assert res_plain.launch_command == ["grok", "--resume", res_plain.session_id]
    p = Path(res_plain.restored_path)
    assert p.is_file()
    assert p.name == "updates.jsonl"
    assert p.parent.name == res_plain.session_id
    assert p.parent.parent.name == sh.encode_grok_cwd(str(dest.resolve()))
    recs = [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines()]
    assert all(r["params"]["sessionId"] == res_plain.session_id for r in recs)

    res_cell = sh.restore_session(snap, dest, as_cell=True, cell_name="grok-cell", harness_home=home)
    assert res_cell.mode == "cell"
    assert res_cell.launch_command == ["a4sx", "launch", "--harness", "grok", "--cell", "grok-cell", "--", "--resume", res_cell.session_id]


def test_antigravity_save_and_restore_plain_and_cell(tmp_path: Path):
    src = _make_agy_file(tmp_path)
    snap = sh.save_session(src, title="Session module review")
    assert snap.harness == "antigravity"
    # SYSTEM_MESSAGE dropped; raw media data/uri stripped
    saved_recs = [json.loads(ln) for ln in snap.text().splitlines()]
    assert len(saved_recs) == 2
    assert all(r["type"] != "SYSTEM_MESSAGE" for r in saved_recs)
    assert saved_recs[1]["media"] == [{"mime_type": "image/png"}]
    assert "BASE64_SHOULD_BE_STRIPPED" not in snap.text()

    home = tmp_path / "agy_home"
    dest = tmp_path / "agy_ws"
    dest.mkdir()

    res_plain = sh.restore_session(snap, dest, as_cell=False, harness_home=home)
    assert res_plain.session_id != snap.source_session_id
    assert res_plain.limitation_note == sh.LIMITATION_NOTES["antigravity"]
    assert res_plain.launch_command == ["agy", "--cwd", str(dest.resolve())]
    handoff = Path(res_plain.restored_path)
    assert handoff.is_file() and handoff.name == "handoff.md"
    md = handoff.read_text(encoding="utf-8")
    assert "Summarize the session module." in md
    assert "Here is the summary of the session module." in md
    assert (handoff.parent / "transcript.jsonl").is_file()

    res_cell = sh.restore_session(snap, dest, as_cell=True, cell_name="agy-cell", harness_home=home)
    assert res_cell.mode == "cell"
    assert res_cell.launch_command == ["a4sx", "launch", "--harness", "agy", "--cell", "agy-cell"]
    assert "**Cell:** `agy-cell`" in Path(res_cell.restored_path).read_text(encoding="utf-8")


def test_codex_opencode_and_grok_chats_come_back_as_role_and_text(tmp_path: Path):
    """The file is written anew from role and text; whatever else the saved one holds (ELSE) stays out."""
    def codex(kind, payload):
        return {"timestamp": "2026-12-26T08:00:00Z", "type": kind, "payload": {"id": "ELSE", **payload}, "more": "ELSE"}

    def grok(kind, content):
        return {"timestamp": 7, "method": "session/update", "params": {"sessionId": "old", "_meta": "ELSE", "update": {
            "sessionUpdate": kind, "content": content, "modeId": "ELSE"}}}

    def lines(*recs):
        return "".join(json.dumps(r) + "\n" for r in recs)

    asked, answered = {"type": "text", "text": "2+2?", "more": "ELSE"}, {"type": "text", "text": "4", "more": "ELSE"}
    meta = codex("session_meta", {"id": "old", "cwd": "ELSE", "model_provider": "ELSE", "base_instructions": {"text": "ELSE"}})
    context = codex("turn_context", {"cwd": "ELSE", "approval_policy": "ELSE", "sandbox_policy": {"type": "ELSE"}})
    mode = grok("current_mode_update", {"text": "ELSE"})
    settings = {"permission": [{"permission": "ELSE"}], "agent": "ELSE", "share": {"url": "ELSE"}, "metadata": {"x": "ELSE"}}
    info = {"id": "old", "slug": "ELSE", "title": "Sums", "directory": "ELSE", **settings}
    chats = {
        "codex-cli": (lines(
            meta, context,
            codex("response_item", {"type": "message", "role": "developer", "content": [{"text": "ELSE"}]}),
            codex("response_item", {"type": "message", "role": "user", "content": [asked]}),
            codex("event_msg", {"type": "user_message", "message": "2+2?", "local_images": ["ELSE"]}),
            codex("response_item", {"type": "function_call", "name": "ELSE", "arguments": "ELSE"}),
            codex("response_item", {"type": "message", "role": "assistant", "content": [answered]}),
            codex("event_msg", {"type": "agent_message", "message": "4", "phase": "ELSE"})), lines(meta, context)),
        "opencode": (json.dumps({"info": info, "messages": [
            {"info": {"id": "msg_1", "role": "user", "system": "ELSE", "tools": {"ELSE": True}, **settings}, "parts": [asked]},
            {"info": {"id": "msg_2", "role": "assistant", **settings}, "parts": [answered, {"type": "tool", "text": "ELSE"}]},
        ]}), json.dumps({"info": info, "messages": []})),
        "grok-build": (lines(mode, grok("user_message_chunk", asked), grok("agent_message_chunk", answered)), lines(mode)),
    }
    got = {}
    for harness, (chat, nothing) in chats.items():
        def restore(payload):
            snap = sh.SessionSnapshot(harness=harness, source_session_id="old", cwd="", payload=payload.encode(), filename="x")
            return sh.restore_session(snap, tmp_path / "ws", harness_home=tmp_path / harness)
        text = Path(restore(chat).restored_path).read_text(encoding="utf-8")
        assert "ELSE" not in text, harness
        got[harness] = json.loads(text) if harness == "opencode" else [json.loads(ln) for ln in text.splitlines()]
        with pytest.raises(sh.SnapshotFormatError, match="Nothing of the conversation could be taken over"):
            restore(nothing)

    assert [(r["type"], r["payload"].get("message") or r["payload"]["content"]) for r in got["codex-cli"][1:]] == [
        ("response_item", [{"type": "input_text", "text": "2+2?"}]), ("event_msg", "2+2?"),
        ("response_item", [{"type": "output_text", "text": "4"}]), ("event_msg", "4")]
    assert {"id", "timestamp", "cwd", "originator", "cli_version"} == set(got["codex-cli"][0]["payload"])
    assert [r["params"]["update"]["content"]["text"] for r in got["grok-build"]] == ["2+2?", "4"]
    # `opencode import` takes the file only with every field its schema asks for, and sorts the messages by their ids
    doc = got["opencode"]
    assert doc["info"]["title"] == "Sums" and {"slug", "version", "time"} < set(doc["info"])
    user, answer = (m["info"] for m in doc["messages"])
    assert [m["parts"][0]["text"] for m in doc["messages"]] == ["2+2?", "4"]
    assert set(user) == {"id", "sessionID", "role", "time", "agent", "model"}
    assert set(answer) == {"id", "sessionID", "role", "time", "agent", "parentID", "modelID", "providerID", "mode", "path",
                           "cost", "tokens"}
    assert "msg_1" != user["id"] == answer["parentID"] < answer["id"] and user["id"].startswith("msg_")


def test_a_last_line_that_was_only_half_written_is_left_out():
    whole = json.dumps({"type": "user"}) + "\n"
    assert sh._parse_jsonl_records(whole + '{"type": "assis', "Claude Code") == [{"type": "user"}]
    for text in ('{"type": "assis', '{"type": "assis\n' + whole):
        with pytest.raises(sh.SnapshotFormatError):
            sh._parse_jsonl_records(text, "Claude Code")


# ---------------------------------------------------------------------------
# 3. Running-chat guard (no overwrite, active ID, lock file, Windows NTFS lock)
# ---------------------------------------------------------------------------

def test_running_chat_guard_blocks_existing_file_and_active_id(tmp_path: Path):
    src = _make_claude_file(tmp_path)
    snap = sh.save_session(src)
    home = tmp_path / "claude_home"
    dest = tmp_path / "ws"
    dest.mkdir()

    # Refuses reusing source_session_id
    with pytest.raises(sh.RunningChatGuardError):
        sh.restore_session(snap, dest, harness_home=home, session_id=snap.source_session_id)

    # Refuses active_session_ids
    active_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    with pytest.raises(sh.RunningChatGuardError):
        sh.restore_session(snap, dest, harness_home=home, active_session_ids=[active_id], session_id=active_id)

    # Refuses overwriting an existing file and leaves original untouched
    fixed_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    proj_dir = home / "projects" / sh.encode_claude_project_dir(str(dest.resolve()))
    proj_dir.mkdir(parents=True)
    existing = proj_dir / f"{fixed_id}.jsonl"
    existing.write_text('{"live": true}\n', encoding="utf-8")

    with pytest.raises(sh.RunningChatGuardError):
        sh.restore_session(snap, dest, harness_home=home, session_id=fixed_id)
    assert existing.read_text(encoding="utf-8") == '{"live": true}\n'

    # Refuses when lock file exists next to target
    locked_id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    (proj_dir / f"{locked_id}.jsonl.lock").write_text("pid=1234\n", encoding="utf-8")
    with pytest.raises(sh.RunningChatGuardError):
        sh.restore_session(snap, dest, harness_home=home, session_id=locked_id)


@pytest.mark.parametrize("winerror", [None, 5, 32])
def test_windows_ntfs_locked_file_permission_error_handled_cleanly(tmp_path: Path, winerror):
    src = _make_claude_file(tmp_path)
    snap = sh.save_session(src)
    home = tmp_path / "claude_home"
    dest = tmp_path / "ws"
    dest.mkdir()

    # Simulate Windows Python 3.12 PermissionError(errno=13, winerror=None / 5 / 32)
    err = PermissionError(errno.EACCES, "Access is denied")
    if winerror is not None:
        err.winerror = winerror  # type: ignore[attr-defined]

    with mock.patch.object(Path, "read_bytes", side_effect=err):
        with pytest.raises(sh.RunningChatGuardError):
            sh.save_session(src, harness="claude-code")

    with mock.patch("builtins.open", side_effect=err):
        with pytest.raises(sh.RunningChatGuardError):
            sh.restore_session(snap, dest, harness_home=home)


# ---------------------------------------------------------------------------
# 4. Planted secrets NEVER appear in snapshots or restored files (ALL 5)
# ---------------------------------------------------------------------------

def test_planted_secrets_never_appear_in_any_harness_snapshot_or_restore(tmp_path: Path):
    sources = [
        _make_claude_file(tmp_path, with_secrets=True),
        _make_codex_file(tmp_path, with_secrets=True),
        _make_opencode_file(tmp_path, with_secrets=True),
        _make_grok_dir(tmp_path, with_secrets=True),
        _make_agy_file(tmp_path, with_secrets=True),
    ]
    dest = tmp_path / "clean_ws"
    dest.mkdir()

    for idx, src in enumerate(sources):
        snap = sh.save_session(src)
        assert snap.redacted_secrets >= 1
        snap_text = snap.text()
        for secret in PLANTED_SECRETS:
            assert secret not in snap_text, f"Secret leaked in {snap.harness} snapshot"

        res = sh.restore_session(snap, dest, harness_home=tmp_path / f"home_{idx}")
        restored_text = Path(res.restored_path).read_text(encoding="utf-8")
        for secret in PLANTED_SECRETS:
            assert secret not in restored_text, f"Secret leaked in {snap.harness} restored file"
            assert secret not in repr(res), f"Secret leaked in {snap.harness} RestoreResult"


# ---------------------------------------------------------------------------
# 5. Format refusals & Cross-OS path encoding
# ---------------------------------------------------------------------------

def test_opencode_sqlite_and_grok_sidecar_refused(tmp_path: Path):
    db = tmp_path / "opencode.db"
    db.write_bytes(sh.SQLITE_MAGIC + b"\x00" * 64)
    with pytest.raises(sh.SnapshotFormatError, match="opencode export"):
        sh.save_session(db)
    with pytest.raises(sh.SnapshotFormatError, match="opencode export"):
        sh.get_adapter("opencode").read_session(db)

    grok_dir = _make_grok_dir(tmp_path)
    with pytest.raises(sh.SnapshotFormatError, match="updates.jsonl"):
        sh.get_adapter("grok-build").read_session(grok_dir / "chat_history.jsonl")


def test_cross_os_path_encoding():
    assert sh.encode_claude_project_dir("/home/alice/my_repo") == "-home-alice-my-repo"
    assert sh.encode_claude_project_dir("/Users/alice/My Repo") == "-Users-alice-My-Repo"
    assert sh.encode_claude_project_dir(r"C:\Users\alice\repo") == "C--Users-alice-repo"
    long_path = "/home/alice/" + ("a" * 240)
    encoded = sh.encode_claude_project_dir(long_path)
    assert len(encoded) > 200 and encoded[:200] == "-home-alice-" + ("a" * 188)

    assert sh.encode_grok_cwd("/home/alice/repo") == "%2Fhome%2Falice%2Frepo"
    assert sh.encode_grok_cwd(r"C:\Users\alice\repo") == "C%3A%5CUsers%5Calice%5Crepo"
