"""T13-5 red-team regression tests: symlinks, symlinked parents, hardlinks, and path traversal."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from cli import session_backup as sb
from cli import session_harnesses as sh


pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX symlink/hardlink attack test")


def _make_fake_secret(tmp_path: Path) -> tuple[Path, Path]:
    outer = tmp_path / "outer"
    keys = outer / "keys"
    keys.mkdir(parents=True)
    secret = keys / "cell.key"
    secret.write_text("TOP-SECRET-CELL-KEY\n", encoding="utf-8")
    return outer, secret


def test_session_backup_rejects_symlinks_parents_hardlinks_and_traversal(tmp_path: Path) -> None:
    outer, secret = _make_fake_secret(tmp_path)
    store = tmp_path / "backups"
    work = tmp_path / "work"
    work.mkdir()

    # 1. Direct symlink source
    sym = work / "chat.jsonl"
    os.symlink(secret, sym)
    with pytest.raises(sb.BackupError):
        sb.create_backup(store_root=store, source_file=sym)

    # 2. Hardlinked source (nlink > 1)
    hard = work / "hard.jsonl"
    os.link(secret, hard)
    with pytest.raises(sb.BackupError):
        sb.create_backup(store_root=store, source_file=hard)

    # 3. Symlinked parent directory
    sym_parent = work / "linked"
    os.symlink(outer, sym_parent)
    plain_outer = outer / "plain.jsonl"
    plain_outer.write_text('{"role":"user","text":"hi"}\n', encoding="utf-8")
    with pytest.raises(sb.BackupError):
        sb.create_backup(store_root=store, source_file=sym_parent / "plain.jsonl")

    # 4. Path traversal (POSIX, Windows backslash, drive, reserved, secret dir)
    for bad in ("../../evil", r"..\..\evil", r"C:\evil", "keys/chat.jsonl", "CON.txt", "a\x00b"):
        with pytest.raises(sb.BackupError):
            sb.validate_rel_path(bad)

    # 5. Restore rejects a link where the file goes
    snap_path = work / f"snap-1{sb.FILE_SUFFIX}"
    snap_path.write_text(
        json.dumps(
            {
                "schema": sb.SCHEMA_VERSION,
                "id": "snap-1",
                "name": "test",
                "kind": "chat",
                "program": "unknown",
                "files": [{"rel_path": "sub/chat.txt", "content": "hello", "size": 5}],
            }
        ),
        encoding="utf-8",
    )
    dest = work / "dest"
    dest.mkdir()
    os.symlink(outer / "chat.txt", dest / "restored-1-chat.txt")
    with pytest.raises(sb.BackupError):
        sb.restore_backup(
            store_root=store,
            state_root=tmp_path / "state",
            id_or_file=str(snap_path),
            dest_dir=dest,
            yes=True,
        )
    assert not (outer / "chat.txt").exists()


def test_session_harnesses_reject_hardlinks_nested_symlink_parents_and_sid_traversal(tmp_path: Path) -> None:
    outer, secret = _make_fake_secret(tmp_path)
    work = tmp_path / "work"
    work.mkdir()

    # 1. Hardlinked Claude transcript rejected
    claude_src = outer / "src-claude.jsonl"
    claude_src.write_text(
        json.dumps({"type": "user", "sessionId": "s1", "cwd": "/w", "message": {"role": "user", "content": "hi"}}) + "\n",
        encoding="utf-8",
    )
    hard_claude = work / "hard-claude.jsonl"
    os.link(claude_src, hard_claude)
    with pytest.raises(sh.SnapshotFormatError):
        sh.get_adapter("claude-code").read_session(hard_claude)

    # 2. Symlinked ancestor (> 1 level up) rejected on Codex restore
    snap = sh.SessionSnapshot(
        harness="codex-cli",
        source_session_id="orig-1",
        cwd="/w",
        payload=(
            json.dumps({"type": "session_meta", "payload": {"id": "orig-1", "cwd": "/w"}}) + "\n"
            + json.dumps({"type": "response_item", "payload": {"role": "user", "content": "hello"}}) + "\n"
        ).encode("utf-8"),
        filename="rollout-orig-1.jsonl",
    )
    codex_home = work / "codex"
    codex_home.mkdir()
    os.symlink(outer, codex_home / "sessions")
    with pytest.raises(sh.RunningChatGuardError):
        sh.get_adapter("codex-cli").restore_plain(snap, work / "proj", harness_home=codex_home)

    # 3. session_id traversal rejected across harnesses
    safe_codex_home = work / "codex-safe"
    for bad_sid in ("../../evil", r"..\..\evil", "a/b", "CON", "bad\x00id"):
        with pytest.raises(sh.SnapshotFormatError):
            sh.get_adapter("codex-cli").restore_plain(
                snap, work / "proj", harness_home=safe_codex_home, session_id=bad_sid
            )
