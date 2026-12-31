"""T13-1 red-team regression tests: pulled plug, mid-write truncation, and ENOSPC on CLI backups."""

from __future__ import annotations

import errno
import io
import json
import os
from pathlib import Path

import pytest

from cli import session_backup as sb


def test_write_private_atomic_calls_fsync_and_dir_sync(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "snap.a4sx-backup.json"
    fsync_calls: list[int] = []
    dir_sync_calls: list[Path] = []
    orig_fsync = os.fsync
    orig_sync_dir = sb._sync_dir

    def spy_fsync(fd: int) -> None:
        fsync_calls.append(fd)
        orig_fsync(fd)

    def spy_sync_dir(d: Path) -> None:
        dir_sync_calls.append(d)
        orig_sync_dir(d)

    monkeypatch.setattr(os, "fsync", spy_fsync)
    monkeypatch.setattr(sb, "_sync_dir", spy_sync_dir)

    sb._write_private_atomic(target, b'{"schema":"a4sx.backup/1"}\n')
    assert len(fsync_calls) >= 1, "temp file must be fsynced before os.replace"
    assert dir_sync_calls == [tmp_path], "parent directory must be fsynced after os.replace"
    assert target.read_bytes() == b'{"schema":"a4sx.backup/1"}\n'


def test_create_backup_mid_write_enospc_preserves_prior_save_and_cleans_tmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_root = tmp_path / "state" / "a4sx"
    store_root = sb.store_dir(state_root)
    chat = tmp_path / "chat.jsonl"
    chat.write_text('{"role":"user","text":"prior good chat"}\n', encoding="utf-8")

    to_file = tmp_path / "export.a4sx-backup.json"
    sb.create_backup(store_root=store_root, source_file=chat, to_file=to_file, name="Good v1")
    prior_bytes = to_file.read_bytes()

    # Simulate ENOSPC halfway through writing the replacement temp file.
    orig_fdopen = os.fdopen

    class HalfWriteENOSPCFile:
        def __init__(self, inner: io.BufferedWriter) -> None:
            self._inner = inner

        def __enter__(self) -> "HalfWriteENOSPCFile":
            return self

        def __exit__(self, exc_type, exc, tb) -> None:
            self._inner.close()

        def write(self, data: bytes) -> int:
            half = max(1, len(data) // 2)
            self._inner.write(data[:half])
            self._inner.flush()
            raise OSError(errno.ENOSPC, "No space left on device")

        def flush(self) -> None:
            self._inner.flush()

        def fileno(self) -> int:
            return self._inner.fileno()

    def failing_fdopen(fd: int, mode: str = "r", *args, **kwargs):
        fh = orig_fdopen(fd, mode, *args, **kwargs)
        if "w" not in mode and "a" not in mode and "+" not in mode:
            return fh
        return HalfWriteENOSPCFile(fh)

    monkeypatch.setattr(os, "fdopen", failing_fdopen)

    chat.write_text('{"role":"user","text":"new version that hits ENOSPC"}\n', encoding="utf-8")
    with pytest.raises(sb.DiskFullError):
        sb.create_backup(
            store_root=store_root,
            source_file=chat,
            to_file=to_file,
            name="Should Fail v2",
            overwrite_ok=True,
        )

    # Prior good backup is byte-for-byte intact and zero .tmp files remain.
    assert to_file.read_bytes() == prior_bytes
    leftover_tmps = [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert leftover_tmps == []


def test_list_backups_survives_truncated_files_and_recovers_catalog_bak(tmp_path: Path) -> None:
    state_root = tmp_path / "state" / "a4sx"
    store_root = sb.store_dir(state_root)
    chat = tmp_path / "chat.jsonl"
    chat.write_text('{"role":"user","text":"good cli entry"}\n', encoding="utf-8")

    good = sb.create_backup(store_root=store_root, source_file=chat, name="Good CLI")
    good_bytes = Path(good["path"]).read_bytes()

    # Plant mid-JSON truncated, 0-byte, and leftover .tmp files alongside good backup.
    (store_root / f"truncated{sb.FILE_SUFFIX}").write_bytes(good_bytes[: len(good_bytes) // 2])
    (store_root / f"zero{sb.FILE_SUFFIX}").write_bytes(b"")
    (store_root / ".a4sx-backup-crashed.tmp").write_bytes(b'{"schema":')

    # Plant truncated catalog.json + valid catalog.json.bak in sibling saved-sessions/.
    cat_dir = state_root / "saved-sessions"
    cat_dir.mkdir(parents=True)
    bak_doc = {
        "version": 1,
        "items": [
            {
                "id": "recovered-from-bak",
                "name": "Recovered App Chat",
                "kind": "session",
                "program": "Claude Code",
                "saved_at": "2026-12-26T09:00:00Z",
                "size_bytes": 128,
                "computer_name": "workstation",
                "encrypted": False,
            }
        ],
    }
    (cat_dir / "catalog.json").write_text('{"version": 1, "items": [{"id": "trunc', encoding="utf-8")
    (cat_dir / "catalog.json.bak").write_text(json.dumps(bak_doc), encoding="utf-8")

    items = sb.list_backups(store_root)
    ids = {it["id"] for it in items}
    assert good["snapshot"]["id"] in ids
    assert "recovered-from-bak" in ids
    assert len(items) == 2


def test_restore_backup_mid_write_enospc_rolls_back_partial_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_root = tmp_path / "state" / "a4sx"
    store_root = sb.store_dir(state_root)

    # Write a valid a4sx.backup/1 cell snapshot containing two files.
    snap_path = tmp_path / "two-file-cell.a4sx-backup.json"
    snap = {
        "schema": sb.SCHEMA_VERSION,
        "id": "cell-snap-1",
        "name": "TwoFileCell",
        "kind": "cell",
        "program": "unknown",
        "program_label": "Chat",
        "created_at": "2026-12-26T10:00:00Z",
        "computer": "box",
        "os": "linux",
        "private_only": True,
        "keys_copied": False,
        "secrets_stripped": 0,
        "cell": {"name": "TwoFileCell", "rules_json": ""},
        "files": [
            {"rel_path": "first.jsonl", "content": '{"role":"user","text":"one"}\n', "size": 29},
            {"rel_path": "second.jsonl", "content": '{"role":"assistant","text":"two"}\n', "size": 34},
        ],
        "size_bytes": 63,
    }
    snap_path.write_text(json.dumps(snap, indent=2) + "\n", encoding="utf-8")

    # Case A: Fresh restore hits ENOSPC on the 2nd file -> first.jsonl MUST be rolled back!
    orig_write = sb._write_private_atomic
    calls = {"n": 0}

    def fail_on_second(path: Path, data: bytes) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise sb.DiskFullError(str(path))
        orig_write(path, data)

    monkeypatch.setattr(sb, "_write_private_atomic", fail_on_second)
    dest_fresh = tmp_path / "fresh-restore"
    with pytest.raises(sb.DiskFullError):
        sb.restore_backup(
            store_root=store_root,
            state_root=state_root,
            id_or_file=str(snap_path),
            mode="cell",
            dest_dir=dest_fresh,
            yes=True,
        )
    assert not (dest_fresh / "restored-1-first.jsonl").exists(), "half-restored first.jsonl should have been rolled back"
    assert not (dest_fresh / "restored-2-second.jsonl").exists()
    assert not (dest_fresh / "cell-restore.json").exists()

    # Case B: Overwrite restore (yes=True) hits ENOSPC on cell-restore.json -> prior first.jsonl MUST be restored!
    dest_existing = tmp_path / "existing-restore"
    dest_existing.mkdir()
    prior_first = dest_existing / "restored-1-first.jsonl"
    prior_first.write_text("PRIOR_GOOD_CONTENT\n", encoding="utf-8")

    def fail_on_manifest(path: Path, data: bytes) -> None:
        if path.name == "cell-restore.json":
            raise sb.DiskFullError(str(path))
        orig_write(path, data)

    monkeypatch.setattr(sb, "_write_private_atomic", fail_on_manifest)
    with pytest.raises(sb.DiskFullError):
        sb.restore_backup(
            store_root=store_root,
            state_root=state_root,
            id_or_file=str(snap_path),
            mode="cell",
            dest_dir=dest_existing,
            yes=True,
        )
    assert prior_first.read_text(encoding="utf-8") == "PRIOR_GOOD_CONTENT\n"
    assert not (dest_existing / "restored-2-second.jsonl").exists()
    assert not (dest_existing / "cell-restore.json").exists()
