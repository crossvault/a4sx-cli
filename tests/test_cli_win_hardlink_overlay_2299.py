"""#2299: Windows without Developer Mode uses hard links for overlay files (settings.json, CLAUDE.md,
keybindings.json). When the person deletes or replaces their source file, the next launch must drop
or relink the stale overlay entry instead of silently keeping old content."""
from __future__ import annotations

import os
import pytest

from cli import amdx


def _patch_win_overlay(monkeypatch):
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "pf_owned_private", lambda p, mask=0: True)
    monkeypatch.setattr(amdx, "_ipc_win_is_link", lambda p: False)
    monkeypatch.setattr(amdx, "_ipc_win_sources_check", lambda src_dir: None)
    monkeypatch.setattr(amdx, "_ipc_win_projects_trust", lambda overlay, src_dir: None)
    monkeypatch.setattr(amdx, "_ipc_overlay_dangling", lambda overlay, src_dir: None)
    # Simulate Windows without Developer Mode: os.symlink raises OSError so _ipc_win_link falls back to os.link.
    monkeypatch.setattr(os, "symlink", lambda *a, **kw: (_ for _ in ()).throw(OSError("privilege not held")))


def test_deleted_source_drops_stale_hardlinked_overlay_file(tmp_path, monkeypatch, capsys):
    _patch_win_overlay(monkeypatch)
    src_dir = tmp_path / "claude"
    cell_dir = tmp_path / "harness" / "cell01"
    overlay = cell_dir / "claude"
    src_dir.mkdir(parents=True)
    overlay.mkdir(parents=True)

    src_settings = src_dir / "settings.json"
    src_settings.write_text('{"old": true}', encoding="utf-8")
    dst_settings = overlay / "settings.json"

    amdx._ipc_win_link(str(src_settings), str(dst_settings))
    assert dst_settings.exists()
    assert os.path.samefile(src_settings, dst_settings)

    # Person deletes their ~/.claude/settings.json.
    src_settings.unlink()
    assert dst_settings.exists()  # hard link still lingers on disk

    # Next launch check drops the stale hard link and informs the user.
    amdx._ipc_overlay_check_win(str(overlay), str(src_dir))
    assert not dst_settings.exists()
    assert "settings.json" in capsys.readouterr().err


def test_untracked_real_file_is_not_deleted_when_source_missing(tmp_path, monkeypatch):
    _patch_win_overlay(monkeypatch)
    src_dir = tmp_path / "claude"
    overlay = tmp_path / "harness" / "cell02" / "claude"
    src_dir.mkdir(parents=True)
    overlay.mkdir(parents=True)

    # A file that a4sx never hard-linked (e.g. written directly in overlay) must NOT be deleted.
    dst_claude = overlay / "CLAUDE.md"
    dst_claude.write_text("local only", encoding="utf-8")

    amdx._ipc_overlay_check_win(str(overlay), str(src_dir))
    assert dst_claude.exists()
    assert dst_claude.read_text(encoding="utf-8") == "local only"


def test_replaced_source_relinks_stale_hardlinked_overlay_file(tmp_path, monkeypatch):
    _patch_win_overlay(monkeypatch)
    src_dir = tmp_path / "claude"
    overlay = tmp_path / "harness" / "cell03" / "claude"
    src_dir.mkdir(parents=True)
    overlay.mkdir(parents=True)

    src_md = src_dir / "CLAUDE.md"
    src_md.write_text("v1", encoding="utf-8")
    dst_md = overlay / "CLAUDE.md"

    amdx._ipc_win_link(str(src_md), str(dst_md))
    assert os.path.samefile(src_md, dst_md)

    # Atomic editor save: write new inode and rename over src_md.
    tmp_new = src_dir / "CLAUDE.md.tmp"
    tmp_new.write_text("v2", encoding="utf-8")
    os.replace(tmp_new, src_md)
    assert not os.path.samefile(src_md, dst_md)

    amdx._ipc_overlay_check_win(str(overlay), str(src_dir))
    assert os.path.samefile(src_md, dst_md)
    assert dst_md.read_text(encoding="utf-8") == "v2"
