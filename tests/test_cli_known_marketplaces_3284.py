"""Tests for #3284: known_marketplaces.json overlay path repair."""
from __future__ import annotations

import json
from pathlib import Path

from cli import amdx


def test_rewrite_path_posix_and_boundary():
    ov = "/home/alice/.local/state/a4sx/harness/cell01/claude"
    src = "/home/alice/.claude"
    assert (
        amdx._ipc_overlay_rewrite_path(f"{ov}/plugins/marketplaces/official", ov, src)
        == "/home/alice/.claude/plugins/marketplaces/official"
    )
    # Prefix boundary: must NOT match sibling dir "claude2" or another cell
    assert amdx._ipc_overlay_rewrite_path(f"{ov}2/plugins/marketplaces/official", ov, src) is None
    assert amdx._ipc_overlay_rewrite_path(
        "/home/alice/.local/state/a4sx/harness/cell02/claude/plugins/marketplaces/official", ov, src
    ) is None
    assert amdx._ipc_overlay_rewrite_path("/home/alice/.claude/plugins/marketplaces/official", ov, src) is None


def test_rewrite_path_windows_case_insensitive_and_backslashes():
    ov = r"C:\Users\Alice\AppData\Local\a4sx\harness\devlaptop-cell01\claude"
    src = r"C:\Users\Alice\.claude"
    loc = r"c:\users\alice\appdata\local\a4sx\harness\devlaptop-cell01\claude\plugins\marketplaces\claude-plugins-official"
    assert (
        amdx._ipc_overlay_rewrite_path(loc, ov, src)
        == r"C:\Users\Alice\.claude\plugins\marketplaces\claude-plugins-official"
    )


def test_repair_preserves_other_entries_and_formatting_byte_for_byte(tmp_path: Path):
    src = tmp_path / "real_claude"
    km = src / "plugins" / "known_marketplaces.json"
    km.parent.mkdir(parents=True)
    ov1 = str(tmp_path / "state" / "harness" / "cell01" / "claude")
    ov2 = str(tmp_path / "state" / "harness" / "cell02" / "claude")

    # Deliberately quirky formatting: 4 spaces, unsorted keys, unicode, no trailing newline
    raw_text = (
        '{\n'
        '    "zeta-other": {\n'
        '        "note": "über-custom",\n'
        f'        "installLocation": "{ov2}/plugins/marketplaces/other"\n'
        '    },\n'
        '    "claude-plugins-official": {\n'
        '        "source": {"source": "github", "repo": "anthropics/claude-plugins-official"},\n'
        f'        "installLocation": "{ov1}/plugins/marketplaces/claude-plugins-official",\n'
        '        "lastUpdated": "2026-12-25T10:00:00Z"\n'
        '    }\n'
        '}'
    )
    km.write_bytes(raw_text.encode("utf-8"))

    assert amdx._ipc_overlay_repair_marketplaces(ov1, str(src)) is True
    after = km.read_bytes().decode("utf-8")
    expected = raw_text.replace(
        f'"{ov1}/plugins/marketplaces/claude-plugins-official"',
        f'"{src}/plugins/marketplaces/claude-plugins-official"',
    )
    assert after == expected
    # Second call is a no-op
    assert amdx._ipc_overlay_repair_marketplaces(ov1, str(src)) is False


def test_repair_aborts_if_file_changed_meanwhile(tmp_path: Path, monkeypatch):
    src = tmp_path / "real_claude"
    km = src / "plugins" / "known_marketplaces.json"
    km.parent.mkdir(parents=True)
    ov = str(tmp_path / "state" / "harness" / "cell01" / "claude")
    original = json.dumps({"m": {"installLocation": f"{ov}/plugins/marketplaces/m"}})
    km.write_text(original, encoding="utf-8")

    import os as _os

    concurrent = json.dumps({"m": {"installLocation": "/elsewhere"}, "added": {"x": 1}})
    real_os_open = _os.open
    reads = {"n": 0}

    def racy_os_open(path, flags, *args, **kwargs):
        if str(path) == str(km) and (flags & _os.O_ACCMODE) == _os.O_RDONLY:
            reads["n"] += 1
            if reads["n"] == 2:
                # Simulate another process modifying the file right before write
                km.write_text(concurrent, encoding="utf-8")
        return real_os_open(path, flags, *args, **kwargs)

    monkeypatch.setattr("os.open", racy_os_open)
    assert amdx._ipc_overlay_repair_marketplaces(ov, str(src)) is False
    assert km.read_text(encoding="utf-8") == concurrent


def test_repair_under_fixes_all_overlays_before_uninstall(tmp_path: Path):
    src = tmp_path / "real_claude"
    km = src / "plugins" / "known_marketplaces.json"
    km.parent.mkdir(parents=True)
    state_root = tmp_path / "state"
    ov1 = state_root / "harness" / "cell-a" / "claude"
    ov2 = state_root / "harness" / "cell-b" / "claude"
    ov1.mkdir(parents=True)
    ov2.mkdir(parents=True)

    km.write_text(
        json.dumps(
            {
                "m1": {"installLocation": f"{ov1}/plugins/marketplaces/m1"},
                "m2": {"installLocation": f"{ov2}/plugins/marketplaces/m2"},
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    repaired = amdx._ipc_overlay_repair_marketplaces_under(str(state_root), str(src))
    assert repaired == 2
    parsed = json.loads(km.read_text(encoding="utf-8"))
    assert parsed["m1"]["installLocation"] == f"{src}/plugins/marketplaces/m1"
    assert parsed["m2"]["installLocation"] == f"{src}/plugins/marketplaces/m2"


def test_repair_hardened_nofollow_random_excl_temp_and_mode(tmp_path: Path, monkeypatch):
    import os as _os
    import stat as _stat

    src = tmp_path / "real_claude"
    km = src / "plugins" / "known_marketplaces.json"
    km.parent.mkdir(parents=True)
    ov = str(tmp_path / "state" / "harness" / "cell01" / "claude")
    km.write_text(json.dumps({"m": {"installLocation": f"{ov}/plugins/marketplaces/m"}}), encoding="utf-8")

    # 1. Symlink at known_marketplaces.json must be refused cleanly.
    target = tmp_path / "outside.json"
    target.write_text(json.dumps({"m": {"installLocation": f"{ov}/plugins/marketplaces/m"}}), encoding="utf-8")
    km.unlink()
    km.symlink_to(target)
    assert amdx._ipc_overlay_repair_marketplaces(ov, str(src)) is False
    assert ov in target.read_text(encoding="utf-8")
    km.unlink()

    # 2. Regular file repair uses O_CREAT|O_EXCL (+ O_NOFOLLOW on POSIX), non-PID random temp path, and 0o600.
    km.write_text(json.dumps({"m": {"installLocation": f"{ov}/plugins/marketplaces/m"}}), encoding="utf-8")
    real_os_open = _os.open
    created_tmps: list[tuple[str, int, int | None]] = []

    def spy_os_open(path, flags, *args, **kwargs):
        if str(path).startswith(f"{km}.a4sx."):
            mode = args[0] if args else kwargs.get("mode")
            created_tmps.append((str(path), flags, mode))
        return real_os_open(path, flags, *args, **kwargs)

    monkeypatch.setattr("os.open", spy_os_open)
    assert amdx._ipc_overlay_repair_marketplaces(ov, str(src)) is True
    assert len(created_tmps) == 1
    tmp_name, flags, mode = created_tmps[0]
    assert tmp_name != f"{km}.a4sx.{_os.getpid()}.tmp", "must not use predictable PID temp name"
    assert (flags & _os.O_CREAT) and (flags & _os.O_EXCL)
    if hasattr(_os, "O_NOFOLLOW"):
        assert flags & _os.O_NOFOLLOW
    assert mode == 0o600
    if _os.name == "posix":
        assert _stat.S_IMODE(km.stat().st_mode) == 0o600
