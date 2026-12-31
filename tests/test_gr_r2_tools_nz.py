"""Regression tests for client tools/ N-Z fixes."""
from __future__ import annotations

import importlib.util
import os
import pathlib
import struct
import sys
import tracemalloc
import zlib

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
TOOLS = REPO / "tools"


def _load_tool(name: str, filename: str):
    path = TOOLS / filename
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop(name, None)
    return mod


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def _make_1x1_png(idat_raw: bytes) -> bytes:
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(idat_raw, level=9))
        + _png_chunk(b"IEND", b"")
    )


def test_package_macos_app_rejects_trailing_newline(tmp_path):
    mod = _load_tool("pkg_mac_r2", "package_macos_app.py")
    with pytest.raises(mod.PackagingError):
        mod.validate_safe_filename("a4sx-mesh\n", "--executable")
    with pytest.raises(mod.PackagingError):
        mod.validate_safe_filename("app.icns\n", "--icon-file")

    rc = mod.main([
        "--version", "1.2.3",
        "--out", str(tmp_path / "out"),
        "--min-macos", "13.0\n",
        "--dry-run",
    ])
    assert rc != 0


def test_package_macos_app_decode_png_rgba_bounds_decompression():
    mod = _load_tool("pkg_mac_r2_png", "package_macos_app.py")
    png = _make_1x1_png(b"\x00" * (20 * 1024 * 1024))
    tracemalloc.start()
    try:
        assert mod._decode_png_rgba(png) is None
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 2 * 1024 * 1024, f"unbounded zlib decompress peak={peak} bytes"


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks")
def test_package_macos_app_overwrite_refuses_symlink_and_keeps_existing_on_bad_main_binary(tmp_path):
    mod = _load_tool("pkg_mac_r2_ow", "package_macos_app.py")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    real_dir = tmp_path / "real-app"
    real_dir.mkdir()
    (real_dir / "keep.txt").write_text("keep", encoding="utf-8")

    bundle_link = out_dir / "a4sx Mesh.app"
    bundle_link.symlink_to(real_dir)
    rc_sym = mod.main([
        "--version", "1.2.3",
        "--out", str(out_dir),
        "--overwrite",
        "--dry-run",
    ])
    assert rc_sym != 0
    assert (real_dir / "keep.txt").exists()

    bundle_link.unlink()
    bundle_link.symlink_to(tmp_path / "does-not-exist")
    rc_broken = mod.main([
        "--version", "1.2.3",
        "--out", str(out_dir),
        "--overwrite",
        "--dry-run",
    ])
    assert rc_broken != 0
    bundle_link.unlink()

    existing = out_dir / "a4sx Mesh.app"
    existing.mkdir()
    sentinel = existing / "sentinel.txt"
    sentinel.write_text("preserve", encoding="utf-8")
    rc_missing = mod.main([
        "--version", "1.2.3",
        "--out", str(out_dir),
        "--main-binary", str(tmp_path / "nonexistent-bin"),
        "--overwrite",
    ])
    assert rc_missing != 0
    assert sentinel.exists()


def test_sync_shared_block_names_ignores_non_store_names_in_targets():
    mod = _load_tool("sync_shared_r2", "sync_shared.py")
    src = "CFG[KEY] = 1\nOBJ.attr = VAL\nA, B = 1, 2\n"
    assert mod.block_names(src) == ["A", "B"]
