"""Hardening tests for cli/ipc_proxy.py attach_cc_inbound fail-closed behavior.

Covers:
- FIFO at a settings layer fails closed to "hold" immediately without blocking (POSIX);
- Deeply nested JSON triggering RecursionError fails closed to "hold";
- Oversized (> 1 MiB) settings file and directory-as-file fail closed to "hold";
- Missing files, ENOTDIR, UTF-8 BOM, and valid "accept" / "hold" / "refuse" layers keep their semantics.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PROXY = ROOT / "cli" / "ipc_proxy.py"

_spec = importlib.util.spec_from_file_location("ipc_proxy_attach_inbound_test", PROXY)
assert _spec is not None and _spec.loader is not None
ipc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ipc)


@pytest.fixture
def layers(tmp_path, monkeypatch):
    cc = tmp_path / "cc_config"
    cc.mkdir()
    cwd = tmp_path / "proj"
    cwd.mkdir()
    managed_dir = tmp_path / "managed"
    managed_dir.mkdir()
    managed = managed_dir / "managed-settings.json"
    monkeypatch.setattr(ipc, "attach_cc_managed_settings", lambda: [str(managed)])
    return cc, cwd, managed


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX FIFO (os.mkfifo) only")
def test_attach_cc_inbound_fifo_fails_closed_without_hanging(layers):
    cc, cwd, _managed = layers
    fifo = cc / "settings.json"
    os.mkfifo(fifo)

    t0 = time.monotonic()
    res = ipc.attach_cc_inbound(str(cc), str(cwd))
    elapsed = time.monotonic() - t0

    assert res == {"hold"}
    assert elapsed < 1.0, f"attach_cc_inbound hung on FIFO ({elapsed:.3f}s)"


def test_attach_cc_inbound_deep_nesting_recursion_error_fails_closed(layers):
    cc, cwd, _managed = layers
    depth = sys.getrecursionlimit() + 500
    (cc / "settings.json").write_text("[" * depth + "]" * depth, encoding="utf-8")

    res = ipc.attach_cc_inbound(str(cc), str(cwd))
    assert res == {"hold"}


def test_attach_cc_inbound_oversized_file_fails_closed(layers):
    cc, cwd, _managed = layers
    # Valid JSON prefix followed by > 1 MiB of whitespace so a truncating read would have parsed "accept".
    payload = b'{"crossSessionInbound": "accept"}' + b" " * (1 << 20)
    assert len(payload) > (1 << 20)
    (cc / "settings.json").write_bytes(payload)

    res = ipc.attach_cc_inbound(str(cc), str(cwd))
    assert res == {"hold"}


def test_attach_cc_inbound_directory_as_file_fails_closed(layers):
    cc, cwd, _managed = layers
    (cc / "settings.json").mkdir()

    res = ipc.attach_cc_inbound(str(cc), str(cwd))
    assert res == {"hold"}


def test_attach_cc_inbound_valid_values_and_missing_files(layers):
    cc, cwd, managed = layers

    # Missing files everywhere -> empty set.
    assert ipc.attach_cc_inbound(str(cc), str(cwd)) == set()

    # User "accept" (including UTF-8 BOM from Windows tools) -> {"accept"}.
    (cc / "settings.json").write_bytes(b"\xef\xbb\xbf" + json.dumps({"crossSessionInbound": "accept"}).encode("utf-8"))
    assert ipc.attach_cc_inbound(str(cc), str(cwd)) == {"accept"}

    # Project "accept" is ignored; user layer removed -> empty set.
    (cc / "settings.json").unlink()
    (cwd / ".claude").mkdir()
    (cwd / ".claude" / "settings.json").write_text(json.dumps({"crossSessionInbound": "accept"}), encoding="utf-8")
    assert ipc.attach_cc_inbound(str(cc), str(cwd)) == set()

    # Project "hold" counts -> {"hold"}.
    (cwd / ".claude" / "settings.json").write_text(json.dumps({"crossSessionInbound": "hold"}), encoding="utf-8")
    assert ipc.attach_cc_inbound(str(cc), str(cwd)) == {"hold"}

    # Managed "refuse" counts -> {"hold", "refuse"}.
    managed.write_text(json.dumps({"crossSessionInbound": "refuse"}), encoding="utf-8")
    assert ipc.attach_cc_inbound(str(cc), str(cwd)) == {"hold", "refuse"}

    # Managed "accept" alone -> {"accept"}.
    (cwd / ".claude" / "settings.json").unlink()
    managed.write_text(json.dumps({"crossSessionInbound": "accept"}), encoding="utf-8")
    assert ipc.attach_cc_inbound(str(cc), str(cwd)) == {"accept"}


def test_attach_cc_inbound_enotdir_ignored_like_missing(layers):
    cc, cwd, _managed = layers
    # .claude is a regular file, so .claude/settings.json raises ENOTDIR.
    (cwd / ".claude").write_text("not a dir", encoding="utf-8")
    assert ipc.attach_cc_inbound(str(cc), str(cwd)) == set()
