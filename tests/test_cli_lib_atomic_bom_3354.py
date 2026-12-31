"""#3354: amdx.json atomic private save, UTF-8 BOM read, FIFO/bounded read, clean refusal text, and Windows lock sharing.

Covers:
1. BOM'd amdx.json (b"\xef\xbb\xbf" + ...) loads cleanly and returns the saved server base.
2. Broken/empty/non-object/non-string-base amdx.json fails closed with SystemExit and the exact texts-M2-3
   wording (no traceback, never silently returns default production base).
3. FIFO at amdx.json never hangs (_load_lib, _signin_base, _rewrite_legacy_base), and >1 MiB amdx.json is bounded.
4. Failed _save_lib (monkeypatched os.replace or fsync error) leaves the previous amdx.json intact and leaves no temp file.
5. Normal _save_lib writes a private file (0600 on POSIX) without a BOM.
6. Windows first lock: _pf_win_create_file(path, share=True) passes FILE_SHARE_READ | FILE_SHARE_WRITE to CreateFileW,
   and _MeshCellsLock creates shared + retries ERROR_SHARING_VIOLATION (32) as busy instead of failing hard.
"""
from __future__ import annotations

import errno
import json
import os
import pathlib
import stat
import sys
import threading
import types

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_lib_atomic_bom_3354", cache=False)
BOM = b"\xef\xbb\xbf"


@pytest.fixture
def lib_path(tmp_path, monkeypatch):
    cfg = tmp_path / "cfg"
    cfg.mkdir(mode=0o700)
    p = cfg / "amdx.json"
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "LIB_FILE", str(p))
    monkeypatch.setattr(amdx, "_LIB_NOT_FILE_SAID", [])
    monkeypatch.delenv("A4SX_BASE", raising=False)
    monkeypatch.delenv("AGENT_MDX_BASE", raising=False)
    return p


def _expected_broken_msg(lib_path: pathlib.Path) -> str:
    fix = amdx.BASE_TEXT_SAVED_FIX_LOGIN.format(prog=amdx.PROG, default=amdx.DEFAULT_BASE)
    return (f"{amdx.PROG}: {amdx._tilde(str(lib_path))} can't be used as your saved server setting "
            f"(it must be a JSON object with the server address as text in \"base\"). "
            f"Nothing was sent. To fix it, {fix}.")


def test_bom_amdx_json_loads_saved_server_base(lib_path):
    raw = BOM + json.dumps({"base": "https://staging.example.test"}).encode("utf-8")
    lib_path.write_bytes(raw)
    assert amdx._load_lib()["base"] == "staging.example.test"
    assert amdx._signin_base() == "staging.example.test"


@pytest.mark.parametrize("payload", [
    b"",
    BOM,
    b"   \n",
    BOM + b"   \n",
    b"{not-json",
    b"\xff\xfe",
    b"[]",
    b"null",
    b'"just-a-string"',
    b'{"base": 123}',
    b'{"base": ["staging.example.test"]}',
    b'{"base": true}',
    b'{"base": {"host": "staging.example.test"}}',
])
def test_broken_or_empty_amdx_json_refused_with_exact_text(lib_path, payload):
    lib_path.write_bytes(payload)
    with pytest.raises(SystemExit) as ei:
        amdx._load_lib()
    assert ei.value.code == _expected_broken_msg(lib_path)


@pytest.mark.parametrize("payload", [
    b"",
    b"{x",
    b"[]",
    b"\xff\xfe",
    b'{"base": 123}',
    b'{"base": false}',
])
def test_mesh_session_refuses_broken_amdx_json_even_with_apex_base_env(lib_path, monkeypatch, payload):
    """#3357 S1: with broken amdx.json and A4SX_BASE set to apex, _mesh_session refuses with LIB_TEXT_BROKEN
    and never hands out the stored sign-in."""
    sess = lib_path.parent / "session"
    sess.write_text("stored-secret-token\n", encoding="utf-8")
    monkeypatch.setattr(amdx, "SESSION_FILE", str(sess))
    monkeypatch.delenv("A4SX_SESSION", raising=False)
    monkeypatch.delenv("AGENT_MDX_SESSION", raising=False)
    monkeypatch.setenv("A4SX_BASE", amdx.DEFAULT_BASE)
    monkeypatch.setattr(amdx, "_MESH_BASE_ARG", None)

    lib_path.write_bytes(payload)
    with pytest.raises(SystemExit) as ei:
        amdx._mesh_session()
    assert ei.value.code == _expected_broken_msg(lib_path)


def test_mesh_session_refuses_unreadable_amdx_json_even_with_apex_base_env(lib_path, monkeypatch):
    """#3357 S1 / #3363 N3: unreadable amdx.json (OSError EACCES) refuses with LIB_TEXT_BROKEN."""
    sess = lib_path.parent / "session"
    sess.write_text("stored-secret-token\n", encoding="utf-8")
    monkeypatch.setattr(amdx, "SESSION_FILE", str(sess))
    monkeypatch.delenv("A4SX_SESSION", raising=False)
    monkeypatch.delenv("AGENT_MDX_SESSION", raising=False)
    monkeypatch.setenv("A4SX_BASE", amdx.DEFAULT_BASE)
    monkeypatch.setattr(amdx, "_MESH_BASE_ARG", None)

    lib_path.write_bytes(b'{"base": "staging.example.test"}')

    def boom_read(path, *a, **kw):
        raise PermissionError(errno.EACCES, "Permission denied", path)

    monkeypatch.setattr(amdx, "_read_regular_text", boom_read)
    with pytest.raises(SystemExit) as ei:
        amdx._mesh_session()
    assert ei.value.code == _expected_broken_msg(lib_path)


def test_oversized_amdx_json_read_is_bounded_and_refused_cleanly(lib_path):
    # > 1 MiB JSON object gets truncated at 1 << 20 bytes and refused with the exact fixed text (no traceback)
    lib_path.write_bytes(b'{"base": "staging.example.test", "pad": "' + b"a" * (1 << 20) + b'"}')
    with pytest.raises(SystemExit) as ei:
        amdx._load_lib()
    assert ei.value.code == _expected_broken_msg(lib_path)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO test")
def test_fifo_at_amdx_json_never_hangs(lib_path, capsys):
    os.mkfifo(lib_path)
    done = threading.Event()
    results = {}

    def run():
        results["load"] = amdx._load_lib()
        results["signin"] = amdx._signin_base()
        results["rewrite"] = amdx._rewrite_legacy_base(str(lib_path))
        done.set()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    assert done.wait(timeout=3.0), "reading FIFO amdx.json hung"
    assert results["load"]["base"] == amdx._norm_base(amdx.DEFAULT_BASE)
    assert results["signin"] == amdx._norm_base(amdx.DEFAULT_BASE)
    assert results["rewrite"] is False
    assert "isn't a regular file" in capsys.readouterr().err


def test_failed_save_lib_on_replace_preserves_old_file_and_cleans_temp(lib_path, monkeypatch):
    original = json.dumps({"base": "staging.example.test"}, indent=2).encode("utf-8")
    lib_path.write_bytes(original)

    def boom(src, dst):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(amdx._pf_os, "replace", boom)
    with pytest.raises(OSError, match="simulated replace failure"):
        amdx._save_lib({"base": "other.example.test"})

    assert lib_path.read_bytes() == original
    assert sorted(p.name for p in lib_path.parent.iterdir()) == ["amdx.json"]


def test_failed_save_lib_on_fsync_preserves_old_file_and_cleans_temp(lib_path, monkeypatch):
    original = json.dumps({"base": "staging.example.test"}, indent=2).encode("utf-8")
    lib_path.write_bytes(original)

    def boom(fd):
        raise OSError("simulated fsync failure")

    monkeypatch.setattr(amdx._pf_os, "fsync", boom)
    with pytest.raises(OSError, match="simulated fsync failure"):
        amdx._save_lib({"base": "other.example.test"})

    assert lib_path.read_bytes() == original
    assert sorted(p.name for p in lib_path.parent.iterdir()) == ["amdx.json"]


def test_normal_save_lib_writes_private_file_without_bom(lib_path):
    amdx._save_lib({"base": "staging.example.test"})
    raw = lib_path.read_bytes()
    assert not raw.startswith(BOM)
    assert json.loads(raw.decode("utf-8")) == {"base": "staging.example.test"}
    assert sorted(p.name for p in lib_path.parent.iterdir()) == ["amdx.json"]
    if sys.platform != "win32":
        mode = stat.S_IMODE(os.stat(lib_path).st_mode)
        assert mode == 0o600, oct(mode)


def test_win_create_file_share_mode_for_locks(monkeypatch, tmp_path):
    """#3354: _pf_win_create_file passes FILE_SHARE_READ|FILE_SHARE_WRITE when share=True, 0 by default."""
    calls = []

    class FakeK32:
        def CreateFileW(self, path, access, share_mode, sa, disp, flags, tmpl):
            calls.append((path, access, share_mode, disp))
            return 42

    fake_w = {
        "k32": FakeK32(),
        "w": types.SimpleNamespace(HANDLE=lambda v: types.SimpleNamespace(value=v)),
        "ctypes": types.SimpleNamespace(get_last_error=lambda: 0),
    }
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setitem(sys.modules, "msvcrt", types.SimpleNamespace(open_osfhandle=lambda h, f: 99))
    monkeypatch.setattr(amdx, "_pf_w32", lambda: fake_w)
    monkeypatch.setattr(amdx, "_pf_win_private_sddl", lambda is_dir: "D:P")
    monkeypatch.setattr(amdx, "_pf_win_with_sa", lambda sddl, fn: fn("sa"))

    assert amdx.pf_create_private(str(tmp_path / "secret")) == 99
    assert amdx.pf_create_private(str(tmp_path / "cells.json.lock"), share=True) == 99
    assert calls[0][2] == 0
    assert calls[1][2] == (0x1 | 0x2)   # FILE_SHARE_READ | FILE_SHARE_WRITE


def test_win_mesh_cells_lock_retries_sharing_violation_and_creates_shared(monkeypatch, tmp_path):
    """#3354 / #3357 S2: _MeshCellsLock creates shared on Windows, retries plain EACCES (winerror=None) and
    ERROR_SHARING_VIOLATION (32) as busy, caps retries at ~2s, and raises explicit ACCESS_DENIED immediately."""
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path))
    monkeypatch.setattr(amdx, "_mesh_cells_list_path", lambda: str(tmp_path / "a4sx" / "cells.json"))
    monkeypatch.setattr(amdx, "_ipc_secure_dir", lambda d, root: os.makedirs(d, exist_ok=True) or d)
    monkeypatch.setattr(amdx, "pf_lock", lambda fd, blocking=True, shared=False: None)
    clock = {"t": 100.0}
    monkeypatch.setattr(amdx.time, "monotonic", lambda: clock["t"])

    def fake_sleep(s):
        clock["t"] += s

    monkeypatch.setattr(amdx.time, "sleep", fake_sleep)

    create_calls = []
    real_open = os.open
    lock_file = tmp_path / "a4sx" / "cells.json.lock"

    # 1) First opener: pf_create_private is called with share=True
    def fake_create(path, share=False):
        create_calls.append((path, share))
        return real_open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)

    monkeypatch.setattr(amdx, "pf_create_private", fake_create)
    with amdx._MeshCellsLock():
        pass
    assert create_calls == [(str(lock_file), True)]

    # 2) Second opener hitting CPython Windows os.open sharing violation: plain PermissionError(EACCES), winerror=None
    attempts = {"n": 0}

    def fake_open_eacces(path, flags, *a, **kw):
        if path == str(lock_file) and attempts["n"] < 2:
            attempts["n"] += 1
            err = PermissionError(errno.EACCES, "Permission denied")
            assert getattr(err, "winerror", None) is None
            raise err
        return real_open(path, flags, *a, **kw)

    monkeypatch.setattr(amdx.os, "open", fake_open_eacces)
    with amdx._MeshCellsLock():
        pass
    assert attempts["n"] == 2

    # 3) Persistent EACCES hits the ~2.0s cap and raises cleanly instead of looping forever
    cap_attempts = {"n": 0}
    start_t = clock["t"]

    def fake_open_always_busy(path, flags, *a, **kw):
        cap_attempts["n"] += 1
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(amdx.os, "open", fake_open_always_busy)
    with pytest.raises(PermissionError, match="Permission denied"):
        with amdx._MeshCellsLock():
            pass
    elapsed = clock["t"] - start_t
    assert 2 <= cap_attempts["n"] <= 50
    assert 2.0 <= elapsed <= 2.5

    # 4) Explicit non-sharing PermissionError (winerror=5 ACCESS_DENIED) still raises immediately without retrying
    denied_attempts = {"n": 0}

    def fake_open_denied(path, flags, *a, **kw):
        denied_attempts["n"] += 1
        err = PermissionError(errno.EACCES, "access denied", path)
        err.winerror = 5
        raise err

    monkeypatch.setattr(amdx.os, "open", fake_open_denied)
    with pytest.raises(PermissionError, match="access denied"):
        with amdx._MeshCellsLock():
            pass
    assert denied_attempts["n"] == 1


def test_posix_mesh_cells_lock_does_not_retry_eacces(monkeypatch, tmp_path):
    """#3363 N5: on non-Windows (pf_win() == False), EACCES on os.open raises immediately without retrying."""
    monkeypatch.setattr(sys, "platform", "linux")
    assert amdx.pf_win() is False
    monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path))
    monkeypatch.setattr(amdx, "_mesh_cells_list_path", lambda: str(tmp_path / "a4sx" / "cells.json"))
    monkeypatch.setattr(amdx, "_ipc_secure_dir", lambda d, root: os.makedirs(d, exist_ok=True) or d)
    monkeypatch.setattr(amdx, "pf_lock", lambda fd, blocking=True, shared=False: None)

    sleeps = []
    monkeypatch.setattr(amdx.time, "sleep", lambda s: sleeps.append(s))

    lock_file = tmp_path / "a4sx" / "cells.json.lock"
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    lock_file.write_bytes(b"")

    real_open = os.open
    attempts = {"n": 0}

    def fake_open_eacces(path, flags, *a, **kw):
        if flags & os.O_CREAT:
            return real_open(path, flags, *a, **kw)
        attempts["n"] += 1
        raise PermissionError(errno.EACCES, "Permission denied", path)

    monkeypatch.setattr(amdx.os, "open", fake_open_eacces)
    with pytest.raises(PermissionError, match="Permission denied"):
        with amdx._MeshCellsLock():
            pass
    assert attempts["n"] == 1
    assert sleeps == []


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlink test")
def test_rewrite_legacy_base_ignores_planted_tmp_symlink_and_handles_bom(lib_path, tmp_path):
    """#3354: _rewrite_legacy_base uses pf_write_private (random O_EXCL temp), never fixed amdx.json.tmp."""
    victim = tmp_path / "victim.txt"
    victim.write_text("KEEP-ME", encoding="utf-8")
    planted = lib_path.with_name(lib_path.name + ".tmp")
    os.symlink(victim, planted)

    lib_path.write_bytes(BOM + json.dumps({"base": f"https://{amdx.LEGACY_PUBLIC_DOMAIN}/"}).encode("utf-8"))
    assert amdx._rewrite_legacy_base(str(lib_path)) is True

    assert victim.read_text(encoding="utf-8") == "KEEP-ME"
    assert planted.is_symlink()
    raw = lib_path.read_bytes()
    assert not raw.startswith(BOM)
    assert json.loads(raw.decode("utf-8")) == {"base": amdx.PUBLIC_DOMAIN}
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(lib_path).st_mode) == 0o600
