"""#2970: Ctrl-C edges in _MeshCellsLock._enter, _ipc_write_private, and Windows deploy task rollback."""
from __future__ import annotations

import os
import sys

import pytest

from tests._builders import load_python_module


def _amdx():
    return load_python_module("cli/amdx.py", "amdx_ctrl_c_2970")


def test_ipc_write_private_cleans_temp_file_on_interrupt_after_open(tmp_path, monkeypatch):
    m = _amdx()
    monkeypatch.setattr(m, "pf_win", lambda: False)
    target = str(tmp_path / "secret.json")

    orig_fdopen = os.fdopen

    def boom_fdopen(fd, *a, **kw):
        raise KeyboardInterrupt()

    monkeypatch.setattr(os, "fdopen", boom_fdopen)
    with pytest.raises(KeyboardInterrupt):
        m._ipc_write_private(target, '{"k": "v"}')
    monkeypatch.setattr(os, "fdopen", orig_fdopen)

    assert list(tmp_path.iterdir()) == []


def test_mesh_cells_lock_releases_fd_on_interrupt_after_pf_lock(tmp_path, monkeypatch):
    m = _amdx()
    monkeypatch.setattr(m, "_state_home", lambda: str(tmp_path))
    monkeypatch.setattr(m, "_mesh_cells_list_path", lambda: str(tmp_path / "cells.json"))
    monkeypatch.setattr(m, "_ipc_secure_dir", lambda *_a, **_kw: None)

    orig_pf_lock = m.pf_lock
    opened_fds = []
    closed_fds = []
    orig_close = os.close

    def track_lock(fd):
        opened_fds.append(fd)
        orig_pf_lock(fd)
        # Inject KeyboardInterrupt on the next line (before depth increment)
        def _trace(frame, event, arg):
            if event == "line" and frame.f_code.co_name == "_enter":
                sys.settrace(None)
                raise KeyboardInterrupt()
            return _trace
        sys.settrace(_trace)
        f = sys._getframe(1)
        f.f_trace = _trace

    def track_close(fd):
        closed_fds.append(fd)
        return orig_close(fd)

    monkeypatch.setattr(m, "pf_lock", track_lock)
    monkeypatch.setattr(os, "close", track_close)

    try:
        with pytest.raises(KeyboardInterrupt):
            with m._MeshCellsLock():
                pass
    finally:
        sys.settrace(None)

    assert opened_fds and opened_fds[0] in closed_fds
    assert m._MESH_CELLS_LOCK_DEPTH[0] == 0
    # Re-acquiring the lock must not hang
    monkeypatch.setattr(m, "pf_lock", orig_pf_lock)
    monkeypatch.setattr(os, "close", orig_close)
    with m._MeshCellsLock():
        assert m._MESH_CELLS_LOCK_DEPTH[0] == 1
    assert m._MESH_CELLS_LOCK_DEPTH[0] == 0


def test_deploy_undo_unregisters_windows_task(monkeypatch):
    m = _amdx()
    unregistered = []
    monkeypatch.setattr(m, "_deploy_unregister_task", lambda name: unregistered.append(name) or {"ok": True})
    monkeypatch.setattr(m, "_deploy_uninstall_version", lambda *_a, **_kw: None)
    monkeypatch.setattr(m, "_deploy_remove_new_dirs", lambda *_a, **_kw: None)

    state = {"task": "my-cell", "undone": False}
    m._deploy_undo(state, {})
    assert unregistered == ["my-cell"]
    # Idempotent: second undo does not call again
    m._deploy_undo(state, {})
    assert unregistered == ["my-cell"]
