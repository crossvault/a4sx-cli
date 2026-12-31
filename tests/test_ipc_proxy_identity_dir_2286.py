"""Regression tests for #2286: ensure_identity checks/tightens its parent folder after pf_makedirs_private."""
from __future__ import annotations

import importlib.util
import os
import pathlib
import stat

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROXY = ROOT / "cli" / "ipc_proxy.py"
spec = importlib.util.spec_from_file_location("ipc_proxy_identity_dir_2286", PROXY)
ipc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipc)


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits")
def test_ensure_identity_tightens_existing_wider_dir_posix(tmp_path):
    d = tmp_path / "agent"
    d.mkdir(mode=0o755)
    os.chmod(d, 0o755)
    ident_path = d / "identity.json"
    ident = ipc.ensure_identity(str(ident_path), "alice", None)
    assert ident["name"] == "alice"
    assert stat.S_IMODE(os.lstat(d).st_mode) == 0o700


def test_ensure_identity_refuses_unprivate_dir_on_windows(tmp_path, monkeypatch):
    d = tmp_path / "agent"
    d.mkdir()
    ident_path = d / "identity.json"
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    monkeypatch.setattr(ipc, "pf_makedirs_private", lambda _p: None)
    monkeypatch.setattr(ipc, "pf_owned_private", lambda _p, _st=None: False)
    with pytest.raises(SystemExit) as ei:
        ipc.ensure_identity(str(ident_path), "alice", None)
    assert ei.value.code == ipc.EXIT_CONFIG
    assert not ident_path.exists()
