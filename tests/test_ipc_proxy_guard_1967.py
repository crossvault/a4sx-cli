"""Regression test for #1967: macOS live_socks resolves /tmp, not /tmp/cc-socks."""
from __future__ import annotations

import importlib.util
import os
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROXY = ROOT / "cli" / "ipc_proxy.py"
spec = importlib.util.spec_from_file_location("ipc_proxy_guard_1967", PROXY)
ipc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipc)


def test_macos_guard_isolation_does_not_follow_planted_tmp_cc_socks_link(tmp_path, monkeypatch, capsys):
    import shutil
    import tempfile

    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / ipc.OVERLAY_MARKER).write_text("I" + "a" * 43, encoding="utf-8")
    state = tmp_path / "state"
    state.mkdir()
    short = pathlib.Path(tempfile.mkdtemp(prefix="g1967-", dir="/tmp"))
    try:
        rt_evil = short / "rt"
        rt_evil.mkdir()
        (rt_evil / ipc.HRUN_MARKER).write_text("", encoding="utf-8")

        real_rp = os.path.realpath

        def fake_realpath(path):
            if path == "/tmp":
                return "/private/tmp"
            if path == "/tmp/cc-socks":
                return str(rt_evil / "cc-socks")
            return real_rp(path)

        monkeypatch.setattr(ipc, "pf_mac", lambda: True)
        monkeypatch.setattr(os.path, "realpath", fake_realpath)
        monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)

        # Planted link target at /tmp/cc-socks must NOT be added to live_socks.
        got_cfg, got_rt = ipc.guard_isolation(str(cfg), str(rt_evil), str(state), "I" + "a" * 43)
        assert got_cfg == real_rp(str(cfg)) and got_rt == real_rp(str(rt_evil))

        # Real /private/tmp/cc-socks MUST be refused as a live Claude Code socket dir.
        monkeypatch.setattr(os.path, "realpath", lambda p: "/private/tmp" if p == "/tmp" else (
            "/private/tmp/cc-socks" if p == os.path.join(str(rt_evil), "cc-socks") else real_rp(p)))
        with pytest.raises(SystemExit) as ei:
            ipc.guard_isolation(str(cfg), str(rt_evil), str(state), "I" + "a" * 43)
        assert ei.value.code == ipc.EXIT_GUARD
        assert "live Claude Code socket dir" in capsys.readouterr().err
    finally:
        shutil.rmtree(short, ignore_errors=True)
