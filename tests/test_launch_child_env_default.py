import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
import amdx  # noqa: E402


class _FakeProc:
    pid = 42424

    def kill(self):
        pass

    def wait(self):
        return 0


def _capture_pftree_env(monkeypatch, *, is_win: bool, env):
    captured = {}

    def fake_popen(argv, **kw):
        captured["env"] = kw.get("env")
        return _FakeProc()

    monkeypatch.setattr(amdx, "pf_win", lambda: is_win)
    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(amdx, "_pf_win_job_new", lambda proc, breakaway_ok: (None, None))
    monkeypatch.setattr(amdx, "_pf_win_resume", lambda proc: 0)
    amdx._PfTree.popen(["dummy.cmd"], env=env)
    return captured["env"]


def test_pftree_popen_sets_default_on_windows_when_absent(monkeypatch):
    caller_env = {"PATH": r"C:\Windows\System32"}
    got = _capture_pftree_env(monkeypatch, is_win=True, env=caller_env)
    assert got["NoDefaultCurrentDirectoryInExePath"] == "1"
    assert "NoDefaultCurrentDirectoryInExePath" not in caller_env


def test_pftree_popen_sets_default_on_windows_when_env_none(monkeypatch):
    for k in list(os.environ):
        if k.lower() == "nodefaultcurrentdirectoryinexepath":
            monkeypatch.delenv(k, raising=False)
    got = _capture_pftree_env(monkeypatch, is_win=True, env=None)
    assert got["NoDefaultCurrentDirectoryInExePath"] == "1"


def test_pftree_popen_preserves_user_value_on_windows(monkeypatch):
    got = _capture_pftree_env(
        monkeypatch,
        is_win=True,
        env={"PATH": r"C:\Windows", "NoDefaultCurrentDirectoryInExePath": "0"},
    )
    matches = [v for k, v in got.items() if k.lower() == "nodefaultcurrentdirectoryinexepath"]
    assert matches == ["0"]


def test_pftree_popen_preserves_case_variant_on_windows(monkeypatch):
    got = _capture_pftree_env(
        monkeypatch,
        is_win=True,
        env={"PATH": r"C:\Windows", "nodefaultcurrentdirectoryinexepath": ""},
    )
    matches = [v for k, v in got.items() if k.lower() == "nodefaultcurrentdirectoryinexepath"]
    assert matches == [""]


def test_pftree_popen_leaves_non_windows_unchanged(monkeypatch):
    caller_env = {"PATH": "/usr/bin"}
    got = _capture_pftree_env(monkeypatch, is_win=False, env=caller_env)
    assert not any(k.lower() == "nodefaultcurrentdirectoryinexepath" for k in got)
