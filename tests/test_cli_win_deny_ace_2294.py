"""#2294: Windows deny ACE on an a4sx-owned cell file must not loop between folder-check refusal
and `a4sx doctor --fix-permissions`: remove the current user's deny ACE and retry, or print the
exact `icacls "<path>" /remove:d <user>` command when removal is refused."""
from __future__ import annotations

import errno
import types

from cli import amdx


def test_private_walk_removes_user_deny_ace_and_retries(tmp_path, monkeypatch):
    top = tmp_path / "cell01"
    top.mkdir()
    blocked = top / "transcript.jsonl"
    blocked.write_text("{}", encoding="utf-8")

    monkeypatch.setenv("USERNAME", "alice")
    denied = {str(blocked)}
    removed_calls = []

    def fake_setter(path: str, is_dir: bool) -> None:
        if path in denied:
            raise PermissionError(errno.EACCES, "Access is denied", path)

    def fake_remove_deny(path: str):
        removed_calls.append(path)
        denied.discard(path)
        return True, None

    res = amdx._a4sx_private_walk(str(top), setter=fake_setter, remove_deny=fake_remove_deny)
    assert res["failed"] == []
    assert res["fixed"] == 2
    assert removed_calls == [str(blocked)]


def test_private_walk_prints_exact_icacls_command_when_deny_removal_refused(tmp_path, monkeypatch):
    top = tmp_path / "cell02"
    top.mkdir()
    blocked = top / "transcript.jsonl"
    blocked.write_text("{}", encoding="utf-8")

    monkeypatch.setenv("USERNAME", "alice")

    def fake_setter(path: str, is_dir: bool) -> None:
        if path == str(blocked):
            raise PermissionError(errno.EACCES, "Access is denied", path)

    def fake_remove_deny_refused(path: str):
        return False, "Access is denied"

    res = amdx._a4sx_private_walk(str(top), setter=fake_setter, remove_deny=fake_remove_deny_refused)
    assert len(res["failed"]) == 1
    failed_path, why = res["failed"][0]
    assert failed_path == str(blocked)
    assert f'icacls "{blocked}" /remove:d alice' in why
    assert "future starts will keep refusing" in why


def test_remove_user_deny_ace_helper_invokes_icacls_for_current_user_only(tmp_path):
    seen = []

    def fake_runner(argv):
        seen.append(argv)
        return types.SimpleNamespace(returncode=0, stdout="processed 1 file", stderr="")

    ok, err = amdx._pf_win_remove_user_deny_ace(str(tmp_path / "f"), user="bob", runner=fake_runner)
    assert ok is True and err is None
    assert seen == [["icacls", str(tmp_path / "f"), "/remove:d", "bob"]]


def test_has_user_deny_ace_detects_only_current_user_deny():
    sid_me = "S-1-5-21-1001"
    sid_other = "S-1-5-21-1002"
    assert amdx._pf_win_has_user_deny_ace((sid_me, [(1, sid_me)]), user_sid=sid_me) is True
    assert amdx._pf_win_has_user_deny_ace((sid_me, [(0, sid_me)]), user_sid=sid_me) is False
    assert amdx._pf_win_has_user_deny_ace((sid_me, [(1, sid_other)]), user_sid=sid_me) is False
