"""Regression tests for cli/amdx.py Great Reading Round 1, slice 4/10 (gr-cli-04)."""
from __future__ import annotations

import datetime
import json
import os
import pathlib
import sys
import threading
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests.test_local_mode_p2_launch import amdx  # noqa: E402

T0 = datetime.datetime(2026, 12, 9, 10, 0, tzinfo=datetime.timezone.utc).timestamp()


class _FakeConn:
    def __init__(self, data: bytes):
        self._buf = data
        self.sent = bytearray()
        self.closed = False

    def settimeout(self, _t):
        pass

    def recv(self, n):
        if not self._buf:
            return b""
        chunk, self._buf = self._buf[:n], self._buf[n:]
        return chunk

    def sendall(self, data: bytes):
        self.sent.extend(data)

    def close(self):
        self.closed = True


class _FakeLock:
    """Hooks __enter__ to simulate a concurrent state change right before status() locks."""

    def __init__(self, on_enter):
        self._real = threading.Lock()
        self._on_enter = on_enter
        self._fired = False

    def __enter__(self):
        if not self._fired:
            self._fired = True
            self._on_enter()
        self._real.acquire()
        return self

    def __exit__(self, *exc):
        self._real.release()


def _make_driver(clock_val=T0):
    now = [clock_val]
    return amdx._CStreamDriver(lambda _s: [], {}, ".", clock=lambda: now[0]), now


def test_win_launcher_fix_refuses_non_ascii_without_corrupting(monkeypatch, tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    store_py = r"C:\Users\jane\AppData\Local\Microsoft\WindowsApps\python3.exe"
    script = r"C:\Users\jane\.agent-mdx\cli\a4sx.py"
    orig = f'@"{store_py}" "{script}" %*\r\n'.encode("ascii")
    for name in ("a4sx", "amdx"):
        (bindir / f"{name}.cmd").write_bytes(orig)

    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: None)
    monkeypatch.setenv(amdx.ENV_PREFIX + "BIN_DIR", str(bindir))
    bad_py = "C:\\Users\\J\u00fcrgen\\AppData\\Local\\Programs\\Python\\Python312\\python.exe"
    monkeypatch.setattr(amdx, "_win_python_candidates", lambda: [["py"]])
    run = lambda _argv: types.SimpleNamespace(returncode=0, stdout=f"{bad_py}\n3.12\n")

    msg = amdx._win_launcher_fix(run)
    # Must NOT claim the launcher now runs bad_py, and must NOT overwrite with '?'
    assert (bindir / "a4sx.cmd").read_bytes() == orig
    assert (bindir / "amdx.cmd").read_bytes() == orig
    assert "now runs" not in (msg or "")
    assert msg is not None and bad_py in msg and "Nothing was changed." in msg


def test_ipc_win_link_removes_dangling_dir_link_with_rmdir(monkeypatch, tmp_path):
    src = tmp_path / "new_projects"
    src.mkdir()
    dst = tmp_path / "overlay_projects"
    # Simulate a dangling Windows directory junction/symlink: lstat reports FILE_ATTRIBUTE_DIRECTORY (0x10),
    # while os.path.isdir (which follows the link) returns False.
    calls = []

    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_ipc_win_linked", lambda _s, _d: False)
    monkeypatch.setattr(amdx, "_ipc_win_is_link", lambda p: p == str(dst))
    orig_lstat = os.lstat

    def fake_lstat(p):
        if str(p) == str(dst):
            return types.SimpleNamespace(st_mode=0o120777, st_file_attributes=0x410)
        return orig_lstat(p)

    monkeypatch.setattr(amdx.os, "lstat", fake_lstat)
    monkeypatch.setattr(amdx.os.path, "isdir", lambda p: str(p) == str(src))
    monkeypatch.setattr(amdx.os, "rmdir", lambda p: calls.append(("rmdir", str(p))))
    monkeypatch.setattr(amdx.os, "unlink", lambda p: calls.append(("unlink", str(p))))
    monkeypatch.setattr(amdx.os, "symlink", lambda s, d, target_is_directory=False: calls.append(("symlink", str(d))))

    amdx._ipc_win_link(str(src), str(dst))
    assert ("rmdir", str(dst)) in calls
    assert ("unlink", str(dst)) not in calls


def test_cstream_check_limit_keeps_known_reset_on_generic_followup():
    drv, now = _make_driver()
    known_reset = now[0] + 5 * 3600
    assert drv._check_limit("rate limit", force=True, reset_at=known_reset) is True
    assert drv.limit_known is True
    assert drv.limited_until == known_reset

    # A follow-up generic stderr line with no reset time must NOT downgrade to unknown / 30 min.
    assert drv._check_limit("You've hit your weekly limit") is True
    assert drv.limit_known is True
    assert drv.limited_until == known_reset
    assert drv.status()["resetAt"] == known_reset


def test_cstream_check_limit_and_on_result_never_clobber_signin_expired():
    drv, _now = _make_driver()
    drv.current = {"id": "m1", "text": "hi", "from": "alice"}
    assert drv._check_auth("Failed to authenticate") is True
    assert drv.auth_failed is True
    assert drv.state == "signin_expired"

    # Follow-up limit text must not overwrite signin_expired.
    assert drv._check_limit("You've hit your weekly limit") is False
    assert drv.state == "signin_expired"
    assert drv.last_error == "signin_expired"

    # Follow-up error result (e.g. 401 after stderr already fired) must not reset state to idle.
    drv._on_result({"type": "result", "is_error": True, "api_error_status": 401, "result": "API Error: 401"})
    assert drv.state == "signin_expired"
    assert drv.turns == 0


def test_cstream_status_reads_reset_under_lock():
    drv, now = _make_driver()
    drv.state = "idle"
    drv.limit_known = True
    drv.limited_until = None

    def flip_to_limited():
        drv.state = "limited"
        drv.limit_known = True
        drv.limited_until = now[0] + 3600

    drv.lock = _FakeLock(flip_to_limited)
    st = drv.status()
    assert st["state"] == "limited"
    assert st["resetKnown"] is True
    assert st["resetAt"] == now[0] + 3600


def test_cstream_control_one_handles_many_blank_lines_without_recursion_error():
    drv, _now = _make_driver()
    payload = b"\n" * 1500 + json.dumps({"jsonrpc": "2.0", "id": 1, "method": "a4sx/status"}).encode() + b"\n"
    conn = _FakeConn(payload)
    amdx._cstream_control_one(drv, conn, key=None)
    assert conn.closed
    reply = json.loads(conn.sent.decode())
    assert reply["id"] == 1 and "result" in reply


def test_cstream_control_one_handles_surrogate_auth_token_without_crash():
    drv, _now = _make_driver()
    payload = b'{"type":"auth","token":"\\ud800"}\n{"jsonrpc":"2.0","id":7,"method":"a4sx/status"}\n'
    conn = _FakeConn(payload)
    amdx._cstream_control_one(drv, conn, key="secret-key")
    assert conn.closed
    reply = json.loads(conn.sent.decode())
    assert reply["id"] == 7
    assert reply["error"]["data"]["kind"] == "refused"


def test_ipc_island_concurrent_loser_waits_for_written_id(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path))
    mesh_dir = tmp_path / "mesh"
    mesh_dir.mkdir()
    island_file = mesh_dir / "default-island"
    island_file.write_text("", encoding="utf-8")  # winner created O_EXCL file, hasn't flushed yet

    def writer():
        import time
        time.sleep(0.05)
        island_file.write_text("isl-abc123\n", encoding="utf-8")

    t = threading.Thread(target=writer, daemon=True)
    t.start()
    got = amdx._ipc_island({})
    t.join(5)
    assert got == "isl-abc123"


@pytest.mark.skipif(sys.platform == "win32", reason="an Antigravity cell that a4sx starts itself runs on Linux only; its log of approvals "
                                                    "checks the file's owner by user number, which Windows doesn't have")
def test_auto_note_inner_no_id_keeps_diff_content_and_unknown_field_keeps_call_id(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    wd = tmp_path / "wd"
    wd.mkdir()
    lines = []
    drv = types.SimpleNamespace(name="agy", own=True)
    host = amdx._AcpHost(drv, "/bin/true", {}, str(tmp_path), str(tmp_path / "s.sock"), [], logs=str(logs))
    host.auto = True
    host.workdir = str(wd)
    host.name = "c1"
    host._status = lines.append
    host.kill_group = lambda: None

    # 1. no-id report carrying diff content must preserve /etc/passwd in approvals.jsonl
    host._auto_note({
        "sessionUpdate": "tool_call",
        "kind": "edit",
        "title": "edit",
        "content": [{"type": "diff", "path": "/etc/passwd", "newText": "x"}],
        "status": "completed",
    })
    rows = [json.loads(r) for r in (logs / "approvals.jsonl").read_text().splitlines()]
    assert rows[-1]["why"] == "no-id"
    assert "/etc/passwd" in rows[-1]["paths"]

    # 2. unknown-field-report carrying valid toolCallId must preserve call id in approvals.jsonl
    host2 = amdx._AcpHost(drv, "/bin/true", {}, str(tmp_path), str(tmp_path / "s2.sock"), [], logs=str(logs))
    host2.auto = True
    host2.workdir = str(wd)
    host2.name = "c1"
    host2._status = lines.append
    host2.kill_group = lambda: None
    host2._auto_note({
        "sessionUpdate": "tool_call",
        "toolCallId": "tc-unk-1",
        "kind": "other",
        "title": "x",
        "unexpectedField": 123,
        "status": "completed",
    })
    rows2 = [json.loads(r) for r in (logs / "approvals.jsonl").read_text().splitlines()]
    assert rows2[-1]["why"] == "unknown-field-report"
    assert rows2[-1]["call"] == "tc-unk-1"
