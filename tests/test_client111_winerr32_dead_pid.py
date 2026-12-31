"""Tests for client 1.1.1 Windows WinError 32 unlink retry, startup sweep, Windows PID liveness, and unreachable-cell wording."""
import ctypes
import json
import os
import sys
import types
import pytest

from tests.test_local_mode_p2_launch import amdx
from tests.test_ipc_proxy_delivery_2130 import ipc

PIPE_DEAD = r"\\.\pipe\LOCAL\cc-msg-" + "1" * 32
PIPE_LIVE = r"\\.\pipe\LOCAL\cc-msg-" + "2" * 32


def _make_winerror32(path="locked.json"):
    e = PermissionError(13, "The process cannot access the file because it is being used by another process", path)
    e.winerror = 32
    return e


def _fake_kernel32(pid_states):
    """Build a fake ctypes.windll.kernel32 where pid_states[pid] is:
      - ("alive", None): OpenProcess returns handle, GetExitCodeProcess writes 259 (STILL_ACTIVE)
      - ("exited", code): OpenProcess returns handle, GetExitCodeProcess writes code (!= 259)
      - ("err", err_code): OpenProcess returns 0, GetLastError returns err_code
    """
    calls = []
    handles = {}
    next_h = [100]
    last_err = [0]

    class FakeK32:
        def OpenProcess(self, access, inherit, pid):
            calls.append(("OpenProcess", access, inherit, pid))
            st = pid_states.get(pid, ("err", 87))
            if st[0] == "err":
                last_err[0] = st[1]
                return 0
            h = next_h[0]
            next_h[0] += 1
            handles[h] = st
            last_err[0] = 0
            return h

        def GetLastError(self):
            return last_err[0]

        def GetExitCodeProcess(self, h, ptr):
            st = handles[h]
            code_val = 259 if st[0] == "alive" else st[1]
            # ctypes.byref(c_uint32) exposes ._obj in CPython
            ptr._obj.value = code_val
            return 1

        def CloseHandle(self, h):
            calls.append(("CloseHandle", h))
            handles.pop(h, None)
            return 1

    return FakeK32(), calls, handles


@pytest.mark.parametrize("mod", [amdx, ipc])
def test_pf_win_pid_alive_uses_kernel32_never_os_kill(monkeypatch, mod):
    k32, calls, handles = _fake_kernel32({
        101: ("alive", None),
        102: ("exited", 0),
        103: ("err", 5),    # ERROR_ACCESS_DENIED -> alive
        104: ("err", 87),   # ERROR_INVALID_PARAMETER -> dead
        105: ("err", 0),    # 0 -> dead
    })
    monkeypatch.setattr(ctypes, "windll", types.SimpleNamespace(kernel32=k32), raising=False)
    monkeypatch.setattr(os, "kill", lambda *a, **k: pytest.fail("os.kill must NEVER be called on Windows"))

    assert mod.pf_win_pid_alive(101) is True
    assert mod.pf_win_pid_alive(102) is False
    assert mod.pf_win_pid_alive(103) is True
    assert mod.pf_win_pid_alive(104) is False
    assert mod.pf_win_pid_alive(105) is False
    assert mod.pf_win_pid_alive(0) is False
    assert mod.pf_win_pid_alive(-5) is False
    assert mod.pf_win_pid_alive(True) is False
    # All opened handles were closed cleanly
    assert handles == {}
    # Verify PROCESS_QUERY_LIMITED_INFORMATION (0x1000) was passed
    open_calls = [c for c in calls if c[0] == "OpenProcess"]
    assert all(c[1] == 0x1000 and c[2] is False for c in open_calls)


@pytest.mark.parametrize("dead_pid,live_pid", [(1000, 2000), (9000, 2000)])
def test_grok_mesh_peers_and_send_pick_living_over_dead_both_pid_orders(tmp_path, monkeypatch, dead_pid, live_pid):
    """Explicit RED->GREEN test: dead and living entry for the same peer in BOTH PID orders
    (dead_pid < live_pid AND dead_pid > live_pid); living entry wins and message arrives once."""
    cfg, run = tmp_path / "cfg", tmp_path / "run"
    sess = cfg / "sessions"
    sess.mkdir(parents=True)
    run.mkdir(parents=True)

    (sess / f"{dead_pid}.json").write_text(json.dumps({
        "pid": dead_pid, "name": "build", "messagingSocketPath": PIPE_DEAD,
        "cwd": f"{amdx.GROK_MESH_MIRROR_CWD}/build", "startedAt": 2000, "updatedAt": 2000,
    }))
    (sess / f"{live_pid}.json").write_text(json.dumps({
        "pid": live_pid, "name": "build", "messagingSocketPath": PIPE_LIVE,
        "cwd": f"{amdx.GROK_MESH_MIRROR_CWD}/build", "startedAt": 1000, "updatedAt": 1000,
    }))
    token = "a" * 32
    (sess / f"{live_pid}.{amdx._gmm_key_hash(PIPE_LIVE)}.key").write_text(json.dumps({"peerToken": token}))

    k32, _, _ = _fake_kernel32({
        dead_pid: ("exited", 1),
        live_pid: ("alive", None),
    })
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(ctypes, "windll", types.SimpleNamespace(kernel32=k32), raising=False)
    monkeypatch.setattr(os, "kill", lambda *a, **k: pytest.fail("os.kill must NEVER be called on Windows"))

    peers = amdx._grok_mesh_peers(str(cfg), str(run))
    assert peers == {"build": PIPE_LIVE}

    delivered = []

    class FakePipe:
        def __init__(self, pipe, pid):
            self.pipe, self.pid, self.buf, self.closed = pipe, pid, b"", False

        def write(self, data):
            self.buf += bytes(data)
            return len(data)

        def close(self):
            self.closed = True

    def fake_open(pipe, pid):
        fp = FakePipe(pipe, pid)
        delivered.append(fp)
        return fp

    monkeypatch.setattr(amdx, "_gmm_pipe_open", fake_open)
    out = amdx._grok_mesh_send(str(cfg), str(run), "win1", "build", "hello live peer", "own")
    assert out == amdx.GROK_MESH_TEXT_SENT.format(to="build")
    assert len(delivered) == 1
    assert delivered[0].pipe == PIPE_LIVE
    assert delivered[0].pid == live_pid
    assert b"hello live peer" in delivered[0].buf


def test_unlink_if_ino_retries_on_winerror32_and_recovers(tmp_path, monkeypatch):
    rec = tmp_path / "1234.json"
    rec.write_text("{}")
    ino = os.stat(rec).st_ino

    attempts = [0]
    sleeps = []
    real_unlink = os.unlink

    def flaky_unlink(path):
        attempts[0] += 1
        if attempts[0] < 3:
            raise _make_winerror32(path)
        return real_unlink(path)

    monkeypatch.setattr(os, "unlink", flaky_unlink)
    monkeypatch.setattr(ipc, "_unlink_retry_sleep", lambda d: sleeps.append(d))

    ipc.unlink_if_ino(str(rec), ino)
    assert not rec.exists()
    assert attempts[0] == 3
    assert len(sleeps) == 2


def test_unlink_mirror_files_removes_key_even_when_json_locked_winerror32(tmp_path, monkeypatch):
    """Hold <pid>.json locked (WinError 32) across all retries: retry runs, no exception escapes,
    and <pid>.<hash>.key is STILL unlinked!"""
    rec = tmp_path / "4321.json"
    key = tmp_path / "4321.deadbeef.key"
    rec.write_text("{}")
    key.write_text("{}")
    rec_ino = os.stat(rec).st_ino
    key_ino = os.stat(key).st_ino

    rec_attempts = [0]
    sleeps = []
    real_unlink = os.unlink

    def locked_json_unlink(path):
        if str(path) == str(rec):
            rec_attempts[0] += 1
            raise _make_winerror32(path)
        return real_unlink(path)

    monkeypatch.setattr(os, "unlink", locked_json_unlink)
    monkeypatch.setattr(ipc, "_unlink_retry_sleep", lambda d: sleeps.append(d))

    ipc._unlink_mirror_files(str(rec), rec_ino, None, None, str(key), key_ino)

    assert rec_attempts[0] == 1 + len(ipc.UNLINK_RETRY_DELAYS_S)
    assert 0.3 <= sum(sleeps) <= 0.6
    assert rec.exists()        # stayed locked
    assert not key.exists()    # .key STILL removed!


@pytest.mark.skipif(sys.platform != "win32", reason="native Windows file lock test")
def test_unlink_mirror_files_native_windows_open_handle_removes_key(tmp_path, monkeypatch):
    """On real Windows, open <pid>.json without FILE_SHARE_DELETE so OS raises real WinError 32."""
    import ctypes
    from ctypes import wintypes

    rec = tmp_path / "7777.json"
    key = tmp_path / "7777.abcd1234.key"
    rec.write_text("{}")
    key.write_text("{}")
    rec_ino = os.stat(rec).st_ino
    key_ino = os.stat(key).st_ino

    k32 = ctypes.windll.kernel32
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    GENERIC_READ = 0x80000000
    FILE_SHARE_READ = 0x00000001   # intentionally omit FILE_SHARE_DELETE (0x4)
    OPEN_EXISTING = 3
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    h = k32.CreateFileW(str(rec), GENERIC_READ, FILE_SHARE_READ, None, OPEN_EXISTING, 0, None)
    assert h != INVALID_HANDLE_VALUE
    try:
        sleeps = []
        monkeypatch.setattr(ipc, "_unlink_retry_sleep", lambda d: sleeps.append(d))
        ipc._unlink_mirror_files(str(rec), rec_ino, None, None, str(key), key_ino)
        assert len(sleeps) == len(ipc.UNLINK_RETRY_DELAYS_S)
        assert rec.exists()
        assert not key.exists()
    finally:
        k32.CloseHandle(h)


def test_sweep_dead_sessions_removes_dead_and_recycled_keeps_live_and_foreign(tmp_path, monkeypatch):
    sess = tmp_path / "sessions"
    sess.mkdir()

    # 1. Dead mirror (.json + .key) -> both swept
    dead_pid = 5001
    (sess / f"{dead_pid}.json").write_text(json.dumps({
        "pid": dead_pid, "name": "oldpeer", "cwd": f"{ipc.MIRROR_CWD}/oldpeer", "procStart": "111"
    }))
    (sess / f"{dead_pid}.aaaa1111.key").write_text(json.dumps({"peerToken": "t", "procStartFt": "111"}))

    # 2. Live mirror (.json + .key, matching start time) -> both kept
    live_pid = 5002
    (sess / f"{live_pid}.json").write_text(json.dumps({
        "pid": live_pid, "name": "livepeer", "cwd": f"{ipc.MIRROR_CWD}/livepeer", "procStart": "222"
    }))
    (sess / f"{live_pid}.bbbb2222.key").write_text(json.dumps({"peerToken": "t", "procStartFt": "222"}))

    # 3. PID-recycled mirror (.json + .key: PID is alive, but live start time differs from recorded) -> both swept
    recycled_pid = 5003
    (sess / f"{recycled_pid}.json").write_text(json.dumps({
        "pid": recycled_pid, "name": "stalepeer", "cwd": f"{ipc.MIRROR_CWD}/stalepeer", "procStart": "333"
    }))
    (sess / f"{recycled_pid}.cccc3333.key").write_text(json.dumps({"peerToken": "t", "procStartFt": "333"}))

    # 4. Foreign non-mirror .json (dead PID, cwd not MIRROR_CWD) -> left untouched
    foreign_pid = 5004
    (sess / f"{foreign_pid}.json").write_text(json.dumps({
        "pid": foreign_pid, "name": "other", "cwd": "/tmp/user-project", "procStart": "444"
    }))

    # 5. Dead mirror whose .json hits WinError 32 -> its .key is STILL swept
    locked_pid = 5005
    locked_json = sess / f"{locked_pid}.json"
    locked_key = sess / f"{locked_pid}.dddd5555.key"
    locked_json.write_text(json.dumps({
        "pid": locked_pid, "name": "lockedpeer", "cwd": f"{ipc.MIRROR_CWD}/lockedpeer", "procStart": "555"
    }))
    locked_key.write_text(json.dumps({"peerToken": "t", "procStartFt": "555"}))

    k32, _, _ = _fake_kernel32({
        dead_pid: ("exited", 0),
        live_pid: ("alive", None),
        recycled_pid: ("alive", None),
        foreign_pid: ("exited", 0),
        locked_pid: ("exited", 0),
    })
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    monkeypatch.setattr(ctypes, "windll", types.SimpleNamespace(kernel32=k32), raising=False)
    monkeypatch.setattr(ipc, "proc_start", lambda p: {live_pid: "222", recycled_pid: "999"}[p])
    monkeypatch.setattr(ipc, "_unlink_retry_sleep", lambda d: None)

    real_unlink = os.unlink
    monkeypatch.setattr(os, "unlink", lambda p: (_ for _ in ()).throw(_make_winerror32(p))
                        if str(p) == str(locked_json) else real_unlink(p))

    removed = ipc.sweep_dead_sessions(str(sess))
    assert f"{dead_pid}.json" in removed and f"{dead_pid}.aaaa1111.key" in removed
    assert f"{recycled_pid}.json" in removed and f"{recycled_pid}.cccc3333.key" in removed
    assert f"{locked_pid}.dddd5555.key" in removed
    assert not (sess / f"{dead_pid}.json").exists()
    assert not (sess / f"{dead_pid}.aaaa1111.key").exists()
    assert (sess / f"{live_pid}.json").exists()
    assert (sess / f"{live_pid}.bbbb2222.key").exists()
    assert not (sess / f"{recycled_pid}.json").exists()
    assert not (sess / f"{recycled_pid}.cccc3333.key").exists()
    assert (sess / f"{foreign_pid}.json").exists()
    assert locked_json.exists()
    assert not locked_key.exists()


def test_unreachable_cell_message_when_only_dead_record_or_pipe_not_found(tmp_path, monkeypatch):
    """When there is genuinely no living peer process for the target cell, report clearly that it can't be
    reached and has to be started again (NOT FileNotFoundError; try again in a moment)."""
    cfg, run = tmp_path / "cfg", tmp_path / "run"
    sess = cfg / "sessions"
    sess.mkdir(parents=True)
    run.mkdir(parents=True)

    # Case 1: Only a dead <pid>.json exists for "build"
    dead_pid = 8001
    (sess / f"{dead_pid}.json").write_text(json.dumps({
        "pid": dead_pid, "name": "build", "messagingSocketPath": PIPE_DEAD,
        "cwd": f"{amdx.GROK_MESH_MIRROR_CWD}/build",
    }))
    k32, _, _ = _fake_kernel32({dead_pid: ("exited", 0)})
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(ctypes, "windll", types.SimpleNamespace(kernel32=k32), raising=False)

    out1 = amdx._grok_mesh_send(str(cfg), str(run), "win1", "build", "hi", "own")
    assert "not sent:" in out1
    assert "can't be reached" in out1
    assert "started again" in out1
    assert "FileNotFoundError" not in out1
    assert "try again in a moment" not in out1

    # Case 2: Process dies / pipe stays FileNotFoundError across bounded retry
    live_pid = 8002
    (sess / f"{live_pid}.json").write_text(json.dumps({
        "pid": live_pid, "name": "build", "messagingSocketPath": PIPE_LIVE,
        "cwd": f"{amdx.GROK_MESH_MIRROR_CWD}/build",
    }))
    (sess / f"{live_pid}.{amdx._gmm_key_hash(PIPE_LIVE)}.key").write_text(json.dumps({"peerToken": "b" * 32}))
    k32_2, _, _ = _fake_kernel32({dead_pid: ("exited", 0), live_pid: ("alive", None)})
    monkeypatch.setattr(ctypes, "windll", types.SimpleNamespace(kernel32=k32_2), raising=False)
    monkeypatch.setattr(amdx, "_gmm_pipe_retry_sleep", lambda d: None)
    monkeypatch.setattr(amdx, "_gmm_pipe_open", lambda pipe, pid: (_ for _ in ()).throw(FileNotFoundError(pipe)))

    out2 = amdx._grok_mesh_send(str(cfg), str(run), "win1", "build", "hi", "own")
    assert "not sent:" in out2
    assert "can't be reached" in out2
    assert "started again" in out2
    assert "FileNotFoundError" not in out2
    assert "try again in a moment" not in out2


def test_sweep_dead_sessions_key_own_live_procstart_survives_stale_json(tmp_path, monkeypatch):
    """Fix #3a: A <pid>.*.key with its own live procStartFt survives even when a stale <pid>.json with the
    same PID is dead and swept; a <pid>.*.key without its own start time falls back to the .json verdict."""
    sess = tmp_path / "sessions"
    sess.mkdir()
    pid = 6001
    # Stale .json has old start time "111" while live process has start time "999" -> .json is dead
    stale_json = sess / f"{pid}.json"
    stale_json.write_text(json.dumps({
        "pid": pid, "name": "peer", "cwd": f"{ipc.MIRROR_CWD}/peer", "procStart": "111",
    }))
    # Live .key for the recycled process has its own matching procStartFt "999" -> MUST survive!
    live_key = sess / f"{pid}.live9999.key"
    live_key.write_text(json.dumps({"peerToken": "t-live", "procStartFt": "999"}))
    # Legacy .key without start time -> falls back to stale .json verdict -> swept
    legacy_key = sess / f"{pid}.old0000.key"
    legacy_key.write_text(json.dumps({"peerToken": "t-old"}))

    k32, _, _ = _fake_kernel32({pid: ("alive", None)})
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    monkeypatch.setattr(ctypes, "windll", types.SimpleNamespace(kernel32=k32), raising=False)
    monkeypatch.setattr(ipc, "proc_start", lambda p: "999" if p == pid else None)
    monkeypatch.setattr(ipc, "_unlink_retry_sleep", lambda d: None)

    removed = ipc.sweep_dead_sessions(str(sess))
    assert f"{pid}.json" in removed
    assert f"{pid}.old0000.key" in removed
    assert f"{pid}.live9999.key" not in removed
    assert not stale_json.exists()
    assert not legacy_key.exists()
    assert live_key.exists()
