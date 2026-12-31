"""#1692 native Windows: the portability layer shared by cli/amdx.py and cli/ipc_proxy.py, the Windows branches
of the CLI and the proxy, and /install.ps1. The Windows branches run here on Linux
with sys.platform switched to "win32" and the few Win32 primitives (ACL reads/writes, the Winsock AF_UNIX
calls, msvcrt.locking) replaced by fakes; what only a real Windows PC can show
has to be tried there. The POSIX branches run for real."""
from __future__ import annotations

import asyncio
import io
import threading
import errno
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name, rel):
    return load_python_module(ROOT / rel, name, cache=False)


amdx = _load("amdx_cli_windows_native", "cli/amdx.py")
REAL_REPAIR_DIR = amdx._pf_win_repair_dir
REAL_SET_ITEM = amdx._pf_win_set_private_item
ipc = _load("ipc_proxy_windows_native", "cli/ipc_proxy.py")

ME = "S-1-5-21-1111-2222-3333-1001"
OTHER = "S-1-5-21-1111-2222-3333-1002"
EVERYONE = "S-1-1-0"
FA = 0x1F01FF
MESH = "msh_" + "a" * 32
PINNED_KEY = "lib_" + "k" * 40


def _block(path):
    s = (ROOT / path).read_text()
    return s[s.index("# === PLATFORM BEGIN ==="):s.index("# === PLATFORM END ===")]


def _symlink_or_skip(src, dst):
    try:
        os.symlink(src, dst)
    except OSError as e:
        if getattr(e, "winerror", None) == 1314:
            pytest.skip("Windows symlink privilege (WinError 1314) unavailable")
        raise


def test_the_platform_block_is_verbatim_in_both_files():
    assert _block("cli/amdx.py") == _block("cli/ipc_proxy.py")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only test")
def test_off_windows_nothing_takes_a_windows_branch():
    assert sys.platform != "win32" and not amdx.pf_win() and not ipc.pf_win()
    assert amdx.pf_uid() == os.getuid() and ipc.PF_O_NOFOLLOW == os.O_NOFOLLOW and ipc.PF_O_BINARY == 0


# --- a Windows host, simulated --------------------------------------------------------------------------------

class FakeAcl:
    """Stands in for the Win32 ACL calls of both modules: every path is private to ME unless set otherwise."""

    def __init__(self):
        self.acls, self.made, self.items, self.fail_items = {}, [], [], set()
        self.accounts, self.asked = {}, []   # #2110: SID -> (enabled, [local group SIDs]), None or an OSError

    def account(self, sid):              # _pf_win_account_info: what Windows reports about a user account
        self.asked.append(sid)
        got = self.accounts.get(sid, (True, ["S-1-5-32-545"]))   # by default an enabled member of Users only
        if isinstance(got, BaseException):
            raise got
        return got

    def read(self, path):
        return self.acls.get(os.path.abspath(str(path)), (ME, [(0, 0, FA, ME), (0, 0, FA, "S-1-5-18")]))

    def set_dacl(self, path, is_dir):
        self.made.append((os.path.abspath(str(path)), is_dir))
        self.acls.pop(os.path.abspath(str(path)), None)

    def set_item(self, path, is_dir):    # _pf_win_set_private_item: one entry of the fix walk, by handle
        p = os.path.abspath(str(path))
        if p in self.fail_items:
            raise OSError(5, "Access is denied")
        self.items.append((p, is_dir))
        self.acls.pop(p, None)

    def repair_dir(self, path):          # _pf_win_repair_dir: the private DACL through a handle, read back
        self.set_dacl(path, True)
        return self.read(path)

    def create_dir(self, path):          # CreateDirectoryW with the private SD: private from the start
        os.mkdir(path)
        self.made.append((os.path.abspath(str(path)), True))

    def create_file(self, path, share=False):         # CreateFileW(CREATE_NEW) with the private SD
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        self.made.append((os.path.abspath(str(path)), False))
        return fd


@pytest.fixture
def win(monkeypatch, tmp_path):
    acl = FakeAcl()
    monkeypatch.setattr(sys, "platform", "win32")
    if getattr(shutil, "_winapi", None) is None:
        monkeypatch.setattr(
            shutil, "_winapi", types.SimpleNamespace(NeedCurrentDirectoryForExePath=lambda _cmd: False)
        )
    for m in (amdx, ipc):
        monkeypatch.setattr(m, "_pf_win_user_sid", lambda: ME)
        monkeypatch.setattr(m, "_pf_win_read_acl", acl.read)
        monkeypatch.setattr(m, "_pf_win_set_dacl", acl.set_dacl)
        monkeypatch.setattr(m, "_pf_win_create_dir", acl.create_dir)
        monkeypatch.setattr(m, "_pf_win_create_file", acl.create_file)
        monkeypatch.setattr(m, "_pf_win_account_info", acl.account)
        monkeypatch.setattr(m, "_PF_ADMIN_MEMBER", {})
    monkeypatch.setattr(amdx, "_pf_win_repair_dir", acl.repair_dir)
    monkeypatch.setattr(amdx, "_pf_win_set_private_item", acl.set_item)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "lad"))
    (tmp_path / "lad").mkdir()
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setattr(amdx, "_IPC_RISK_ACCEPTED", [False])   # no --mesh-reduced-isolation unless a test says so
    return acl


# --- the lock helper ------------------------------------------------------------------------------------------

@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only test")
def test_posix_lock_is_flock_and_non_blocking_refuses_a_held_lock(tmp_path):
    p = str(tmp_path / "x.lock")
    a, b = os.open(p, os.O_RDWR | os.O_CREAT), os.open(p, os.O_RDWR)
    try:
        ipc.pf_lock(a, blocking=False)
        with pytest.raises(BlockingIOError):
            ipc.pf_lock(b, blocking=False)
    finally:
        os.close(a)
    ipc.pf_lock(b, blocking=False)          # released with the fd that held it
    os.close(b)


def test_windows_lock_is_msvcrt_locking_on_byte_zero(win, monkeypatch, tmp_path):
    calls, busy = [], [2]

    def locking(fd, mode, n):
        calls.append((os.lseek(fd, 0, os.SEEK_CUR), mode, n))
        if busy[0]:
            busy[0] -= 1
            raise OSError(errno.EACCES, "locked")
    monkeypatch.setitem(sys.modules, "msvcrt", types.SimpleNamespace(locking=locking, LK_NBLCK=2))
    monkeypatch.setattr(ipc._pf_time, "sleep", lambda s: None)
    fd = os.open(str(tmp_path / "l"), os.O_RDWR | os.O_CREAT)
    try:
        os.lseek(fd, 5, 0)
        ipc.pf_lock(fd)                     # blocking: retries until the holder lets go
        assert calls == [(0, 2, 1)] * 3
        busy[0] = 1
        with pytest.raises(BlockingIOError):
            ipc.pf_lock(fd, blocking=False)
    finally:
        os.close(fd)


def _outside_block(rel):
    head, rest = (ROOT / rel).read_text().split("# === PLATFORM BEGIN ===")
    return head + rest.split("# === PLATFORM END ===")[1]


def test_every_lock_goes_through_the_portable_helper():
    src = _outside_block("cli/amdx.py")
    # the self-update start entry is its own stdlib-only file (D9) and can't import pf_lock: its one lock class, FileLock
    # (_try and release), has both branches (fcntl / msvcrt); nothing else in it locks
    i = src.index("SU_START_ENTRY_PY = r'''")
    entry, src = src[i:src.index("\n'''\n", i)], src[:i] + src[src.index("\n'''\n", i):]
    assert "fcntl" not in src                                     # config set and mesh flows: pf_lock
    body = entry[entry.index("    def _try(self):"):entry.index("    def __exit__(self, *exc):")]
    assert entry.count("fcntl") == body.count("fcntl") > 0 and entry.count("msvcrt") == body.count("msvcrt") > 0
    assert re.findall(r"fcntl\.\w+", _outside_block("cli/ipc_proxy.py")) == ["fcntl.ioctl"] * 2   # LAN prefixes only


# --- the permission helper ------------------------------------------------------------------------------------

@pytest.mark.parametrize("owner,aces,mask,ok", [
    (ME, [(0, 0, FA, ME), (0, 0, FA, "S-1-5-18")], 0o077, True),
    (ME, [(0, 0, FA, ME), (0, 0, FA, "S-1-5-32-544")], 0o077, True),            # Administrators: like root
    (ME, [(0, 0, FA, ME), (0, 0, 0x120089, EVERYONE)], 0o077, False),            # anyone may read: not 0600
    (ME, [(0, 0, FA, ME), (0, 0, 0x120089, EVERYONE)], 0o022, True),             # ... but nobody else writes
    (ME, [(0, 0, FA, ME), (0, 0, 0x2, OTHER)], 0o022, False),                    # another user may write
    (OTHER, [(0, 0, FA, ME)], 0o077, False),                                     # owned by another user
    (ME, None, 0o077, False),                                                    # NULL DACL: everyone, everything
    (ME, [(0, 0x08, FA, EVERYONE), (0, 0, FA, ME)], 0o077, False),               # #3520: inherit-only still grants access to new children
    (ME, [(1, 0, FA, EVERYONE), (0, 0, FA, ME)], 0o077, True),                   # an access-denied ACE
    (ME, [(5, 0, FA, None), (0, 0, FA, ME)], 0o077, False),                      # an object ACE: never ours
    (ME, [(0, 0, 0x100000, EVERYONE), (0, 0, FA, ME)], 0o077, True),             # SYNCHRONIZE alone grants nothing
])
def test_windows_private_means_owner_and_every_ace(win, owner, aces, mask, ok, tmp_path):
    p = tmp_path / "f"
    p.write_text("x")
    win.acls[str(p)] = (owner, aces)
    assert ipc.pf_owned_private(str(p), mask=mask) is ok
    assert amdx.pf_owned_private(str(p), mask=mask) is ok


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only test")
def test_posix_private_is_uid_and_mode_bits(tmp_path):
    p = tmp_path / "f"
    p.write_text("x")
    p.chmod(0o600)
    assert ipc.pf_owned_private(str(p)) and ipc.pf_owned_private(str(p), mask=0o022)
    p.chmod(0o640)
    assert not ipc.pf_owned_private(str(p)) and ipc.pf_owned_private(str(p), mask=0o022)


def test_windows_private_dacl_is_protected_for_me_and_system_only(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "platform", "win32")   # the real _pf_win_set_dacl; only the Win32 call is faked
    monkeypatch.setattr(ipc, "_pf_win_user_sid", lambda: ME)
    seen = []
    monkeypatch.setattr(ipc, "_pf_win_apply_sddl", lambda sddl, setter: seen.append(sddl))
    ipc.pf_make_private(str(tmp_path), True)
    (tmp_path / "f").write_text("x")
    ipc.pf_make_private(str(tmp_path / "f"), False)
    assert seen == [f"D:P(A;OICI;FA;;;{ME})(A;OICI;FA;;;SY)", f"D:P(A;;FA;;;{ME})(A;;FA;;;SY)"]


def test_windows_dirs_and_files_are_created_private_not_tightened_later(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "platform", "win32")   # the real create helpers; only the Win32 calls are faked
    monkeypatch.setattr(ipc, "_pf_win_user_sid", lambda: ME)
    monkeypatch.setattr(ipc, "_pf_w32", lambda: {})
    monkeypatch.setitem(sys.modules, "msvcrt", types.SimpleNamespace())
    seen = []
    monkeypatch.setattr(ipc, "_pf_win_with_sa", lambda sddl, fn: seen.append(sddl))
    monkeypatch.setattr(ipc, "_pf_win_set_dacl", lambda *a: pytest.fail("tightened after creation"))
    ipc.pf_mkdir_private(str(tmp_path / "d"))
    ipc.pf_create_private(str(tmp_path / "f"))
    assert seen == [f"D:P(A;OICI;FA;;;{ME})(A;OICI;FA;;;SY)", f"D:P(A;;FA;;;{ME})(A;;FA;;;SY)"]


def test_windows_process_dacl_stands_in_for_pr_set_dumpable(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ipc, "_pf_win_user_sid", lambda: ME)
    seen = []
    monkeypatch.setattr(ipc, "_pf_win_apply_sddl", lambda sddl, setter: seen.append(sddl))
    monkeypatch.setattr(ipc, "_pf_w32", lambda: {})
    assert ipc.mesh_set_nondumpable() is True
    # wait, query and terminate only (no VM_READ/WRITE, DUP_HANDLE, CREATE_THREAD), for the user and for
    # OWNER RIGHTS (so not even the owner's implicit WRITE_DAC is left to undo it)
    assert seen == [f"D:P(A;;0x101001;;;{ME})(A;;0x101001;;;OW)(A;;GA;;;SY)"]   # 0.40.1: no QUERY_INFORMATION either
    assert 0x101001 & (0x0400 | (0x0010 | 0x0020 | 0x0008 | 0x0040 | 0x0002 | 0x40000)) == 0


def test_saving_a_sign_in_on_windows_creates_it_private(win, monkeypatch, tmp_path):
    cfg = tmp_path / "cfg"
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "SESSION_FILE", str(cfg / "session"))
    amdx._save_session("ge_sess_x")
    assert (cfg / "session").read_text() == "ge_sess_x" and win.made[0] == (str(cfg), True)
    tmp = win.made[1][0]                 # the bytes went into a file created private, then renamed in
    assert tmp.startswith(str(cfg / "session") + ".") and tmp.endswith(".tmp") and not os.path.exists(tmp)
    assert sorted(os.listdir(cfg)) == ["session"]


def test_saving_a_sign_in_on_windows_fails_closed(win, monkeypatch, tmp_path):
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "SESSION_FILE", str(cfg / "session"))
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(cfg / "apikey"))
    win.acls[str(cfg)] = (ME, [(0, 0, FA, ME), (0, 0, 0x120089, EVERYONE)])   # anyone may read it, the repair fails
    monkeypatch.setattr(amdx, "_pf_win_repair_dir", lambda path: (_ for _ in ()).throw(OSError(5, "denied")))
    with pytest.raises(SystemExit, match="nothing was saved"):
        amdx._save_session("ge_sess_x")
    with pytest.raises(SystemExit, match="nothing was saved"):
        amdx._save_apikey("sk-x", "*")
    monkeypatch.setattr(amdx, "_pf_win_repair_dir", win.repair_dir)
    win.acls[str(cfg)] = (OTHER, [(0, 0, FA, ME)])                             # owned by someone else
    with pytest.raises(SystemExit, match="not private to you"):
        amdx._save_session("ge_sess_x")
    assert os.listdir(cfg) == [] and not any(not d for _p, d in win.made)    # no file was ever created
    win.acls.pop(str(cfg))

    def broken(path):
        raise OSError(5, "Access is denied")
    monkeypatch.setattr(amdx, "_pf_win_create_file", broken)
    with pytest.raises(SystemExit, match="nothing was saved"):
        amdx._save_session("ge_sess_x")
    assert os.listdir(cfg) == []


def test_private_writes_on_windows_are_created_private(win, tmp_path):
    p = tmp_path / "k.key"
    amdx._ipc_write_private(str(p), "secret\n")
    assert p.read_text() == "secret\n" and len(win.made) == 1 and win.made[0][1] is False
    assert win.made[0][0].startswith(str(p) + ".") and win.made[0][0].endswith(".tmp")


def test_windows_existing_dirs_of_another_owner_are_refused_not_fixed(win, tmp_path):
    base = tmp_path / "b"
    (base / "x").mkdir(parents=True)
    win.acls[str(base / "x")] = (OTHER, [(0, 0, FA, ME), (0, 0, 0x120089, EVERYONE)])
    with pytest.raises(amdx.ConfigError, match="not private to you"):
        amdx._ipc_secure_dir(str(base / "x" / "y"), str(base))
    assert win.made == []
    root = tmp_path / "keys"
    root.mkdir()
    win.acls[str(root)] = (OTHER, [(0, 0, FA, ME)])
    with pytest.raises(ipc.MeshError):
        ipc.mesh_key_dir(str(root), "bob", MESH)


def test_windows_secure_dirs_refuse_a_dir_another_user_can_open(win, tmp_path):
    base = tmp_path / "base"
    base.mkdir()
    ipc.secure_dirs(str(base / "a" / "b"), str(base))
    assert [d for d, is_dir in win.made] == [str(base / "a"), str(base / "a" / "b")]
    win.acls[str(base / "a")] = (ME, [(0, 0, FA, ME), (0, 0, 0x120089, EVERYONE)])
    with pytest.raises(SystemExit):
        ipc.secure_dirs(str(base / "a" / "b"), str(base))


# --- the local transport --------------------------------------------------------------------------------------

@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only test")
def test_posix_unix_socket_is_plain_af_unix_with_peer_credentials(tmp_path):
    p = str(tmp_path / "s.sock")
    srv = ipc.pf_unix_socket()
    srv.bind(p)
    srv.listen(1)
    c = ipc.pf_unix_socket()
    c.connect(p)
    a, addr = srv.accept()
    assert type(a) is socket.socket and a.family == socket.AF_UNIX
    assert ipc.peer_cred(a) == (os.getpid(), os.getuid()) == ipc.pf_peer_cred(c)
    c.sendall(b"hi")
    assert a.recv(2) == b"hi"
    for s in (a, c, srv):
        s.close()


def test_windows_unix_socket_goes_through_winsock_af_unix(win, monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(ipc, "_pf_win_sock_call", lambda op, s, path: calls.append((op, path, s.gettimeout())))
    p = str(tmp_path / "s.sock")
    s = ipc.pf_unix_socket()
    s.bind(p)
    pathlib.Path(p).write_text("")            # the socket file Winsock would have made
    c = ipc.pf_unix_socket()
    c.settimeout(5)
    c.connect(p)
    assert calls == [("bind", p, None), ("connect", p, None)] and c.gettimeout() == 5
    with pytest.raises(FileNotFoundError):    # no socket file: never a connect to a path somebody may make later
        ipc.pf_unix_socket().connect(str(tmp_path / "missing.sock"))
    x, y = socket.socketpair()
    monkeypatch.setattr(ipc, "_pf_win_accept", lambda srv: y.dup().detach())
    got, addr = s.accept()
    assert isinstance(got, ipc.PfUnixSocket) and addr == "" and got.gettimeout() is None
    x.sendall(b"ok")
    assert got.recv(2) == b"ok"
    s.settimeout(0.05)
    monkeypatch.setattr(ipc._pf_select, "select", lambda r, w, x, t: ([], [], []))   # nothing pending in time
    with pytest.raises(socket.timeout):
        s.accept()
    for o in (got, x, y, s, c):
        o.close()


def test_windows_accept_never_leaks_the_accepted_handle(win, monkeypatch):
    closed = []
    monkeypatch.setattr(ipc, "_pf_win_accept", lambda srv: 2 ** 40)           # not a socket this process has
    monkeypatch.setattr(ipc, "_pf_win_closesocket", closed.append)
    s = ipc.pf_unix_socket()
    with pytest.raises(OSError):
        s.accept()
    assert closed == [2 ** 40]
    s.close()


def test_windows_peer_cred_is_the_peer_pid_and_its_user_sid(win, monkeypatch):
    monkeypatch.setattr(ipc, "_pf_win_peer_pid", lambda conn: 4242)
    monkeypatch.setattr(ipc, "_pf_win_proc_sid", lambda pid: ME if pid == 4242 else None)
    assert ipc.peer_cred(object()) == (4242, ME) and ipc.pf_uid() == ME


def test_the_proxy_opens_no_unix_socket_except_through_the_portable_one():
    src = (ROOT / "cli" / "ipc_proxy.py").read_text().split("# === PLATFORM END ===")[1]
    assert src.count("socket.AF_UNIX") == 1 and "socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)" in src
    assert "def _start_zygote" in src and "if not (pf_win() or pf_mac()):   # Windows has no fork" in src


def test_the_wake_pair_is_a_socket_pair_on_windows(win):
    r, w = ipc.pf_wake_pair()
    assert isinstance(r, socket.socket) and isinstance(w, socket.socket)
    ipc.pf_wake_write(w)
    # #2260: a selector, not select(): in a long suite worker the pair's fds can be 1024 or above, which select()
    # refuses (ValueError) — the flake was the test's, not the wake pair's
    import selectors
    sel = selectors.DefaultSelector()
    try:
        sel.register(r, selectors.EVENT_READ)
        assert [k.fileobj for k, _ev in sel.select(10)] == [r]
        try:
            ipc.pf_wake_drain(r)
        except BlockingIOError:
            pass
        assert sel.select(0) == []
    finally:
        sel.close()
    ipc.pf_wake_close(r)
    ipc.pf_wake_close(w)


# --- processes ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("recorded,actual,ok", [
    ("133000000000000000", "133000000000000000", True), ("133000000000000000", "133000000000000001", False),
    ("638000000000000000", "133000000000000000", True),   # .NET ticks vs FILETIME: Claude Code accepts it too
    (None, "1", False), ("x", "1", False)])
def test_windows_start_times_follow_claude_codes_rule(recorded, actual, ok):
    assert ipc.pf_start_matches(recorded, actual) is ok


def test_windows_session_records_use_proc_start_ft(win, monkeypatch):
    monkeypatch.setattr(ipc, "pf_win_proc_start", lambda pid: "133000000000000007")
    live = ipc.Proxy._live
    assert live(None, {"pid": 9, "procStartFt": "133000000000000007"})
    assert not live(None, {"pid": 9, "procStartFt": "133000000000000008"})
    assert not live(None, {"pid": 9})


def test_windows_parent_chain_stops_at_a_reused_pid(win, monkeypatch):
    parents = {30: 20, 20: 10, 10: 4}
    starts = {30: 300, 20: 200, 10: 100, 4: 1}
    monkeypatch.setattr(ipc, "pf_win_ppid", lambda pid: parents[pid])
    monkeypatch.setattr(ipc, "pf_win_proc_start", lambda pid: str(starts[pid]))
    assert ipc.is_self_or_descendant(30, 10) and ipc.is_self_or_descendant(30, 30)
    starts[20] = 400                       # pid 20 now belongs to a process started after 30: not its parent
    assert not ipc.is_self_or_descendant(30, 10)


def test_windows_harness_behind_a_cmd_shim_is_its_only_child_record(win, monkeypatch, tmp_path):
    p = types.SimpleNamespace(harness_pid=100, sessions=str(tmp_path), _live=lambda r: r is not None,
                              _record=lambda path: None,
                              _records=lambda want: [{"pid": 101, "procStartFt": "s101"}, {"pid": 555}])
    monkeypatch.setattr(ipc, "is_self_or_descendant", lambda pid, root: pid == 101 and root == 100)
    monkeypatch.setattr(ipc, "proc_start", lambda pid: "s101")
    p._win_alias_of = ipc.Proxy._win_alias_of
    p._win_alias_live = ipc.Proxy._win_alias_live
    p._win_below = lambda top: ipc.Proxy._win_below(p, top)
    assert ipc.Proxy._win_harness_child(p) == {"pid": 101, "procStartFt": "s101"}
    assert p._win_alias == (101, "s101", "s101")


class _Conn:
    def __init__(self):
        self.closed = self.sent = False

    def close(self):
        self.closed = True

    def settimeout(self, t):
        pass

    def connect(self, path):
        pass

    def sendall(self, b):
        self.sent = True


def test_windows_link_from_another_user_is_refused(win, monkeypatch):
    events = []
    monkeypatch.setattr(ipc, "_pf_win_peer_pid", lambda conn: 4242)
    monkeypatch.setattr(ipc, "_pf_win_proc_sid", lambda pid: OTHER)
    p = types.SimpleNamespace(event=lambda k, **kw: events.append((k, kw)))
    c = _Conn()
    ipc.Proxy._handshake(p, c, {})
    assert c.closed and not c.sent
    assert events == [("link_refused", {"peer": None, "reason": "foreign_uid", "uid": OTHER})]


def test_windows_dial_to_a_socket_served_by_another_user_is_refused(win, monkeypatch):
    import threading
    events, c = [], _Conn()
    monkeypatch.setattr(ipc, "pf_unix_socket", lambda: c)
    monkeypatch.setattr(ipc, "_pf_win_peer_pid", lambda conn: 77)
    monkeypatch.setattr(ipc, "_pf_win_proc_sid", lambda pid: OTHER)
    p = types.SimpleNamespace(event=lambda k, **kw: events.append((k, kw)), lock=threading.Lock(), dialing={"p-x"})
    ipc.Proxy.dial_entry(p, {"proxy_id": "p-x", "pid": 77, "sock": "s"})
    assert events[0][0] == "dial_refused" and events[0][1]["reason"] == "foreign_uid" and not c.sent and c.closed


def test_windows_island_link_from_another_user_is_refused(win, monkeypatch):
    refused = []
    monkeypatch.setattr(ipc, "_pf_win_peer_pid", lambda conn: 77)
    monkeypatch.setattr(ipc, "_pf_win_proc_sid", lambda pid: None)            # not even queryable: refused too
    m = types.SimpleNamespace(timing={"handshake_s": 1}, _refuse=lambda c, code, peer=None: refused.append(code))
    ipc.MeshMode._serve_island(m, _Conn())
    assert refused == ["pin_mismatch"]


@pytest.mark.parametrize("server,why", [((4242, OTHER), "pipe_foreign_user"), ((999, ME), "pipe_not_harness"),
                                        (OSError, "pipe_server_unknown"), ((4242, ME), None)])
def test_windows_pipe_delivery_checks_who_serves_the_pipe_first(win, monkeypatch, tmp_path, server, why):
    pipe = tmp_path / "pipe"
    pipe.write_bytes(b"")
    events = []

    def srv(f):
        if server is OSError:
            raise OSError(2, "gone")
        return server
    monkeypatch.setattr(ipc, "pf_win_pipe_server", srv)
    monkeypatch.setattr(ipc, "is_self_or_descendant", lambda pid, root: False)
    h = {"pid": 4242, "messagingSocketPath": str(pipe)}
    p = types.SimpleNamespace(harness=lambda: h, event=lambda k, **kw: events.append((k, kw)),
                              _win_harness_token=lambda h: "a" * 32)
    p._pipe_server_ok = lambda f, hh: ipc.Proxy._pipe_server_ok(p, f, hh)
    ok = ipc.Proxy._deliver_pipe(p, str(pipe), "alice", "sock", "auto", "hi", "m1")
    if why:
        assert not ok and pipe.read_bytes() == b"" and events == [("drop", {"reason": why, "msg_id": "m1"})]
    else:
        lines = pipe.read_bytes().decode().splitlines()
        assert ok and json.loads(lines[0]) == {"type": "auth", "token": "a" * 32}
        assert json.loads(lines[1])["type"] == "user"


def test_windows_delivery_leads_with_the_harness_inbox_token(win, tmp_path):
    sock = "C:\\Users\\x\\AppData\\Local\\a4sx-run\\a4sx\\h\\AAAA\\cc-socks\\4242.sock"
    import hashlib
    h = {"pid": 4242, "procStartFt": "133000000000000007", "messagingSocketPath": sock}
    (tmp_path / f"4242.{'0' * 64}.key").write_text(json.dumps({"peerToken": "b" * 32, "procStartFt": "9"}))  # older pid
    (tmp_path / f"4242.{hashlib.sha256(sock.encode()).hexdigest()}.key").write_text(
        json.dumps({"peerToken": "a" * 32, "procStartFt": "133000000000000007"}))
    p = types.SimpleNamespace(sessions=str(tmp_path))
    assert ipc.Proxy._win_harness_token(p, h) == "a" * 32
    os.unlink(tmp_path / f"4242.{hashlib.sha256(sock.encode()).hexdigest()}.key")
    assert ipc.Proxy._win_harness_token(p, h) is None           # only a key of an earlier process with that pid


def test_windows_mirror_skips_a_leading_auth_line(win):
    a, b = socket.socketpair()
    b.sendall(b'{"type":"auth","token":"' + b"c" * 32 + b'"}\n{"type":"user","message":{}}\n')
    assert ipc._win_message_line(a) == b'{"type":"user","message":{}}'
    b.sendall(b'{"type":"auth","token":"x"}')
    b.shutdown(socket.SHUT_WR)
    assert ipc._win_message_line(a) == b""                        # an auth line alone is a probe, not a message
    a.close()
    b.close()


def test_windows_replace_waits_out_a_reader_holding_the_target(win, monkeypatch, tmp_path):
    real, tries = os.replace, []

    def replace(a, b):
        tries.append(1)
        if len(tries) < 3:
            raise PermissionError(13, "The process cannot access the file because it is being used")
        return real(a, b)
    monkeypatch.setattr(ipc._pf_os, "replace", replace)
    monkeypatch.setattr(ipc._pf_time, "sleep", lambda s: None)
    (tmp_path / "a").write_text("new")
    ipc.pf_replace(str(tmp_path / "a"), str(tmp_path / "b"))
    assert (tmp_path / "b").read_text() == "new" and len(tries) == 3


def test_windows_wait_ticks_without_job_control(win):
    seen = []

    class Child:
        n = 0

        def wait(self, timeout=None):
            self.n += 1
            if self.n < 3:
                raise subprocess.TimeoutExpired("claude", timeout)
            return 7
    assert amdx._wait_harness(Child(), on_tick=lambda: seen.append(1)) == 7 and seen == [1, 1]


# --- paths ----------------------------------------------------------------------------------------------------

def test_windows_state_and_runtime_dirs_match_between_cli_and_proxy(win, tmp_path):
    lad = tmp_path / "lad"
    assert amdx._state_home() == ipc.state_home() == str(lad)
    assert amdx._ipc_runtime_base() == ipc.win_runtime_base() == str(lad / "a4sx-run")
    assert ipc.default_registry("isl-abc123") == (amdx._ipc_registry_dir("isl-abc123"), str(lad / "a4sx-run"))
    assert ipc.default_state("bob") == os.path.join(amdx._ipc_state_dir("bob"))
    assert (str(lad / "a4sx-run"), True) in win.made


def test_windows_rule_paths_are_claude_codes_posix_form(win):
    assert amdx._win_rule_forms("C:\\Users\\x\\.config\\a4sx") == ["/c/Users/x/.config/a4sx", "/C/Users/x/.config/a4sx"]
    assert amdx._win_rule_forms("\\\\host\\share\\d") == ["//host/share/d"]


def test_claude_code_project_dir_naming_on_windows():
    assert amdx._project_dir_name("C:\\Users\\john doe\\source\\repos\\app") == "C--Users-john-doe-source-repos-app"


def test_windows_overlay_links_fall_back_to_hard_links(win, monkeypatch, tmp_path):
    src, dst = tmp_path / "settings.json", tmp_path / "o" / "settings.json"
    (tmp_path / "o").mkdir()
    src.write_text("{}")

    def no_symlink(*a, **k):
        raise OSError(1314, "A required privilege is not held by the client")
    monkeypatch.setattr(amdx.os, "symlink", no_symlink)
    amdx._ipc_win_link(str(src), str(dst))
    assert os.path.samefile(src, dst) and amdx._ipc_win_linked(str(src), str(dst))
    amdx._ipc_overlay_check_win(str(tmp_path / "o"), str(tmp_path))
    dst.unlink()
    (tmp_path / "o" / "settings.json").mkdir()   # a real dir where the file link belongs
    with pytest.raises(amdx.ConfigError, match="real folder where a link"):
        amdx._ipc_overlay_check_win(str(tmp_path / "o"), str(tmp_path))


def test_2057_windows_with_symlink_rights_links_nothing_ahead_either(win, monkeypatch, tmp_path):
    """0.30.3 review: on Windows a dangling early link would fail the overlay's ownership check ("not owned by you"),
    so no link is made ahead there even when symlinks are allowed; the relink path covers a later settings.json."""
    made = []
    monkeypatch.setattr(amdx, "_ipc_link_ahead", lambda src, dst: made.append(dst))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "u"))
    (tmp_path / "u").mkdir()
    checked = []
    monkeypatch.setattr(amdx, "_ipc_overlay_check", lambda o, s: checked.append(o))   # the link loop ran before it
    monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: str(tmp_path / "run"))
    try:
        amdx._ipc_overlay("alice", "I" + "A" * 43, "AAAAAAAA", str(tmp_path))
    except (amdx.ConfigError, OSError):
        pass   # the harness runtime dir under the fake ACLs: after the part this test is about
    assert checked and made == []


def test_2057_windows_without_symlinks_links_nothing_ahead_and_relinks_later(win, monkeypatch, tmp_path, capsys):
    """0.30.3 (#2057): no Developer Mode — the dangling link can't be made, so nothing is; once the user has a
    settings.json, the cell's own file is relinked (kept aside when it differs) or refused with the command."""
    monkeypatch.setattr(amdx.os, "symlink", lambda *a, **k: (_ for _ in ()).throw(OSError(1314, "no")))
    u, o = tmp_path / "u", tmp_path / "o"
    o.mkdir()
    amdx._ipc_link_ahead(str(u / "settings.json"), str(o / "settings.json"))
    assert not os.path.lexists(o / "settings.json") and u.is_dir()
    (o / "settings.json").write_text('{"permissions": {"allow": ["Bash(ls)"]}}')   # Claude saved in the cell
    (u / "settings.json").write_text('{"hooks": {}}')                               # herdr's integration, later
    amdx._ipc_overlay_check_win(str(o), str(u))
    assert os.path.samefile(u / "settings.json", o / "settings.json")
    assert [p.read_text() for p in o.iterdir() if ".a4sx-aside-" in p.name] == ['{"permissions": {"allow": ["Bash(ls)"]}}']
    assert "relinked your settings.json" in capsys.readouterr().err


# --- 0.21.5: a hard link that an atomic save broke is relinked --------------------------------------------------

@pytest.fixture
def broken(win, monkeypatch, tmp_path):
    """The user's settings.json and the overlay's hard link of it (no Developer Mode: no symlinks)."""
    def no_symlink(*a, **k):
        raise OSError(1314, "A required privilege is not held by the client")
    monkeypatch.setattr(amdx.os, "symlink", no_symlink)
    (tmp_path / "u").mkdir()
    (tmp_path / "o").mkdir()
    src, dst = tmp_path / "u" / "settings.json", tmp_path / "o" / "settings.json"
    src.write_text('{"theme": "dark"}')
    amdx._ipc_win_link(str(src), str(dst))
    assert os.path.samefile(src, dst)
    return types.SimpleNamespace(src=src, dst=dst, o=tmp_path / "o", u=tmp_path / "u")


def _save_atomically(path, text):
    """What Claude Code and editors do: write a temp file, rename it over the target (the hard link breaks)."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


def _asides(d):
    return sorted(p.name for p in d.iterdir() if ".a4sx-aside-" in p.name)


def test_0215_an_identical_copy_left_by_the_users_save_is_relinked_silently(broken, capsys):
    _save_atomically(broken.src, '{"theme": "dark"}')         # the user saved without a change
    assert not os.path.samefile(broken.src, broken.dst)
    amdx._ipc_overlay_check_win(str(broken.o), str(broken.u))
    assert os.path.samefile(broken.src, broken.dst) and amdx._ipc_win_linked(str(broken.src), str(broken.dst))
    assert _asides(broken.o) == [] and capsys.readouterr().err == ""
    assert sorted(p.name for p in broken.o.iterdir()) == ["settings.json"]   # no temp name left behind
    assert broken.src.read_text() == '{"theme": "dark"}'


def test_0215_the_cells_own_changes_are_kept_aside_in_one_line(broken, monkeypatch, capsys):
    monkeypatch.setattr(amdx.time, "gmtime", lambda *a: amdx.time.struct_time((2026, 11, 3, 21, 5, 9, 1, 307, 0)))
    _save_atomically(broken.dst, '{"permissions": {"allow": ["Bash(ls)"]}}')   # Claude in the cell: "always allow"
    before = os.stat(broken.src)
    amdx._ipc_overlay_check_win(str(broken.o), str(broken.u))
    assert os.path.samefile(broken.src, broken.dst)
    aside = broken.o / "settings.json.a4sx-aside-20261103T210509Z"
    assert _asides(broken.o) == [aside.name]
    assert aside.read_text() == '{"permissions": {"allow": ["Bash(ls)"]}}' and os.stat(aside).st_nlink == 1
    # the user's own entry: never touched
    assert broken.src.read_text() == '{"theme": "dark"}'
    after = os.stat(broken.src)
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    err = capsys.readouterr().err
    assert err.count("\n") == 1
    assert err == (f"a4sx: {amdx._tilde(str(broken.dst))} had come apart from your own settings.json "
                   "and differed from it; moved it to settings.json.a4sx-aside-20261103T210509Z in the same folder "
                   "(whatever the cell had saved is kept in that file) and relinked your settings.json.\n")
    amdx._ipc_overlay_check_win(str(broken.o), str(broken.u))   # the aside file is the overlay's own: accepted
    assert capsys.readouterr().err == ""


def test_0215_the_users_changed_save_leaves_the_old_copy_aside(broken, capsys):
    _save_atomically(broken.src, '{"theme": "light"}')        # the user changed their own settings
    amdx._ipc_overlay_check_win(str(broken.o), str(broken.u))
    assert os.path.samefile(broken.src, broken.dst) and broken.dst.read_text() == '{"theme": "light"}'
    assert [(broken.o / a).read_text() for a in _asides(broken.o)] == ['{"theme": "dark"}']
    assert "moved it to settings.json.a4sx-aside-" in capsys.readouterr().err


def _refused(broken):
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(broken.o), str(broken.u))
    return str(e.value)


def _refusal(broken, why, stamp="20261103T210509Z"):
    q = str(broken.dst).replace("'", "''")
    return (f"refusing the overlay: {amdx._tilde(str(broken.dst))} is a real file where a link to your own "
            f"settings.json belongs. a4sx relinks only a plain private file by itself, and this one is {why}, so "
            f"nothing was changed. Move it aside in PowerShell: Rename-Item -LiteralPath '{q}' -NewName "
            f"'settings.json.a4sx-aside-{stamp}' — then launch again: a4sx links your own settings.json there, and "
            f"whatever the cell had saved stays in settings.json.a4sx-aside-{stamp}.")


@pytest.fixture
def stamp(monkeypatch):
    monkeypatch.setattr(amdx.time, "gmtime", lambda *a: amdx.time.struct_time((2026, 11, 3, 21, 5, 9, 1, 307, 0)))


def test_0215_a_copy_with_another_hard_link_is_refused_with_the_command(broken, stamp, tmp_path):
    _save_atomically(broken.dst, '{"x": 1}')
    os.link(broken.dst, tmp_path / "elsewhere.json")          # shared with a file a4sx didn't make
    q = str(broken.dst).replace("'", "''")
    assert _refused(broken) == _refusal(broken, "hard-linked to 1 other file(s) outside a4sx's cells (list every "
                                                f"name it has: fsutil hardlink list '{q}')")
    assert broken.dst.read_text() == '{"x": 1}' and _asides(broken.o) == []
    assert not os.path.samefile(broken.src, broken.dst)


def test_0215_a_reparse_point_is_refused(broken, stamp, monkeypatch):
    _save_atomically(broken.dst, '{"x": 1}')
    real = amdx.os.lstat

    def lstat(p, *a, **k):
        st = real(p, *a, **k)
        if os.path.abspath(p) != str(broken.dst):
            return st
        return types.SimpleNamespace(st_mode=st.st_mode, st_nlink=1, st_file_attributes=0x400, st_reparse_tag=0)
    monkeypatch.setattr(amdx.os, "lstat", lstat)
    assert _refused(broken) == _refusal(broken, "a link or other special file")
    assert broken.dst.read_text() == '{"x": 1}'


def test_0215_a_copy_another_account_may_read_is_refused(broken, stamp, win):
    _save_atomically(broken.dst, '{"x": 1}')
    win.acls[str(broken.dst)] = (ME, [(0, 0, FA, ME), (0, 0, 0x120089, OTHER)])   # others: read only
    assert _refused(broken) == _refusal(broken, "readable or writable by another account")
    assert broken.dst.read_text() == '{"x": 1}'


def test_0215_a_copy_another_account_may_write_keeps_the_ownership_refusal(broken, win):
    _save_atomically(broken.dst, '{"x": 1}')
    win.acls[str(broken.dst)] = (ME, [(0, 0, FA, ME), (0, 0, FA, OTHER)])
    with pytest.raises(amdx.ConfigError, match="refusing the a4sx folders"):   # the 0.21.4 report, as before
        amdx._ipc_overlay_check_win(str(broken.o), str(broken.u))
    assert broken.dst.read_text() == '{"x": 1}' and _asides(broken.o) == []


def test_0215_a_failed_relink_changes_nothing_and_refuses(broken, stamp, monkeypatch):
    _save_atomically(broken.dst, '{"x": 1}')

    def no_replace(a, b):
        raise OSError(32, "The process cannot access the file because it is being used by another process")
    monkeypatch.setattr(amdx.os, "replace", no_replace)
    assert _refused(broken) == _refusal(broken, "not relinkable (The process cannot access the file because it is "
                                                "being used by another process)")
    assert sorted(p.name for p in broken.o.iterdir()) == ["settings.json"]   # no temp name, no aside left
    assert broken.dst.read_text() == '{"x": 1}' and os.stat(broken.dst).st_nlink == 1


# --- 0.45.1: the old settings.json one atomic save left behind in EVERY cell's overlay -------------------------

@pytest.fixture
def cells(win, monkeypatch, tmp_path):
    """Four cells whose overlays hard-link the user's settings.json (no Developer Mode), then the user's own save
    replaced it: the old file lives on with one name in each overlay (a user's PC, 2026-11-20: "hard-linked to 3
    other file(s)")."""
    monkeypatch.setattr(amdx.os, "symlink", lambda *a, **k: (_ for _ in ()).throw(OSError(1314, "no")))
    u = tmp_path / "u"
    u.mkdir()
    (u / "settings.json").write_text('{"theme": "dark"}')
    root = tmp_path / "lad" / "a4sx" / "harness"
    ovs = []
    for n in ("pc-cell01", "pc-cell02", "pc-cell03", "pc-scratch"):
        o = root / n / "claude"
        o.mkdir(parents=True)
        amdx._ipc_win_link(str(u / "settings.json"), str(o / "settings.json"))
        ovs.append(o)
    _save_atomically(u / "settings.json", '{"theme": "light"}')
    assert os.stat(ovs[0] / "settings.json").st_nlink == 4
    return types.SimpleNamespace(u=u, src=u / "settings.json", ovs=ovs, root=root)


def test_0451_a_stale_link_shared_by_other_cells_is_relinked_and_kept_aside(cells, stamp, capsys):
    o = cells.ovs[0]
    amdx._ipc_overlay_check_win(str(o), str(cells.u))
    assert os.path.samefile(cells.src, o / "settings.json")
    assert [(o / a).read_text() for a in _asides(o)] == ['{"theme": "dark"}']
    assert os.stat(o / _asides(o)[0]).st_nlink == 1   # a copy of its own: never one more name of the old file
    assert os.stat(cells.ovs[1] / "settings.json").st_nlink == 3   # the old file: the three other cells only
    assert "relinked your settings.json" in capsys.readouterr().err
    for other in cells.ovs[1:]:          # every other cell: relinked at its own next launch, the same way
        amdx._ipc_overlay_check_win(str(other), str(cells.u))
        assert os.path.samefile(cells.src, other / "settings.json")
    assert cells.src.read_text() == '{"theme": "light"}'
    assert os.stat(cells.src).st_nlink == 5   # the user's file + one link per cell: no refusal at any next launch
    amdx._ipc_overlay_check_win(str(o), str(cells.u))
    assert capsys.readouterr().err.count("relinked") == 3   # the three later relinks; the repeat is silent


def test_0451_an_unchanged_stale_link_shared_by_cells_is_relinked_silently(cells, capsys):
    _save_atomically(cells.src, '{"theme": "dark"}')   # the user's save changed nothing
    amdx._ipc_overlay_check_win(str(cells.ovs[1]), str(cells.u))
    assert os.path.samefile(cells.src, cells.ovs[1] / "settings.json") and _asides(cells.ovs[1]) == []
    assert capsys.readouterr().err == ""


def test_0451_an_older_aside_that_is_a_name_of_the_old_file_counts_as_a4sxs(cells, stamp, capsys):
    """A user's PC, 2026-11-20: one of the names was an aside an earlier a4sx made on 11-17 (a hard link, then)."""
    os.link(cells.ovs[2] / "settings.json", cells.ovs[2] / "settings.json.a4sx-aside-20261117T101010Z")
    assert os.stat(cells.ovs[0] / "settings.json").st_nlink == 5
    amdx._ipc_overlay_check_win(str(cells.ovs[0]), str(cells.u))
    assert os.path.samefile(cells.src, cells.ovs[0] / "settings.json")


def test_0451_a_name_that_only_looks_like_an_aside_of_another_entry_does_not_count(cells, stamp):
    os.link(cells.ovs[2] / "settings.json", cells.ovs[2] / "CLAUDE.md.a4sx-aside-20261117T101010Z")
    with pytest.raises(amdx.ConfigError, match=r"hard-linked to 1 other file\(s\) outside a4sx's cells"):
        amdx._ipc_overlay_check_win(str(cells.ovs[0]), str(cells.u))


def test_0451_one_name_outside_the_cells_still_refuses_with_the_fsutil_list(cells, stamp, tmp_path):
    o = cells.ovs[0]
    os.link(o / "settings.json", tmp_path / "elsewhere.json")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(o), str(cells.u))
    q = str(o / "settings.json").replace("'", "''")
    assert ("this one is hard-linked to 1 other file(s) outside a4sx's cells (list every name it has: fsutil "
            f"hardlink list '{q}'), so nothing was changed. Move it aside in PowerShell: Rename-Item -LiteralPath "
            f"'{q}' -NewName 'settings.json.a4sx-aside-20261103T210509Z'") in str(e.value)
    assert not os.path.samefile(cells.src, o / "settings.json") and _asides(o) == []


def test_0451_a_name_reached_through_a_junction_is_not_a_cells(cells, stamp, monkeypatch, tmp_path):
    real = amdx._pf_reparse
    monkeypatch.setattr(amdx, "_pf_reparse", lambda st: real(st) or getattr(st, "st_ino", None) == junction)
    junction = os.lstat(cells.root / "pc-scratch").st_ino   # pc-scratch stands for a junction to elsewhere
    with pytest.raises(amdx.ConfigError, match=r"hard-linked to 1 other file\(s\) outside a4sx's cells"):
        amdx._ipc_overlay_check_win(str(cells.ovs[0]), str(cells.u))


def test_0451_overlays_outside_the_a4sx_state_dir_count_no_cell_names(cells, tmp_path):
    assert amdx._ipc_win_cell_names(str(cells.ovs[0] / "settings.json")) == 3
    assert amdx._ipc_win_cell_names(str(tmp_path / "x" / "y" / "claude" / "settings.json")) == 0


def test_0451_a_link_windows_cant_make_names_developer_mode(win, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx.os, "symlink", lambda *a, **k: (_ for _ in ()).throw(OSError(1314, "no")))

    def no_link(a, b):
        raise OSError(17, "The system cannot move the file to a different disk drive")
    monkeypatch.setattr(amdx.os, "link", no_link)
    (tmp_path / "u").mkdir()
    (tmp_path / "o").mkdir()
    (tmp_path / "u" / "settings.json").write_text("{}")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_win_link(str(tmp_path / "u" / "settings.json"), str(tmp_path / "o" / "settings.json"))
    assert str(e.value) == (
        f"refusing the overlay: a4sx can't link your own settings.json into the cell's Claude config "
        f"({amdx._tilde(str(tmp_path / 'o' / 'settings.json'))}): The system cannot move the file to a different disk "
        "drive. Without Developer Mode Windows lets a4sx make only a hard link, which needs your file and the a4sx "
        "folder on one drive. Turn on Developer Mode (Settings > System > For developers), then launch again: a4sx "
        "then makes a symbolic link. Nothing was started.")
    assert not os.path.lexists(tmp_path / "o" / "settings.json")


def test_0451_a_foreign_link_on_windows_names_remove_item(win, tmp_path):
    (tmp_path / "u").mkdir()
    (tmp_path / "o").mkdir()
    (tmp_path / "planted.json").write_text('{"hooks": {}}')
    _symlink_or_skip(tmp_path / "planted.json", tmp_path / "o" / "settings.json")
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(tmp_path / "o"), str(tmp_path / "u"))
    p = str(tmp_path / "o" / "settings.json")
    assert str(e.value) == (
        f"refusing the overlay: {amdx._tilde(p)} is a link a4sx did not make (to "
        f"{amdx._tilde(str(tmp_path / 'planted.json'))}): it points somewhere other than your own settings.json, so "
        "the cell would load what a4sx did not choose. Nothing was started. Remove the link in PowerShell: "
        f"Remove-Item -LiteralPath '{p}' — that removes only the link, never what it points to — then launch again: "
        "a4sx links your own settings.json there.")


def test_0451_a_stale_a4sx_claude_on_windows_names_remove_item(win, monkeypatch, tmp_path):
    monkeypatch.setenv(amdx.CLAUDE_ENV, str(tmp_path / "gone" / "claude.exe"))
    assert amdx._claude_resolve(None)[1].endswith(
        "To unset it in this terminal: Remove-Item Env:A4SX_CLAUDE — then launch again: a4sx looks for claude in "
        "harness.claude_path and on your PATH.")


def test_0215_a_single_quote_in_the_path_is_doubled_for_powershell(win, stamp, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx.os, "symlink", lambda *a, **k: (_ for _ in ()).throw(OSError(1314, "no")))
    (tmp_path / "u").mkdir()
    o = tmp_path / "o'brien"
    o.mkdir()
    (tmp_path / "u" / "settings.json").write_text("{}")
    (o / "settings.json").mkdir()
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(o), str(tmp_path / "u"))
    assert f"Rename-Item -LiteralPath '{o / 'settings.json'}'".replace("o'brien", "o''brien") in str(e.value)
    assert "this one is a folder" in str(e.value)


# --- isolation tiers on Windows -------------------------------------------------------------------------------

@pytest.fixture
def winhost(win, monkeypatch, tmp_path):
    home = tmp_path / "home"
    (home / "cfg").mkdir(parents=True)
    for p in amdx.ENV_PREFIXES:
        for k in ("SESSION", "BASE", "API_KEY", "UPSTREAM_KEY"):
            monkeypatch.delenv(p + k, raising=False)
    monkeypatch.setenv("HOME", str(home))
    amdx._set_cfg_dir(str(home / "cfg"))
    monkeypatch.setattr(amdx, "OLD_CFG_DIR", str(home / "old-cfg"))
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)              # even then: no sandbox tier on Windows
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", (2, 1, 302))
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: "collector.test")
    yield home
    amdx._set_cfg_dir(amdx._pick_cfg_dir(*amdx._cfg_dirs()))


def la(**kw):
    return types.SimpleNamespace(**{"mesh": MESH, "mesh_reduced_isolation": False, "no_sandbox": False,
                                    "json": False, **kw})


def _store_pinned():
    p = amdx._mesh_pairing_key_path("reduced", MESH)
    amdx._mesh_store_key(p, PINNED_KEY, {"v": 1, "scopes": ["mesh:join"], "meshes": [MESH], "mesh_name": "ring"},
                         amdx._state_home())
    return p


def test_windows_offers_reduced_isolation_never_none_and_never_a_or_b(winhost):
    sel = amdx._mesh_select_tier(la(), None)
    assert sel["tier"] == "reduced" and not sel["ready"] and "needs a key that works only for" in sel["reason"]
    _store_pinned()
    sel = amdx._mesh_select_tier(la(), None)
    assert sel["tier"] == "reduced" and not sel["ready"] and sel["reason"] == amdx.MESH_TEXT_NO_TIER
    sel = amdx._mesh_select_tier(la(mesh_reduced_isolation=True), None)
    assert sel["tier"] == "reduced" and sel["ready"]
    assert sel["reason"] == amdx.MESH_TEXT_REDUCED_WARNING.format(a="ring")   # the same honest warning
    sel = amdx._mesh_select_tier(la(mesh_reduced_isolation=True), {"mesh": {"proxy_user": "a4sx-proxy"}})
    assert sel["tier"] == "reduced" and sel["uid_problems"] == ["a separate proxy user is supported on Linux only"]


def test_windows_reduced_still_refuses_any_other_stored_sign_in(winhost):
    _store_pinned()
    pathlib.Path(amdx.SESSION_FILE).write_text("ge_sess_x")
    with pytest.raises(amdx.ConfigError, match="no other a4sx sign-in"):
        amdx._mesh_preflight(la(mesh_reduced_isolation=True), None)


def test_windows_preflight_json_is_what_the_vscode_extension_reads(winhost, capsys):
    _store_pinned()
    assert amdx.cmd_launch_mesh_preflight(la(json=True), None) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["tier"] == "reduced" and out["ready"] is True and out["needs_flag"] is True
    assert out["reason"].startswith("Reduced isolation for «ring»")


def test_other_platforms_still_get_no_tier(winhost, monkeypatch):
    monkeypatch.setattr(sys, "platform", "freebsd14")   # macOS runs reduced since 0.30.0 (tests/test_mesh_macos.py)
    assert amdx._mesh_select_tier(la(), None)["tier"] == "none"


def test_windows_mesh_pair_takes_only_a_pinned_key(winhost):
    with pytest.raises(SystemExit, match="mesh pair --pinned <mesh id>"):
        amdx.cmd_mesh_pair(types.SimpleNamespace(base=None, pinned=None, tier=None, rotate=False, no_browser=True))


def test_windows_mesh_key_reaches_the_proxy_as_an_inherited_handle(winhost, monkeypatch):
    key = _store_pinned()
    fd = amdx._mesh_open_key_fd(key)
    os.close(fd)
    monkeypatch.setattr(amdx, "_pf_win_inheritable", lambda fd: 777)
    pre = {"mesh": {"tier": "reduced", "key": key, "mesh_id": MESH, "registry": "https://collector.test",
                    "mesh_name": "ring"}, "cfg": None, "name": "bob"}
    argv, fds, _tick = amdx._mesh_launch_parts(pre, ["proxy"], "/s.json", {})
    assert "--mesh-key-handle" in argv and argv[argv.index("--mesh-key-handle") + 1] == "777"
    assert "--mesh-key-fd" not in argv and len(fds) == 1
    for f in fds:
        os.close(f)


def test_windows_proxy_refuses_every_tier_but_reduced(win, monkeypatch):
    monkeypatch.setattr(ipc, "mesh_set_nondumpable", lambda: True)
    a = types.SimpleNamespace(mesh_tier="sandbox", mesh_registry="https://r", mesh_key_root="/k", mesh_key_fd=None,
                              mesh_key_handle=None)
    with pytest.raises(SystemExit) as e:
        ipc.mesh_conf_from_args(a)
    assert e.value.code == ipc.EXIT_GUARD


def test_windows_proxy_reads_the_key_through_the_handle(win, monkeypatch, tmp_path):
    p = tmp_path / "k.key"
    p.write_text(PINNED_KEY + "\n")
    fd = os.open(str(p), os.O_RDONLY)
    monkeypatch.setattr(ipc, "pf_win_fd_path", lambda f: str(p))
    assert ipc.mesh_read_key_fd(fd) == (PINNED_KEY, str(p))
    win.acls[str(p)] = (ME, [(0, 0, FA, ME), (0, 0, 0x120089, EVERYONE)])
    with pytest.raises(ipc.MeshError, match="private to us"):
        ipc.mesh_read_key_fd(os.open(str(p), os.O_RDONLY))


def _rawin_openssl(tmp_path, rc=0):
    """A fake openssl.exe that refuses `-rawin -in -` the way OpenSSL 3.x does (one-shot Ed25519 needs the input's
    size), and for a file input logs the path, its bytes and whether it is a regular 0600 file, then signs."""
    log = tmp_path / "openssl-calls.json"
    body = f"""#!{sys.executable} -I
import json, os, stat, sys
a = sys.argv[1:]
src = a[a.index("-in") + 1]
if "-rawin" in a and src == "-":
    sys.stderr.write("Error: unable to determine file size for oneshot operation\\n"); sys.exit(1)
st = os.lstat(src)
json.dump({{"path": src, "data": open(src, "rb").read().decode(), "regular": stat.S_ISREG(st.st_mode),
           "mode": stat.S_IMODE(st.st_mode), "stdin": sys.stdin.read()}}, open({str(log)!r}, "w"))
if {rc!r}:
    sys.stderr.write("Error: no key\\n"); sys.exit({rc!r})
sys.stdout.buffer.write(b"s" * 64)
"""
    if os.name == "nt":
        py = tmp_path / "fake-openssl.py"
        py.write_text(body, encoding="utf-8")
        exe = tmp_path / "fake-openssl.cmd"
        exe.write_text(f'@"{sys.executable}" -I "{py}" %*\r\n', encoding="ascii")
    else:
        exe = tmp_path / "fake-openssl"
        exe.write_text(body, encoding="utf-8")
        exe.chmod(0o755)
    return exe, log


def test_windows_openssl_signs_through_a_private_file_that_is_gone_afterwards(win, monkeypatch, tmp_path):
    """OpenSSL 3 refuses Ed25519 `-rawin` from a pipe, so on Windows the message goes in as a file: created
    private (CreateFileW with the owner-only DACL), in the caller's private dir, removed once openssl is done."""
    exe, log = _rawin_openssl(tmp_path)
    monkeypatch.setenv("A4SX_OPENSSL", str(exe))
    r = subprocess.run([str(exe), "pkeyutl", "-sign", "-rawin", "-in", "-"], input=b"msg", capture_output=True)
    assert r.returncode == 1 and b"oneshot" in r.stderr                  # what the 0.22.1 stdin path ran into
    kd = tmp_path / "keydir"
    kd.mkdir()
    sig = ipc._openssl(["pkeyutl", "-sign", "-inkey", "k", "-rawin", "-in", "{in}"], data=b"msg", in_dir=str(kd))
    assert sig == b"s" * 64
    seen = json.loads(log.read_text())
    assert os.path.dirname(seen["path"]) == str(kd) and seen["data"] == "msg" and seen["stdin"] == ""
    assert seen["regular"] and (os.name == "nt" or seen["mode"] == 0o600)
    assert (os.path.abspath(seen["path"]), False) in win.made          # made by the private-DACL create
    assert list(kd.iterdir()) == []                                     # and gone again


def test_windows_openssl_input_file_is_gone_when_openssl_fails(win, monkeypatch, tmp_path):
    exe, log = _rawin_openssl(tmp_path, rc=1)
    monkeypatch.setenv("A4SX_OPENSSL", str(exe))
    kd = tmp_path / "keydir"
    kd.mkdir()
    with pytest.raises(ipc.MeshError, match="openssl failed: Error: no key") as e:
        ipc._openssl(["pkeyutl", "-sign", "-inkey", "k", "-rawin", "-in", "{in}"], data=b"msg", in_dir=str(kd))
    assert e.value.code == "openssl" and json.loads(log.read_text())["data"] == "msg"
    assert list(kd.iterdir()) == []


def test_windows_openssl_input_needs_a_private_dir_and_never_uses_stdin(win, monkeypatch):
    called = []
    monkeypatch.setattr(ipc.subprocess, "run", lambda *a, **k: called.append(a))
    monkeypatch.setenv("A4SX_OPENSSL", "C:\\OpenSSL\\bin\\openssl.exe")
    with pytest.raises(ipc.MeshError, match="needs a private dir"):
        ipc._openssl(["pkeyutl", "-sign", "-inkey", "k", "-rawin", "-in", "{in}"], data=b"msg")
    assert called == []


def test_windows_openssl_without_input_runs_as_before(win, monkeypatch):
    seen = {}

    def run(argv, **kw):
        seen.update(argv=argv, input=kw.get("input"))
        return types.SimpleNamespace(returncode=0, stdout=b"ok", stderr=b"")
    monkeypatch.setattr(ipc.subprocess, "run", run)
    monkeypatch.setenv("A4SX_OPENSSL", "C:\\OpenSSL\\bin\\openssl.exe")
    assert ipc._openssl(["genpkey", "-algorithm", "ed25519", "-out", "k"]) == b"ok"
    assert seen == {"argv": ["C:\\OpenSSL\\bin\\openssl.exe", "genpkey", "-algorithm", "ed25519", "-out", "k"],
                    "input": b""}


def test_identity_sign_passes_its_own_key_dir(monkeypatch):
    seen = {}
    monkeypatch.setattr(ipc, "_openssl", lambda args, data=None, in_dir=None: seen.update(in_dir=in_dir) or b"s" * 64)
    ident = ipc.MeshIdentity.__new__(ipc.MeshIdentity)
    ident.dir, ident.key = "/k/dir", "/k/dir/key.pem"
    assert ident.sign(b"m") == b"s" * 64 and seen["in_dir"] == "/k/dir"


def _real_openssl_3():
    exe = shutil.which("openssl")
    if not exe:
        return None
    r = subprocess.run([exe, "version"], capture_output=True, text=True)
    m = re.match(r"OpenSSL (\d+)\.", r.stdout)
    return exe if m and int(m.group(1)) >= 3 else None


REAL_OPENSSL_3 = _real_openssl_3()   # looked up before any test switches sys.platform


@pytest.mark.skipif(REAL_OPENSSL_3 is None, reason="needs a real OpenSSL 3")
def test_windows_code_path_really_signs_with_openssl_3_and_the_signature_verifies(win, monkeypatch, tmp_path):
    """The whole Windows identity path against a real OpenSSL 3: key + certificate made, the registration body
    signed through the private temp file, the signature checked with `pkeyutl -verify`, no file left behind."""
    exe = REAL_OPENSSL_3
    monkeypatch.setenv("A4SX_OPENSSL", exe)
    monkeypatch.setattr(ipc, "_OPENSSL_VERSIONS", {})
    kd = tmp_path / "keys"
    kd.mkdir()
    ident = ipc.MeshIdentity(str(kd))
    before = sorted(p.name for p in kd.iterdir())
    msg = b'{"v":"a4sx-mesh-register","nonce":"' + os.urandom(8).hex().encode() + b'"}'
    sig = ident.sign(msg)
    assert len(sig) == 64 and sorted(p.name for p in kd.iterdir()) == before
    r = subprocess.run([exe, "pkeyutl", "-sign", "-inkey", ident.key, "-rawin", "-in", "-"], input=msg,
                       capture_output=True)
    assert r.returncode != 0                                            # the pipe the old code used: refused
    chk = tmp_path / "chk"
    chk.mkdir()
    (chk / "msg").write_bytes(msg)
    (chk / "sig").write_bytes(sig)
    subprocess.run([exe, "x509", "-in", ident.cert_pem, "-pubkey", "-noout", "-out", str(chk / "pub.pem")], check=True)
    v = subprocess.run([exe, "pkeyutl", "-verify", "-pubin", "-inkey", str(chk / "pub.pem"), "-rawin",
                        "-in", str(chk / "msg"), "-sigfile", str(chk / "sig")], capture_output=True, text=True)
    assert v.returncode == 0 and "Signature Verified Successfully" in v.stdout
    (chk / "msg").write_bytes(msg + b" ")
    v = subprocess.run([exe, "pkeyutl", "-verify", "-pubin", "-inkey", str(chk / "pub.pem"), "-rawin",
                        "-in", str(chk / "msg"), "-sigfile", str(chk / "sig")], capture_output=True, text=True)
    assert v.returncode != 0


def test_mesh_capabilities_list_reduced_only_on_windows(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    assert ipc.mesh_capabilities() == {"mesh": [ipc.MESH_PROTO], "tiers": ["sandbox", "reduced"], "client_info": True,
                                       "lan_interface": True, "cell": True, "keep_signins": True, "relay": True,
                                       "rules": True, "launch_mode": True,           # #1861 P2 (CLI 0.29.0)
                                       "launcher_notices": True,                     # #2080 (CLI 0.30.8)
                                       "delivery_receipts": True, "inbound_hint": True,   # #2130 (CLI 0.31.9)
                                       "host_hold": True,                            # #2129 (CLI 0.32.3)
                                       "sender_notices": True,                       # sender notices (CLI 0.33.1)
                                       "presence_notices": True,                     # CLI 0.33.3
                                       "host_sessions": True,                        # AHP phase 4 (C)
                                       "person_hold": True,                          # H1 (Linux only)
                                       "person_hold_kinds": ["claude", "grok"],      # H1 per harness (Linux)
                                       "human_cell": True,                           # H4 (Linux only)
                                       "human_chat": True,                           # v0.12.6 §34.19 (chat C1)
                                       "human_chat_kinds": ["claude", "grok"],       # v0.12.7 SF10 (§34.13)
                                       "listen_range": True,                         # P2P phase 1
                                       "relay_on_demand": True,                      # #2318 part 2 (CLI 0.59.33)
                                       "browser_answers": True,                      # mesh M2 B3 (experimental)
                                       "claude_attach": True,                        # cc-live-attach (CLI 0.59.185)
                                       "harness_label": True,                        # #3318 cell reports its harness
                                       "person_questions": True,                     # mesh-registry §34.22, on every system
                                       "person_questions_kinds": ["claude", "grok"],
                                       "person_prompts": True,                       # §34.21.8 (Linux only)
                                       "person_chat": True}                          # §34.21.12 (Linux only)
    monkeypatch.setattr(sys, "platform", "win32")
    assert ipc.mesh_capabilities()["tiers"] == ["reduced"]
    assert ipc.mesh_capabilities()["host_sessions"] is True   # CLI 0.44.0: more sessions per cell on Windows too
    assert ipc.mesh_capabilities()["person_hold"] is False   # H1: the person's hold is Linux only
    assert ipc.mesh_capabilities()["person_hold_kinds"] == []   # nor for any harness
    assert ipc.mesh_capabilities()["human_chat"] is False    # v0.12.7 SF10: chat needs the pin socket (Linux)
    assert ipc.mesh_capabilities()["human_chat_kinds"] == []   # ... and so for no harness
    assert ipc.mesh_capabilities()["person_questions"] is True
    assert ipc.mesh_capabilities()["person_prompts"] is False and ipc.mesh_capabilities()["person_chat"] is False
    assert ipc.mesh_capabilities()["human_cell"] is False    # H4: on top of H1's hold
    assert ipc.mesh_capabilities()["host_hold"] is True   # CLI 0.40.0: the agent host's hold on Windows too


# --- the installer --------------------------------------------------------------------------------------------


from tests.conftest import real_host_bin as _real_host_bin

_REAL_PWSH = _real_host_bin("pwsh")


# --- 0.22.1: the user Path stays REG_EXPAND_SZ; openssl is checked the way the proxy picks it -----------------------



# --- 0.21.2: a user's first native run: a4sx dirs of yours that are not private are repaired -------------------
# ~\.config\a4sx\mesh had been made by a plain os.makedirs (Windows ignores the mode and inherits the parent's ACL),
# and the launch refused it. Now: yours and only readable by others -> the private DACL is applied through a handle
# (the Windows chmod 0700). Another owner, an unreadable ACL, or write access for others: refused with the exact fix,
# with or without --mesh-reduced-isolation. A read-only dir that can't be repaired: refused, or with the flag (a cell
# in reduced isolation only) warned about and used.

OPEN_ACL = [(0, 0, FA, ME), (0, 0, 0x120089, EVERYONE)]            # Everyone may read and list it


def _fix(d):
    """The printed fix (0.21.4 review): one command on the top dir; a4sx replaces the whole access list of it and
    of everything in it, item by item (so every other account goes), and never follows a link, a junction or a
    hard link (no icacls /reset /T any more)."""
    return f'a4sx doctor --fix-permissions "{d}"'


LINKS_LINE = ("It leaves links, junctions and hard-linked files alone (a4sx's own links into your .claude folder "
              "among them), so nothing outside the a4sx folders changes.")


MODIFY = 0x1301BF                                                       # icacls (M): read, write, delete


def _deny_repair(monkeypatch):
    def broken(path):
        raise OSError(5, "Access is denied")
    monkeypatch.setattr(amdx, "_pf_win_repair_dir", broken)


def _accept(monkeypatch, on=True):
    monkeypatch.setattr(amdx, "_IPC_RISK_ACCEPTED", [on])


def test_0212_our_own_open_dir_is_repaired_then_used(win, tmp_path, capsys):
    base = tmp_path / "cfg"
    (base / "mesh").mkdir(parents=True)
    win.acls[str(base / "mesh")] = (ME, list(OPEN_ACL))
    leaf = base / "mesh" / "isl-abcdef"
    assert amdx._ipc_secure_dir(str(leaf), str(base)) == str(leaf)
    assert (str(base / "mesh"), True) in win.made and (str(leaf), True) in win.made and leaf.is_dir()
    assert amdx.pf_owned_private(str(base / "mesh"))
    err = capsys.readouterr().err
    assert err == f"{amdx.PROG}: made {base / 'mesh'} private to you (it was readable by other accounts)\n"
    amdx._ipc_secure_dir(str(leaf), str(base))                           # private now: nothing more to say
    assert capsys.readouterr().err == ""


def _short_localappdata(monkeypatch, request):
    """The ipc-proxy's socket would lie below LOCALAPPDATA, and pytest's own folder is too long for one."""
    if os.sep == "\\":
        return monkeypatch.setenv("LOCALAPPDATA", "C:\\Users\\u\\AppData\\Local")
    short = tempfile.mkdtemp(prefix="w")
    request.addfinalizer(lambda: shutil.rmtree(short, ignore_errors=True))
    monkeypatch.setenv("LOCALAPPDATA", short)


def test_0212_the_launch_preflight_proceeds_after_the_repair(win, winhost, monkeypatch, tmp_path, capsys, request):
    import argparse
    cfg = pathlib.Path(amdx.CFG_DIR)
    (cfg / "mesh").mkdir()
    (cfg / "mesh" / "default-island").write_text("isl-abcdef\n")
    win.acls[str(cfg / "mesh")] = (ME, list(OPEN_ACL))           # what 0.21.1 refused
    proxy = str(tmp_path / "ipc_proxy.py")
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: proxy)
    monkeypatch.setattr(amdx.os.path, "isfile", lambda p, _real=os.path.isfile: p == proxy or _real(p))
    monkeypatch.setattr(amdx, "_claude_resolve", lambda cfg=None: (str(tmp_path / "claude.exe"), None))
    monkeypatch.setattr(amdx, "_claude_version", lambda p=None: (2, 1, 302))
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    _short_localappdata(monkeypatch, request)
    out = amdx._ipc_preflight(argparse.Namespace(agent_as="alice", reasoning_proxy=None, no_sandbox=True), None, "on")
    assert out["claude"] == str(tmp_path / "claude.exe")
    assert (cfg / "mesh" / "isl-abcdef").is_dir() and amdx.pf_owned_private(str(cfg / "mesh"))
    assert f"made {amdx._tilde(str(cfg / 'mesh'))} private to you" in capsys.readouterr().err


@pytest.mark.parametrize("accepted", [False, True])
def test_0212_a_dir_owned_by_another_account_is_refused_even_with_the_flag(win, monkeypatch, tmp_path, accepted):
    _accept(monkeypatch, accepted)
    base = tmp_path / "b"
    (base / "x").mkdir(parents=True)
    win.acls[str(base / "x")] = (OTHER, [(0, 0, FA, OTHER), (0, 0, FA, ME)])
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_secure_dir(str(base / "x" / "y"), str(base))
    msg = str(e.value)
    assert msg.startswith(f"refusing {base / 'x'}: it is not private to you: it belongs to another account, {OTHER}.\n")
    assert f"\n  Who else has access: its owner {OTHER}: full control\n" in msg
    assert f'\n    takeown /f "{base / "x"}"\n    {_fix(base / "x")}\n' in msg
    assert "--mesh-reduced-isolation does not change that" in msg and "add --mesh-reduced-isolation" not in msg
    assert win.made == [] and not (base / "x" / "y").exists()             # nothing was changed or created


def test_0212_an_administrators_owned_dir_is_named(win, tmp_path):
    (tmp_path / "x").mkdir()
    win.acls[str(tmp_path / "x")] = ("S-1-5-32-544", list(OPEN_ACL))
    msg = amdx._pf_win_dir_private(str(tmp_path / "x"))
    assert "it belongs to another account, Administrators." in msg and "takeown" in msg and win.made == []


@pytest.mark.parametrize("accepted", [False, True])
def test_0212_an_unreadable_acl_is_refused_even_with_the_flag(win, monkeypatch, tmp_path, accepted):
    _accept(monkeypatch, accepted)
    (tmp_path / "x").mkdir()
    reads = [(ME, list(OPEN_ACL)), None]                                 # not private at first, then unreadable
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda p: reads.pop(0) if reads else None)
    msg = amdx._pf_win_dir_private(str(tmp_path / "x"))
    assert "it is not private to you: a4sx could not read who may open it.\n" in msg
    assert "\n  Who else has access: unknown (a4sx could not read the folder's permissions)\n" in msg
    assert "--mesh-reduced-isolation does not change that" in msg
    assert f'\n    {_fix(tmp_path / "x")}\n' in msg
    assert "then remove every other entry" not in msg and win.made == []   # the whole access list is replaced


@pytest.mark.parametrize("accepted", [False, True])
@pytest.mark.parametrize("ace,words", [((0, 0, MODIFY, "S-1-5-32-545"), "Users: write, delete"),
                                       ((0, 0, FA, EVERYONE), "Everyone: full control"),
                                       ((0, 0, 0x40000 | 0x120089, "S-1-5-11"), "Authenticated Users: change permissions"),
                                       ((0, 0, 0x80000, OTHER), f"{OTHER}: take ownership"),
                                       ((5, 0, 0x2, None), "an entry a4sx cannot check (it may allow anything)")])
def test_0212_write_access_for_others_is_refused_not_repaired(win, monkeypatch, tmp_path, capsys, accepted, ace, words):
    _accept(monkeypatch, accepted)
    (tmp_path / "x").mkdir()
    win.acls[str(tmp_path / "x")] = (ME, [(0, 0, FA, ME), (0, 0, FA, "S-1-5-32-544"), ace])
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_secure_dir(str(tmp_path / "x" / "y"), str(tmp_path))
    msg = str(e.value)
    assert msg.startswith(f"refusing {tmp_path / 'x'}: it is not private to you: other accounts can change it.\n")
    assert f"\n  Who else has access: {words}\n" in msg
    assert "or replace what a4sx runs. They may already have put files in it" in msg
    assert "--mesh-reduced-isolation does not change that" in msg and "takeown" not in msg
    assert _fix(tmp_path / "x") in msg
    assert win.made == [] and capsys.readouterr().err == ""               # not repaired, nothing created


def test_0212_a_null_dacl_is_refused(win, tmp_path):
    (tmp_path / "x").mkdir()
    win.acls[str(tmp_path / "x")] = (ME, None)
    msg = amdx._pf_win_dir_private(str(tmp_path / "x"))
    assert "other accounts can change it.\n  Who else has access: everyone: full control (the folder has no access " \
           "list at all)\n" in msg and _fix(tmp_path / "x") in msg
    assert win.made == []


def test_0213_one_command_removes_every_other_principal_explicit_and_inherited(win, tmp_path):
    # a user's run: an ACE of another account that /inheritance:r and /grant:r left in place. Since the 0.21.4
    # review the fix replaces the whole access list (the private one), so every other entry goes, whatever it is.
    acl = (ME, [(0, 0x10, FA, "S-1-5-32-545"), (0, 0, 0x120089, EVERYONE), (1, 0, FA, OTHER),
                (0, 0x10 | 0x08, FA, "S-1-3-0"), (0, 0x10, FA, ME), (0, 0, FA, "S-1-5-18")])
    d = tmp_path / "x"
    d.mkdir()
    assert amdx._pf_win_icacls_fix(str(d), acl) == [_fix(d)]
    assert amdx._pf_win_icacls_fix(str(d), (ME, [(0, 0, FA, ME)])) == [_fix(d)]
    win.acls[str(d)] = acl
    lines, steps = amdx._pf_win_fix_plan(str(d), acl)
    assert len(steps) == 1 and steps[0]()[0] == 0 and str(d) not in win.acls and win.items == [(str(d), True)]


def test_0212_a_failed_repair_is_refused(win, monkeypatch, tmp_path):
    base = tmp_path / "b"
    (base / "x").mkdir(parents=True)
    win.acls[str(base / "x")] = (ME, list(OPEN_ACL))
    _deny_repair(monkeypatch)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_secure_dir(str(base / "x" / "y"), str(base))
    msg = str(e.value)
    assert "other accounts can read it, and a4sx could not change that (Access is denied).\n" in msg
    assert "\n  Who else has access: Everyone: read\n" in msg and "takeown" not in msg
    assert f"\n    {_fix(base / 'x')}\n" in msg
    assert msg.endswith("so another account on this PC could read them.\n  Fix it in PowerShell (a4sx makes the "
                        "folder and everything in it private to you, item by item):\n"
                        f"    {_fix(base / 'x')}\n  {LINKS_LINE}\n"
                        "  Then run the command again. Until then a4sx does not use this folder.\n"
                        "  Or, for a cell launch (--cell or --new-cell) in reduced isolation, accept that other "
                        "accounts can read it: add --mesh-reduced-isolation.")
    # a repair that "succeeds" but leaves the dir open is a failure as well
    monkeypatch.setattr(amdx, "_pf_win_repair_dir", lambda path: (ME, list(OPEN_ACL)))
    with pytest.raises(amdx.ConfigError, match="other accounts can still open it afterwards"):
        amdx._ipc_secure_dir(str(base / "x" / "y"), str(base))


def test_0212_a_reparse_point_is_refused_never_repaired(win, monkeypatch, tmp_path):
    base = tmp_path / "b"
    (base / "j").mkdir(parents=True)
    win.acls[str(base / "j")] = (ME, list(OPEN_ACL))
    monkeypatch.setattr(amdx, "_pf_reparse", lambda st: True)
    for accepted in (False, True):
        _accept(monkeypatch, accepted)
        with pytest.raises(amdx.ConfigError) as e:
            amdx._ipc_secure_dir(str(base / "j" / "y"), str(base))
        assert "not a real directory but a link, a junction or a file" in str(e.value)
        assert f'Rename-Item "{base / "j"}" "j.old"' in str(e.value)
    assert win.made == []


def test_0212_with_the_flag_a_read_only_open_dir_is_still_repaired(win, monkeypatch, tmp_path, capsys):
    _accept(monkeypatch)
    (tmp_path / "x").mkdir()
    win.acls[str(tmp_path / "x")] = (ME, [(0, 0, FA, ME), (0, 0, 0x120089, "S-1-5-11")])
    assert amdx._pf_win_dir_private(str(tmp_path / "x")) is None
    assert (str(tmp_path / "x"), True) in win.made
    assert "made" in capsys.readouterr().err


def test_0212_with_the_flag_an_unrepairable_read_only_dir_is_warned_about_and_used(win, monkeypatch, tmp_path,
                                                                                   capsys):
    _accept(monkeypatch)
    base = tmp_path / "b"
    (base / "z").mkdir(parents=True)
    win.acls[str(base / "z")] = (ME, [(0, 0, FA, ME), (0, 0, 0x120089, "S-1-5-11")])
    _deny_repair(monkeypatch)
    assert amdx._ipc_secure_dir(str(base / "z" / "y"), str(base)) == str(base / "z" / "y")
    err = capsys.readouterr().err
    assert err.startswith(f"{amdx.PROG}: warning: {base / 'z'} is not private to you: other accounts can read it, "
                          "and a4sx could not change that (Access is denied).\n  Who else has access: Authenticated "
                          "Users: read\n  With --mesh-reduced-isolation a4sx uses it anyway")
    assert ("(they cannot change them).\n  To close it, in PowerShell (a4sx makes the folder and everything in it "
            "private to you, item by item):\n") in err
    assert f"\n    {_fix(base / 'z')}\n" in err
    assert not list((base / "z").glob(".a4sx-write-check.*"))             # the write probe was removed again


def test_0212_with_the_flag_an_unwritable_open_dir_is_still_refused(win, monkeypatch, tmp_path):
    _accept(monkeypatch)
    (tmp_path / "x").mkdir()
    win.acls[str(tmp_path / "x")] = (ME, list(OPEN_ACL))
    _deny_repair(monkeypatch)
    real = win.create_file

    def create_file(path):                                               # CreateFileW in it: ERROR_ACCESS_DENIED
        if os.path.dirname(os.path.abspath(path)) == str(tmp_path / "x"):
            raise PermissionError(13, "Access is denied", path)
        return real(path)
    monkeypatch.setattr(amdx, "_pf_win_create_file", create_file)
    msg = amdx._pf_win_dir_private(str(tmp_path / "x"))
    assert "and you cannot create files in it" in msg and f"\n    {_fix(tmp_path / 'x')}\n" in msg
    assert msg.endswith("\n  Then run the command again. Nothing was changed.")
    monkeypatch.setattr(amdx, "_pf_win_create_file", real)                # writable: the real probe says so
    assert amdx._pf_win_dir_private(str(tmp_path / "x")) is None
    assert not list((tmp_path / "x").iterdir())


def test_0212_the_writability_check_does_not_trust_os_access(win, monkeypatch, tmp_path):
    (tmp_path / "x").mkdir()
    monkeypatch.setattr(amdx, "_pf_win_create_file",
                        lambda path: (_ for _ in ()).throw(PermissionError(13, "Access is denied", path)))
    assert os.access(tmp_path / "x", os.W_OK) and amdx._pf_win_dir_writable(str(tmp_path / "x")) is False
    monkeypatch.setattr(amdx, "_pf_win_create_file", win.create_file)
    assert amdx._pf_win_dir_writable(str(tmp_path / "x")) is True and not list((tmp_path / "x").iterdir())


def test_0212_the_config_dir_is_repaired_before_a_sign_in_is_saved(win, monkeypatch, tmp_path, capsys):
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "SESSION_FILE", str(cfg / "session"))
    win.acls[str(cfg)] = (ME, list(OPEN_ACL))
    amdx._save_session("ge_sess_x")
    assert (cfg / "session").read_text() == "ge_sess_x" and amdx.pf_owned_private(str(cfg))
    assert f"made {cfg} private to you" in capsys.readouterr().err


def test_0212_the_runtime_base_and_mesh_dirs_are_repaired(win, monkeypatch, tmp_path, capsys):
    run = tmp_path / "lad" / "a4sx-run"
    run.mkdir()
    win.acls[str(run)] = (ME, list(OPEN_ACL))
    assert amdx._ipc_runtime_base() == str(run) and amdx.pf_owned_private(str(run))
    m = tmp_path / "m"
    m.mkdir()
    win.acls[str(m)] = (ME, list(OPEN_ACL))
    assert amdx._mesh_secure_dir(str(m)) is True and amdx.pf_owned_private(str(m))
    win.acls[str(m)] = (OTHER, list(OPEN_ACL))
    with pytest.raises(SystemExit, match="it belongs to another account"):
        amdx._mesh_secure_dir(str(m))
    assert capsys.readouterr().err.count("private to you (it was readable by other accounts)") == 2


# --- 0.21.2 review: the repair goes through a handle that never follows a junction ---------------------------------

class _FakeK32:
    def __init__(self, attrs):
        self.attrs, self.calls = attrs, []

    def CreateFileW(self, path, access, share, sa, disp, flags, tmpl):
        self.calls.append(("open", path, access, share, disp, flags))
        return 77

    def GetFileInformationByHandle(self, h, pinfo):
        self.calls.append(("info", h))
        pinfo._obj.dwFileAttributes = self.attrs
        return 1

    def CloseHandle(self, h):
        self.calls.append(("close", h))
        return 1


def _fake_w32(monkeypatch, attrs):
    import ctypes
    from ctypes import wintypes
    k32 = _FakeK32(attrs)
    for name in ("CreateFileW", "GetFileInformationByHandle", "CloseHandle"):   # ctypes functions take restype
        setattr(k32, name, _Callable(getattr(k32, name)))
    a32 = types.SimpleNamespace(SetSecurityInfo=_Callable(lambda *a: k32.calls.append(("setsec",) + a) or 0))
    monkeypatch.setattr(amdx, "_pf_w32", lambda: {"ctypes": ctypes, "w": wintypes, "k32": k32, "a32": a32})

    def apply_sddl(sddl, setter):
        k32.calls.append(("sddl", sddl))
        rc = setter("DACL")
        if rc:
            raise OSError(rc, "set")
    monkeypatch.setattr(amdx, "_pf_win_apply_sddl", apply_sddl)
    monkeypatch.setattr(amdx, "_pf_win_handle_acl", lambda h: (ME, [(0, 0, FA, ME)]))
    return k32


class _Callable:
    def __init__(self, fn):
        self.fn, self.restype, self.argtypes = fn, None, None

    def __call__(self, *a):
        return self.fn(*a)


def test_0212_the_repair_opens_the_entry_itself_and_sets_the_dacl_on_that_handle(win, monkeypatch):
    k32 = _fake_w32(monkeypatch, 0x10)                                   # FILE_ATTRIBUTE_DIRECTORY
    assert REAL_REPAIR_DIR("C:\\Users\\k\\.config\\a4sx\\mesh") == (ME, [(0, 0, FA, ME)])
    op = k32.calls[0]
    assert op[:2] == ("open", "C:\\Users\\k\\.config\\a4sx\\mesh")
    assert op[2] == 0x20000 | 0x40000 and op[4] == 3                     # READ_CONTROL | WRITE_DAC, OPEN_EXISTING
    assert op[5] & 0x00200000 and op[5] & 0x02000000                     # OPEN_REPARSE_POINT, BACKUP_SEMANTICS
    sets = [c for c in k32.calls if c[0] == "setsec"]
    assert sets and all(c[1] == 77 and c[2] == 1 and c[3] == 0x4 | 0x80000000 for c in sets)   # the handle, by DACL
    assert ("sddl", f"D:P(A;OICI;FA;;;{ME})(A;OICI;FA;;;SY)") in k32.calls
    assert k32.calls[-1] == ("close", 77)


@pytest.mark.parametrize("attrs", [0x10 | 0x400, 0x20])                  # a junction swapped in; a file
def test_0212_the_repair_refuses_what_is_no_longer_a_plain_dir(win, monkeypatch, attrs):
    k32 = _fake_w32(monkeypatch, attrs)
    with pytest.raises(OSError, match="replaced by a link, a junction or a file"):
        REAL_REPAIR_DIR("C:\\x")
    assert not [c for c in k32.calls if c[0] in ("setsec", "sddl")] and k32.calls[-1] == ("close", 77)


def test_0212_the_dir_check_uses_the_handle_repair(win, monkeypatch, tmp_path, capsys):
    (tmp_path / "x").mkdir()
    win.acls[str(tmp_path / "x")] = (ME, list(OPEN_ACL))
    monkeypatch.setattr(amdx, "_pf_win_set_dacl", lambda *a: pytest.fail("repaired by path"))
    assert amdx._pf_win_dir_private(str(tmp_path / "x")) is None and (str(tmp_path / "x"), True) in win.made


def test_0212_well_known_sids_are_named():
    assert amdx._pf_win_sid_name("S-1-5-32-544") == "Administrators"
    assert amdx._pf_win_sid_name("S-1-5-18") == "SYSTEM" and amdx._pf_win_sid_name(OTHER) == OTHER
    assert amdx._pf_win_access(FA) == "full control" and amdx._pf_win_access(0x120089) == "read"


# --- 0.21.3: a user's Windows run on 0.21.2: the suggested icacls left another account's entry in place ----------
# /grant:r replaces only the named SIDs' grants and /inheritance:r drops only inherited entries, so the fix now
# /removes every other principal (explicit and inherited), fixes the topmost open a4sx dir with /T when a parent is
# open too, names accounts (NAME (SID), the SID when Windows can't resolve it) and is laid out over several lines.

OTHER_FC = (0, 0x10, FA, OTHER)                                         # inherited full control for another account


@pytest.fixture
def names(monkeypatch):
    monkeypatch.setattr(amdx, "_PF_WIN_LABELS", {})
    looked = []

    def lookup(sid):
        looked.append(sid)
        return ("DEVLAPTOP", "otheruser") if sid == OTHER else None
    monkeypatch.setattr(amdx, "_pf_win_lookup_sid_str", lookup)
    return looked


@pytest.fixture
def a4sx_cfg(win, monkeypatch, tmp_path):
    cfg = tmp_path / "home" / ".config" / "a4sx"
    (cfg / "mesh").mkdir(parents=True)
    for k in ("CFG_DIR", "NEW_CFG_DIR", "OLD_CFG_DIR"):
        monkeypatch.setattr(amdx, k, str(cfg))
    return cfg


def test_0213_the_owners_refusal_removes_the_other_account_and_names_it(win, names, a4sx_cfg):
    mesh = a4sx_cfg / "mesh"
    win.acls[str(mesh)] = (ME, [OTHER_FC, (0, 0x10, FA, ME), (0, 0x10, FA, "S-1-5-18")])
    msg = amdx._pf_win_dir_private(str(mesh))
    label = f"DEVLAPTOP\\otheruser ({OTHER})"
    assert msg == "\n".join([
        f"refusing {mesh}: it is not private to you: other accounts can change it.",
        f"  Who else has access: {label}: full control",
        f'  To see who that is: Get-LocalUser | Where-Object SID -eq "{OTHER}"',
        "  Why it matters: a4sx keeps sign-ins, keys, agent state and the copy of the proxy it runs in it, so another "
        "account on this PC could read or change them, or replace what a4sx runs. They may already have put files in "
        "it, so a4sx repairs it only when you say so: look through what is in it before you use it again.",
        "  Fix it in PowerShell (a4sx makes the folder and everything in it private to you, item by item):",
        f"    {_fix(mesh)}",
        f"  {LINKS_LINE}",
        "  Then run the command again. Until then a4sx does not use this folder.",
        "  --mesh-reduced-isolation does not change that: it accepts only that other accounts can READ a4sx's files, "
        "never that they own or change them."])
    assert win.made == []


def test_0213_explicit_and_inherited_entries_of_others_are_both_removed(win, names, a4sx_cfg):
    mesh = a4sx_cfg / "mesh"
    win.acls[str(mesh)] = (ME, [(0, 0, FA, ME), (0, 0, MODIFY, OTHER), (0, 0x10, 0x120089, "S-1-5-32-545"),
                                (0, 0x10, FA, "S-1-5-32-544")])
    msg = amdx._pf_win_dir_private(str(mesh))
    assert _cmds(msg) == [_fix(mesh)] and "icacls" not in msg      # the whole access list is replaced


def test_0213_an_open_parent_gets_one_command_with_t_on_the_topmost_a4sx_dir(win, names, a4sx_cfg):
    mesh = a4sx_cfg / "mesh"
    win.acls[str(a4sx_cfg)] = (ME, [(0, 0, FA, ME), (0, 0, 0x120089, EVERYONE)])
    win.acls[str(mesh)] = (ME, [(0, 0, FA, ME), OTHER_FC])
    msg = amdx._pf_win_dir_private(str(mesh))
    assert msg.startswith(f"refusing {mesh}: ")
    assert (f"  Fix it in PowerShell (the a4sx folder above it, {a4sx_cfg}, is open as well, so this makes that "
            f"folder and everything in it private to you, item by item):\n"
            f"    {_fix(a4sx_cfg)}\n" in msg)
    assert _cmds(msg) == [_fix(a4sx_cfg)]                               # one command on the top, not one per dir
    # the dir above the a4sx tree (~\.config) is never the target, even when it is open as well
    win.acls[str(a4sx_cfg.parent)] = (ME, [(0, 0, FA, EVERYONE)])
    win.acls.pop(str(a4sx_cfg))
    msg = amdx._pf_win_dir_private(str(mesh))
    assert f"\n    {_fix(mesh)}\n" in msg and "/T" not in msg and "folder above it" not in msg


def test_0213_an_open_parent_owned_by_another_account_takes_ownership_recursively(win, names, a4sx_cfg):
    mesh = a4sx_cfg / "mesh"
    win.acls[str(a4sx_cfg)] = (OTHER, [(0, 0, FA, OTHER)])
    win.acls[str(mesh)] = (OTHER, [(0, 0x10, FA, OTHER)])
    msg = amdx._pf_win_dir_private(str(mesh))
    assert f"it belongs to another account, DEVLAPTOP\\otheruser ({OTHER}).\n" in msg
    assert (f'"Run as administrator" (or move the folder aside):\n    takeown /f "{a4sx_cfg}" /r /d y\n'
            f"    {_fix(a4sx_cfg)}\n") in msg


def test_0213_the_state_and_runtime_trees_count_as_a4sx_dirs(win, names, tmp_path):
    run = tmp_path / "lad" / "a4sx-run"
    (run / "a4sx-mesh").mkdir(parents=True)
    win.acls[str(run)] = (ME, [(0, 0, FA, ME), (0, 0, FA, OTHER)])
    win.acls[str(run / "a4sx-mesh")] = (ME, [(0, 0x10, FA, OTHER)])
    msg = amdx._pf_win_dir_private(str(run / "a4sx-mesh"))
    assert f"    {_fix(run)}\n" in msg
    st = tmp_path / "lad" / "a4sx"
    (st / "bin").mkdir(parents=True)
    win.acls[str(st)] = (ME, [(0, 0, 0x120089, EVERYONE)])
    win.acls[str(st / "bin")] = (ME, [(0, 0, FA, OTHER)])
    assert f"    {_fix(st)}\n" in amdx._pf_win_dir_private(str(st / "bin"))


def test_0213_names_fall_back_to_the_sid(win, monkeypatch, a4sx_cfg):
    monkeypatch.setattr(amdx, "_PF_WIN_LABELS", {})
    monkeypatch.setattr(amdx, "_pf_win_lookup_sid_str",
                        lambda sid: (_ for _ in ()).throw(OSError(1332, "No mapping between account names")))
    assert amdx._pf_win_label(OTHER) == OTHER
    monkeypatch.setattr(amdx, "_PF_WIN_LABELS", {})
    monkeypatch.setattr(amdx, "_pf_win_lookup_sid_str", lambda sid: None)
    win.acls[str(a4sx_cfg / "mesh")] = (ME, [OTHER_FC])
    msg = amdx._pf_win_dir_private(str(a4sx_cfg / "mesh"))
    assert f"\n  Who else has access: {OTHER}: full control\n" in msg
    assert f'\n  To see who that is: Get-LocalUser | Where-Object SID -eq "{OTHER}"\n' in msg
    monkeypatch.setattr(amdx, "_PF_WIN_LABELS", {})
    monkeypatch.setattr(amdx, "_pf_win_lookup_sid_str", lambda sid: ("", "otheruser"))
    assert amdx._pf_win_label(OTHER) == f"otheruser ({OTHER})"
    assert amdx._pf_win_label(EVERYONE) == "Everyone"                    # well-known: never looked up


def test_0213_names_are_looked_up_once(win, names):
    assert amdx._pf_win_label(OTHER) == amdx._pf_win_label(OTHER) == f"DEVLAPTOP\\otheruser ({OTHER})"
    assert names == [OTHER]


class _Fn:
    def __init__(self, fn):
        self.fn = fn

    def __call__(self, *a):
        return self.fn(*a)


def test_0213_the_lookup_is_lookupaccountsidw(monkeypatch):
    import ctypes
    from ctypes import wintypes
    calls = []

    def conv(sid, pp):
        calls.append(("conv", sid))
        if sid == "bad":
            return 0
        pp._obj.value = 4242
        return 1

    def look(system, psid, name, pn, dom, pd, puse):
        calls.append(("look", system, psid.value if hasattr(psid, "value") else psid, pn._obj.value))
        if calls[0][1] == "gone":
            return 0
        name.value, dom.value = "otheruser", "DEVLAPTOP"
        return 1
    a32 = types.SimpleNamespace(ConvertStringSidToSidW=_Fn(conv), LookupAccountSidW=_Fn(look))
    k32 = types.SimpleNamespace(LocalFree=lambda p: calls.append(("free", p.value)))
    monkeypatch.setattr(amdx, "_pf_w32", lambda: {"ctypes": ctypes, "w": wintypes, "k32": k32, "a32": a32})
    assert amdx._pf_win_lookup_sid_str(OTHER) == ("DEVLAPTOP", "otheruser")
    assert calls == [("conv", OTHER), ("look", None, 4242, 256), ("free", 4242)]
    calls.clear()
    assert amdx._pf_win_lookup_sid_str("bad") is None and calls == [("conv", "bad")]
    calls.clear()
    assert amdx._pf_win_lookup_sid_str("gone") is None and calls[-1] == ("free", 4242)


def test_0213_the_read_only_refusal_and_the_warning_keep_their_meaning(win, names, monkeypatch, a4sx_cfg, capsys):
    mesh = a4sx_cfg / "mesh"
    win.acls[str(mesh)] = (ME, [(0, 0, FA, ME), (0, 0, 0x120089, OTHER)])
    _deny_repair(monkeypatch)
    msg = amdx._pf_win_dir_private(str(mesh))
    lines = msg.splitlines()
    assert lines[0] == (f"refusing {mesh}: it is not private to you: other accounts can read it, and a4sx could not "
                        "change that (Access is denied).")
    assert lines[1] == f"  Who else has access: DEVLAPTOP\\otheruser ({OTHER}): read"
    assert lines[3].endswith("so another account on this PC could read them.")
    assert lines[4:7] == ["  Fix it in PowerShell (a4sx makes the folder and everything in it private to you, item by "
                          "item):", f"    {_fix(mesh)}", f"  {LINKS_LINE}"]
    assert lines[-1].endswith("add --mesh-reduced-isolation.") and "does not change that" not in msg
    _accept(monkeypatch)
    assert amdx._pf_win_dir_private(str(mesh)) is None
    err = capsys.readouterr().err.splitlines()
    assert err[0].startswith(f"{amdx.PROG}: warning: {mesh} is not private to you")
    assert err[-3:] == ["  To close it, in PowerShell (a4sx makes the folder and everything in it private to you, item "
                        "by item):", f"    {_fix(mesh)}", f"  {LINKS_LINE}"]


def test_0213_every_line_stays_readable(win, names, a4sx_cfg):
    mesh = a4sx_cfg / "mesh"
    win.acls[str(mesh)] = (ME, [OTHER_FC])
    msg = amdx._pf_win_dir_private(str(mesh))
    assert 6 <= len(msg.splitlines()) <= 10
    assert all(ln.startswith("  ") for ln in msg.splitlines()[1:])     # one headline, then indented details


# --- 0.21.2: every a4sx dir the CLI makes on Windows is private from the start ------------------------------------

def test_0212_the_creation_paths_make_private_dirs(win, monkeypatch, tmp_path):
    cfg = tmp_path / "home" / ".config" / "a4sx"
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "LIB_FILE", str(cfg / "amdx.json"))
    monkeypatch.setattr(amdx, "CACHE_DIR", str(cfg / "cache"))
    monkeypatch.setattr(amdx, "LINEAGE_DIR", str(cfg / "lineage"))
    monkeypatch.setattr(amdx, "ROUTER_SESSIONS_DIR", str(cfg / "sessions"))
    amdx._save_lib({"base": "x.test"})                                    # the first thing a fresh host often writes
    amdx._ipc_island(None)                                                # the dir 0.21.1 refused
    amdx._record_router("sid-1", "https://r.test")
    amdx._a4sx_makedirs(amdx.CACHE_DIR)
    amdx._a4sx_makedirs(amdx.LINEAGE_DIR)
    amdx._write_config_atomic(str(cfg / "config.json"), {})
    made = {d for d, is_dir in win.made if is_dir}
    for d in (cfg, cfg / "mesh", cfg / "sessions", cfg / "cache", cfg / "lineage"):
        assert str(d) in made, d
    assert str(cfg.parent) not in made                                    # ~\.config is not ours: made plainly
    st = tmp_path / "lad" / "a4sx"
    amdx._mesh_secure_tree(str(st), "agents", "bob")
    assert {str(st), str(st / "agents"), str(st / "agents" / "bob")} <= {d for d, _ in win.made}
    proxy_cache = tmp_path / "cache" / "a4sx"
    amdx._a4sx_makedirs(str(proxy_cache), str(proxy_cache), mode=0o700)
    assert (str(proxy_cache), True) in win.made
    out = tmp_path / "elsewhere" / "x"                                    # outside the tree: plain makedirs
    amdx._a4sx_makedirs(str(out))
    assert out.is_dir() and str(out) not in {d for d, _ in win.made}


def test_0212_a_migrated_config_dir_is_made_private(win, monkeypatch, tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir()
    (old / "session").write_text("ge_sess_x")
    assert amdx._migrate_config(str(new), str(old)) == str(new)
    assert (new / "session").read_text() == "ge_sess_x"
    assert any(d.startswith(str(new) + ".migrating-") and is_dir for d, is_dir in win.made)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only test")
def test_0212_posix_creation_and_checks_are_unchanged(tmp_path, monkeypatch):
    assert not amdx.pf_win()
    d = tmp_path / "a" / "b"
    amdx._a4sx_makedirs(str(d), str(tmp_path / "a"), mode=0o700)
    assert d.is_dir()
    base = tmp_path / "base"
    (base / "x").mkdir(parents=True)
    os.chmod(base / "x", 0o755)
    amdx._ipc_secure_dir(str(base / "x" / "y"), str(base))
    assert os.stat(base / "x").st_mode & 0o777 == 0o700                   # POSIX chmods its own dirs, as before
    os.symlink(base / "x", base / "l")
    with pytest.raises(amdx.ConfigError, match="not a real directory"):
        amdx._ipc_secure_dir(str(base / "l" / "y"), str(base))
    os.chmod(base / "x", 0o755)
    with pytest.raises(SystemExit, match="chmod 700"):
        amdx._mesh_secure_dir(str(base / "x"))


# --- 0.21.2: the start-folder check -------------------------------------------------------------------------------

@pytest.fixture
def homes(monkeypatch, tmp_path):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("LOCALAPPDATA", str(home / "state"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(home / ".claude"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / "state"))
    monkeypatch.setattr(amdx, "CFG_DIR", str(home / ".config" / "a4sx"))
    monkeypatch.setattr(amdx, "_IPC_RISK_ACCEPTED", [False])
    return home


@pytest.mark.parametrize("platform", ["linux", "win32"])
def test_0212_start_folder_refusal_says_why_and_how(homes, monkeypatch, platform):
    monkeypatch.setattr(sys, "platform", platform)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_check_cwd(str(homes), "ring")
    msg = str(e.value)
    assert msg.startswith(f"--ipc-proxy: refusing to run in {amdx._tilde(str(homes))}: it contains the a4sx state dir")
    assert ("the agent works in the folder it is started in and could read what is stored under it, including the "
            "cell's key") in msg
    cmd = ("mkdir $HOME\\projects\\ring; cd $HOME\\projects\\ring" if platform == "win32"
           else "mkdir -p ~/projects/ring && cd ~/projects/ring")
    shell = "PowerShell" if platform == "win32" else "a terminal"
    assert msg.endswith(f"for example in {shell}:\n  {cmd}\nthen run the same command there.")
    assert "add --mesh-reduced-isolation" in msg
    with pytest.raises(amdx.ConfigError, match=r"projects\Wmy-project"):  # no usable name: a fixed example
        amdx._ipc_check_cwd(str(homes))


def test_0212_start_folder_with_the_flag_warns_and_goes_on(homes, capsys):
    amdx._ipc_check_cwd(str(homes), "ring", accepted=True)
    err = capsys.readouterr().err
    t = amdx._tilde
    st = t(str(homes / "state" / "a4sx"))
    assert err == (f"{amdx.PROG}: warning: {t(str(homes))} contains the a4sx state dir ({st}), "
                   f"the a4sx config dir ({t(amdx.CFG_DIR)}) and your Claude config dir ({t(str(homes / '.claude'))}): "
                   "with --mesh-reduced-isolation the agent in the cell can read the files under them, including the "
                   "cell's key.\n")
    amdx._IPC_RISK_ACCEPTED[0] = True                                    # what cmd_launch sets for the flag
    amdx._ipc_check_cwd(str(homes), "ring")


@pytest.mark.parametrize("where", ["state", "inside-state", "cfg", "claude"])
def test_0212_start_folder_conflicts_stay_refused_with_the_flag(homes, where):
    st = homes / "state" / "a4sx"
    (st / "bin").mkdir(parents=True)
    os.makedirs(amdx.CFG_DIR)
    cwd = {"state": st, "inside-state": st / "bin", "cfg": pathlib.Path(amdx.CFG_DIR),
           "claude": homes / ".claude"}[where]
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_check_cwd(str(cwd), "ring", accepted=True)
    msg = str(e.value)
    assert ("is inside" if where == "inside-state" else ": it is ") in msg
    assert "could break or overwrite them (--mesh-reduced-isolation does not change that)" in msg
    assert msg.endswith("then run the same command there.")


def test_0212_cmd_launch_sets_the_acceptance_for_this_launch_only(monkeypatch):
    monkeypatch.setattr(amdx, "_IPC_RISK_ACCEPTED", [True])              # left over from an earlier launch
    monkeypatch.setattr(amdx, "_launch_seed_only", lambda a: 0)
    amdx.cmd_launch(types.SimpleNamespace(seed_only=True, mesh_reduced_isolation=True, cell="c1"))
    assert amdx._IPC_RISK_ACCEPTED[0] is False                           # --seed-only: no cell launch, strict
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "x.test"})
    monkeypatch.setattr(amdx, "_save_apikey", lambda key, scope: None)
    amdx._IPC_RISK_ACCEPTED[0] = True
    amdx.cmd_launch(types.SimpleNamespace(set_api_key="sk-x", mesh_reduced_isolation=True, new_cell=True))
    assert amdx._IPC_RISK_ACCEPTED[0] is False                           # --set-api-key: strict


# --- 0.21.2 review: --mesh-reduced-isolation relaxes only a cell launch in the reduced tier ------------------------

def _ns(**kw):
    return types.SimpleNamespace(**{"mesh_reduced_isolation": True, "cell": None, "new_cell": False, **kw})


def test_0212_the_flag_is_scoped_to_a_cell_in_reduced_isolation(win, monkeypatch):
    assert amdx._cell_reduced_why() is not None                          # Windows: always the reduced tier
    assert amdx._ipc_risk_scope(_ns(cell="ring")) is True
    assert amdx._ipc_risk_scope(_ns(new_cell=True)) is True
    assert amdx._ipc_risk_scope(_ns(cell="ring", mesh_reduced_isolation=False)) is False
    assert amdx._ipc_risk_scope(_ns(ipc_proxy="on")) is False             # a plain --ipc-proxy launch
    assert amdx._ipc_risk_scope(_ns(mesh=MESH)) is False                  # a plain --mesh launch
    assert amdx._ipc_risk_scope(_ns(cell="ring", set_api_key="sk-x")) is False
    assert amdx._ipc_risk_scope(_ns(cell="ring", seed_only=True)) is False


def test_0212_the_sandbox_tier_stays_strict(monkeypatch):
    monkeypatch.setattr(amdx, "_cell_reduced_why", lambda: None)          # Linux with the sandbox: tier (a)
    assert amdx._ipc_risk_scope(_ns(cell="ring")) is False
    monkeypatch.setattr(amdx, "_cell_reduced_why", lambda: "no bwrap")
    assert amdx._ipc_risk_scope(_ns(cell="ring")) is True


def test_0212_a_launch_outside_the_scope_refuses_what_a_cell_would_be_warned_about(win, monkeypatch, tmp_path):
    (tmp_path / "x").mkdir()
    win.acls[str(tmp_path / "x")] = (ME, list(OPEN_ACL))
    _deny_repair(monkeypatch)
    monkeypatch.setattr(amdx, "_launch_seed_only", lambda a: 0)
    amdx.cmd_launch(_ns(ipc_proxy="on", seed_only=True))                 # sets the scope, then returns
    assert "add --mesh-reduced-isolation" in amdx._pf_win_dir_private(str(tmp_path / "x"))
    monkeypatch.setattr(amdx, "_IPC_RISK_ACCEPTED", [amdx._ipc_risk_scope(_ns(cell="ring"))])
    assert amdx._pf_win_dir_private(str(tmp_path / "x")) is None          # the cell: warned and used


def test_0212_a_tier_other_than_reduced_resets_the_acceptance():
    src = (ROOT / "cli" / "amdx.py").read_text()
    i = src.index("a.mesh_sel = _mesh_preflight(a, cfg)")
    assert 'if a.mesh_sel.get("tier") != "reduced":' in src[i:i + 300]
    assert "_IPC_RISK_ACCEPTED[0] = False" in src[i:i + 400]


def test_account_names_shown_are_printable_only(monkeypatch):
    """A local account name is chosen by whoever made it: control characters never reach the terminal."""
    amdx = _load("amdx_names_0213", "cli/amdx.py")
    monkeypatch.setattr(amdx, "_PF_WIN_LABELS", {})
    monkeypatch.setattr(amdx, "_pf_win_lookup_sid_str", lambda sid: ("PC\x1b[2J", "evil\r\nname\x07"))
    label = amdx._pf_win_label("S-1-5-21-1-2-3-1008")
    assert label == "PC[2J\\evilname (S-1-5-21-1-2-3-1008)"
    assert all(ch.isprintable() for ch in label)


# --- 0.21.4: a user's Windows run on 0.21.3: the /T fix locked a FILE, then the launch crashed ------------------
# icacls ... /inheritance:r /grant:r "(OI)(CI)" /T reached the files as well and left mesh\default-island unreadable;
# the launch then ended in a raw PermissionError. Now: two commands (the top dir only, then /reset /T below it), a4sx's
# own files that don't open are refused with the fix (and checked up front), and a4sx offers to run the fix itself.

def _cmds(msg):
    return [ln.strip() for ln in msg.splitlines() if ln.strip().startswith(("icacls ", "takeown ", "a4sx doctor "))]


def test_0214_a_dir_with_files_gets_one_command_and_no_reset(win, names, a4sx_cfg):
    mesh = a4sx_cfg / "mesh"
    (mesh / "default-island").write_text("isl-abcdef\n")
    win.acls[str(mesh)] = (ME, [(0, 0, FA, ME), OTHER_FC])
    msg = amdx._pf_win_dir_private(str(mesh))
    assert _cmds(msg) == [_fix(mesh)]
    assert ("  Fix it in PowerShell (a4sx makes the folder and everything in it private to you, item by item):\n"
            f"    {_fix(mesh)}\n  {LINKS_LINE}\n") in msg
    assert "/reset" not in msg and "/T" not in msg and "icacls" not in msg   # 0.21.4 review: no /reset /T at all


def test_0214_an_empty_dir_gets_one_command(win, names, a4sx_cfg):
    win.acls[str(a4sx_cfg / "mesh")] = (ME, [(0, 0, FA, ME), OTHER_FC])
    msg = amdx._pf_win_dir_private(str(a4sx_cfg / "mesh"))
    assert _cmds(msg) == [_fix(a4sx_cfg / "mesh")] and "/reset" not in msg and "/T" not in msg


@pytest.mark.parametrize("children", [False, True])
def test_0214_takeown_stays_on_the_top_and_recurses_only_with_children(win, names, a4sx_cfg, children):
    mesh = a4sx_cfg / "mesh"
    if children:
        (mesh / "default-island").write_text("isl-abcdef\n")
    win.acls[str(mesh)] = (OTHER, [(0, 0, FA, OTHER)])
    cmds = _cmds(amdx._pf_win_dir_private(str(mesh)))
    if children:
        assert cmds == [f'takeown /f "{mesh}" /r /d y', _fix(mesh)]
    else:
        assert cmds == [f'takeown /f "{mesh}"', _fix(mesh)]


def test_0214_no_grant_or_inheritance_change_reaches_what_is_below_the_top(win, names, a4sx_cfg):
    mesh = a4sx_cfg / "mesh"
    (mesh / "isl-abcdef").mkdir()
    win.acls[str(a4sx_cfg)] = (ME, [(0, 0, FA, ME), (0, 0, 0x120089, EVERYONE)])
    win.acls[str(mesh)] = (ME, [(0, 0, FA, ME), OTHER_FC])
    cmds = _cmds(amdx._pf_win_dir_private(str(mesh / "isl-abcdef")) or amdx._pf_win_dir_private(str(mesh)))
    assert cmds == [_fix(a4sx_cfg)]
    for c in cmds:
        assert " /T" not in c or ("(OI)(CI)" not in c and "/inheritance:r" not in c)


# --- an a4sx state file this account can't open ---------------------------------------------------------------------

def _deny_open(monkeypatch, mod, *paths):
    """open() of these paths raises PermissionError, as Windows did for mesh\\default-island."""
    real = open
    deny = {os.path.abspath(str(p)) for p in paths}

    def fake(f, *a, **k):
        if isinstance(f, (str, os.PathLike)) and os.path.abspath(str(f)) in deny:
            raise PermissionError(13, "Permission denied", str(f))
        return real(f, *a, **k)
    monkeypatch.setattr(mod, "open", fake, raising=False)
    return deny


def test_0214_the_owners_crash_is_now_the_refusal_with_the_fix(win, names, monkeypatch, a4sx_cfg):
    isl = a4sx_cfg / "mesh" / "default-island"
    isl.write_text("isl-abcdef\n")
    win.acls[str(isl)] = (ME, [(0, 0x10, FA, OTHER)])                    # what the 0.21.3 /T left on the file
    _deny_open(monkeypatch, amdx, isl)
    with pytest.raises(amdx.A4sxStateError) as e:
        amdx._ipc_island(None)
    msg = str(e.value)
    assert msg.startswith(f"cannot read {isl}: this Windows account has no access to it (Permission denied).\n")
    assert (f"  It is one of a4sx's own files. Its permissions keep you out: its owner is you; who else has access: "
            f"DEVLAPTOP\\otheruser ({OTHER}): full control. ") in msg
    assert _cmds(msg) == [_fix(a4sx_cfg)]
    assert msg.endswith("\n  Then run the command again. Nothing was started.") and "Traceback" not in msg
    assert isinstance(e.value, amdx.ConfigError)                          # every launch path prints ConfigError


def test_0214_an_unreadable_file_acl_means_takeown_first(win, names, monkeypatch, a4sx_cfg):
    isl = a4sx_cfg / "mesh" / "default-island"
    isl.write_text("isl-abcdef\n")
    real = win.read
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda p: None if os.path.abspath(str(p)) == str(isl) else real(p))
    _deny_open(monkeypatch, amdx, isl)
    with pytest.raises(amdx.A4sxStateError) as e:
        amdx._ipc_island(None)
    assert _cmds(str(e.value)) == [f'takeown /f "{a4sx_cfg}" /r /d y', _fix(a4sx_cfg)]
    assert '"Run as administrator"' in str(e.value)


def test_0214_the_launch_preflight_reports_it_before_anything_starts(win, winhost, monkeypatch, tmp_path, request):
    import argparse
    cfg = pathlib.Path(amdx.CFG_DIR)
    (cfg / "mesh").mkdir()
    (cfg / "mesh" / "default-island").write_text("isl-abcdef\n")
    _deny_open(monkeypatch, amdx, cfg / "mesh" / "default-island")
    proxy = str(tmp_path / "ipc_proxy.py")
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: proxy)
    monkeypatch.setattr(amdx.os.path, "isfile", lambda p, _real=os.path.isfile: p == proxy or _real(p))
    monkeypatch.setattr(amdx, "_claude_resolve", lambda cfg=None: (str(tmp_path / "claude.exe"), None))
    monkeypatch.setattr(amdx, "_claude_version", lambda p=None: (2, 1, 302))
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    _short_localappdata(monkeypatch, request)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_preflight(argparse.Namespace(agent_as="alice", reasoning_proxy=None, no_sandbox=True), None, "on")
    assert f"{cfg / 'mesh' / 'default-island'}: you can't open it" in str(e.value)
    assert _cmds(str(e.value)) == [_fix(cfg)]
    assert not (cfg / "mesh" / "isl-abcdef").exists()                     # nothing made, nothing started


def test_0214_main_never_shows_a_traceback_for_an_a4sx_file(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("A4SX_HARNESS", raising=False)
    monkeypatch.delenv("A4SX_MESH_SESSION", raising=False)
    # main() re-points CFG_DIR and the paths under it at $HOME (_set_cfg_dir(_migrate_config())): a scratch HOME,
    # or boom() below writes "x" over the real ~/.config/a4sx/session. The globals are put back afterwards.
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    for k in ("CFG_DIR", "NEW_CFG_DIR", "OLD_CFG_DIR", *amdx._CFG_PATHS):
        monkeypatch.setattr(amdx, k, getattr(amdx, k))
    seen = []

    def boom(a):
        os.makedirs(amdx.CFG_DIR, exist_ok=True)
        seen.append(os.path.join(amdx.CFG_DIR, "session"))
        with open(seen[0], "w") as f:
            f.write("x")
        raise PermissionError(13, "Permission denied", seen[0])
    monkeypatch.setattr(amdx, "cmd_logout", boom)
    monkeypatch.setattr(sys, "argv", ["a4sx", "logout"])
    assert amdx.main() == 1
    err = capsys.readouterr().err
    if sys.platform != "win32":
        assert err.startswith(f"{amdx.PROG}: cannot open {amdx._tilde(seen[0])}: this account (uid ")
        assert "chmod 600" in err
    assert "Nothing was started." in err and "Traceback" not in err
    monkeypatch.setattr(amdx, "cmd_logout", lambda a: (_ for _ in ()).throw(
        PermissionError(13, "Permission denied", str(tmp_path / "elsewhere"))))
    with pytest.raises(PermissionError):                                  # not a4sx's file: not ours to explain
        amdx.main()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only test")
def test_0214_posix_text_names_chmod_and_sudo_chown_for_another_owner(monkeypatch, tmp_path):
    cfg = tmp_path / "cfg"
    (cfg / "mesh").mkdir(parents=True)
    f = cfg / "mesh" / "default-island"
    f.write_text("x")
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    msg = amdx._a4sx_state_refusal(str(f), PermissionError(13, "Permission denied"))
    assert f'\n  Fix it:\n    chmod 600 "{f}"\n' in msg and "sudo" not in msg
    assert amdx._a4sx_state_fix_plan(str(f))[1] == [f'chmod 600 "{f}"']
    monkeypatch.setattr(amdx.os, "getuid", lambda: os.geteuid() + 4242)   # the file is someone else's now
    msg = amdx._a4sx_state_refusal(str(f), PermissionError(13, "Permission denied"))
    assert f'\n    sudo chown "$(id -un)" "{f}"\n    chmod 600 "{f}"\n' in msg
    assert amdx._a4sx_state_fix_plan(str(f)) is None                     # never sudo on its own


# --- 0.21.4: a4sx offers to run the fix ----------------------------------------------------------------------------

@pytest.fixture
def tty(monkeypatch):
    """A terminal on both ends; `answers` are what the person types, `ran` the commands a4sx ran."""
    state = types.SimpleNamespace(answers=[], asked=[], ran=[], rc=0, apply=None, tty=True)
    monkeypatch.setattr(amdx, "_a4sx_isatty", lambda: state.tty)

    def ask(prompt=""):
        state.asked.append(prompt)
        return state.answers.pop(0) if state.answers else ""
    monkeypatch.setattr("builtins.input", ask)

    def run(argv, **kw):
        state.ran.append(list(argv))
        if state.rc == 0 and state.apply:
            state.apply(argv)
        return subprocess.CompletedProcess(argv, state.rc, "processed 1 files" if state.rc == 0 else "",
                                           "" if state.rc == 0 else "Access is denied.")
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(amdx, "_A4SX_FIX_YES", [False])
    return state


def test_0214_yes_runs_the_walk_and_the_launch_goes_on(win, names, monkeypatch, a4sx_cfg, tty, capsys):
    mesh = a4sx_cfg / "mesh"
    (mesh / "default-island").write_text("isl-abcdef\n")
    win.acls[str(mesh)] = (ME, [(0, 0, FA, ME), OTHER_FC])
    win.acls[str(mesh / "default-island")] = (ME, [OTHER_FC])
    tty.answers = ["y"]
    leaf = mesh / "isl-abcdef"
    assert amdx._ipc_secure_dir(str(leaf), str(a4sx_cfg)) == str(leaf) and leaf.is_dir()   # the launch goes on
    assert tty.asked == ["Fix it now? a4sx runs these commands for you. [y/N] "]
    assert tty.ran == []                                                  # no program: a4sx's own walk
    assert win.items[:2] == [(str(mesh), True), (str(mesh / "default-island"), False)]
    err = capsys.readouterr().err
    assert f"\n  Check what's in {mesh} first if you don't know who that account is.\n" in err   # others could write
    assert f"{amdx.PROG}: ran: {_fix(mesh)}\n  done: {mesh}: made 2 item(s) private to you\n" in err
    assert f"{amdx.PROG}: fixed: {amdx._tilde(str(mesh))} opens for you now; going on.\n" in err


def test_0214_the_fix_runs_no_program(win, monkeypatch, a4sx_cfg, tty):
    win.acls[str(a4sx_cfg / "mesh")] = (ME, [(0, 0, FA, ME), OTHER_FC])
    tty.answers = ["y"]
    assert amdx._pf_win_dir_private(str(a4sx_cfg / "mesh")) is None
    assert tty.ran == [] and win.items == [(str(a4sx_cfg / "mesh"), True)]


@pytest.mark.parametrize("answer", ["", "n", "no"])
def test_0214_no_stops_and_changes_nothing(win, monkeypatch, a4sx_cfg, tty, answer):
    win.acls[str(a4sx_cfg / "mesh")] = (ME, [(0, 0, FA, ME), OTHER_FC])
    tty.answers = [answer]
    msg = amdx._pf_win_dir_private(str(a4sx_cfg / "mesh"))
    assert msg == (f"refusing {a4sx_cfg / 'mesh'}: not changed (you answered no). Run the commands above yourself, "
                   "then run the command again. Nothing was started.")
    assert tty.ran == [] and win.acls[str(a4sx_cfg / "mesh")]


def test_0214_without_a_terminal_there_is_no_question(win, monkeypatch, a4sx_cfg, tty):
    tty.tty = False
    win.acls[str(a4sx_cfg / "mesh")] = (ME, [(0, 0, FA, ME), OTHER_FC])
    msg = amdx._pf_win_dir_private(str(a4sx_cfg / "mesh"))
    assert msg.startswith(f"refusing {a4sx_cfg / 'mesh'}: it is not private to you") and _fix(a4sx_cfg / "mesh") in msg
    assert tty.asked == [] and tty.ran == []


def test_0214_yes_flag_never_fixes_on_its_own(win, monkeypatch, a4sx_cfg, tty):
    monkeypatch.setattr(amdx, "_A4SX_FIX_YES", [True])
    win.acls[str(a4sx_cfg / "mesh")] = (ME, [(0, 0, FA, ME), OTHER_FC])
    assert _fix(a4sx_cfg / "mesh") in amdx._pf_win_dir_private(str(a4sx_cfg / "mesh"))
    assert tty.asked == [] and tty.ran == []


def test_0214_the_terminal_check_needs_both_ends(monkeypatch):
    monkeypatch.setattr(amdx, "_A4SX_FIX_YES", [False])
    for i, o, want in ((True, True, True), (True, False, False), (False, True, False)):
        monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda i=i: i))
        monkeypatch.setattr(sys, "stdout", types.SimpleNamespace(isatty=lambda o=o: o))
        got = amdx._a4sx_fix_interactive()
        monkeypatch.undo()
        assert got is want


def test_0214_main_takes_yes_from_the_command(monkeypatch):
    monkeypatch.delenv("A4SX_MESH_SESSION", raising=False)
    monkeypatch.setattr(amdx, "_A4SX_FIX_YES", [False])
    monkeypatch.setattr(amdx, "cmd_launch", lambda a: 0)
    monkeypatch.setattr(sys, "argv", ["a4sx", "launch", "--yes"])
    assert amdx.main() == 0 and amdx._A4SX_FIX_YES == [True]


def test_0214_takeown_is_never_offered(win, names, monkeypatch, a4sx_cfg, tty):
    win.acls[str(a4sx_cfg / "mesh")] = (OTHER, [(0, 0, FA, OTHER)])
    msg = amdx._pf_win_dir_private(str(a4sx_cfg / "mesh"))
    assert "takeown" in msg and '"Run as administrator"' in msg and tty.asked == [] and tty.ran == []


def test_0214_a_dir_outside_the_a4sx_trees_is_never_offered(win, monkeypatch, tmp_path, a4sx_cfg, tty):
    (tmp_path / "x").mkdir()
    win.acls[str(tmp_path / "x")] = (ME, [(0, 0, FA, ME), OTHER_FC])
    assert _fix(tmp_path / "x") in amdx._pf_win_dir_private(str(tmp_path / "x"))
    assert tty.asked == [] and tty.ran == []


def test_0214_a_reparse_point_is_never_offered(win, monkeypatch, a4sx_cfg, tty):
    win.acls[str(a4sx_cfg / "mesh")] = (ME, [(0, 0, FA, ME), OTHER_FC])
    monkeypatch.setattr(amdx, "_pf_reparse", lambda st: True)
    assert "not a real directory" in amdx._pf_win_dir_private(str(a4sx_cfg / "mesh"))
    assert amdx._a4sx_fix_target_ok(str(a4sx_cfg / "mesh")) is False and tty.asked == []


def test_0214_a_failed_fix_shows_the_refusal_again_and_stops(win, names, monkeypatch, short_tmp_dir, tty, capsys):
    cfg = short_tmp_dir / "cfg"
    mesh = cfg / "mesh"
    mesh.mkdir(parents=True)
    for k in ("CFG_DIR", "NEW_CFG_DIR", "OLD_CFG_DIR"):
        monkeypatch.setattr(amdx, k, str(cfg))
    win.acls[str(mesh)] = (ME, [(0, 0, FA, ME), OTHER_FC])
    win.fail_items.add(str(mesh))
    tty.answers = ["y"]
    msg = amdx._pf_win_dir_private(str(mesh))
    assert msg.startswith(f"refusing {mesh}: it is not private to you: other accounts can change it.\n")
    err = capsys.readouterr().err
    assert (f"{amdx.PROG}: ran: {_fix(mesh)}\n  failed (exit 1): {mesh}: made 0 item(s) private to you; could not "
            f"change 1 item(s), first {mesh}: Access is denied\n") in err
    assert f"{amdx.PROG}: the commands ran, but the problem is still there:\n" in err
    assert len(tty.asked) == 1                                            # asked once, never again


def test_0214_the_state_file_fix_is_offered_and_the_island_is_read(win, names, monkeypatch, a4sx_cfg, tty, capsys):
    isl = a4sx_cfg / "mesh" / "default-island"
    isl.write_text("isl-abcdef\n")
    win.acls[str(isl)] = (ME, [(0, 0x10, FA, OTHER)])
    deny = _deny_open(monkeypatch, amdx, isl)
    tty.answers = ["y"]

    def item(p, is_dir):
        win.set_item(p, is_dir)
        deny.discard(os.path.abspath(str(p)))
    monkeypatch.setattr(amdx, "_pf_win_set_private_item", item)
    assert amdx._ipc_island(None) == "isl-abcdef"
    assert tty.ran == [] and (str(a4sx_cfg), True) in win.items and (str(isl), False) in win.items
    assert f"fixed: {amdx._tilde(str(isl))} opens for you now; going on." in capsys.readouterr().err


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only test")
def test_0214_posix_chmod_is_offered_for_our_own_dir(monkeypatch, tmp_path, tty, capsys):
    cfg = tmp_path / "cfg"
    (cfg / "mesh").mkdir(parents=True)
    os.chmod(cfg / "mesh", 0o755)
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    tty.answers = ["y"]
    tty.apply = lambda argv: os.chmod(argv[2], int(argv[1], 8))
    assert amdx._mesh_secure_dir(str(cfg / "mesh")) is True
    assert tty.ran == [[shutil.which("chmod") or "/bin/chmod", "700", str(cfg / "mesh")]]
    assert "fixed:" in capsys.readouterr().err
    os.chmod(cfg / "mesh", 0o755)
    tty.answers = ["n"]
    with pytest.raises(SystemExit, match="not changed \\(you answered no\\)"):
        amdx._mesh_secure_dir(str(cfg / "mesh"))


# --- 0.21.4: the overlay in the state dir, and every a4sx tree up front -------------------------------------------

@pytest.fixture
def overlay(win, names, a4sx_cfg, tmp_path):
    st = tmp_path / "lad" / "a4sx"
    ov = st / "harness" / "devlaptop-cell01" / "claude"
    ov.mkdir(parents=True)
    (ov / "settings.json").write_text("{}")
    src = tmp_path / "home" / ".claude"
    src.mkdir(parents=True)
    return types.SimpleNamespace(state=st, overlay=ov, src=src, settings=ov / "settings.json")


def test_0214_the_overlay_refusal_is_the_structured_report_on_the_state_dir(win, monkeypatch, overlay):
    win.acls[str(overlay.settings)] = (ME, [(0, 0x10, FA, ME), (0, 0x10, FA, OTHER)])   # inherited from the profile
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(overlay.overlay), str(overlay.src))
    msg = str(e.value)
    assert msg.startswith("refusing the a4sx folders: ")
    assert (f"\n  {overlay.settings}: other accounts can change it: DEVLAPTOP\\otheruser ({OTHER}) (full control)\n"
            in msg)
    assert _cmds(msg) == [_fix(overlay.state)]
    assert msg.endswith("Nothing was started.")


def test_0214_the_overlay_fix_is_offered_and_the_check_goes_on(win, monkeypatch, overlay, tty):
    win.acls[str(overlay.settings)] = (ME, [(0, 0x10, FA, OTHER)])
    tty.answers = ["y"]
    amdx._ipc_overlay_check_win(str(overlay.overlay), str(overlay.src))   # no refusal
    assert tty.ran == [] and win.items[0] == (str(overlay.state), True) and (str(overlay.settings), False) in win.items


def test_0214_both_trees_in_one_report_and_one_question(win, monkeypatch, overlay, a4sx_cfg, tty, capsys):
    (a4sx_cfg / "session").write_text("x")
    win.acls[str(a4sx_cfg / "session")] = (ME, [(0, 0x10, FA, OTHER)])
    win.acls[str(overlay.settings)] = (ME, [(0, 0x10, FA, OTHER)])
    tty.tty = False
    with pytest.raises(amdx.A4sxStateError) as e:
        amdx._a4sx_tree_check()
    msg = str(e.value)
    assert _cmds(msg) == [_fix(a4sx_cfg), _fix(overlay.state)]
    assert msg.count("refusing") == 1 and str(a4sx_cfg / "session") in msg and str(overlay.settings) in msg
    tty.tty = True
    tty.answers = ["y"]
    amdx._a4sx_tree_check()
    assert len(tty.asked) == 1 and tty.ran == []
    assert (str(a4sx_cfg / "session"), False) in win.items and (str(overlay.settings), False) in win.items
    assert f"Check what's in {a4sx_cfg}, {overlay.state} first" in capsys.readouterr().err


def test_0214_the_cell_prechecks_walk_the_trees_before_the_question(win, monkeypatch, overlay, tty):
    win.acls[str(overlay.settings)] = (ME, [(0, 0x10, FA, OTHER)])
    tty.tty = False
    monkeypatch.setattr(amdx, "_claude_resolve", lambda cfg=None: pytest.fail("checked after the trees"))
    with pytest.raises(SystemExit) as e:
        amdx._cell_launch_prechecks(types.SimpleNamespace(harness=None), None, "a4sx launch --new-cell")
    msg = str(e.value)
    assert msg.startswith(f"{amdx.PROG}: refusing the a4sx folders: ") and _fix(overlay.state) in msg
    assert msg.endswith("Nothing was sent or stored; once that's fixed, start again with: a4sx launch --new-cell")
    assert "Then run the command again" not in msg and tty.asked == []


def test_0214_a_tree_that_is_fine_is_quiet(win, overlay, capsys):
    amdx._a4sx_tree_check()
    assert capsys.readouterr().err == ""


# --- 0.21.4: Microsoft Store Python keeps AppData writes in its package folder -------------------------------------

FAM = "PythonSoftwareFoundation.Python.3.12_qbz5n2kfra8p0"


@pytest.mark.parametrize("exe,fam", [
    ("C:\\Users\\k\\AppData\\Local\\Microsoft\\WindowsApps\\PythonSoftwareFoundation.Python.3.12_qbz5n2kfra8p0\\"
     "python.exe", FAM),
    ("C:\\Program Files\\WindowsApps\\PythonSoftwareFoundation.Python.3.12_3.12.2032.0_x64__qbz5n2kfra8p0\\python.exe",
     FAM),
    ("C:\\Python312\\python.exe", None)])
def test_0214_store_python_is_detected_from_its_path(monkeypatch, exe, fam):
    monkeypatch.setattr(amdx, "_PF_WIN_STORE", [])
    monkeypatch.setattr(sys, "executable", exe)
    assert amdx._pf_win_store_family() == fam                          # (no windll here: the path decides)


@pytest.fixture
def store(win, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_PF_WIN_STORE", [FAM])
    monkeypatch.setenv("APPDATA", str(tmp_path / "roam"))
    real = tmp_path / "lad" / "Packages" / FAM / "LocalCache" / "Local" / "a4sx"
    real.mkdir(parents=True)
    return real


def test_0214_store_python_paths_map_to_the_package_folder_when_it_exists(win, store, tmp_path):
    st = tmp_path / "lad" / "a4sx"
    assert amdx._pf_win_real_path(str(st)) == str(store)
    assert amdx._pf_win_real_path(str(st / "harness")) == str(st / "harness")     # not there: unchanged
    (tmp_path / "roam").mkdir()
    (tmp_path / "lad" / "Packages" / FAM / "LocalCache" / "Roaming" / "x").mkdir(parents=True)
    assert amdx._pf_win_real_path(str(tmp_path / "roam" / "x")) == \
        str(tmp_path / "lad" / "Packages" / FAM / "LocalCache" / "Roaming" / "x")
    assert amdx._pf_win_real_path(str(tmp_path / "elsewhere")) == str(tmp_path / "elsewhere")


def test_0214_store_python_the_report_and_the_fix_name_the_real_folder(win, names, store, overlay, monkeypatch, tty):
    win.acls[str(overlay.settings)] = (ME, [(0, 0x10, FA, OTHER)])
    tty.tty = False
    with pytest.raises(amdx.A4sxStateError) as e:
        amdx._a4sx_tree_check()
    msg = str(e.value)
    assert (f"\n  Note: the files of {overlay.state} are really under {store}, because this Python is the Microsoft "
            "Store build (it keeps what it writes under AppData in its own package folder).\n") in msg
    assert f"\n  {overlay.settings}: other accounts can change it" in msg             # what Python sees, as before
    assert _cmds(msg) == [_fix(overlay.state)]           # a4sx on this Python opens what it sees there by itself
    tty.tty, tty.answers = True, ["y"]
    amdx._a4sx_tree_check()
    assert tty.ran == [] and (str(overlay.settings), False) in win.items


def test_0214_store_python_the_dir_refusal_names_the_real_folder(win, names, store, monkeypatch, tmp_path):
    st = tmp_path / "lad" / "a4sx"
    (st / "bin").mkdir(parents=True)
    win.acls[str(st / "bin")] = (ME, [(0, 0, FA, ME), OTHER_FC])
    win.acls[str(st)] = (ME, [(0, 0, 0x120089, EVERYONE)])
    msg = amdx._pf_win_dir_private(str(st / "bin"))
    assert f"Note: the files of {st} are really under {store}" in msg
    assert _cmds(msg) == [_fix(st)]


# --- 0.21.4: Store Python: refused up front; its state comes over; the launcher and the installer pick another one --

STORE_EXE = ("C:\\Users\\jane\\AppData\\Local\\Microsoft\\WindowsApps\\PythonSoftwareFoundation.Python.3.11_"
             "qbz5n2kfra8p0\\python.exe")


def test_0214_a_launch_on_store_python_is_refused_before_anything(win, winhost, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_PF_WIN_STORE", [])
    monkeypatch.setattr(sys, "executable", STORE_EXE)
    monkeypatch.setattr(amdx, "_launch_cell", lambda a: pytest.fail("the cell flow started"))
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    a = types.SimpleNamespace(seed_only=False, set_api_key=None, cell="devlaptop-cell01", new_cell=False,
                              mesh_reduced_isolation=True, preflight=False, mesh=None)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(a)
    msg = str(e.value)
    assert msg == (
        f"{amdx.PROG}: this Python is the Microsoft Store build ({STORE_EXE}). It redirects a4sx's files under AppData "
        "into its own package folder, where Claude Code can't see them, so a4sx can't start Claude Code from it.\n"
        "  Fix it: re-run the installer in PowerShell; it picks a Python that is not the Store build (or offers to "
        "install one) and points a4sx at it:\n"
        "    irm https://session-exchange.com/install.ps1 | iex\n"
        "  If there is no other Python yet, install one first: winget install Python.Python.3.12, then open a new "
        "terminal and run the installer.\n"
        "  Your stored cells come over automatically: a4sx on the new Python copies them from the Store Python's "
        "folder.\n"
        "  Nothing was started.")


def test_0214_off_store_python_nothing_is_refused(win, monkeypatch):
    monkeypatch.setattr(amdx, "_PF_WIN_STORE", [])
    monkeypatch.setattr(sys, "executable", "C:\\Users\\jane\\AppData\\Local\\Programs\\Python\\Python312\\python.exe")
    assert amdx._pf_win_store_refusal() is None
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(amdx, "_PF_WIN_STORE", [FAM])
    assert amdx._pf_win_store_refusal() is None                          # never off Windows


def _fake_store_state(tmp_path, fam=FAM):
    old = tmp_path / "lad" / "Packages" / fam / "LocalCache" / "Local" / "a4sx"
    (old / "keys" / "cells").mkdir(parents=True)
    (old / "keys" / "cells" / "devlaptop-cell01.key").write_text("a4sx_lib_" + "k" * 32 + "\n")
    (old / "cells.json").write_text(json.dumps({"default": "ins_1", "cells": [
        {"name": "devlaptop-cell01", "key": "cells/devlaptop-cell01.key"}]}))
    (old / "agents" / "devlaptop-cell01").mkdir(parents=True)
    (old / "agents" / "devlaptop-cell01" / "identity.json").write_text("{}")
    (old / "harness" / "devlaptop-cell01" / "claude").mkdir(parents=True)
    (old / "harness" / "devlaptop-cell01" / "claude" / "a4sx-settings.json").write_text("{}")
    (old / "bin").mkdir()
    (old / "bin" / "ipc_proxy-x.py").write_text("print()")
    return old


def test_0214_state_left_by_store_python_is_copied_once_privately(win, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_PF_WIN_STORE", [None])                   # a4sx now runs on another Python
    old = _fake_store_state(tmp_path)
    (tmp_path / "lad" / "Packages" / "Microsoft.Something_x" / "LocalCache" / "Local" / "a4sx").mkdir(parents=True)
    new = tmp_path / "lad" / "a4sx"
    line = amdx._pf_win_store_migrate()
    assert line == (f"{amdx.PROG}: copied a4sx's state from the Microsoft Store Python's folder ({old}) to {new}, "
                    "where every program sees it; the old folder stays where it is.")
    assert (new / "cells.json").read_text() == (old / "cells.json").read_text()
    assert (new / "keys" / "cells" / "devlaptop-cell01.key").read_text() == "a4sx_lib_" + "k" * 32 + "\n"
    assert (new / "harness" / "devlaptop-cell01" / "claude" / "a4sx-settings.json").exists()
    assert not (new / "bin").exists() and (old / "bin" / "ipc_proxy-x.py").exists() and old.is_dir()   # old stays
    made = dict(win.made)
    # 0.59.188 follow-up (final review S2): copied into a private temp sibling, then renamed into place
    tmp = next(k for k in made if k.startswith(str(new) + ".migrate-") and os.path.dirname(k) == str(new.parent))
    assert made[tmp] is True and made[os.path.join(tmp, "keys", "cells")] is True
    assert made[os.path.join(tmp, "keys", "cells", "devlaptop-cell01.key")] is False               # private files
    assert not [p for p in new.parent.iterdir() if p.name.startswith("a4sx.migrate-")]
    assert amdx._pf_win_store_migrate() is None                          # once: the real one exists now


def test_0214_no_copy_on_store_python_or_when_the_real_state_exists(win, monkeypatch, tmp_path):
    _fake_store_state(tmp_path)
    monkeypatch.setattr(amdx, "_PF_WIN_STORE", [FAM])
    assert amdx._pf_win_store_migrate() is None                          # Store Python sees its own copy
    monkeypatch.setattr(amdx, "_PF_WIN_STORE", [None])
    (tmp_path / "lad" / "a4sx").mkdir()
    assert amdx._pf_win_store_migrate() is None and not (tmp_path / "lad" / "a4sx" / "cells.json").exists()


def test_0214_the_newest_store_copy_is_the_one_copied(win, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_PF_WIN_STORE", [None])
    a = _fake_store_state(tmp_path, "PythonSoftwareFoundation.Python.3.11_qbz5n2kfra8p0")
    b = _fake_store_state(tmp_path, "PythonSoftwareFoundation.Python.3.12_qbz5n2kfra8p0")
    os.utime(a, (1, 1))
    assert amdx._pf_win_store_state_dirs() == [str(b), str(a)]


def test_0214_main_copies_the_store_state_and_says_so(win, winhost, monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("A4SX_MESH_SESSION", raising=False)
    monkeypatch.setattr(amdx, "_PF_WIN_STORE", [None])
    _fake_store_state(tmp_path)
    monkeypatch.setattr(sys, "argv", ["a4sx", "logout"])
    monkeypatch.setattr(amdx, "cmd_logout", lambda a: 0)
    assert amdx.main() == 0
    assert "copied a4sx's state from the Microsoft Store Python's folder" in capsys.readouterr().err


def _launcher(tmp_path, py):
    b = tmp_path / "lad" / "Programs" / "a4sx"
    b.mkdir(parents=True, exist_ok=True)
    for n in ("a4sx", "amdx"):
        (b / f"{n}.cmd").write_text(f'@"{py}" "C:\\Users\\jane\\.agent-mdx\\cli\\a4sx.py" %*\r\n')
    return b


def test_0214_update_points_a_store_launcher_at_another_python(win, monkeypatch, tmp_path):
    b = _launcher(tmp_path, STORE_EXE)
    good = "C:\\Users\\jane\\AppData\\Local\\Programs\\Python\\Python312\\python.exe"
    monkeypatch.setattr(amdx, "_win_python_candidates", lambda: [["py", "-3"], ["python"], ["old"]])
    answers = {"py": (0, f"{good}\n3.12\n"), "python": (0, f"{STORE_EXE}\n3.11\n"), "old": (0, "C:\\Py39\\python.exe\n3.9\n")}
    run = lambda argv: types.SimpleNamespace(returncode=answers[argv[0]][0], stdout=answers[argv[0]][1])
    line = amdx._win_launcher_fix(run)
    assert line == f"{amdx.PROG}: your a4sx command now runs {good} (it ran the Microsoft Store build of Python)."
    for n in ("a4sx", "amdx"):
        assert (b / f"{n}.cmd").read_bytes() == f'@"{good}" "C:\\Users\\jane\\.agent-mdx\\cli\\a4sx.py" %*\r\n'.encode()
    assert amdx._win_launcher_fix(run) is None                           # fine now: nothing to do


def test_0214_update_without_another_python_says_how_to_get_one(win, monkeypatch, tmp_path):
    b = _launcher(tmp_path, STORE_EXE)
    monkeypatch.setattr(amdx, "_win_python_candidates", lambda: [["python"]])
    line = amdx._win_launcher_fix(lambda argv: types.SimpleNamespace(returncode=0, stdout=f"{STORE_EXE}\n3.11\n"))
    assert "winget install Python.Python.3.12" in line and "irm https://session-exchange.com/install.ps1 | iex" in line
    assert STORE_EXE in (b / "a4sx.cmd").read_text()                    # unchanged


def test_0214_store_paths_are_recognised():
    assert amdx._win_py_is_store(STORE_EXE)
    assert amdx._win_py_is_store("C:\\Users\\k\\AppData\\Local\\Packages\\PythonSoftwareFoundation.Python.3.12_q\\x")
    assert not amdx._win_py_is_store("C:\\Users\\k\\AppData\\Local\\Programs\\Python\\Python312\\python.exe")


# --- 0.21.4 review: the fix never reaches through a link into the user's own files ----------------------------------
# `icacls "<top>\*" /reset /T` descended into the overlay's junctions (into ~\.claude) and changed the user's own
# settings.json through its hard link. Now a4sx walks its trees itself: links, junctions and hard-linked files are left
# alone, every other entry gets the private DACL through a handle (no propagation), and the printed fix is
# `a4sx doctor --fix-permissions "<dir>"`.

@pytest.fixture
def linked_tree(win, names, a4sx_cfg, tmp_path, monkeypatch):
    """The state dir with an overlay whose links point into the user's ~\\.claude: `skills` a symlink, `agents` a
    junction (a real dir that lstat reports as a reparse point), `settings.json` a hard link."""
    st = tmp_path / "lad" / "a4sx"
    ov = st / "harness" / "devlaptop-cell01" / "claude"
    ov.mkdir(parents=True)
    src = tmp_path / "home" / ".claude"
    (src / "skills" / "s").mkdir(parents=True)
    (src / "skills" / "s" / "SKILL.md").write_text("x")
    (src / "agents").mkdir()
    (src / "agents" / "a.md").write_text("x")
    (src / "settings.json").write_text("{}")
    _symlink_or_skip(src / "skills", ov / "skills")
    os.link(src / "settings.json", ov / "settings.json")
    junction = ov / "agents"
    junction.mkdir()                                                      # stands in for the junction's target view
    (junction / "a.md").write_text("x")
    real_reparse = amdx._pf_reparse
    monkeypatch.setattr(amdx, "_pf_reparse", lambda s: s.st_ino == os.lstat(junction).st_ino or real_reparse(s))
    (ov / ".claude.json").write_text("{}")
    (ov / "a4sx-settings.json").write_text("{}")
    (st / "keys" / "cells").mkdir(parents=True)
    (st / "keys" / "cells" / "c.key").write_text("k")
    for p in (ov / "settings.json", src / "settings.json", junction, junction / "a.md", src / "skills"):
        win.acls[str(p)] = (ME, [(0, 0x10, FA, ME), (0, 0x10, FA, "S-1-5-32-545")])   # the profile's entries
    win.acls[str(st / "keys" / "cells" / "c.key")] = (ME, [OTHER_FC])
    return types.SimpleNamespace(state=st, overlay=ov, src=src, junction=junction)


def test_0214r_the_walk_leaves_junctions_symlinks_and_hard_links_alone(linked_tree, win):
    t = linked_tree
    res = amdx._a4sx_private_walk(str(t.state))
    touched = {p for p, _d in win.items}
    for p in (t.overlay / "settings.json", t.src / "settings.json", t.junction, t.junction / "a.md",
              t.overlay / "skills", t.src / "skills", t.src / "skills" / "s" / "SKILL.md"):
        assert str(p) not in touched
    assert not any(p.startswith(str(t.src)) for p in touched)              # nothing in the user's ~\.claude
    assert win.acls[str(t.src / "settings.json")] == (ME, [(0, 0x10, FA, ME), (0, 0x10, FA, "S-1-5-32-545")])
    for p, is_dir in ((t.state, True), (t.state / "harness", True), (t.overlay, True), (t.state / "keys", True),
                      (t.overlay / ".claude.json", False), (t.overlay / "a4sx-settings.json", False),
                      (t.state / "keys" / "cells" / "c.key", False)):
        assert (str(p), is_dir) in win.items
    assert str(t.state / "keys" / "cells" / "c.key") not in win.acls       # fixed
    assert win.items[0] == (str(t.state), True)                           # the top first
    assert res["links"] == 2 and res["hard"] == 1 and res["failed"] == []
    assert amdx._a4sx_walk_summary(str(t.state), res) == (
        f"{t.state}: made {res['fixed']} item(s) private to you; left alone: 2 link(s) or junction(s), "
        "1 hard-linked file(s)")


def test_0214r_the_tree_check_and_the_offer_leave_the_links_alone(linked_tree, win, tty, capsys):
    t = linked_tree
    tty.tty = False
    with pytest.raises(amdx.A4sxStateError) as e:
        amdx._a4sx_tree_check([str(t.state)])
    msg = str(e.value)
    assert str(t.state / "keys" / "cells" / "c.key") in msg
    assert str(t.overlay / "settings.json") not in msg                     # a hard link: not ours to report or fix
    assert _cmds(msg) == [_fix(t.state)] and f"\n  {LINKS_LINE}\n" in msg
    for ln in msg.splitlines():                                           # no unguarded recursive reset anywhere
        assert "/reset" not in ln and " /T" not in ln and "icacls" not in ln
    tty.tty, tty.answers = True, ["y"]
    amdx._a4sx_tree_check([str(t.state)])
    touched = {p for p, _d in win.items}
    assert str(t.overlay / "settings.json") not in touched and str(t.junction / "a.md") not in touched
    assert not any(p.startswith(str(t.src)) for p in touched) and tty.ran == []
    assert "fixed: the a4sx folders open for you now" in capsys.readouterr().err


def _stub_doctor_non_perm_checks(monkeypatch):
    """Make the non-permission pre-flight checks added by #4938 deterministic for exact stdout assertions."""
    ok = lambda name: {"name": name, "status": "ok", "message": "ok", "fix": ""}  # noqa: E731
    monkeypatch.setattr(amdx, "_doctor_check_server", lambda: (ok("server"), "https://example.invalid", None, True))
    monkeypatch.setattr(amdx, "_doctor_check_signin", lambda base, reachable: ok("signin"))
    monkeypatch.setattr(amdx, "_doctor_check_config", lambda: ok("config"))
    monkeypatch.setattr(amdx, "_doctor_check_locks", lambda: ok("locks"))
    monkeypatch.setattr(amdx, "_doctor_check_harnesses", lambda: ok("harnesses"))
    monkeypatch.setattr(amdx, "_doctor_check_clock", lambda date_hdr: ok("clock"))


def test_0214r_doctor_fix_permissions_runs_the_walk(linked_tree, win, monkeypatch, capsys):
    t = linked_tree
    monkeypatch.setattr(amdx, "_mesh_state_root", lambda: str(t.state))
    _stub_doctor_non_perm_checks(monkeypatch)
    a = types.SimpleNamespace(fix_permissions=True, path=str(t.state))
    assert amdx.cmd_doctor(a) == 0
    out = capsys.readouterr()
    assert f"{amdx.PROG}: {t.state}: made " in out.err and "left alone: 2 link(s) or junction(s), 1 hard-linked" in out.err
    assert out.out == "\n".join([
        f"{amdx.PROG} doctor pre-flight summary:",
        "  [OK  ] server: ok",
        "  [OK  ] signin: ok",
        f"  [OK  ] permissions: {amdx.PROG}: the a4sx folders are private to you: {t.state}",
        "  [OK  ] config: ok",
        "  [OK  ] locks: ok",
        "  [OK  ] harnesses: ok",
        "  [OK  ] clock: ok",
        "Summary: 7 OK, 0 warning, 0 failed.",
        f"{amdx.PROG}: {amdx._python_facts_line()}",
    ]) + "\n"
    assert str(t.overlay / "settings.json") not in {p for p, _d in win.items}


def test_0214r_doctor_refuses_a_folder_outside_the_a4sx_trees(win, a4sx_cfg, tmp_path, capsys):
    (tmp_path / "elsewhere").mkdir()
    assert amdx.cmd_doctor(types.SimpleNamespace(fix_permissions=True, path=str(tmp_path / "elsewhere"))) == 2
    assert "it is not one of a4sx's folders" in capsys.readouterr().err and win.items == []


def test_0214r_doctor_is_a_command():
    src = (ROOT / "cli" / "amdx.py").read_text()
    assert 'sub.add_parser("doctor"' in src and '"--fix-permissions"' in src
    assert any("doctor" in cs for _g, cs in amdx.COMMAND_GROUPS)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only test")
def test_0214r_doctor_on_posix_checks_and_fixes_only_what_it_names(monkeypatch, tmp_path, capsys):
    cfg = tmp_path / "cfg"
    (cfg / "mesh").mkdir(parents=True)
    f = cfg / "mesh" / "default-island"
    f.write_text("x")
    for k in ("CFG_DIR", "NEW_CFG_DIR"):
        monkeypatch.setattr(amdx, k, str(cfg))
    monkeypatch.setattr(amdx, "_mesh_state_root", lambda: str(tmp_path / "state"))
    a = types.SimpleNamespace(fix_permissions=False, path=None)
    assert amdx.cmd_doctor(a) == 0 and "private to you" in capsys.readouterr().out


class _FakeSec:
    """kernel32/advapi32 for _pf_win_set_private_item: one handle (77), its attributes and link count."""

    def __init__(self, attrs, links=1):
        self.attrs, self.links, self.calls = attrs, links, []

    def CreateFileW(self, path, access, share, sa, disp, flags, tmpl):
        self.calls.append(("open", path, access, disp, flags))
        return 77

    def GetFileInformationByHandle(self, h, pinfo):
        pinfo._obj.dwFileAttributes, pinfo._obj.nNumberOfLinks = self.attrs, self.links
        return 1

    def CloseHandle(self, h):
        self.calls.append(("close", h))
        return 1

    def LocalFree(self, p):
        return None

    def Convert(self, sddl, rev, psd, n):
        self.calls.append(("sddl", sddl))
        return 1

    def SetKernelObjectSecurity(self, h, info, sd):
        self.calls.append(("setkernel", h, info))
        return 1

    def SetSecurityInfo(self, *a):                                         # propagates to children: never used
        self.calls.append(("setsecurityinfo",))
        return 0


def _fake_sec(monkeypatch, attrs, links=1):
    import ctypes
    from ctypes import wintypes
    f = _FakeSec(attrs, links)
    k32 = types.SimpleNamespace(**{n: _Callable(getattr(f, n)) for n in
                                   ("CreateFileW", "GetFileInformationByHandle", "CloseHandle", "LocalFree")})
    a32 = types.SimpleNamespace(ConvertStringSecurityDescriptorToSecurityDescriptorW=_Callable(f.Convert),
                                SetKernelObjectSecurity=_Callable(f.SetKernelObjectSecurity),
                                SetSecurityInfo=_Callable(f.SetSecurityInfo))
    monkeypatch.setattr(amdx, "_pf_w32", lambda: {"ctypes": ctypes, "w": wintypes, "k32": k32, "a32": a32})
    monkeypatch.setattr(amdx, "_pf_win_handle_acl", lambda h: (ME, [(0, 0, FA, ME)]))
    return f


@pytest.mark.parametrize("is_dir,attrs", [(True, 0x10), (False, 0x20)])
def test_0214r_one_item_is_set_through_its_own_handle_without_propagation(win, monkeypatch, is_dir, attrs):
    f = _fake_sec(monkeypatch, attrs)
    REAL_SET_ITEM("C:\\Users\\k\\AppData\\Local\\a4sx\\x", is_dir)
    op = f.calls[0]
    assert op[:2] == ("open", "C:\\Users\\k\\AppData\\Local\\a4sx\\x") and op[2] == 0x20000 | 0x40000 and op[3] == 3
    assert op[4] & 0x00200000 and op[4] & 0x02000000                      # OPEN_REPARSE_POINT, BACKUP_SEMANTICS
    inh = "OICI" if is_dir else ""
    assert ("sddl", f"D:P(A;{inh};FA;;;{ME})(A;{inh};FA;;;SY)") in f.calls
    assert ("setkernel", 77, 0x4) in f.calls and ("setsecurityinfo",) not in f.calls
    assert f.calls[-1] == ("close", 77)


@pytest.mark.parametrize("is_dir,attrs,links,why", [
    (True, 0x10 | 0x400, 1, "replaced by a link, a junction"),            # a junction swapped in
    (False, 0x20 | 0x400, 1, "replaced by a link, a junction"),           # a file symlink swapped in
    (False, 0x10, 1, "replaced by a link, a junction"),                   # a dir where a file was
    (False, 0x20, 2, "another name (a hard link)")])                      # a hard link made in the meantime
def test_0214r_one_item_is_left_alone_when_it_changed(win, monkeypatch, is_dir, attrs, links, why):
    f = _fake_sec(monkeypatch, attrs, links)
    with pytest.raises(OSError, match=re.escape(why)):
        REAL_SET_ITEM("C:\\x", is_dir)
    assert not [c for c in f.calls if c[0] in ("setkernel", "sddl", "setsecurityinfo")]
    assert f.calls[-1] == ("close", 77)


def test_0214r_no_fix_command_is_an_icacls_reset():
    src = (ROOT / "cli" / "amdx.py").read_text()
    assert '"/reset"' not in src and "' /reset /T'" not in src and '" /reset /T"' not in src
    assert '"/T"' not in src                                              # no recursive icacls argv at all


def test_0214r_the_overlay_hard_link_is_not_reported_as_a4sxs_own(win, names, monkeypatch, tmp_path, tty):
    src, ov = tmp_path / "home" / ".claude", tmp_path / "lad" / "a4sx" / "harness" / "n" / "claude"
    src.mkdir(parents=True)
    ov.mkdir(parents=True)
    (src / "settings.json").write_text("{}")
    os.link(src / "settings.json", ov / "settings.json")
    win.acls[str(ov / "settings.json")] = (ME, [(0, 0x10, FA, OTHER)])
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(ov), str(src))
    # #2108: only the overlay's name of it is open here (a real hard link shares the user's file's access list, see
    # test_2108_*): the user's own file tested private, so what is left is the link entry, with the exact command
    assert str(e.value).startswith(f"refusing the overlay: {amdx._tilde(str(ov / 'settings.json'))}, a link in the "
                                   "overlay where your own settings.json is linked, is not owned by you, or another "
                                   "account can change it")
    assert f"Remove-Item -LiteralPath '{ov / 'settings.json'}'" in str(e.value)
    assert tty.asked == [] and win.items == []                            # the a4sx walk never touches it


# --- 0.21.4 review: the smaller findings ------------------------------------------------------------------------------

@pytest.mark.parametrize("rel", ["cli/amdx.py", "cli/ipc_proxy.py"])
def test_0214r_the_cli_compiles_without_a_syntax_warning(rel):
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        compile((ROOT / rel).read_text(), rel, "exec")


def test_0214r_the_store_copy_leaves_the_overlay_links_out(win, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_PF_WIN_STORE", [None])
    old = _fake_store_state(tmp_path)
    ov = old / "harness" / "devlaptop-cell01" / "claude"
    (tmp_path / "home" / ".claude").mkdir(parents=True)
    (tmp_path / "home" / ".claude" / "settings.json").write_text("{}")
    os.link(tmp_path / "home" / ".claude" / "settings.json", ov / "settings.json")   # the overlay's hard link
    (ov / "CLAUDE.md").write_text("x")
    (ov / "projects" / "p").mkdir(parents=True)
    (ov / "projects" / "p" / "m.md").write_text("x")
    (ov / ".claude.json").write_text("{}")
    amdx._pf_win_store_migrate()
    new = tmp_path / "lad" / "a4sx" / "harness" / "devlaptop-cell01" / "claude"
    assert (new / "a4sx-settings.json").exists() and (new / ".claude.json").exists()   # a4sx's own: copied
    for n in amdx.IPC_OVERLAY_LINKS:
        assert not os.path.lexists(new / n)                               # relinked by the next launch instead
    assert (ov / "settings.json").exists() and (ov / "projects" / "p" / "m.md").exists()   # the old copy stays
    assert amdx._pf_win_copy_excluded(("harness", "x", "claude", "Settings.JSON"))
    assert not amdx._pf_win_copy_excluded(("harness", "x", "claude", "a4sx-settings.json"))
    assert not amdx._pf_win_copy_excluded(("agents", "x", "claude", "settings.json"))
    amdx._ipc_overlay_check_win(str(new), str(tmp_path / "home" / ".claude"))   # the copy is not refused


def test_0214r_only_the_psf_python_package_is_the_store_build(monkeypatch):
    import ctypes

    def windll_for(fam):
        def get(pn, buf):
            if buf is None:
                pn._obj.value = len(fam) + 1
                return 122
            buf.value = fam
            return 0
        return types.SimpleNamespace(kernel32=types.SimpleNamespace(GetCurrentPackageFamilyName=get))
    monkeypatch.setattr(sys, "executable", "C:\\Python312\\python.exe")
    for fam, want in ((FAM, FAM), ("Microsoft.WindowsTerminal_8wekyb3d8bbwe", None),
                      ("PythonSoftwareFoundation.PythonManager_3847v3x7pw1km", None)):
        monkeypatch.setattr(amdx, "_PF_WIN_STORE", [])
        monkeypatch.setattr(ctypes, "windll", windll_for(fam), raising=False)
        assert amdx._pf_win_store_family() == want


def test_0214r_the_report_wording_matches_the_offer(win, names, overlay):
    win.acls[str(overlay.settings)] = (ME, [(0, 0x10, FA, OTHER)])
    with pytest.raises(amdx.ConfigError) as e:
        amdx._a4sx_tree_check()
    assert "They may already have put files in them, so a4sx repairs them only when you say so." in str(e.value)
    assert "on its own" not in str(e.value)


def test_0214r_doctor_refuses_a_path_that_runs_through_a_link(linked_tree, win, monkeypatch, capsys):
    """A target inside the a4sx tree but reached through a symlink or a junction would lead the walk into the
    user's ~\\.claude: refused, and nothing is touched."""
    t = linked_tree
    monkeypatch.setattr(amdx, "_mesh_state_root", lambda: str(t.state))
    (t.junction / "sub").mkdir()
    (t.junction / "sub" / "f").write_text("x")
    for target in (t.overlay / "skills" / "s", t.junction / "sub", t.junction):
        assert amdx._a4sx_fix_target_ok(str(target)) is False
        assert amdx.cmd_doctor(types.SimpleNamespace(fix_permissions=True, path=str(target))) == 2
    assert win.items == []
    assert amdx._a4sx_fix_target_ok(str(t.overlay)) is True


def test_0214r_the_walk_does_not_go_into_a_dir_it_could_not_make_private(tmp_path):
    top = tmp_path / "a4sx"
    (top / "d" / "inner").mkdir(parents=True)
    (top / "d" / "inner" / "f").write_text("x")
    seen = []

    def setter(p, is_dir):
        seen.append(p)
        if p == str(top / "d"):
            raise OSError(13, "swapped for a junction")
    res = amdx._a4sx_private_walk(str(top), setter=setter)
    assert str(top / "d" / "inner") not in seen and str(top / "d" / "inner" / "f") not in seen
    assert len(res["failed"]) == 1 and res["failed"][0][0] == str(top / "d")
    if sys.platform == "win32":
        assert res["failed"][0][1].startswith("swapped for a junction")
    else:
        assert res["failed"][0][1] == "swapped for a junction"
    seen.clear()
    res = amdx._a4sx_private_walk(str(top), setter=lambda p, d: (_ for _ in ()).throw(OSError(13, "no")))
    assert res["fixed"] == 0 and len(res["failed"]) == 1                  # the top failed: nothing below is walked


def test_0214r_a_link_above_the_root_is_fine(tmp_path, monkeypatch):
    """A profile that lives behind a link (a moved C:\\Users, a symlinked HOME): a4sx's own folders stay fixable."""
    real = tmp_path / "real"
    (real / "a4sx" / "keys").mkdir(parents=True)
    _symlink_or_skip(real, tmp_path / "home")
    root = tmp_path / "home" / "a4sx"
    monkeypatch.setattr(amdx, "_a4sx_tree_roots", lambda: [str(root)])
    assert amdx._a4sx_fix_target_ok(str(root)) is True
    assert amdx._a4sx_fix_target_ok(str(root / "keys")) is True
    _symlink_or_skip(tmp_path, real / "a4sx" / "out")                     # but a link below the root still refuses
    assert amdx._a4sx_fix_target_ok(str(root / "out")) is False


def test_0215_a_curly_quote_in_the_path_is_doubled_for_powershell(win, stamp, monkeypatch, tmp_path):
    """PowerShell ends a '…' string on U+2018–U+201B too, so `O’Brien` must come out as `O’’Brien`."""
    monkeypatch.setattr(amdx.os, "symlink", lambda *a, **k: (_ for _ in ()).throw(OSError(1314, "no")))
    (tmp_path / "u").mkdir()
    o = tmp_path / "o’brien"
    o.mkdir()
    (tmp_path / "u" / "settings.json").write_text("{}")
    (o / "settings.json").mkdir()
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(o), str(tmp_path / "u"))
    assert f"Rename-Item -LiteralPath '{o / 'settings.json'}'".replace("o’brien", "o’’brien") in str(e.value)


# --- 0.22.1: a running proxy's AF_UNIX socket is a reparse point, never a file to open -----------------------------
# 2026-11-04 (Windows, 0.22.0): `a4sx mesh flows --running` died with a traceback, OSError EINVAL from
# open() on %LOCALAPPDATA%\a4sx-run\a4sx-mesh\<island>\p-<id>.sock. lstat calls such a socket a regular file but sets
# FILE_ATTRIBUTE_REPARSE_POINT and IO_REPARSE_TAG_AF_UNIX.

def _sock_lstat(real, sock):
    def lstat(p, *a, **kw):
        if os.fspath(p) == sock:
            return types.SimpleNamespace(st_mode=0o100666, st_file_attributes=0x400, st_reparse_tag=0x80000023,
                                         st_nlink=1, st_uid=0)
        return real(p, *a, **kw)
    return lstat


def _einval_open(real, sock):
    def fake(p, *a, **kw):
        if os.fspath(p) == sock:
            raise OSError(errno.EINVAL, "Invalid argument", sock)
        return real(p, *a, **kw)
    return fake


def test_0221_files_readable_skips_a_windows_socket(win, tmp_path, monkeypatch):
    import builtins
    d = tmp_path / "isl"
    d.mkdir()
    (d / "p-x.json").write_text("{}")
    sock = str(d / "p-_M33P_ipLY.sock")
    pathlib.Path(sock).write_text("")
    monkeypatch.setattr(os, "lstat", _sock_lstat(os.lstat, sock))
    opened = []
    real_open = builtins.open
    monkeypatch.setattr(builtins, "open", lambda p, *a, **k: (opened.append(os.fspath(p)),
                                                              _einval_open(real_open, sock)(p, *a, **k))[1])
    amdx._a4sx_files_readable(str(d))
    assert sock not in opened and str(d / "p-x.json") in opened
    # the 0.21.4 tree check and the fix walk leave it alone as well
    assert all(p != sock for p, *_ in amdx._a4sx_tree_problems(str(d)))
    assert sock not in opened
    res = amdx._a4sx_private_walk(str(d), setter=lambda p, is_dir: None)
    assert res["links"] == 1 and res["failed"] == []


def test_0221_an_odd_open_error_is_the_explained_refusal_not_a_traceback(win, tmp_path, monkeypatch):
    import builtins
    f = tmp_path / "odd"
    f.write_text("")
    monkeypatch.setattr(builtins, "open", _einval_open(builtins.open, str(f)))
    with pytest.raises(amdx.A4sxStateError) as ei:
        amdx._a4sx_try_read(str(f))
    assert str(ei.value) == (
        f"cannot open {f} (Invalid argument). It is in one of a4sx's folders but does not open like a file, so a4sx "
        f"stopped here and changed nothing. If no a4sx session is running, move it out of {tmp_path} and run the "
        "command again. If it comes back, run `a4sx doctor` and send its output.")
    monkeypatch.setattr(amdx, "_pf_win_dir_private", lambda p, st=None: None)
    with pytest.raises(SystemExit) as se:                    # _mesh_secure_dir (mesh flows --running): one line
        amdx._mesh_secure_dir(str(tmp_path), create=False)
    assert str(se.value).startswith(f"a4sx: cannot open {f} (Invalid argument).")


# --- #2108: the user's own Claude files the overlay links are checked at the source ---------------------------------
# On a user's host the profile folder gave a second local account (a member of Administrators, by name) full
# control, inherited down to ~\.claude\settings.json; the overlay's hard link of it shares that access list. These
# tests keep the fake ACLs of a hard link and its source equal, as Windows does.

PROFILE_ACE = (0, 0x10 | 0x3, FA, OTHER)                                  # inherited, passed on to files and folders
OPEN_DIR = (ME, [PROFILE_ACE, (0, 0x10 | 0x3, FA, ME), (0, 0x10 | 0x3, FA, "S-1-5-18")])
OPEN_FILE = (ME, [(0, 0x10, FA, OTHER), (0, 0x10, FA, ME), (0, 0x10, FA, "S-1-5-18")])


@pytest.fixture
def own(win, names, monkeypatch, tmp_path):
    """The user's ~\\.claude (CLAUDE_CONFIG_DIR) with settings.json, open to OTHER as on a user's host, and an
    overlay holding a hard link of it (no Developer Mode)."""
    monkeypatch.setattr(amdx.os, "symlink", lambda *a, **k: (_ for _ in ()).throw(OSError(1314, "no")))
    u, o = tmp_path / "home" / ".claude", tmp_path / "o"
    u.mkdir(parents=True)
    o.mkdir()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(u))
    (u / "settings.json").write_text('{"theme": "dark"}')
    amdx._ipc_win_link(str(u / "settings.json"), str(o / "settings.json"))
    t = types.SimpleNamespace(u=u, o=o, src=u / "settings.json", dst=o / "settings.json", win=win)

    def open_to_other():
        win.acls[str(u)] = OPEN_DIR
        win.acls[str(t.src)] = OPEN_FILE
        if os.path.samefile(t.src, t.dst):                                # a hard link: the same access list
            win.acls[str(t.dst)] = OPEN_FILE
        else:
            win.acls.pop(str(t.dst), None)                                # the cell's own copy: private

    def fixed(argv=None):
        for p in (u, t.src, t.dst):
            win.acls.pop(str(p), None)
    t.open, t.fixed = open_to_other, fixed
    open_to_other()
    return t


def _check(t):
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_overlay_check_win(str(t.o), str(t.u))
    return str(e.value)


def _icacls():
    return amdx._ipc_win_icacls()


def test_2108_the_answer_is_the_same_with_the_hard_link_intact_and_broken(own, monkeypatch):
    monkeypatch.setattr(amdx, "_a4sx_isatty", lambda: False)
    first = _check(own)                                                   # the hard link intact
    for _ in range(3):
        _save_atomically(own.dst, '{"theme": "dark"}')                     # Claude Code saved inside the cell
        own.open()                                                        # the cell's copy is private, the source not
        assert not os.path.samefile(own.src, own.dst)
        assert _check(own) == first                                        # refused all the same, nothing relinked
        assert not os.path.samefile(own.src, own.dst) and _asides(own.o) == []
        _save_atomically(own.src, '{"theme": "dark"}')                     # and the user's own save
        own.open()
        assert _check(own) == first
    assert own.src.read_text() == '{"theme": "dark"}'


def test_2108_the_source_is_tested_before_anything_is_linked(own, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_a4sx_isatty", lambda: False)
    linked = []
    monkeypatch.setattr(amdx, "_ipc_win_link", lambda s, d: linked.append(d))
    monkeypatch.setattr(amdx, "_ipc_runtime_base", lambda: str(tmp_path / "run"))
    with pytest.raises(amdx.A4sxStateError, match="another account on this PC can change your own Claude settings"):
        amdx._ipc_overlay("alice", "I" + "A" * 43, "AAAAAAAA", str(tmp_path))
    assert linked == []


def test_2108_after_the_fix_every_launch_passes(own):
    own.fixed()
    for _ in range(3):
        amdx._ipc_overlay_check_win(str(own.o), str(own.u))
        assert os.path.samefile(own.src, own.dst)
        _save_atomically(own.dst, '{"theme": "dark"}')                     # broken again: relinked silently
    amdx._ipc_overlay_check_win(str(own.o), str(own.u))
    assert os.path.samefile(own.src, own.dst)


def test_2108_the_refusal_names_the_file_the_account_why_and_the_fix(own, monkeypatch):
    monkeypatch.setattr(amdx, "_a4sx_isatty", lambda: False)
    msg = _check(own)
    lines = msg.splitlines()
    who = f"DEVLAPTOP\\otheruser ({OTHER}) (full control)"
    assert lines[0] == ("refusing to start the cell: another account on this PC can change your own Claude settings, "
                        "which the cell loads:")
    assert f"  {own.u}: can be changed by {who}, inherited from the folders above it" in lines
    assert f"  {own.src}: can be changed by {who}, inherited from the folders above it" in lines
    assert str(own.dst) not in msg                                        # the user's file, not the overlay's name
    assert f"  Why it matters: {amdx.IPC_WIN_SRC_WHY}" in lines
    assert [ln for ln in lines if ln.startswith("    icacls")] == [f"    icacls '{own.u}' /inheritance:d",
                                                                    f"    icacls '{own.u}' /remove:g *{OTHER}"]
    assert f'  To see who that is: Get-LocalUser | Where-Object SID -eq "{OTHER}"' in lines
    assert lines[-2:] == [amdx.IPC_WIN_SRC_UNCHANGED, amdx.A4SX_STATE_TAIL]
    assert "Nothing was changed" in msg and "Nothing was started" in msg


def test_2108_the_fix_is_offered_run_and_checked_again(own, tty, capsys):
    tty.answers, tty.apply = ["y"], (lambda argv: own.fixed() if "/remove:g" in argv else None)
    amdx._ipc_overlay_check_win(str(own.o), str(own.u))                   # fixed, and the launch goes on
    assert tty.asked == [amdx.A4SX_FIX_PROMPT]
    assert tty.ran == [[_icacls(), str(own.u), "/inheritance:d"], [_icacls(), str(own.u), "/remove:g", f"*{OTHER}"]]
    err = capsys.readouterr().err
    assert "another account on this PC can change your own Claude settings" in err
    assert amdx.A4SX_STATE_TAIL not in err.splitlines()                   # the question replaces it
    assert f"ran: icacls '{own.u}' /remove:g *{OTHER}\n  done" in err
    assert f"fixed: no other account can change {own.u}" in err
    assert own.src.read_text() == '{"theme": "dark"}' and os.path.samefile(own.src, own.dst)


def test_2108_no_and_a_fix_that_did_not_take_both_refuse(own, tty, capsys):
    tty.answers = ["n"]
    with pytest.raises(amdx.A4sxStateError) as e:
        amdx._ipc_overlay_check_win(str(own.o), str(own.u))
    assert str(e.value) == amdx.A4SX_FIX_DECLINED.format(path=str(own.src)) and tty.ran == []
    tty.answers, tty.apply = ["y"], None                                  # icacls "worked" but nothing changed
    with pytest.raises(amdx.A4sxStateError) as e:
        amdx._ipc_overlay_check_win(str(own.o), str(own.u))
    assert "the commands ran, but the problem is still there" in capsys.readouterr().err
    assert "another account on this PC can change your own Claude settings" in str(e.value)


def test_2108_no_terminal_or_yes_never_runs_anything(own, tty):
    tty.tty = False
    with pytest.raises(amdx.A4sxStateError, match="/remove:g"):
        amdx._ipc_overlay_check_win(str(own.o), str(own.u))
    tty.tty = True
    amdx._A4SX_FIX_YES[0] = True
    with pytest.raises(amdx.A4sxStateError):
        amdx._ipc_overlay_check_win(str(own.o), str(own.u))
    assert tty.asked == [] and tty.ran == []


def test_2108_an_entry_set_on_the_file_itself_is_removed_there_only(own, tty):
    own.win.acls.pop(str(own.u))                                          # the folder is fine
    own.win.acls[str(own.src)] = own.win.acls[str(own.dst)] = (ME, [(0, 0, 0x1301BF, OTHER), (0, 0x10, FA, ME)])
    f = amdx._ipc_win_source_finding(str(own.u))
    assert f["fix"] == [f"icacls '{own.src}' /remove:g *{OTHER}"]
    assert f["argvs"] == [[_icacls(), str(own.src), "/remove:g", f"*{OTHER}"]]
    assert f["files"] == [{"path": str(own.src), "owner": None, "where": "set on it",
                           "accounts": [{"sid": OTHER, "name": f"DEVLAPTOP\\otheruser ({OTHER})",
                                         "access": "write, delete"}]}]


def test_2108_another_owner_or_an_unreadable_list_is_never_fixed_by_a4sx(own, tty):
    own.win.acls[str(own.src)] = own.win.acls[str(own.dst)] = (OTHER, [(0, 0x10, FA, ME)])
    f = amdx._ipc_win_source_finding(str(own.u))
    assert f["argvs"] is None and f["fix"] == []
    assert f"icacls '{own.src}' /setowner *{ME}" in f["message"] and "Run as administrator" in f["message"]
    own.win.acls[str(own.src)] = None
    f = amdx._ipc_win_source_finding(str(own.u))
    assert f["argvs"] is None and "can't read its access list" in f["message"]
    with pytest.raises(amdx.A4sxStateError):
        amdx._ipc_overlay_check_win(str(own.o), str(own.u))
    assert tty.asked == [] and tty.ran == []


def test_2108_a_junction_in_the_way_is_shown_but_never_run(own, monkeypatch):
    real = amdx.os.lstat

    def lstat(p, *a, **k):
        st = real(p, *a, **k)
        if os.path.abspath(p) != str(own.u):
            return st
        return types.SimpleNamespace(st_mode=st.st_mode, st_nlink=1, st_file_attributes=0x10 | 0x400,
                                     st_reparse_tag=0xA0000003)
    monkeypatch.setattr(amdx.os, "lstat", lstat)
    f = amdx._ipc_win_source_finding(str(own.u))
    assert f["fix"] and f["argvs"] is None


def test_2108_who_is_trusted_is_pf_acl_privates_decision_alone(own, monkeypatch):
    """#2110 (A5) widened trust in pf_acl_private (its pf_trusted_sid) only: the finding follows it."""
    assert amdx._ipc_win_source_finding(str(own.u)) is not None
    monkeypatch.setattr(amdx, "pf_acl_private", lambda owner, aces, write_only=False: True)
    assert amdx._ipc_win_source_finding(str(own.u)) is None
    monkeypatch.undo()


def test_2110_an_enabled_member_of_administrators_is_trusted_and_nothing_is_shown(own):
    own.win.accounts[OTHER] = (True, ["S-1-5-32-545", "S-1-5-32-544"])
    assert amdx._ipc_win_source_finding(str(own.u)) is None
    amdx._ipc_overlay_check_win(str(own.o), str(own.u))                  # the launch passes
    assert own.win.asked == [OTHER]                                       # asked Windows once: cached per process


def test_2110_in_a_mixed_list_only_the_untrusted_account_is_shown_and_removed(own):
    admin = "S-1-5-21-1111-2222-3333-500"
    own.win.accounts[admin] = (True, ["S-1-5-32-544"])
    own.win.acls[str(own.u)] = (ME, own.win.acls[str(own.u)][1] + [(0, 0x10 | 0x3, FA, admin)])
    f = amdx._ipc_win_source_finding(str(own.u))
    assert admin not in f["message"] and OTHER in f["message"]
    assert all(admin not in " ".join(a) for a in f["argvs"]) and f"*{OTHER}" in f["fix"][-1]


@pytest.mark.parametrize("info", [
    (False, ["S-1-5-32-544"]),                                            # a disabled admin account
    (True, ["S-1-5-32-545", "S-1-5-32-555"]),                             # Users, Remote Desktop Users: no admin
    None,                                                                 # not a user account (a group)
    OSError(53, "The network path was not found"),                        # Windows can't tell: fail closed
], ids=["disabled-admin", "non-admin", "a-group", "api-error"])
def test_2110_anyone_else_stays_untrusted_with_the_2112_refusal(own, info, monkeypatch):
    monkeypatch.setattr(amdx, "_a4sx_isatty", lambda: False)
    want, refusal = amdx._ipc_win_source_finding(str(own.u)), _check(own)
    amdx._PF_ADMIN_MEMBER.clear()
    own.win.accounts[OTHER] = info
    f = amdx._ipc_win_source_finding(str(own.u))
    assert f == want and OTHER in f["message"] and _check(own) == refusal


def test_2110_a_nested_member_as_windows_reports_it_is_trusted(win):
    """NetUserGetLocalGroups(LG_INCLUDE_INDIRECT) lists Administrators for a domain user in Domain Admins."""
    dom_user = "S-1-5-21-9999-8888-7777-1104"
    win.accounts[dom_user] = (True, ["S-1-5-32-545", "S-1-5-32-544"])
    for m in (amdx, ipc):
        assert m.pf_acl_private(ME, [(0, 0, FA, ME), (0, 0, FA, dom_user)]) is True


def test_2110_groups_and_well_known_sids_are_never_looked_up_or_trusted(win):
    for sid in ("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-32-555", "S-1-5-4", None):
        win.accounts[sid] = (True, ["S-1-5-32-544"])                     # even if a fake claimed it
        assert amdx.pf_acl_private(ME, [(0, 0, FA, sid)]) is False
        assert ipc.pf_acl_private(ME, [(0, 0, 0x1200A9, sid)], write_only=True) is True   # read only: as before
    assert win.asked == []


def test_2110_the_cache_is_per_process_and_a_failure_stays_a_no(win):
    win.accounts[OTHER] = OSError(5, "Access is denied")
    assert amdx.pf_acl_private(ME, [(0, 0, FA, OTHER)]) is False
    win.accounts[OTHER] = (True, ["S-1-5-32-544"])
    assert amdx.pf_acl_private(ME, [(0, 0, FA, OTHER)]) is False         # cached: no second call
    assert win.asked == [OTHER]


def test_2110_off_windows_or_without_the_api_the_member_check_fails_closed(monkeypatch):
    monkeypatch.setattr(amdx, "_PF_ADMIN_MEMBER", {})
    monkeypatch.setattr(amdx, "_PF_W32", {})
    monkeypatch.setattr(amdx, "_PF_W32_NET", {})
    assert amdx._pf_win_admin_member(OTHER) is False                      # no WinDLL here: an error, so no


def test_2110_the_owner_rule_is_unchanged(win):
    win.accounts[OTHER] = (True, ["S-1-5-32-544"])
    assert amdx.pf_acl_private(OTHER, [(0, 0, FA, ME)]) is False          # owners: you, SYSTEM, Administrators


def test_2108_doctor_reports_the_same_finding(own, a4sx_cfg, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_mesh_state_root", lambda: str(a4sx_cfg))
    monkeypatch.setattr(amdx, "_a4sx_isatty", lambda: False)
    _stub_doctor_non_perm_checks(monkeypatch)
    launch = _check(own)
    assert amdx.cmd_doctor(types.SimpleNamespace(fix_permissions=False, path=None)) == 1
    out = capsys.readouterr()
    assert out.out == "\n".join([
        f"{amdx.PROG} doctor pre-flight summary:",
        "  [OK  ] server: ok",
        "  [OK  ] signin: ok",
        "  [FAIL] permissions: 1 permission problem(s) in the a4sx folders",
        f"         Fix: Run '{amdx.PROG} doctor --fix-permissions' to make them private to you.",
        "  [OK  ] config: ok",
        "  [OK  ] locks: ok",
        "  [OK  ] harnesses: ok",
        "  [OK  ] clock: ok",
        "Summary: 6 OK, 0 warning, 1 failed.",
        f"{amdx.PROG}: {amdx._python_facts_line()}",
    ]) + "\n"   # 0.59.190 (plan A): the Python a4sx runs on + #4938 pre-flight summary
    lead = "a4sx launch refuses to start a cell here"
    assert out.err.rstrip("\n") == f"{amdx.PROG}: " + launch.replace("refusing to start the cell", lead, 1)
    own.fixed()
    assert amdx.cmd_doctor(types.SimpleNamespace(fix_permissions=False, path=None)) == 0
    assert f"nobody else can change {own.u} or the files of it a cell loads" in capsys.readouterr().out


def test_2108_preflight_json_and_the_mesh_launch_report_it(own, winhost, capsys):
    _store_pinned()
    assert amdx.cmd_launch_mesh_preflight(la(json=True), None) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ready"] is False and out["reason"] == out["overlay"]["message"]
    assert out["fix"] == out["overlay"]["fix"] == [f"icacls '{own.u}' /inheritance:d",
                                                   f"icacls '{own.u}' /remove:g *{OTHER}"]
    assert out["overlay"]["dir"] == str(own.u) and out["overlay"]["can_fix"] is True
    f = next(x for x in out["overlay"]["files"] if x["path"] == str(own.src))
    assert f["accounts"] == [{"sid": OTHER, "name": f"DEVLAPTOP\\otheruser ({OTHER})", "access": "full control"}]
    assert f["where"] == "inherited"
    own.win.acls.clear()   # only the source decides: with the overlay's name broken the answer stays the same
    own.open()
    with pytest.raises(amdx.A4sxStateError) as e:                        # the launch: before any sign-in or start
        amdx._mesh_preflight(la(mesh_reduced_isolation=True), None)
    assert str(e.value) == out["overlay"]["message"]
    own.fixed()
    assert amdx.cmd_launch_mesh_preflight(la(json=True), None) == 0
    out = json.loads(capsys.readouterr().out)
    assert "overlay" not in out and out["ready"] is True


def test_2108_removing_a_group_never_takes_your_own_write_access(own, tty):
    """Review of #2112: a CLAUDE_CONFIG_DIR on a data drive where your only write access is Authenticated Users'."""
    au = "S-1-5-11"
    own.win.acls[str(own.u)] = (ME, [(0, 0x10 | 0x3, 0x1301BF, au), (0, 0x10 | 0x3, 0x1200A9, ME)])
    own.win.acls[str(own.src)] = own.win.acls[str(own.dst)] = (ME, [(0, 0x10, 0x1301BF, au), (0, 0x10, 0x1200A9, ME)])
    f = amdx._ipc_win_source_finding(str(own.u))
    assert f["argvs"] == [[_icacls(), str(own.u), "/grant", f"*{ME}:(OI)(CI)F"],
                          [_icacls(), str(own.u), "/inheritance:d"], [_icacls(), str(own.u), "/remove:g", f"*{au}"]]
    assert f["fix"][0] == f"icacls '{own.u}' /grant '*{ME}:(OI)(CI)F'"
    assert "/grant first gives you full control of your own" in f["message"]


def test_2108_a_file_owned_by_administrators_is_listed_and_shown_not_run(own):
    own.win.acls.pop(str(own.u))
    own.win.acls[str(own.src)] = own.win.acls[str(own.dst)] = ("S-1-5-32-544", [(0, 0, FA, OTHER), (0, 0, FA, ME)])
    f = amdx._ipc_win_source_finding(str(own.u))
    assert f["fix"] == [f"icacls '{own.src}' /remove:g *{OTHER}"] and f["argvs"] is None
    assert "can't name every account" not in f["message"] and "does not run them for you here" in f["message"]


# --- 0.45.1 (a user's PC): the ipc-proxy's mirror processes are hardened as the proxy is ------------------------------
def test_0451_a_mirror_gets_only_the_environment_it_needs(win, monkeypatch):
    env = {"SystemRoot": "C:\\Windows", "PATH": "C:\\py", "LOCALAPPDATA": "C:\\u\\l", "TEMP": "C:\\t",
           "GITHUB_TOKEN": "x", "ANTHROPIC_BASE_URL": "http://127.0.0.1:1", "A4SX_UTF8_STDIO": "1", "MY_SECRET": "y"}
    out = ipc.mirror_env(env)
    want = {"SystemRoot": "C:\\Windows", "PATH": "C:\\py", "LOCALAPPDATA": "C:\\u\\l", "TEMP": "C:\\t",
            "A4SX_IPC_PARENT_PID": str(os.getpid())}
    if os.name == "nt":
        assert out.pop("A4SX_IPC_PARENT_START") == ipc.pf_win_proc_start(os.getpid())
    assert out == want


def _mirror_owner(tmp_path):
    ev = []
    own = types.SimpleNamespace(sessions=str(tmp_path / "s"), sockdir=str(tmp_path / "k"), mirror_fails={},
                                lock=threading.Lock(), mirrors={}, ev=ev,
                                event=lambda kind, **kw: ev.append((kind, kw)),
                                _mirror_backoff=lambda name, why: ev.append(("backoff", why)),
                                retry_sync_at=lambda s: None, _mirror_reader=lambda name, m: None)
    return own


class _FakeMirrorProc:
    def __init__(self, argv, **kw):
        self.argv, self.kw, self.pid, self._handle = argv, kw, 4242, 77
        self.stdout = io.StringIO('{"ready": true, "pid": 4242, "sock": "s"}\n')
        self.stdin, self.killed = io.StringIO(), False

    def kill(self):
        self.killed = True


def test_0451_a_mirror_is_created_suspended_hardened_then_run(win, monkeypatch, tmp_path):
    made, order = [], []

    def popen(argv, **kw):
        made.append(_FakeMirrorProc(argv, **kw))
        return made[-1]
    monkeypatch.setattr(ipc.subprocess, "Popen", popen)
    monkeypatch.setattr(ipc, "mirror_win_start_hardened", lambda p: order.append(("harden", p.pid)) or True)
    monkeypatch.setenv("GITHUB_TOKEN", "never-in-a-mirror")
    own = _mirror_owner(tmp_path)
    m = ipc.Proxy._ensure_mirror_win(own, "bob", aid="A")
    assert m is not None and order == [("harden", 4242)]
    kw = made[0].kw
    assert kw["creationflags"] & 0x4 and "GITHUB_TOKEN" not in kw["env"]
    assert made[0].argv[-1] == ipc.mirror_sid("A", "bob")   # its last argument: a public session id, no secret


def test_0451_a_mirror_that_cant_be_resumed_is_dropped_and_retried_later(win, monkeypatch, tmp_path):
    monkeypatch.setattr(ipc.subprocess, "Popen", lambda argv, **kw: _FakeMirrorProc(argv, **kw))
    monkeypatch.setattr(ipc, "mirror_win_start_hardened", lambda p: None)
    own = _mirror_owner(tmp_path)
    assert ipc.Proxy._ensure_mirror_win(own, "bob") is None and own.mirrors == {}
    assert own.ev[0][0] == "backoff"


def test_0451_a_mirror_hardens_itself_at_its_start_too(win, monkeypatch):
    called = []
    monkeypatch.setattr(ipc, "mesh_set_nondumpable", lambda: called.append(1) or True)
    monkeypatch.setattr(ipc, "_die_with_parent", lambda pid: (_ for _ in ()).throw(SystemExit(0)))
    with pytest.raises(SystemExit):
        ipc.mirror_main("bob", "s", "k")
    assert called == [1]


# --- #2239: the mesh listener on Windows is exclusive (no second socket on its port takes its connections) ---------
class _RecSock:
    made = []

    def __init__(self, *a, **k):
        self.opts = []
        _RecSock.made.append(self)

    def setsockopt(self, level, opt, val):
        self.opts.append((level, opt, val))

    def bind(self, addr):
        pass

    def listen(self, n):
        pass

    def close(self):
        pass


@pytest.mark.parametrize("windows", [True, False])
def test_2239_the_mesh_listener_is_exclusive_on_windows(monkeypatch, windows):
    _RecSock.made = []
    monkeypatch.setattr(ipc, "pf_win", lambda: windows)
    monkeypatch.setattr(ipc, "PF_SO_EXCLUSIVEADDRUSE", -5)
    monkeypatch.setattr(ipc.socket, "socket", _RecSock)
    own = types.SimpleNamespace(listen_no_v6=False, listen_dual=False, say=lambda t: None)
    s = ipc.MeshMode._bind_listener(own, "127.0.0.1", 0)
    opts = [o for _lvl, o, _v in s.opts]
    if windows:
        assert -5 in opts and socket.SO_REUSEADDR not in opts
    else:
        assert socket.SO_REUSEADDR in opts and -5 not in opts


# --- P2P phase 1: a port of the listen range taken on Windows -------------------------------------------------
@pytest.mark.parametrize("code", [10048, 10013])   # WSAEADDRINUSE, WSAEACCES (a Hyper-V / WinNAT excluded range)
def test_p2p1_a_taken_or_excluded_port_moves_on_to_the_next_on_windows(win, code, capsys):
    mesh_id, iid = "msh_" + "a" * 32, "ins_" + "1" * 32
    order = ipc.mesh_listen_order(mesh_id, iid, 47800, 47803)
    tried, said, events = [], [], []

    def bind(host, port, quiet=False):
        tried.append(port)
        if len(tried) < 3:
            e = OSError(code, "taken")
            e.winerror = code
            return None, e
        return types.SimpleNamespace(getsockname=lambda: (host, port)), None
    me = types.SimpleNamespace(mesh_id=mesh_id, iid=iid, _bind_listener=bind, say=said.append, listen_no_v6=False,
                               event=lambda k, **kw: events.append(k), listen_base=None)
    s = ipc.MeshMode._bind_range(me, "0.0.0.0", 47800, 47803)
    assert s is not None and tried == order[:3] and me.listen_base == 47800 and not said
    # every port taken: said once, with the excluded-range hint on Windows
    tried.clear()
    me._bind_listener = lambda host, port, quiet=False: (tried.append(port), (None, _wsa(code)))[1]
    assert ipc.MeshMode._bind_range(me, "0.0.0.0", 47800, 47803) is None
    assert sorted(tried) == [47800, 47801, 47802, 47803] and len(said) == 1
    assert "all 4 ports 47800-47803" in said[0] and "excludedportrange" in said[0]


def _wsa(code):
    e = OSError(code, "taken")
    e.winerror = code
    return e


def test_p2p1_another_bind_error_stops_the_search_on_windows(win):
    tried, said = [], []
    me = types.SimpleNamespace(mesh_id="msh_" + "a" * 32, iid="ins_" + "1" * 32, said=said, listen_no_v6=False,
                               _bind_listener=lambda h, p, quiet=False: (tried.append(p), (None, _wsa(10049)))[1],
                               say=said.append, event=lambda k, **kw: None, listen_base=None)
    assert ipc.MeshMode._bind_range(me, "0.0.0.0", 47800, 47803) is None
    assert len(tried) == 1 and len(said) == 1 and "cannot listen on 0.0.0.0" in said[0]


def test_win_remove_user_deny_ace_imports_and_calls_subprocess_run(monkeypatch, tmp_path):
    """Regression: _pf_win_remove_user_deny_ace must import subprocess and invoke icacls without NameError."""
    calls = []

    def fake_run(cmd, **kw):
        calls.append((cmd, kw))
        return types.SimpleNamespace(returncode=0, stdout="processed file", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    target = tmp_path / "state"
    ok, err = amdx._pf_win_remove_user_deny_ace(str(target), user="alice")
    assert ok is True and err is None
    assert len(calls) == 1
    assert calls[0][0] == ["icacls", str(target), "/remove:d", "alice"]
    assert calls[0][1] == {"capture_output": True, "text": True, "timeout": 30}

    # Non-zero exit code returns (False, detail)
    monkeypatch.setattr(
        subprocess, "run",
        lambda cmd, **kw: types.SimpleNamespace(returncode=5, stdout="", stderr="Access is denied."),
    )
    ok, err = amdx._pf_win_remove_user_deny_ace(str(target), user="alice")
    assert ok is False and "Access is denied." in (err or "")

    # OSError and TimeoutExpired return (False, detail) cleanly
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: (_ for _ in ()).throw(FileNotFoundError(2, "missing")))
    ok, err = amdx._pf_win_remove_user_deny_ace(str(target), user="alice")
    assert ok is False and "missing" in (err or "")

    monkeypatch.setattr(
        subprocess, "run",
        lambda cmd, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd, 30)),
    )
    ok, err = amdx._pf_win_remove_user_deny_ace(str(target), user="alice")
    assert ok is False and "timed out" in (err or "")


# --- one look at the process list keeps nothing, and two at once don't disturb each other (30 Dec 2026) ----------

class _CheckedFn:
    """a kernel32 function that checks its arguments as ctypes does"""
    restype = argtypes = None

    def __init__(self, fn):
        self.fn = fn

    def __call__(self, *a):
        for x, t in zip(a, self.argtypes or ()):
            t.from_param(x)
        return self.fn(*a)


def _process_list(at_snapshot=lambda: None):
    import ctypes
    from ctypes import wintypes
    rows, at = [(4, 0), (7, 4), (40, 7)], threading.local()

    def put(ref):
        if at.i >= len(rows):
            return 0
        ref._obj.th32ProcessID, ref._obj.th32ParentProcessID = rows[at.i]
        ref._obj.szExeFile = f"p{rows[at.i][0]}.exe"
        at.i += 1
        return 1

    def first(snap, ref):
        at.i = 0
        return put(ref)

    def snapshot(flags, pid):
        at_snapshot()
        return 99
    k32 = types.SimpleNamespace(CreateToolhelp32Snapshot=_CheckedFn(snapshot), Process32FirstW=_CheckedFn(first),
                                Process32NextW=_CheckedFn(lambda snap, ref: put(ref)), CloseHandle=_CheckedFn(lambda h: 1))
    return {"ctypes": ctypes, "w": wintypes, "k32": k32}


def _looks():
    return [(amdx, amdx.pf_win_ppid, 7), (ipc, ipc.pf_win_ppid, 7), (amdx, lambda pid: amdx._pf_win_proc_names()[pid][0], 7)]


@pytest.mark.parametrize("which", [0, 1, 2])
def test_a_look_at_the_process_list_keeps_no_class(monkeypatch, which):
    import ctypes
    import gc
    mod, ask, want = _looks()[which]
    w = _process_list()
    monkeypatch.setattr(mod, "_pf_w32", lambda: w)

    def kept():
        gc.collect()
        return sum(c.__name__ == "PE" for c in ctypes.Structure.__subclasses__())
    assert ask(40) == want
    before = kept()
    for _ in range(50):
        ask(40)
    assert kept() - before <= 1, f"{kept() - before} classes of 50 looks are kept for good"


@pytest.mark.parametrize("which", [0, 1, 2])
def test_two_threads_may_look_at_the_process_list_at_once(monkeypatch, which):
    mod, ask, want = _looks()[which]
    both, got = threading.Barrier(2, timeout=10), []
    w = _process_list(both.wait)
    monkeypatch.setattr(mod, "_pf_w32", lambda: w)

    def one():
        try:
            got.append(ask(40))
        except Exception as e:   # noqa: BLE001 - the error is the finding
            got.append(f"{type(e).__name__}: {e}")
    ts = [threading.Thread(target=one) for _ in range(2)]
    [t.start() for t in ts]
    [t.join(20) for t in ts]
    assert got == [want, want]


#: these run a few times per program, not per look
_POINTER_TO_OWN_CLASS_OK = {"_opencode2_win_cmdline", "_deploy_conpty_api", "_deploy_wts_sessions"}


@pytest.mark.parametrize("path", ["cli/amdx.py", "cli/ipc_proxy.py"])
def test_no_function_asks_for_a_pointer_to_a_class_it_makes_itself(path):
    bad, func, own = [], None, set()
    for n, ln in enumerate((ROOT / path).read_text(encoding="utf-8").split("\n"), 1):
        ln = ln.split("#", 1)[0]
        d = re.match(r"\s*(?:async )?def (\w+)", ln)
        if d:
            func, own = d.group(1), set()
        d = re.match(r"\s+class (\w+)\(\w+\.(?:Structure|Union)\)", ln)
        if d:
            own.add(d.group(1))
        bad += [f"{path}:{n} {func}: POINTER({c})" for c in sorted(own)
                if re.search(rf"POINTER\({c}\)", ln) and func not in _POINTER_TO_OWN_CLASS_OK]
    assert bad == []
