"""Issue #2988: `Proxy._grok_live` on Windows must never call `os.kill(pid, 0)` (which sends
`CTRL_C_EVENT` to the console group on win32). Instead it probes via `pf_win_proc_start`
(cached `_pf_w32()` -> Win32 `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` +
`GetExitCodeProcess == STILL_ACTIVE` + `GetProcessTimes` creation FILETIME comparison, with
`CloseHandle` in `finally`), handles Grok 1.0.104 Windows `active_sessions.json` records that
omit `pid_start` (comparing creation time against `opened_at` when strictly parseable, else
alive-only), and keeps `os.kill(pid, 0)` on macOS. Includes an AST check that no `os.kill(x, 0)`
in `cli/ipc_proxy.py`, `cli/amdx.py`, or `cli/browser_host.py` is reachable on `win32`.
"""
from __future__ import annotations

import ast
import ctypes
import inspect
import json
import os
import pathlib
import sys
import types

import pytest

from tests.test_ipc_proxy_delivery_2130 import ipc

REPO = pathlib.Path(__file__).resolve().parents[1]
STILL_ACTIVE = 259
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SAMPLE_FT = (0x01DB3A12 << 32) | 0x89ABCDEF
# Real creation FILETIME measured on grok-vm-01 (2026-12-11T09:50:47.182535Z)
GROK_VM_FT = 134414562471825356
SID = "01a21988-1234-4abc-8def-0123456789ab"


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class _FakeWinFunc:
    def __init__(self, impl):
        self._impl = impl
        self.calls: list[tuple] = []

    def __call__(self, *args):
        self.calls.append(args)
        return self._impl(*args)


class _FakeKernel32:
    def __init__(
        self,
        *,
        handle=0xCAFEBABE,
        exit_ok: int = 1,
        exit_code: int = STILL_ACTIVE,
        times_ok: int = 1,
        created_ft: int = SAMPLE_FT,
        exit_raises: Exception | None = None,
        times_raises: Exception | None = None,
    ):
        self.handle = handle
        self.exit_ok = exit_ok
        self.exit_code = exit_code
        self.times_ok = times_ok
        self.created_ft = created_ft
        self.exit_raises = exit_raises
        self.times_raises = times_raises
        self.closed: list[int] = []

        self.OpenProcess = _FakeWinFunc(self._open_process)
        self.GetExitCodeProcess = _FakeWinFunc(self._get_exit_code)
        self.GetProcessTimes = _FakeWinFunc(self._get_process_times)
        self.CloseHandle = _FakeWinFunc(self._close_handle)

    def _open_process(self, access, inherit, pid):
        return self.handle

    def _get_exit_code(self, h, code_ptr):
        if self.exit_raises is not None:
            raise self.exit_raises
        if self.exit_ok:
            code_ptr._obj.value = self.exit_code
        return self.exit_ok

    def _get_process_times(self, h, c_ptr, e_ptr, k_ptr, u_ptr):
        if self.times_raises is not None:
            raise self.times_raises
        if self.times_ok:
            c_ptr._obj.dwHighDateTime = (self.created_ft >> 32) & 0xFFFFFFFF
            c_ptr._obj.dwLowDateTime = self.created_ft & 0xFFFFFFFF
        return self.times_ok

    def _close_handle(self, h):
        self.closed.append(h)
        return 1


def _install_win32_mock(monkeypatch, k32: _FakeKernel32):
    fake_ctypes = types.SimpleNamespace(
        byref=ctypes.byref,
        get_last_error=lambda: 5,
        WinError=lambda code=5: OSError(code, f"WinError {code}"),
    )
    fake_w = types.SimpleNamespace(DWORD=ctypes.c_uint32, FILETIME=_FILETIME)
    fake_w32 = {"ctypes": fake_ctypes, "w": fake_w, "k32": k32}

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ipc, "_pf_w32", lambda: fake_w32)
    monkeypatch.setattr(os, "kill", lambda *a, **kw: pytest.fail(f"os.kill called on win32: {a} {kw}"))
    return fake_w32


def test_win32_alive_with_matching_creation_filetime(monkeypatch):
    k32 = _FakeKernel32(handle=0x1234, exit_code=STILL_ACTIVE, created_ft=SAMPLE_FT)
    _install_win32_mock(monkeypatch, k32)

    assert ipc.Proxy._grok_live(4242, SAMPLE_FT) is True
    assert k32.OpenProcess.calls == [(PROCESS_QUERY_LIMITED_INFORMATION, False, 4242)]
    assert k32.closed == [0x1234]


def test_pf_w32_sets_explicit_argtypes_and_restype_for_process_query():
    """`_pf_w32` configures OpenProcess, GetExitCodeProcess, GetProcessTimes, and CloseHandle
    with explicit `w.HANDLE` (`c_void_p`) argtypes/restype."""
    src = inspect.getsource(ipc._pf_w32)
    assert "(k32.OpenProcess, w.HANDLE, [w.DWORD, w.BOOL, w.DWORD])" in src
    assert "(k32.CloseHandle, w.BOOL, [w.HANDLE])" in src
    assert "(k32.GetExitCodeProcess, w.BOOL, [w.HANDLE, ctypes.POINTER(w.DWORD)])" in src
    assert "(k32.GetProcessTimes, w.BOOL, [w.HANDLE] + [ctypes.POINTER(w.FILETIME)] * 4)" in src


@pytest.mark.parametrize("exit_code", [0, 1, 15, 258, 260])
def test_win32_exited_process_is_not_live_and_closes_handle(monkeypatch, exit_code):
    k32 = _FakeKernel32(handle=0x2222, exit_code=exit_code, created_ft=SAMPLE_FT)
    _install_win32_mock(monkeypatch, k32)

    assert ipc.Proxy._grok_live(4242, SAMPLE_FT) is False
    assert k32.closed == [0x2222]
    assert not k32.GetProcessTimes.calls


def test_win32_get_exit_code_failure_is_not_live_and_closes_handle(monkeypatch):
    k32 = _FakeKernel32(handle=0x2223, exit_ok=0, exit_code=STILL_ACTIVE, created_ft=SAMPLE_FT)
    _install_win32_mock(monkeypatch, k32)

    assert ipc.Proxy._grok_live(4242, SAMPLE_FT) is False
    assert k32.closed == [0x2223]


@pytest.mark.parametrize("other_ft", [
    SAMPLE_FT + 1,               # low 32-bit word differs
    SAMPLE_FT - 1,               # low 32-bit word differs
    SAMPLE_FT ^ (1 << 32),       # high 32-bit word differs
    SAMPLE_FT + (1 << 40),       # high 32-bit word differs
])
def test_win32_reused_pid_with_different_creation_time_is_rejected(monkeypatch, other_ft):
    k32 = _FakeKernel32(handle=0x3333, exit_code=STILL_ACTIVE, created_ft=other_ft)
    _install_win32_mock(monkeypatch, k32)

    assert ipc.Proxy._grok_live(4242, SAMPLE_FT) is False
    assert k32.closed == [0x3333]


def test_win32_get_process_times_failure_is_not_live_and_closes_handle(monkeypatch):
    k32 = _FakeKernel32(handle=0x3334, exit_code=STILL_ACTIVE, times_ok=0)
    _install_win32_mock(monkeypatch, k32)

    assert ipc.Proxy._grok_live(4242, SAMPLE_FT) is False
    assert k32.closed == [0x3334]


@pytest.mark.parametrize("handle", [0, None])
def test_win32_access_denied_or_missing_pid_counts_as_not_live(monkeypatch, handle):
    k32 = _FakeKernel32(handle=handle, exit_code=STILL_ACTIVE, created_ft=SAMPLE_FT)
    _install_win32_mock(monkeypatch, k32)

    assert ipc.Proxy._grok_live(4242, SAMPLE_FT) is False
    assert k32.closed == []
    assert not k32.GetExitCodeProcess.calls
    assert not k32.GetProcessTimes.calls


def test_win32_handle_closed_in_finally_on_exception(monkeypatch):
    k32_exit = _FakeKernel32(handle=0x4444, exit_raises=OSError("boom"))
    _install_win32_mock(monkeypatch, k32_exit)
    assert ipc.Proxy._grok_live(4242, SAMPLE_FT) is False
    assert k32_exit.closed == [0x4444]

    k32_times = _FakeKernel32(handle=0x4445, times_raises=OSError("boom"))
    _install_win32_mock(monkeypatch, k32_times)
    assert ipc.Proxy._grok_live(4242, SAMPLE_FT) is False
    assert k32_times.closed == [0x4445]


@pytest.mark.parametrize("start", [None, 0])
def test_win32_unknown_start_falls_back_to_alive_only_when_no_opened_at(monkeypatch, start):
    k32_live = _FakeKernel32(handle=0x5555, exit_code=STILL_ACTIVE, created_ft=GROK_VM_FT)
    _install_win32_mock(monkeypatch, k32_live)
    assert ipc.Proxy._grok_live(4242, start) is True
    assert k32_live.closed == [0x5555]

    k32_dead = _FakeKernel32(handle=0x5556, exit_code=0, created_ft=GROK_VM_FT)
    _install_win32_mock(monkeypatch, k32_dead)
    assert ipc.Proxy._grok_live(4242, start) is False
    assert k32_dead.closed == [0x5556]

    k32_denied = _FakeKernel32(handle=0)
    _install_win32_mock(monkeypatch, k32_denied)
    assert ipc.Proxy._grok_live(4242, start) is False
    assert k32_denied.closed == []


def test_win32_grok_1_0_104_record_without_pid_start_and_opened_at_check(monkeypatch, tmp_path):
    """Real Grok 1.0.104 Windows active_sessions.json shape: keys are
    {session_id, pid, cwd, opened_at} with NO pid_start key."""
    home = tmp_path / "grok"
    home.mkdir()
    entry = {
        "session_id": SID,
        "pid": 4242,
        "cwd": "/work",
        "opened_at": "2026-12-11T09:50:49.000000000Z",
    }
    (home / "active_sessions.json").write_text(json.dumps([entry]), encoding="utf-8")

    # Minimal Proxy-shaped namespace invoking real Proxy._grok_record + Proxy._grok_live
    proxy = types.SimpleNamespace(
        conf={"grok_home": str(home)},
        harness_pid=4242,
        agent="grok-win",
        GROK_SESSIONS_MAX=ipc.Proxy.GROK_SESSIONS_MAX,
        _grok_live=ipc.Proxy._grok_live,
    )

    # 1. Matching real TUI creation FILETIME (09:50:47.18Z <= opened_at 09:50:49Z) -> live!
    k32_live = _FakeKernel32(handle=0x7001, exit_code=STILL_ACTIVE, created_ft=GROK_VM_FT)
    _install_win32_mock(monkeypatch, k32_live)
    rec = ipc.Proxy._grok_record(proxy)
    assert rec is not None
    assert rec["pid"] == 4242
    assert rec["sessionId"] == SID
    assert rec["procStart"] == str(GROK_VM_FT)

    # 2. Long-lived TUI opening a new session 2 hours later (created 09:50:47Z << opened_at 11:50:49Z) -> still live!
    entry_later = dict(entry, opened_at="2026-12-11T11:50:49.000000000Z")
    (home / "active_sessions.json").write_text(json.dumps([entry_later]), encoding="utf-8")
    assert ipc.Proxy._grok_record(proxy) is not None

    # 3. Reused PID created 30s AFTER opened_at (09:51:19Z > 09:50:49Z + 10s skew) -> rejected!
    (home / "active_sessions.json").write_text(json.dumps([entry]), encoding="utf-8")
    reused_ft = GROK_VM_FT + 32 * 10_000_000   # 09:51:19.18Z
    k32_reused = _FakeKernel32(handle=0x7002, exit_code=STILL_ACTIVE, created_ft=reused_ft)
    _install_win32_mock(monkeypatch, k32_reused)
    assert ipc.Proxy._grok_record(proxy) is None
    assert k32_reused.closed == [0x7002]

    # 4. Unparseable / missing opened_at -> falls back cleanly to alive-only (never dead if running)
    for bad_opened_at in (None, "", "not-a-timestamp", "2026-12-11T09:50:49", "2026-02-30T09:50:49Z", 12345):
        e2 = {"session_id": SID, "pid": 4242, "cwd": "/work"}
        if bad_opened_at is not None:
            e2["opened_at"] = bad_opened_at
        (home / "active_sessions.json").write_text(json.dumps([e2]), encoding="utf-8")
        k32_fb = _FakeKernel32(handle=0x7003, exit_code=STILL_ACTIVE, created_ft=reused_ft)
        _install_win32_mock(monkeypatch, k32_fb)
        assert ipc.Proxy._grok_record(proxy) is not None, f"fallback failed for opened_at={bad_opened_at!r}"

    # 5. Dead process with no pid_start and no opened_at -> still rejected!
    (home / "active_sessions.json").write_text(
        json.dumps([{"session_id": SID, "pid": 4242, "cwd": "/work"}]), encoding="utf-8"
    )
    k32_dead = _FakeKernel32(handle=0x7004, exit_code=0, created_ft=GROK_VM_FT)
    _install_win32_mock(monkeypatch, k32_dead)
    assert ipc.Proxy._grok_record(proxy) is None
    assert k32_dead.closed == [0x7004]


@pytest.mark.parametrize("pid,start", [
    (0, SAMPLE_FT),
    (-1, SAMPLE_FT),
    (True, SAMPLE_FT),
    (1 << 32, SAMPLE_FT),
    ("4242", SAMPLE_FT),
    (4242, -1),
    (4242, True),
    (4242, "12345"),
])
def test_win32_invalid_pid_or_start_rejected_before_open_process(monkeypatch, pid, start):
    k32 = _FakeKernel32(handle=0x6666, exit_code=STILL_ACTIVE, created_ft=SAMPLE_FT)
    _install_win32_mock(monkeypatch, k32)

    assert ipc.Proxy._grok_live(pid, start) is False
    assert not k32.OpenProcess.calls
    assert k32.closed == []


def test_linux_missing_pid_start_remains_rejected(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    assert ipc.Proxy._grok_live(os.getpid(), None) is False
    assert ipc.Proxy._grok_live(os.getpid(), True) is False


def test_macos_keeps_os_kill_zero(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    calls: list[tuple[int, int]] = []

    def fake_kill(pid, sig):
        calls.append((pid, sig))

    monkeypatch.setattr(os, "kill", fake_kill)
    assert ipc.Proxy._grok_live(4242, 0) is True
    assert ipc.Proxy._grok_live(4242, None) is True
    assert calls == [(4242, 0), (4242, 0)]

    def fake_esrch(pid, sig):
        raise ProcessLookupError("no such process")

    monkeypatch.setattr(os, "kill", fake_esrch)
    assert ipc.Proxy._grok_live(4242, 0) is False

    def fake_eperm(pid, sig):
        raise PermissionError("not ours")

    monkeypatch.setattr(os, "kill", fake_eperm)
    assert ipc.Proxy._grok_live(4242, 0) is False


# --- AST reachability check: no os.kill(x, 0) reachable on win32 in client files ---

def _is_win_test(node: ast.AST) -> bool:
    """True when `node` is a positive Windows platform check (`pf_win()` or `sys.platform == 'win32'`)."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "pf_win" and not node.args:
        return True
    if (
        isinstance(node, ast.Compare)
        and len(node.ops) == 1
        and isinstance(node.ops[0], ast.Eq)
        and len(node.comparators) == 1
    ):
        left, right = node.left, node.comparators[0]
        if (
            isinstance(left, ast.Attribute)
            and left.attr == "platform"
            and isinstance(left.value, ast.Name)
            and left.value.id in ("sys", "_pf_sys")
            and isinstance(right, ast.Constant)
            and right.value == "win32"
        ):
            return True
    return False


def _is_non_win_test(node: ast.AST) -> bool:
    """True when `node` statically excludes `win32`."""
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not) and _is_win_test(node.operand):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "pf_mac":
        return True
    if (
        isinstance(node, ast.Compare)
        and len(node.ops) == 1
        and isinstance(node.ops[0], ast.NotEq)
        and len(node.comparators) == 1
        and isinstance(node.left, ast.Attribute)
        and node.left.attr == "platform"
        and isinstance(node.comparators[0], ast.Constant)
        and node.comparators[0].value == "win32"
    ):
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "startswith"
        and isinstance(node.func.value, ast.Attribute)
        and node.func.value.attr == "platform"
        and len(node.args) == 1
        and isinstance(node.args[0], ast.Constant)
        and node.args[0].value in ("linux", "darwin")
    ):
        return True
    return False


def _always_exits_block(stmts: list[ast.stmt]) -> bool:
    """True if executing `stmts` can never fall through to the following statement."""
    for st in stmts:
        if isinstance(st, (ast.Return, ast.Continue, ast.Break, ast.Raise)):
            return True
        if isinstance(st, ast.If) and st.orelse:
            if _always_exits_block(st.body) and _always_exits_block(st.orelse):
                return True
        if isinstance(st, ast.Try):
            if _always_exits_block(st.finalbody):
                return True
            if _always_exits_block(st.body) and all(_always_exits_block(h.body) for h in st.handlers):
                return True
    return False


def _is_os_kill_zero(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    if not (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "kill"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in ("os", "_pf_os")
    ):
        return False
    if len(node.args) >= 2:
        sig = node.args[1]
        if isinstance(sig, ast.Constant) and sig.value == 0 and not isinstance(sig.value, bool):
            return True
    return False


def _find_win32_reachable_os_kill_zero(source: str) -> list[int]:
    """Return line numbers of every `os.kill(x, 0)` call statically reachable on `win32`."""
    tree = ast.parse(source)
    hits: list[int] = []

    def scan_expr(node: ast.AST | None) -> None:
        if node is None:
            return
        for sub in ast.walk(node):
            if _is_os_kill_zero(sub):
                hits.append(sub.lineno)

    def scan_block(stmts: list[ast.stmt], win_reachable: bool) -> None:
        for st in stmts:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scan_block(st.body, True)
                continue
            if isinstance(st, ast.ClassDef):
                scan_block(st.body, True)
                continue
            if not win_reachable:
                continue
            if isinstance(st, ast.If):
                scan_expr(st.test)
                if _is_win_test(st.test):
                    scan_block(st.body, True)
                    scan_block(st.orelse, False)
                    if _always_exits_block(st.body):
                        win_reachable = False
                elif _is_non_win_test(st.test):
                    scan_block(st.body, False)
                    scan_block(st.orelse, True)
                else:
                    scan_block(st.body, True)
                    scan_block(st.orelse, True)
            elif isinstance(st, ast.Try):
                scan_block(st.body, True)
                for h in st.handlers:
                    scan_block(h.body, True)
                scan_block(st.orelse, True)
                scan_block(st.finalbody, True)
            elif isinstance(st, (ast.For, ast.AsyncFor)):
                scan_expr(st.iter)
                scan_block(st.body, True)
                scan_block(st.orelse, True)
            elif isinstance(st, ast.While):
                scan_expr(st.test)
                scan_block(st.body, True)
                scan_block(st.orelse, True)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                for item in st.items:
                    scan_expr(item.context_expr)
                scan_block(st.body, True)
            else:
                scan_expr(st)

    scan_block(tree.body, True)
    return hits


def test_no_os_kill_zero_reachable_on_win32_in_client_files():
    for rel in ("cli/ipc_proxy.py", "cli/amdx.py", "cli/browser_host.py"):
        src = (REPO / rel).read_text(encoding="utf-8")
        hits = _find_win32_reachable_os_kill_zero(src)
        assert hits == [], f"{rel} has os.kill(..., 0) reachable on win32 at lines {hits}"


def test_ast_checker_catches_unguarded_os_kill_zero():
    """Self-test: the AST checker rejects the pre-#2988 bug and a non-exiting win32 guard."""
    pre_fix = """
def _grok_live(pid, start):
    if sys.platform.startswith("linux"):
        return True
    os.kill(pid, 0)
    return True
"""
    assert _find_win32_reachable_os_kill_zero(pre_fix) == [5]

    leaky_guard = """
def f(pid):
    if sys.platform == "win32":
        pass
    os.kill(pid, 0)
"""
    assert _find_win32_reachable_os_kill_zero(leaky_guard) == [5]

    safe = """
def f(pid):
    if sys.platform == "win32":
        return True
    os.kill(pid, 0)
"""
    assert _find_win32_reachable_os_kill_zero(safe) == []


def test_win32_opened_at_skew_boundary_and_offsets_and_zero_start(monkeypatch, tmp_path):
    """N1/N2/N4:
    - N1: created at opened_at + 5s is live (within 10s skew); + 11s is rejected.
    - N2: non-ASCII digits in opened_at are rejected by `_grok_opened_at_ts` (falls back to alive-only).
    - N4: +01:00 offset via `_grok_record` and `start == 0` with `opened_at`.
    """
    home = tmp_path / "grok_n"
    home.mkdir()
    proxy = types.SimpleNamespace(
        conf={"grok_home": str(home)},
        harness_pid=4242,
        agent="grok-win",
        GROK_SESSIONS_MAX=ipc.Proxy.GROK_SESSIONS_MAX,
        _grok_live=ipc.Proxy._grok_live,
    )

    # Exact FILETIME corresponding to 2026-12-11T09:50:49.000000Z
    base_ts = ipc._grok_opened_at_ts("2026-12-11T09:50:49Z")
    assert base_ts is not None
    base_ft = int(round((base_ts + ipc._WIN_FILETIME_UNIX_EPOCH_S) * 10_000_000))

    # N1: opened_at + 5s -> live (kills the "drop the 10s tolerance" mutant)
    ft_plus_5s = base_ft + 5 * 10_000_000
    k32_5 = _FakeKernel32(handle=0x8001, exit_code=STILL_ACTIVE, created_ft=ft_plus_5s)
    _install_win32_mock(monkeypatch, k32_5)
    assert ipc.Proxy._grok_live(4242, None, opened_at="2026-12-11T09:50:49Z") is True

    # N1: opened_at + 11s -> rejected (outside 10s tolerance)
    ft_plus_11s = base_ft + 11 * 10_000_000
    k32_11 = _FakeKernel32(handle=0x8002, exit_code=STILL_ACTIVE, created_ft=ft_plus_11s)
    _install_win32_mock(monkeypatch, k32_11)
    assert ipc.Proxy._grok_live(4242, None, opened_at="2026-12-11T09:50:49Z") is False

    # N2: non-ASCII digits (Arabic-Indic zero/two) must NOT parse in `_grok_opened_at_ts`
    assert ipc._grok_opened_at_ts("٢٠٢٦-12-11T09:50:49Z") is None
    assert ipc._grok_opened_at_ts("2026-12-11T09:50:49.٠Z") is None
    # And in _grok_live, unparseable non-ASCII opened_at falls back to alive-only (never raises)
    k32_uni = _FakeKernel32(handle=0x8003, exit_code=STILL_ACTIVE, created_ft=ft_plus_11s)
    _install_win32_mock(monkeypatch, k32_uni)
    assert ipc.Proxy._grok_live(4242, None, opened_at="٢٠٢٦-12-11T09:50:49Z") is True

    # N4: +01:00 offset via _grok_record (10:50:49+01:00 == 09:50:49Z)
    entry_tz = {"session_id": SID, "pid": 4242, "cwd": "/work", "opened_at": "2026-12-11T10:50:49+01:00"}
    (home / "active_sessions.json").write_text(json.dumps([entry_tz]), encoding="utf-8")
    k32_tz_ok = _FakeKernel32(handle=0x8004, exit_code=STILL_ACTIVE, created_ft=ft_plus_5s)
    _install_win32_mock(monkeypatch, k32_tz_ok)
    assert ipc.Proxy._grok_record(proxy) is not None

    k32_tz_reused = _FakeKernel32(handle=0x8005, exit_code=STILL_ACTIVE, created_ft=ft_plus_11s)
    _install_win32_mock(monkeypatch, k32_tz_reused)
    assert ipc.Proxy._grok_record(proxy) is None

    # N4: start == 0 with opened_at still enforces the opened_at causality check
    k32_z_ok = _FakeKernel32(handle=0x8006, exit_code=STILL_ACTIVE, created_ft=ft_plus_5s)
    _install_win32_mock(monkeypatch, k32_z_ok)
    assert ipc.Proxy._grok_live(4242, 0, opened_at="2026-12-11T09:50:49Z") is True

    k32_z_bad = _FakeKernel32(handle=0x8007, exit_code=STILL_ACTIVE, created_ft=ft_plus_11s)
    _install_win32_mock(monkeypatch, k32_z_bad)
    assert ipc.Proxy._grok_live(4242, 0, opened_at="2026-12-11T09:50:49Z") is False
