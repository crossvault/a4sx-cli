"""Issue #3654: Windows sharing/lock retry, accurate open-by-another-program refusal (no ACL fix offer),
ACL read-back check before offering a permission fix, and non-interactive background cell starts."""
from __future__ import annotations

import errno
import os
import pathlib
import subprocess
import sys
import time

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli/amdx.py", "amdx_cli_win_state_denied_3654", cache=False)

ME = "S-1-5-21-1111-2222-3333-1001"
OTHER = "S-1-5-21-1111-2222-3333-1002"
FA = 0x1F01FF


def _winerr(code: int, msg: str = "error") -> PermissionError:
    e = PermissionError(errno.EACCES, msg)
    e.winerror = code
    return e


def _setup_win_fake(monkeypatch, tmp_path):
    cfg = tmp_path / "cfg"
    (cfg / "mesh").mkdir(parents=True)
    f = cfg / "mesh" / "default-island"
    f.write_text("isl-abcdef\n", encoding="utf-8")
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "NEW_CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "OLD_CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "_pf_win_user_sid", lambda: ME)
    monkeypatch.setattr(amdx, "_pf_win_a4sx_roots", lambda: [str(cfg)])
    monkeypatch.setattr(amdx, "_A4SX_FIX_YES", [False])
    monkeypatch.setattr(amdx, "_A4SX_NONINTERACTIVE", [False])
    monkeypatch.delenv("A4SX_NONINTERACTIVE", raising=False)
    monkeypatch.setattr(amdx, "_a4sx_isatty", lambda: True)
    monkeypatch.setattr(amdx, "_a4sx_fix_target_ok", lambda p: True)
    acls = {
        str(cfg): (ME, [(0, 0, FA, ME), (0, 0, FA, "S-1-5-18")]),
        str(cfg / "mesh"): (ME, [(0, 0, FA, ME), (0, 0, FA, "S-1-5-18")]),
        str(f): (ME, [(0, 0, FA, ME), (0, 0, FA, "S-1-5-18")]),
    }
    monkeypatch.setattr(amdx, "_pf_win_read_acl", lambda p: acls.get(os.path.abspath(str(p))))
    monkeypatch.setattr(amdx, "_pf_win_account_info", lambda sid: (True, ["S-1-5-32-545"]))
    monkeypatch.setattr(amdx, "_PF_ADMIN_MEMBER", {})
    return cfg, f, acls


# --- Unit tests (simulated Windows error codes, run on all platforms) -----------------------------------------------

@pytest.mark.parametrize("code", [32, 33])
def test_winerror_32_33_retries_then_reports_open_without_fix_offer(monkeypatch, tmp_path, code):
    _cfg, f, _acls = _setup_win_fake(monkeypatch, tmp_path)
    sleeps, calls = [], []
    monkeypatch.setattr(amdx._pf_time, "sleep", sleeps.append)
    monkeypatch.setattr("builtins.input", lambda *a, **k: pytest.fail("must never prompt for sharing/lock error"))

    t = [0.0]
    monkeypatch.setattr(amdx.time, "monotonic", lambda: t[0])

    def fail():
        calls.append(1)
        t[0] += 0.25
        raise _winerr(code, f"winerror {code}")

    with pytest.raises(amdx.A4sxStateError) as ei:
        amdx._a4sx_state_io(str(f), fail, "read")

    msg = str(ei.value)
    assert len(calls) > 2 and len(sleeps) > 0
    assert str(f) in msg
    assert "another program has the file open or locked" in msg
    assert "Wait a moment, or close the program that uses it. This isn't a permissions problem, so leave the permissions as they are." in msg
    assert msg.count(amdx.A4SX_STATE_TAIL) == 1
    assert "doctor --fix-permissions" not in msg
    assert "Fix it" not in msg
    assert not amdx._a4sx_state_denied(_winerr(code))


@pytest.mark.parametrize("code", [5, 32, 33])
def test_winerror_5_32_33_transient_succeeds_quietly(monkeypatch, tmp_path, code):
    _cfg, f, _acls = _setup_win_fake(monkeypatch, tmp_path)
    monkeypatch.setattr(amdx._pf_time, "sleep", lambda s: None)
    monkeypatch.setattr("builtins.input", lambda *a, **k: pytest.fail("must never prompt on transient error"))
    left = [3]

    def flaky():
        if left[0] > 0:
            left[0] -= 1
            raise _winerr(code, f"busy {code}")
        return "ok-value"

    assert amdx._a4sx_state_io(str(f), flaky, "read") == "ok-value"
    assert left[0] == 0


def test_winerror_5_acl_allows_me_never_prompts_or_offers_fix(monkeypatch, tmp_path):
    _cfg, f, acls = _setup_win_fake(monkeypatch, tmp_path)
    # ACL explicitly grants ME full control
    acls[str(f)] = (ME, [(0, 0, FA, ME), (0, 0, FA, "S-1-5-18")])
    sleeps = []
    monkeypatch.setattr(amdx._pf_time, "sleep", sleeps.append)
    monkeypatch.setattr("builtins.input", lambda *a, **k: pytest.fail("must never prompt when ACL allows me"))

    t = [0.0]
    monkeypatch.setattr(amdx.time, "monotonic", lambda: t[0])

    def fail():
        t[0] += 0.5
        raise _winerr(5, "Access is denied")

    assert amdx._a4sx_state_fix_plan(str(f)) is None
    with pytest.raises(amdx.A4sxStateError) as ei:
        amdx._a4sx_state_io(str(f), fail, "read")

    msg = str(ei.value)
    assert len(sleeps) > 0
    assert str(f) in msg
    assert "although its permissions already allow this account." in msg
    assert "Another program, security software or a read-only setting may be blocking it. a4sx doesn't offer to change permissions, because that wouldn't help." in msg
    assert msg.count(amdx.A4SX_STATE_TAIL) == 1
    assert "doctor --fix-permissions" not in msg


def test_winerror_5_acl_denies_me_offers_fix_when_interactive(monkeypatch, tmp_path):
    _cfg, f, acls = _setup_win_fake(monkeypatch, tmp_path)
    # icacls /T style: owner is ME, but ME has no ACE in the DACL
    acls[str(f)] = (ME, [(0, 0x10, FA, OTHER)])
    monkeypatch.setattr(amdx._pf_time, "sleep", lambda s: None)
    t = [0.0]
    monkeypatch.setattr(amdx.time, "monotonic", lambda: t[0])
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or "n")

    def fail():
        t[0] += 0.6
        raise _winerr(5, "Access is denied")

    assert amdx._a4sx_state_fix_plan(str(f)) is not None
    with pytest.raises(amdx.A4sxStateError) as ei:
        amdx._a4sx_state_io(str(f), fail, "read")

    assert asked == [amdx.A4SX_FIX_PROMPT]
    assert "you answered no" in str(ei.value)


def test_winerror_5_explicit_deny_ace_detected_as_denied(monkeypatch, tmp_path):
    _cfg, f, acls = _setup_win_fake(monkeypatch, tmp_path)
    # Explicit DENY ACE for ME before ALLOW ACE
    acls[str(f)] = (ME, [(1, 0, 0x1, ME), (0, 0, FA, ME)])
    assert amdx._a4sx_win_acl_denies_me(acls[str(f)], write=False) is True
    assert amdx._a4sx_win_acl_denies_me(acls[str(f)], write=True) is False


def test_noninteractive_never_prompts_even_with_tty(monkeypatch, tmp_path):
    _cfg, f, acls = _setup_win_fake(monkeypatch, tmp_path)
    acls[str(f)] = (ME, [(0, 0x10, FA, OTHER)])
    monkeypatch.setattr("builtins.input", lambda *a, **k: pytest.fail("must never prompt when non-interactive"))
    monkeypatch.setattr(amdx._pf_time, "sleep", lambda s: None)

    # Env var
    monkeypatch.setenv("A4SX_NONINTERACTIVE", "1")
    assert amdx._a4sx_fix_interactive() is False
    assert amdx._a4sx_fix_offer("refusal", [["x"]], ["x"]) is None
    monkeypatch.delenv("A4SX_NONINTERACTIVE")

    # Module flag (set by cmd_cell_run / _cell_attach_poll_main)
    monkeypatch.setattr(amdx, "_A4SX_NONINTERACTIVE", [True])
    assert amdx._a4sx_fix_interactive() is False
    assert amdx._a4sx_fix_offer("refusal", [["x"]], ["x"]) is None


def test_cmd_cell_run_and_poll_main_disable_interactive_prompts(monkeypatch):
    seen = []
    monkeypatch.setattr(amdx, "_A4SX_NONINTERACTIVE", [False])
    monkeypatch.setattr(amdx, "_a4sx_isatty", lambda: True)
    monkeypatch.setattr(amdx, "_deploy_not_elevated", lambda: seen.append(amdx._a4sx_fix_interactive()))
    monkeypatch.setattr(amdx, "_deploy_pin_state_home", lambda: None)
    monkeypatch.setattr(amdx, "_deploy_cell_dir", lambda _r, _n: None)
    assert amdx.cmd_cell_run(type("A", (), {"name": "alpha"})()) == 0
    assert seen == [False]
    assert amdx._A4SX_NONINTERACTIVE[0] is False  # restored

    seen.clear()
    monkeypatch.setattr(amdx, "_cell_attach_poll_main_inner", lambda: seen.append(amdx._a4sx_fix_interactive()) or 0)
    assert amdx._cell_attach_poll_main() == 0
    assert seen == [False]
    assert amdx._A4SX_NONINTERACTIVE[0] is False  # restored


def test_cca_spawn_detached_sets_noninteractive_env(monkeypatch):
    captured = {}

    class FakePopen:
        pid = 1234

        def __init__(self, argv, **kw):
            captured["env"] = kw.get("env")

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    monkeypatch.setattr(amdx, "_CCA_SPAWNED", {})
    assert amdx._cca_spawn_detached(["echo", "hi"], env={"FOO": "bar"}) == 1234
    assert captured["env"]["FOO"] == "bar"
    assert captured["env"]["A4SX_NONINTERACTIVE"] == "1"


def test_tree_report_never_offers_acl_fix_for_locked_or_non_acl_entries(monkeypatch, tmp_path):
    cfg, f, _acls = _setup_win_fake(monkeypatch, tmp_path)
    for words in (amdx.A4SX_ENTRY_LOCKED_WORDS, amdx.A4SX_ENTRY_NOT_ACL_WORDS):
        found = {str(cfg): [(str(f), words, None, True, False, False)]}
        text, plan, writers = amdx._a4sx_tree_report(found)
        assert plan is None and writers == []
        assert str(f) in text
        if words == amdx.A4SX_ENTRY_LOCKED_WORDS:
            assert "Wait a moment, or close the programs that use them. This isn't a permissions problem, so leave the permissions as they are." in text
        else:
            assert "Their permissions already allow this account, so a4sx doesn't offer to change them." in text
        assert text.count(amdx.A4SX_STATE_TAIL) == 1
        assert "doctor --fix-permissions" not in text
        assert "takeown" not in text


def test_entry_problem_skips_retry_when_acl_explicitly_denies_me(monkeypatch, tmp_path):
    _cfg, f, acls = _setup_win_fake(monkeypatch, tmp_path)
    acls[str(f)] = (ME, [(0, 0x10, FA, OTHER)])
    monkeypatch.setattr(amdx, "_pf_win_writers", lambda _acl: [])
    sleeps = []
    monkeypatch.setattr(amdx._pf_time, "sleep", sleeps.append)

    def boom(*_a, **_kw):
        raise _winerr(5, "Access is denied")

    monkeypatch.setattr("builtins.open", boom)
    prob = amdx._a4sx_entry_problem(str(f), os.lstat(f), is_dir=False)
    assert prob is not None and prob[0] == "you can't open it"
    assert sleeps == []


def test_main_oserror_text_ignores_locked_file_outside_a4sx_dirs(monkeypatch, tmp_path):
    cfg, f, _acls = _setup_win_fake(monkeypatch, tmp_path)
    outside = tmp_path / "elsewhere.txt"
    outside.write_text("x", encoding="utf-8")
    monkeypatch.delenv("A4SX_HARNESS", raising=False)
    e_out = _winerr(32, "sharing violation")
    e_out.filename = str(outside)
    assert amdx._main_oserror_text(e_out, None) is None
    e_in = _winerr(32, "sharing violation")
    e_in.filename = str(f)
    msg = amdx._main_oserror_text(e_in, None)
    assert msg is not None and str(f) in msg
    assert "another program has the file open or locked" in msg


# --- Live Windows tests (real Win32 CreateFileW / msvcrt.locking / DEVNULL) -----------------------------------------

_HOLDER_SCRIPT = r"""
import ctypes, sys, time
from ctypes import wintypes as w
path = sys.argv[1]
hold_s = float(sys.argv[2])
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.CreateFileW.restype = w.HANDLE
k32.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
k32.CloseHandle.argtypes = [w.HANDLE]
h = k32.CreateFileW(path, 0xC0000000, 0, None, 3, 0x80, None)
if h == ctypes.c_void_p(-1).value or h == -1:
    sys.stderr.write(f"CreateFileW failed: {ctypes.get_last_error()}\n")
    sys.exit(2)
print("HELD", flush=True)
time.sleep(hold_s)
k32.CloseHandle(h)
"""

_LOCKER_SCRIPT = r"""
import msvcrt, os, sys, time
path = sys.argv[1]
hold_s = float(sys.argv[2])
fd = os.open(path, os.O_RDWR)
msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
print("LOCKED", flush=True)
time.sleep(hold_s)
os.close(fd)
"""


@pytest.mark.skipif(sys.platform != "win32", reason="real Windows sharing/lock tests")
def test_live_windows_exclusive_share_hold_retries_and_reports_open(monkeypatch, tmp_path):
    cfg = tmp_path / "cfg"
    (cfg / "mesh").mkdir(parents=True)
    f = cfg / "mesh" / "default-island"
    f.write_text("isl-live01\n", encoding="utf-8")
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "_a4sx_isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a, **k: pytest.fail("must never prompt on sharing violation"))

    proc = subprocess.Popen(
        [sys.executable, "-c", _HOLDER_SCRIPT, str(f), "10.0"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        assert proc.stdout.readline().strip() == "HELD"
        t0 = time.monotonic()
        with pytest.raises(amdx.A4sxStateError) as ei:
            amdx._a4sx_read_state(str(f))
        elapsed = time.monotonic() - t0
        msg = str(ei.value)
        assert 1.8 <= elapsed <= 5.0, f"unexpected retry duration: {elapsed:.2f}s"
        assert str(f) in msg
        assert "another program has the file open" in msg
        assert "doctor --fix-permissions" not in msg
        assert "takeown" not in msg

        # Also verify tree check does NOT report ACL fix for exclusively held file
        with pytest.raises(amdx.A4sxStateError) as ei2:
            amdx._a4sx_tree_check([str(cfg)])
        msg2 = str(ei2.value)
        assert str(f) in msg2
        assert "another program has the file open" in msg2
        assert "doctor --fix-permissions" not in msg2
        assert "takeown" not in msg2
    finally:
        proc.terminate()
        proc.wait(timeout=5)


@pytest.mark.skipif(sys.platform != "win32", reason="real Windows sharing/lock tests")
def test_live_windows_brief_exclusive_hold_succeeds_quietly(monkeypatch, tmp_path):
    f = tmp_path / "state.json"
    f.write_text('{"ok": true}\n', encoding="utf-8")
    monkeypatch.setattr("builtins.input", lambda *a, **k: pytest.fail("must never prompt on transient hold"))

    proc = subprocess.Popen(
        [sys.executable, "-c", _HOLDER_SCRIPT, str(f), "0.35"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        assert proc.stdout.readline().strip() == "HELD"
        t0 = time.monotonic()
        got = amdx._a4sx_read_state(str(f))
        elapsed = time.monotonic() - t0
        assert got == '{"ok": true}\n'
        assert 0.2 <= elapsed < 2.0
    finally:
        proc.wait(timeout=5)


@pytest.mark.skipif(sys.platform != "win32", reason="real Windows sharing/lock tests")
def test_live_windows_byte_lock_reports_open_without_fix_offer(monkeypatch, tmp_path):
    f = tmp_path / "locked.json"
    f.write_text("secret-data\n", encoding="utf-8")
    monkeypatch.setattr(amdx, "_a4sx_isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a, **k: pytest.fail("must never prompt on lock violation"))

    proc = subprocess.Popen(
        [sys.executable, "-c", _LOCKER_SCRIPT, str(f), "4.0"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        assert proc.stdout.readline().strip() == "LOCKED"
        with pytest.raises(amdx.A4sxStateError) as ei:
            amdx._a4sx_read_state(str(f))
        msg = str(ei.value)
        assert str(f) in msg
        assert "another program has the file open" in msg
        assert "doctor --fix-permissions" not in msg
    finally:
        proc.terminate()
        proc.wait(timeout=5)


@pytest.mark.skipif(sys.platform != "win32", reason="real Windows NUL/DEVNULL console test")
def test_live_windows_devnull_is_not_interactive():
    code = (
        "import sys; sys.path.insert(0, r'" + str(ROOT) + "'); "
        "from tests._builders import load_python_module; "
        "m = load_python_module(r'" + str(ROOT / "cli/amdx.py") + "', 'amdx_devnull_probe', cache=False); "
        "print(sys.stdin.isatty(), m._a4sx_isatty(), m._a4sx_fix_interactive())"
    )
    r = subprocess.run(
        [sys.executable, "-c", code],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=0x08000000,  # CREATE_NO_WINDOW
        timeout=30,
    )
    assert r.returncode == 0, r.stderr
    stdin_isatty, a4sx_tty, fix_int = r.stdout.strip().split()
    assert stdin_isatty == "True"  # confirms Windows CRT quirk
    assert a4sx_tty == "False"
    assert fix_int == "False"
