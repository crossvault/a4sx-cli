"""#2343 (#2309 G4): the Windows console is as before when a4sx ends: its modes, the mouse, paste, focus, the cursor.

The simulated console below shows an escape code as text while its VT output is off, as conhost does. The Go launcher
does the same: ipcproxy-go/internal/launch/termmodes_windows_test.go."""
from __future__ import annotations

import ctypes
import pathlib
import re
import subprocess
import sys
import threading
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI = ROOT / "cli" / "amdx.py"
COOKED, RAW = 0x01F7, 0x0218          # cmd's input mode; a full-screen program's (no line input, no echo)
VT_OFF, VT_ON = 0x3, 0x7
LEFT_ON = {"?1000", "?1002", "?1003", "?1006", "?1004", "?2004", "?2031", "?9001"}


@pytest.fixture(scope="module")
def amdx():
    return load_python_module(CLI, "amdx_win_term_2343", cache=False)


class _Fn:
    def __init__(self, fn):
        self._fn, self.restype, self.argtypes = fn, None, None

    def __call__(self, *args):
        return self._fn(*args)


class Console:
    """kernel32's console calls over one simulated console. `stdin`/`stdout`: is that std handle the console (else NUL,
    a pipe or a file: GetConsoleMode fails)."""
    IN, OUT = 1001, 1002

    def __init__(self, monkeypatch, amdx, inp=COOKED, out=VT_OFF, stdin=True, stdout=True, vt=True):
        self.modes = {self.IN: inp, self.OUT: out}
        self.is_console, self.vt = {self.IN: stdin, self.OUT: stdout}, vt
        self.text, self.on, self.cursor, self.calls, self.pids = "", set(), True, [], [77, 78]
        for name in ("GetStdHandle", "GetConsoleMode", "SetConsoleMode", "WriteConsoleW", "GetConsoleProcessList"):
            setattr(self, name, _Fn(getattr(self, "_" + name)))
        monkeypatch.setattr(amdx, "pf_win", lambda: True)
        monkeypatch.setattr(ctypes, "WinDLL", lambda name, use_last_error=False: self, raising=False)

    def _GetStdHandle(self, which):
        return {0xFFFFFFF6: self.IN, 0xFFFFFFF5: self.OUT}[which.value]

    def _GetConsoleMode(self, h, ptr):
        if not self.is_console[h]:
            return 0
        ptr._obj.value = self.modes[h]
        return 1

    def _SetConsoleMode(self, h, mode):
        self.calls.append(("set", h, mode))
        if not self.is_console[h] or (h == self.OUT and mode & 4 and not self.vt):   # before Windows 10: no VT
            return 0
        self.modes[h] = mode
        return 1

    def _WriteConsoleW(self, h, s, n, _done, _reserved):
        assert h == self.OUT and self.is_console[h] and n == len(s)
        self.calls.append(("write", h, s))
        self.show(s)
        return 1

    def _GetConsoleProcessList(self, buf, n):
        if self.pids is None:
            return 0
        buf[:len(self.pids)] = self.pids
        return len(self.pids)

    def show(self, s):
        if self.modes[self.OUT] & 5 != 5:
            self.text += s
            return
        for code, onoff in re.findall(r"\x1b\[(\?\d+)([hl])", s):
            if code == "?25":
                self.cursor = onoff == "h"
            else:
                (self.on.add if onoff == "h" else self.on.discard)(code)
        self.text += re.sub(r"\x1b\[\?\d+[hl]", "", s)

    def harness(self):
        """What a full-screen harness that is killed leaves behind."""
        self.modes[self.IN], self.modes[self.OUT] = RAW, 0xD
        self.show("\x1b[?25l" + "".join(f"\x1b[{c}h" for c in sorted(LEFT_ON)))
        assert self.on >= LEFT_ON and not self.cursor

    def writes(self):
        return [c for c in self.calls if c[0] == "write"]


HARNESS = 4242
CRASH, CTRL_C, STOP_PROCESS = 0xC0000005, 0xC000013A, 0xFFFFFFFF


def ended(code, stopping=False):
    return types.SimpleNamespace(proc=types.SimpleNamespace(returncode=code, pid=HARNESS), stopping=stopping)


def test_reset_sequence_disables_modes_without_wiping_scrollback(amdx):
    seq = amdx.TERM_MODES_RESET
    assert set(re.findall(r"\x1b\[(\?\d+)l", seq)) == LEFT_ON and seq.endswith("\x1b[?25h")
    assert re.fullmatch(r"(?:\x1b\[\?\d+[hl])+", seq)
    for forbidden in ("?1049", "?1047", "?47"):   # never the other screen, a clear or a full reset
        assert forbidden not in seq


def test_the_go_launcher_writes_the_same_codes(amdx):
    src = (ROOT / "ipcproxy-go" / "internal" / "launch" / "termmodes_windows.go").read_text("utf-8")
    go = re.search(r'^const termModesReset = "([^"]+)"$', src, re.M).group(1)
    assert go.replace(r"\x1b", "\x1b") == amdx.TERM_MODES_RESET


@pytest.mark.parametrize("out", [VT_OFF, VT_ON, 0x1, 0xF])
@pytest.mark.parametrize("code, stopping", [(CRASH, False), (CTRL_C, False), (1, False), (STOP_PROCESS, False),
                                            (1, True), (None, False)])
def test_a_killed_harness_leaves_a_clean_console(monkeypatch, amdx, out, code, stopping):
    """Whatever the output mode was: from 0x3 (VT off) the codes only work with VT on while they are written."""
    con = Console(monkeypatch, amdx, out=out)
    saved = amdx._term_modes_save()
    con.harness()
    con.pids.append(HARNESS)   # the console can still list it for a moment
    amdx._term_modes_reset(saved, ended(code, stopping))
    assert con.on == set() and con.cursor and con.text == ""
    assert (con.modes[con.IN], con.modes[con.OUT]) == (COOKED, out)


def test_a_stop_resets_even_with_a_second_a4sx(monkeypatch, amdx):
    """The accepted limit: the second one has to draw its screen again."""
    con = Console(monkeypatch, amdx)
    saved = amdx._term_modes_save()
    con.harness()
    con.pids += [91, 92]
    amdx._term_modes_reset(saved, ended(15, True))
    assert con.on == set() and con.modes[con.IN] == COOKED


@pytest.mark.parametrize("stopping", [False, True])
def test_a_harness_that_ended_with_0_is_never_cleaned_up_after(monkeypatch, amdx, stopping):
    """What is on in the console then belongs to someone else: a second a4sx still runs in it."""
    con = Console(monkeypatch, amdx)
    saved = amdx._term_modes_save()
    con.harness()
    amdx._term_modes_reset(saved, ended(0, stopping))
    assert con.calls == [] and con.on == LEFT_ON


@pytest.mark.parametrize("code", [1, 15, STOP_PROCESS, CRASH, CTRL_C])
@pytest.mark.parametrize("why", ["a second a4sx came", "cooked", "no list at the end", "no list at the start"])
def test_any_other_code_changes_nothing_unless_it_was_this_harness(monkeypatch, amdx, code, why):
    con = Console(monkeypatch, amdx)
    if why == "no list at the start":
        con.pids = None
    saved = amdx._term_modes_save()
    con.harness()
    if why == "cooked":
        con.modes[con.IN] = COOKED
    con.pids = {"a second a4sx came": [77, 78, 91, 92], "no list at the end": None}.get(why, [77, 78])
    amdx._term_modes_reset(saved, ended(code))
    assert con.calls == [] and con.on == LEFT_ON


@pytest.mark.parametrize("stdin, stdout", [(False, True), (True, False), (False, False)])
@pytest.mark.parametrize("code", [CRASH, 1])
def test_redirected_input_or_output_never_touches_the_console(monkeypatch, amdx, stdin, stdout, code):
    """isatty() is True for NUL; GetConsoleMode isn't."""
    con = Console(monkeypatch, amdx, stdin=stdin, stdout=stdout)
    monkeypatch.setattr(sys, "stdout", types.SimpleNamespace(isatty=lambda: True, flush=lambda: None, write=pytest.fail))
    saved = amdx._term_modes_save()
    con.harness()
    amdx._term_modes_reset(saved, ended(code))
    assert con.calls == [] and con.on == LEFT_ON


def test_another_programs_console_is_left_alone(monkeypatch, amdx):
    """a4sx started by a program that reads the keys itself (an outer a4sx's harness, an editor)."""
    con = Console(monkeypatch, amdx, inp=RAW, out=0xD)
    con.harness()
    saved = amdx._term_modes_save()
    amdx._term_modes_reset(saved, ended(CRASH))
    assert con.calls == [] and con.on == LEFT_ON


def test_a_console_without_vt_gets_no_codes(monkeypatch, amdx):
    con = Console(monkeypatch, amdx, vt=False)
    amdx._term_modes_reset(amdx._term_modes_save(), ended(CRASH))
    assert con.writes() == [] and con.text == "" and con.modes[con.OUT] == VT_OFF


def test_a_failed_write_still_puts_the_modes_back(monkeypatch, amdx):
    con = Console(monkeypatch, amdx)
    saved = amdx._term_modes_save()
    con.harness()

    def bad(*_a):
        raise OSError("WriteConsoleW")
    con.WriteConsoleW = bad
    amdx._term_modes_reset(saved, ended(CRASH))
    assert (con.modes[con.IN], con.modes[con.OUT]) == (COOKED, VT_OFF)


def test_off_windows_nothing_happens(monkeypatch, amdx):
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(ctypes, "WinDLL", lambda *a, **k: pytest.fail("a Windows call"), raising=False)
    assert amdx._term_modes_save() is None
    amdx._term_modes_reset(None, ended(CRASH))


class _FakeTree:
    def __init__(self):
        self.proc = types.SimpleNamespace(pid=HARNESS, returncode=None, poll=lambda: 0)
        self.why = None
        self.stopping = False
        self.events = []

    def stop_asked(self):
        self.stopping = True
        self.events.append("stop_asked")

    def end(self, grace):
        self.events.append(("end", grace))

    def finish(self):
        self.events.append("finish")


@pytest.fixture
def tree(monkeypatch, amdx):
    t = _FakeTree()
    monkeypatch.setattr(amdx._PfTree, "popen", classmethod(lambda cls, *a, **k: t))
    for name in ("_pf_supervisor_signals", "_pf_win_tree_no_job_said", "_pf_win_tree_clear_said"):
        monkeypatch.setattr(amdx, name, lambda *a, **k: None)
    return t


@pytest.mark.parametrize("raise_exc", [False, True])
@pytest.mark.parametrize("which", ["_pf_win_harness_run", "_ipc_supervise_win"])
def test_both_launchers_reset_on_exit_and_exception(monkeypatch, amdx, tree, which, raise_exc):
    con = Console(monkeypatch, amdx)

    def wait(_proc, on_tick=None):
        con.harness()
        if raise_exc:
            raise KeyboardInterrupt
        tree.proc.returncode = 5
        return 5
    monkeypatch.setattr(amdx, "_wait_harness", wait)
    run = getattr(amdx, which)
    args = (["claude"], {}) if which == "_pf_win_harness_run" else (["claude"], {}, None, {}, None, (), None, {})
    if raise_exc:
        with pytest.raises(KeyboardInterrupt):
            run(*args)
    else:
        assert run(*args) == 5
        assert "finish" in tree.events
    assert con.on == set() and con.cursor and con.text == ""
    assert (con.modes[con.IN], con.modes[con.OUT]) == (COOKED, VT_OFF)


def test_under_the_agent_host_the_console_is_left_alone(monkeypatch, amdx, tree):
    con = Console(monkeypatch, amdx)
    tree.proc.returncode = CRASH
    monkeypatch.setattr(amdx, "_wait_harness", lambda proc, on_tick=None: CRASH)
    assert amdx._ipc_supervise_win(["claude"], {}, None, {}, None, (), None, {"host_stdio": True}) == CRASH
    assert con.calls == []


class _Con:
    cols = 80

    def __init__(self, foreign):
        self.foreign = foreign
        self.calls = []
        self.screen = []
        self._done = False

    def modes_set(self):
        self.calls.append("modes_set")

    def modes_restore(self):
        self.calls.append("modes_restore")

    def read(self):
        if self._done:
            return b""
        self._done = True
        return b"hello\r\n"

    def write(self, b):
        pass

    def keys(self, ms):
        return ""

    def show(self, s):
        self.screen.append(s)

    def wait(self, ms):
        return 1

    def end_console(self):
        self.calls.append("end_console")

    def close_out(self):
        self.calls.append("close_out")

    def close(self):
        self.calls.append("close")


@pytest.mark.parametrize("foreign", [False, True])
def test_setup_token_resets_the_mouse_but_never_the_modes_it_filters(amdx, foreign):
    con = _Con(foreign)
    rc, _out = amdx._deploy_setup_token_conpty(con)
    screen = "".join(con.screen)
    assert rc == 1 and con.calls[-1] == "modes_restore"
    assert screen.endswith(amdx.DEPLOY_VT_RESET_FOREIGN if foreign else amdx.TERM_MOUSE_RESET + amdx.DEPLOY_VT_RESET)
    assert not re.search(r"\?(?:1004|9001)[hl]", screen)
    assert ("\x1b[?" in screen) is not foreign


@pytest.mark.parametrize("inp", [COOKED, RAW])
def test_setup_token_sees_whether_another_program_reads_the_keys(monkeypatch, amdx, inp):
    k32 = Console(monkeypatch, amdx, inp=inp)
    con = amdx._DeployConpty.__new__(amdx._DeployConpty)
    con.api = types.SimpleNamespace(ctypes=ctypes, w=types.SimpleNamespace(DWORD=ctypes.c_ulong), k32=k32)
    con.h_in, con.h_out, con.modes = k32.IN, k32.OUT, []
    con.modes_set()
    assert con.foreign is (inp == RAW)
    con.modes_restore()
    assert (k32.modes[k32.IN], k32.modes[k32.OUT]) == (inp, VT_OFF)


# --- a real console: a pseudo-console (ConPTY), no window --------------------------------------------------------------

_REAL = r"""
import ctypes, importlib.util, json, sys
from ctypes import wintypes as w
k = ctypes.WinDLL("kernel32")
k.GetStdHandle.restype = w.HANDLE
for fn in (k.GetConsoleMode, k.SetConsoleMode, k.GetConsoleCursorInfo, k.ReadConsoleOutputCharacterW, k.WriteConsoleW):
    fn.argtypes = None
hi, ho = w.HANDLE(k.GetStdHandle(-10 & 0xFFFFFFFF)), w.HANDLE(k.GetStdHandle(-11 & 0xFFFFFFFF))


class Cursor(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("visible", w.BOOL)]


def modes():
    a, b, c = w.DWORD(), w.DWORD(), Cursor()
    assert k.GetConsoleMode(hi, ctypes.byref(a)) and k.GetConsoleMode(ho, ctypes.byref(b))
    assert k.GetConsoleCursorInfo(ho, ctypes.byref(c))
    return [a.value, b.value, bool(c.visible)]


if sys.argv[1] == "harness":
    k.SetConsoleMode(hi, 0x218)
    k.SetConsoleMode(ho, 0xF)
    s = "\x1b[?25l\x1b[?1003h\x1b[?1006h\x1b[?2004h"
    k.WriteConsoleW(ho, s, len(s), ctypes.byref(w.DWORD()), None)
    assert modes()[2] is False
    raise SystemExit(7)
cli, result, inp, out = sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
spec = importlib.util.spec_from_file_location("amdx_real", cli)
amdx = importlib.util.module_from_spec(spec)
sys.modules["amdx_real"] = amdx
spec.loader.exec_module(amdx)
assert k.SetConsoleMode(hi, inp) and k.SetConsoleMode(ho, out)
before = modes()
import os
rc = amdx._pf_win_harness_run([sys.executable, "-I", __file__, "harness"], dict(os.environ))
after = modes()
buf, n = ctypes.create_unicode_buffer(80 * 25 + 1), w.DWORD()
k.ReadConsoleOutputCharacterW(ho, buf, 80 * 25, w.DWORD(0), ctypes.byref(n))
with open(result, "w", encoding="utf-8") as f:
    json.dump({"rc": rc, "before": before, "after": after, "screen": buf.value.strip()}, f)
"""


def _in_pseudo_console(amdx, argv, secs=60):
    """Run argv in a new pseudo-console (no window); returns (exit status, everything the console sent)."""
    api = amdx._deploy_conpty_api()
    if api is None:
        pytest.skip("this Windows has no pseudo-console")
    k, w = api.k32, api.w
    in_r, in_w, out_r, out_w, hpc = w.HANDLE(), w.HANDLE(), w.HANDLE(), w.HANDLE(), ctypes.c_void_p()
    assert k.CreatePipe(ctypes.byref(in_r), ctypes.byref(in_w), None, 0)
    assert k.CreatePipe(ctypes.byref(out_r), ctypes.byref(out_w), None, 0)
    assert k.CreatePseudoConsole(api.COORD(80, 25), in_r, out_w, 0, ctypes.byref(hpc)) >= 0
    k.CloseHandle(in_r), k.CloseHandle(out_w)
    got = []

    def read():
        buf, n = ctypes.create_string_buffer(4096), w.DWORD()
        while k.ReadFile(out_r, buf, 4096, ctypes.byref(n), None) and n.value:
            got.append(buf.raw[:n.value])
            if b"\x1b[c" in buf.raw[:n.value]:   # conhost asks what terminal this is and waits for the answer
                k.WriteFile(in_w, b"\x1b[?61c", 6, ctypes.byref(w.DWORD()), None)
    t = threading.Thread(target=read, daemon=True)
    t.start()
    size = ctypes.c_size_t()
    k.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
    attrs = ctypes.create_string_buffer(size.value)
    assert k.InitializeProcThreadAttributeList(attrs, 1, 0, ctypes.byref(size))
    assert k.UpdateProcThreadAttribute(attrs, 0, 0x00020016, hpc, ctypes.sizeof(ctypes.c_void_p), None, None)
    si, pi = api.STARTUPINFOEXW(), api.PROCESS_INFORMATION()
    si.StartupInfo.cb, si.StartupInfo.dwFlags, si.lpAttributeList = ctypes.sizeof(si), 0x100, ctypes.addressof(attrs)
    try:
        assert k.CreateProcessW(None, ctypes.create_unicode_buffer(subprocess.list2cmdline(argv)), None, None, False,
                                0x00080000, None, None, ctypes.byref(si), ctypes.byref(pi))
        if k.WaitForSingleObject(pi.hProcess, secs * 1000) != 0:
            k.TerminateProcess(pi.hProcess, 99)
        rc = w.DWORD()
        k.GetExitCodeProcess(pi.hProcess, ctypes.byref(rc))
        k.CloseHandle(pi.hProcess), k.CloseHandle(pi.hThread)
    finally:
        k.ClosePseudoConsole(hpc)
        t.join(10)
        k.CloseHandle(in_w), k.CloseHandle(out_r)
    return rc.value, b"".join(got).decode("utf-8", "replace")


@pytest.mark.skipif(sys.platform != "win32", reason="needs a Windows pseudo-console")
@pytest.mark.parametrize("inp, out, cursor", [(COOKED, VT_OFF, True), (COOKED, VT_ON, True), (0x218, 0xF, False)])
def test_in_a_real_pseudo_console(amdx, tmp_path, inp, out, cursor):
    """The last case is another program's console (it reads the keys itself): the hidden cursor is left alone."""
    import json
    prog, result = tmp_path / "prog.py", tmp_path / "result.json"
    prog.write_text(_REAL, encoding="utf-8")
    rc, sent = _in_pseudo_console(amdx, [sys.executable, "-I", str(prog), "launcher", str(CLI), str(result), str(inp),
                                         str(out)])
    assert rc == 0, sent[-2000:]
    r = json.loads(result.read_text(encoding="utf-8"))
    assert r["rc"] == 7 and r["before"] == [inp, out, True] and r["after"] == [inp, out, cursor], r
    assert "[?" not in r["screen"], r
