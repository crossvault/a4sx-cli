"""0.59.188, a user's Windows run: the Microsoft Store build of Python keeps
a4sx's files under AppData in its own package folder, where no other program sees them (the keys, the agents dirs).

- on it, every entry point first runs a4sx again under a non-packaged Python (the installer's choice first, then
  `py -0p`, the registry, the python.org folders), silently, writing nothing before; the re-exec'd process logs
  `reexec reason=store_python` under the real AppData; a loop guard stops a second hop;
- with no other Python: `cell attach` (the poller too), `plugin install` and `cc-plugin watch|mcp` refuse with the
  approved line and write nothing; the SessionStart hook carries the line as context once and exits 0;
- the plugin never bakes a Store Python; the state the Store Python left comes over on the first real-Python run,
  also on the cc-plugin paths.
Windows is mocked throughout (pf_win, the Store family, the candidates, the child run)."""
from __future__ import annotations

import io
import json
import os
import pathlib
import sys
import types

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cca_store", cache=False)
STORE_FAM = "PythonSoftwareFoundation.Python.3.11_qbz5n2kfra8p0"
STORE_EXE = r"C:\Users\p\AppData\Local\Microsoft\WindowsApps\PythonSoftwareFoundation.Python.3.11_x\python.exe"
REAL = r"C:\Users\p\AppData\Local\Programs\Python\Python312\python.exe"


@pytest.fixture
def win(monkeypatch, tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.delenv(amdx.STORE_REEXEC_ENV, raising=False)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: STORE_FAM)
    monkeypatch.setattr(amdx.sys, "executable", STORE_EXE)
    monkeypatch.setattr(amdx, "_WIN_STORE_ALT", [])   # the per-process cache, fresh for each test
    return types.SimpleNamespace(state=state)


def _files(d):
    return sorted(str(p.relative_to(d)) for p in pathlib.Path(d).rglob("*"))


# ---- the re-exec ---------------------------------------------------------------------------------------------------
def _child(monkeypatch, rc):
    """subprocess.Popen and the job object, recorded: the child exits with `rc`."""
    import subprocess
    ran, jobs = [], []

    class Child:
        def __init__(self, argv, env=None):
            ran.append((argv, env))

        def wait(self):
            return rc
    monkeypatch.setattr(subprocess, "Popen", Child)
    monkeypatch.setattr(amdx, "_pf_win_job_new",
                        lambda proc, breakaway_ok=False: jobs.append((proc, breakaway_ok)) or ("job", None))
    return ran, jobs


def test_the_store_python_reexecs_under_another_one_silently(win, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_win_store_alternative", lambda run=None: REAL)
    ran, jobs = _child(monkeypatch, 7)
    monkeypatch.setattr(sys, "argv", ["a4sx.py", "cc-plugin", "watch"])
    assert amdx.main() == 7
    argv, env = ran[0]
    assert argv[0] == REAL and argv[-2:] == ["cc-plugin", "watch"]
    assert argv[-3] == os.path.realpath(amdx.__file__) and env[amdx.STORE_REEXEC_ENV] == "1"
    # final review S1: the child is in a kill-on-close job of this process; review #3309 B1: with BREAKAWAY_OK, so the
    # proxy and the poller it starts detached (CREATE_BREAKAWAY_FROM_JOB) outlive the Store parent
    assert len(jobs) == 1 and jobs[0][1] is True
    assert capsys.readouterr() == ("", "") and _files(win.state) == []   # silent, nothing written under the Store one


@pytest.mark.parametrize("which", ["session-start", "session-end"])
def test_a_failing_hook_child_is_exit_0(win, monkeypatch, which):
    """final review S1: a hook never breaks Claude Code, whatever its re-exec'd child exits with."""
    monkeypatch.setattr(amdx, "_win_store_alternative", lambda run=None: REAL)
    _child(monkeypatch, 3)
    monkeypatch.setattr(sys, "argv", ["a4sx.py", "cc-plugin", "hook", which])
    assert amdx.main() == 0


def test_the_job_takes_breakaway_ok_and_detached_spawns_ask_to_break_away(monkeypatch):
    """review #3309 B1: the flags the job is made with, and the detached spawn's creation flags (Windows faked)."""
    import subprocess
    infos = []
    monkeypatch.setattr(amdx, "_pf_win_job_info", lambda flags: infos.append(flags) or (_ for _ in ()).throw(OSError()))
    amdx._pf_win_job_new(object(), breakaway_ok=True)
    assert infos == [amdx.PF_WIN_JOB_KILL_ON_CLOSE | amdx.PF_WIN_JOB_BREAKAWAY_OK]
    made = []

    class P:
        pid = 1

        def __init__(self, argv, **k):
            made.append(k.get("creationflags"))
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(subprocess, "STARTUPINFO", lambda: type("SI", (), {})(), raising=False)
    monkeypatch.setattr(subprocess, "Popen", P)
    amdx._cca_spawn_detached(["x"])
    assert made and made[0] & amdx.PF_WIN_CREATE_BREAKAWAY_FROM_JOB


def test_the_candidate_search_runs_once_per_process(win, monkeypatch):
    calls = []
    monkeypatch.setattr(amdx, "_win_store_alt_candidates", lambda: calls.append(1) or [])
    assert amdx._win_store_alternative() is None and amdx._win_store_alternative() is None
    assert calls == [1]


def test_the_loop_guard_stops_a_second_hop(win, monkeypatch):
    monkeypatch.setenv(amdx.STORE_REEXEC_ENV, "1")
    monkeypatch.setattr(amdx, "_win_store_alternative", lambda run=None: pytest.fail("looked again"))
    assert amdx._win_store_reexec() is None


def test_not_the_store_build_never_reexecs(win, monkeypatch):
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: None)
    monkeypatch.setattr(amdx, "_win_store_alternative", lambda run=None: pytest.fail("looked"))
    assert amdx._win_store_reexec() is None and amdx._cca_store_refusal() is None


def test_the_reexecd_process_logs_it_under_the_real_appdata(win, monkeypatch):
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: None)   # the re-exec'd one runs the real Python
    monkeypatch.setattr(amdx, "pf_open_regular", lambda p, flags, mode=0o600: os.open(p, flags, mode))
    monkeypatch.setenv(amdx.STORE_REEXEC_ENV, "1")
    amdx._win_store_reexec_note()
    log = (win.state / "a4sx" / amdx.STORE_REEXEC_LOG).read_text()
    assert " reexec reason=store_python " in log and amdx.STORE_REEXEC_ENV not in os.environ


# ---- the candidates ------------------------------------------------------------------------------------------------
def test_the_candidates_start_with_the_installers_python(win, monkeypatch, tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "a4sx.cmd").write_text(f'@"{REAL}" "C:\\a4sx\\a4sx.py" %*')
    monkeypatch.setenv("A4SX_BIN_DIR", str(bindir))
    import shutil
    import subprocess
    monkeypatch.setattr(shutil, "which", lambda n: r"C:\Windows\py.exe" if n == "py" else None)
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: types.SimpleNamespace(
        returncode=0, stdout=f" -V:3.11 *        {STORE_EXE}\n -V:3.10          C:\\Py310\\python.exe\n"))
    got = amdx._win_store_alt_candidates()
    assert got[0] == REAL and got[1:3] == [STORE_EXE, r"C:\Py310\python.exe"]


def test_the_first_good_candidate_wins(win, monkeypatch):
    cands = [STORE_EXE, r"C:\gone\python.exe", r"C:\Py38\python.exe", r"C:\NoTls\python.exe",
             r"C:\Alias\python.exe", REAL, r"C:\Py313\python.exe"]
    monkeypatch.setattr(amdx, "_win_store_alt_candidates", lambda: cands)
    monkeypatch.setattr(amdx.os.path, "isfile", lambda p: p != r"C:\gone\python.exe")
    answers = {r"C:\Py38\python.exe": (r"C:\Py38\python.exe", "3.8", "1"),
               r"C:\NoTls\python.exe": (r"C:\NoTls\python.exe", "3.12", "0"),
               r"C:\Alias\python.exe": (STORE_EXE, "3.12", "1"),          # an alias whose real python is the Store one
               REAL: (REAL, "3.12", "1"), r"C:\Py313\python.exe": (r"C:\Py313\python.exe", "3.13", "1")}
    tried = []

    def run(exe):
        tried.append(exe)
        return types.SimpleNamespace(returncode=0, stdout="\n".join(answers[exe]) + "\n")
    assert amdx._win_store_alternative(run) == REAL
    assert STORE_EXE not in tried and r"C:\Py313\python.exe" not in tried     # the order decides, not the newest


def test_no_candidate_is_none(win, monkeypatch):
    monkeypatch.setattr(amdx, "_win_store_alt_candidates", lambda: [STORE_EXE])
    assert amdx._win_store_alternative() is None


# ---- no other Python: every entry point refuses, nothing is written ------------------------------------------------
@pytest.fixture
def stuck(win, monkeypatch):
    monkeypatch.setattr(amdx, "_win_store_alternative", lambda run=None: None)
    monkeypatch.setattr(amdx, "_pf_win_store_migrate", lambda: pytest.fail("migrated on the Store Python"))
    return win


def _line():
    return amdx.CCA_TEXT_STORE_PY.format(exe=STORE_EXE, domain=amdx.PUBLIC_DOMAIN)


def test_the_text_is_approved():
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8").splitlines()
    i = next(k for k, ln in enumerate(src) if ln.startswith("CCA_TEXT_STORE_PY = "))
    assert src[i - 1] == "# tester-approved (cell01, 2026-12-18), verbatim — a4sx msg f6e190a3"
    assert amdx.CCA_TEXT_STORE_PY.startswith("this Python is the Microsoft Store build ({exe}). It keeps a4sx's files")


def test_the_hook_says_it_once_as_context_and_exits_0(stuck, monkeypatch, capsysbinary):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b'{"session_id": "s-1"}')))
    assert amdx._cca_main(["hook", "session-start"]) == 0
    out = capsysbinary.readouterr()
    assert out.out.decode() == f"a4sx: {_line()}\n" and b"Traceback" not in out.err
    assert amdx._cca_main(["hook", "session-end"]) == 0 and capsysbinary.readouterr().out == b""
    assert _files(stuck.state) == []


def test_watch_and_mcp_say_it_and_exit_1(stuck, capsys):
    assert amdx._cca_main(["watch"]) == 1
    line = json.loads(capsys.readouterr().out)
    assert line["type"] == "a4sx.status" and line["text"] == amdx.CCA_TEXT_DETAILS_DIAG   # < 150
    assert amdx._cca_main(["mcp"]) == 1
    out = capsys.readouterr()
    assert out.out == "" and _line() in out.err
    assert _files(stuck.state) == []


@pytest.mark.parametrize("poll", [False, True])
def test_cell_attach_refuses_up_front(stuck, capsys, poll):
    a = types.SimpleNamespace(mesh="msh_x", agent_as=None, join=None, json=True, cca_poll=poll, config=None)
    rc = amdx.cmd_cell_attach(a)
    out = capsys.readouterr()
    if poll:
        assert rc == 2 and _line() in out.err and out.out == ""
    else:
        assert rc == 1 and json.loads(out.out) == {"v": 1, "state": "failed", "say": [_line()]}
    assert _files(stuck.state) == []


def test_plugin_install_refuses_and_never_bakes_a_store_python(stuck, capsys):
    rc = amdx.cmd_plugin_install(types.SimpleNamespace(harness="claude-code", rest=[], source=None, url=None))
    assert rc == 1 and _line() in capsys.readouterr().err
    assert amdx._cc_plugin_install_run() == (2, "path", _line())
    assert _files(stuck.state) == []


# ---- the first real-Python run brings the state over, on the cc-plugin paths too --------------------------------------
def test_the_cc_plugin_paths_migrate_on_the_real_python(win, monkeypatch, capsysbinary):
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: None)
    monkeypatch.setattr(amdx, "_pf_win_store_migrate", lambda: "a4sx: copied a4sx's state …")
    monkeypatch.setattr(amdx, "_cca_hook_main", lambda which: 0)
    assert amdx._cca_main(["hook", "session-start"]) == 0
    out = capsysbinary.readouterr()
    assert out.out == b"" and b"copied a4sx's state" in out.err        # never the session's context


# ---- final review S2: one migration at a time, never a half-copied state dir --------------------------------------------
def test_two_concurrent_migrations_copy_once_and_atomically(monkeypatch, tmp_path):
    import threading
    import time
    local = tmp_path / "Local"
    store = local / "Packages" / STORE_FAM / "LocalCache" / "Local" / "a4sx"
    (store / "keys").mkdir(parents=True)
    (store / "keys" / "k.key").write_text("key")
    (store / "agents").mkdir()
    dst = local / "a4sx"
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: None)
    monkeypatch.setattr(amdx, "_mesh_state_root", lambda: str(dst))
    monkeypatch.setattr(amdx, "_pf_win_store_state_dirs", lambda name=amdx.BRAND_SLUG: [str(store)])
    monkeypatch.setattr(amdx, "pf_open_regular", lambda p, flags=None, mode=0o600, follow=False: os.open(p, flags, mode))
    import fcntl
    monkeypatch.setattr(amdx, "pf_lock", lambda fd, blocking=True, shared=False: fcntl.flock(fd, fcntl.LOCK_EX))
    seen, copies = [], []
    real_copy = amdx._pf_win_copy_private

    def slow_copy(src, d, top=True, rel=()):
        if top:
            copies.append(d)
        os.makedirs(d, exist_ok=True)
        for e in sorted(os.listdir(src)):
            time.sleep(0.05)
            seen.append(sorted(os.listdir(dst)) if dst.exists() else None)   # what a reader sees meanwhile
            s_, d_ = os.path.join(src, e), os.path.join(d, e)
            if os.path.isdir(s_):
                slow_copy(s_, d_, False)
            else:
                with open(s_, "rb") as f, open(d_, "wb") as g:
                    g.write(f.read())
        return 0
    monkeypatch.setattr(amdx, "_pf_win_copy_private", slow_copy)
    out = []
    ts = [threading.Thread(target=lambda: out.append(amdx._pf_win_store_migrate())) for _ in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(10)
    assert len(copies) == 1 and copies[0] != str(dst)                       # one copy, into a temp sibling
    assert sorted(x is None for x in out) == [False, True]                  # one said so, the other skipped
    assert all(v is None or v == ["agents", "keys"] for v in seen)          # never a half-copied state dir
    assert (dst / "keys" / "k.key").read_text() == "key"
    assert not [p for p in local.iterdir() if p.name.startswith("a4sx.migrate-")]
    assert real_copy is not None


def test_a_crashed_copys_leftover_is_swept_under_the_lock(tmp_path):
    """review #3309 S4: a killed copy left <dst>.migrate-<pid>-<tid> (copies of the cell keys): swept; nothing else."""
    dst = tmp_path / "a4sx"
    old = tmp_path / "a4sx.migrate-123-456"
    (old / "keys").mkdir(parents=True)
    (old / "keys" / "k.key").write_text("key")
    keep = tmp_path / "a4sx.migrate-notours"
    keep.mkdir()
    other = tmp_path / "b4sx.migrate-1-2"
    other.mkdir()
    link = tmp_path / "a4sx.migrate-7-8"
    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "precious").write_text("keep me")
    link.symlink_to(target, target_is_directory=True)   # a link of the pattern: never followed, never removed
    assert amdx._pf_win_store_migrate_sweep(str(dst)) == ["a4sx.migrate-123-456"]
    assert not old.exists() and keep.exists() and other.exists()
    assert link.is_symlink() and (target / "precious").read_text() == "keep me"


def test_the_sweep_runs_only_under_the_lock(monkeypatch, tmp_path):
    """review nit 3: no lock (another runner may be copying): no sweep."""
    store = tmp_path / "Local" / "Packages" / "x" / "LocalCache" / "Local" / "a4sx"
    store.mkdir(parents=True)
    dst = tmp_path / "Local" / "a4sx"
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_pf_win_store_family", lambda: None)
    monkeypatch.setattr(amdx, "_mesh_state_root", lambda: str(dst))
    monkeypatch.setattr(amdx, "_pf_win_store_state_dirs", lambda name=amdx.BRAND_SLUG: [str(store)])
    monkeypatch.setattr(amdx, "pf_open_regular", lambda p, flags=None, mode=0o600, follow=False: os.open(p, flags, mode))
    monkeypatch.setattr(amdx, "pf_lock", lambda fd, blocking=True, shared=False: (_ for _ in ()).throw(OSError()))
    swept = []
    monkeypatch.setattr(amdx, "_pf_win_store_migrate_sweep", lambda d: swept.append(d) or [])
    monkeypatch.setattr(amdx, "_pf_win_copy_private", lambda s, d, top=True, rel=(): os.makedirs(d) or 0)
    amdx._pf_win_store_migrate()
    assert swept == [] and dst.is_dir()


# ---- review #3309 S-new-2: the login browser and the consent terminal leave any job ----------------------------------
@pytest.fixture
def popen(monkeypatch):
    import subprocess
    made = []

    class P:
        pid = 1

        def __init__(self, argv, **k):   # a raw Windows command line (a str) stays one string
            made.append((argv if isinstance(argv, str) else list(argv), k.get("creationflags")))

        def wait(self):
            return 0
    monkeypatch.setattr(subprocess, "Popen", P)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    return made


def _login_page_win(monkeypatch, tmp_path):
    """#3353: the redirect page in a private dir of %TEMP%, made through the (stand-in) private-ACL calls."""
    import tempfile
    made = []

    def create_dir(p):
        os.mkdir(p)
        made.append(p)

    def create_file(p):
        made.append(p)
        return os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    monkeypatch.setattr(amdx, "_pf_win_create_dir", create_dir)
    monkeypatch.setattr(amdx, "_pf_win_create_file", create_file)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    # The default https browser (Chrome) as winreg reports it
    chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    reg = types.ModuleType("winreg")
    reg.HKEY_CURRENT_USER, reg.HKEY_CLASSES_ROOT = "HKCU", "HKCR"

    class Key:
        def __init__(self, sub):
            self.sub = sub

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    reg.OpenKey = lambda root, sub, *a: Key(sub)
    reg.QueryValueEx = lambda key, name: ("ChromeHTML" if name == "ProgId"
                                          else f'"{chrome}" --single-argument %1', 1)
    monkeypatch.setitem(sys.modules, "winreg", reg)
    monkeypatch.setattr(amdx, "_win_regular_file", lambda p: p == chrome)
    made.append(chrome)
    return made


def test_the_login_browser_breaks_away_with_only_the_page_path(popen, monkeypatch, tmp_path):
    """#3353: the default browser gets the redirect page's path for its %1, out of the job (review
    #3309 S-new-2); rundll32 never runs, even where it exists (it used to get the sign-in link)."""
    rundll = tmp_path / "Windows" / "System32" / "rundll32.exe"
    rundll.parent.mkdir(parents=True)
    rundll.write_text("")
    (tmp_path / "Windows" / "explorer.exe").write_text("")
    monkeypatch.setenv("SystemRoot", str(tmp_path / "Windows"))
    monkeypatch.setattr(amdx, "_xdg_open_path", lambda: None)
    made = _login_page_win(monkeypatch, tmp_path)
    started = []
    monkeypatch.setattr(os, "startfile", lambda p: started.append((p, open(p, encoding="utf-8").read())),
                        raising=False)
    pages = []
    real_popen = __import__("subprocess").Popen

    def spy(argv, **k):
        pages.append(open(argv.rsplit(" ", 1)[-1], encoding="utf-8").read())   # the page ends the command line
        return real_popen(argv, **k)
    monkeypatch.setattr(__import__("subprocess"), "Popen", spy)
    try:
        assert amdx._browser_open("https://a4sx.example/login?x=1") is True
    finally:
        amdx._login_redirect_cleanup()
    assert started == []
    (argv, flags), = popen
    chrome = made.pop(0)          # the fixture's Chrome, before the dir and the page
    assert argv == f'"{chrome}" --single-argument {made[1]}' and made[0] == os.path.dirname(made[1])
    assert flags & amdx.PF_WIN_CREATE_BREAKAWAY_FROM_JOB and flags & amdx.PF_WIN_CREATE_NO_WINDOW
    assert "https://a4sx.example/login?x=1" in pages[0]


def test_the_terminal_never_breaks_away(popen):
    """«Open a terminal» (the consent terminal is it) keeps its rule: CREATE_NEW_CONSOLE
    only; under the Store re-exec its job ends with the agent host, as intended. The login browser breaks away."""
    p = amdx._ahp_terminal_spawn([os.path.abspath(os.sep + "t.exe")], None)
    argv, flags = popen[0]
    assert flags == 0x10 and not isinstance(p, str)


def test_a_job_that_forbids_breakaway_still_starts_it(monkeypatch):
    import subprocess
    tries = []

    class P:
        def __init__(self, argv, **k):
            tries.append(k["creationflags"])
            if k["creationflags"] & amdx.PF_WIN_CREATE_BREAKAWAY_FROM_JOB:
                e = OSError("denied")
                e.winerror = 5
                raise e
    monkeypatch.setattr(subprocess, "Popen", P)
    amdx._pf_win_popen_breakaway(["x"], 0x10)
    assert tries == [0x10 | amdx.PF_WIN_CREATE_BREAKAWAY_FROM_JOB, 0x10]


@pytest.mark.parametrize("url", ["https://a4sx.example/x y", 'https://a4sx.example/"x', "https://a4sx.example/\tx",
                                 "https://a4sx.example/\x7f"])
def test_the_login_browser_never_puts_a_url_on_a_command_line(popen, monkeypatch, tmp_path, url):
    """review #3309 NIT-B, now #3353: whatever the URL holds, only the redirect page's path is handed on."""
    monkeypatch.setattr(amdx, "_xdg_open_path", lambda: None)
    monkeypatch.setattr(amdx, "_browser_url_ok", lambda u: True)
    _login_page_win(monkeypatch, tmp_path)
    try:
        assert amdx._browser_open(url) is True
    finally:
        amdx._login_redirect_cleanup()
    (cmdline, _flags), = popen
    assert cmdline.endswith("login.html") and url not in cmdline
