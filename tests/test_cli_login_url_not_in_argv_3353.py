"""#3353: `a4sx login` never puts the sign-in link on a command line.

The login link carries the pairing code the CLI then polls with, and a command line is visible to other local
accounts. So no process the CLI starts gets the link (or the code) in its argv, on any OS: macOS hands it to
osascript on stdin (Python's webbrowser, as before); everywhere else the browser gets the path of a private redirect
page (0600 in a fresh 0700 dir; on Windows created with the private ACL), holding only the escaped URL in a meta
refresh and a plain link, removed when the sign-in ends however it ends. A sign-in first removes the redirect dirs
a killed run left behind: only real dirs of ours, never a link or anything else.
"""
from __future__ import annotations

import html
import logging
import os
import stat
import subprocess
import time
import types

import pytest
import webbrowser

from tests.test_windows_native import amdx, win  # noqa: F401  (the Windows stand-in fixture)

_REAL_WEBBROWSER = {n: getattr(webbrowser, n) for n in ("open", "open_new", "open_new_tab")}
CODE = "c0de5ecret7xq9"
URL = f"https://h.example/auth/cli/choose?code={CODE}&x='\"<b>"


class Spawned:
    """Every process start the CLI could make, recorded as text."""

    def __init__(self):
        self.calls: list = []        # (kind, [str, ...])
        self.pages: list = []        # (path, content) of the redirect page at the moment a browser got it
        self.stdin: list = []        # what subprocess.run got on stdin
        self.rc: dict = {}           # basename of argv[0] -> the exit code subprocess.run reports (default 0)
        self.executables: list = []  # Popen's executable= (a raw Windows command line names its exe there)

    def add(self, kind, args):
        args = [args] if isinstance(args, (str, bytes, os.PathLike)) else list(args)
        argv = [os.fsdecode(a) if isinstance(a, (bytes, os.PathLike)) else str(a) for a in args]
        self.calls.append((kind, argv))
        named = [os.path.join(d, n) for d in amdx._LOGIN_REDIRECT_DIRS if os.path.isdir(d) for n in os.listdir(d)]
        for a in argv:
            for p in ([a] if os.path.basename(a) in (amdx.LOGIN_REDIRECT_FILE, amdx.LOGIN_REDIRECT_URL_FILE)
                      and os.path.isfile(a) else [p for p in named if p in a]):   # or inside a raw command line
                if os.path.isfile(p):
                    with open(p, encoding="utf-8") as f:
                        self.pages.append((p, f.read()))

    def texts(self):
        return [t for _k, argv in self.calls for t in argv]


@pytest.fixture
def spawned(monkeypatch):
    rec = Spawned()

    class FakePopen:
        returncode = 0
        pid = 4242

        def __init__(self, args, *a, **kw):
            if kw.get("executable"):
                rec.executables.append(kw["executable"])
            rec.add("Popen", args)

        def wait(self, timeout=None):
            return 0

        def poll(self):
            return None

        def communicate(self, *a, **k):
            return b"", b""

    def fake_run(args, *a, **kw):
        rec.add("run", args)
        rec.stdin.append(kw.get("input"))
        out = "\\\\wsl.localhost\\U\\home\\p\\x\\login.html" if kw.get("text") else b""
        rc = rec.rc.get(os.path.basename(str(args[0])), 0)
        return subprocess.CompletedProcess(args, rc, stdout=out, stderr="" if kw.get("text") else b"")

    def rec_as(kind, ret=None):
        def f(*args, **kw):
            rec.add(kind, [a for a in args if isinstance(a, (str, bytes, os.PathLike))]
                    + [x for a in args if isinstance(a, (list, tuple)) for x in a])
            return ret
        return f

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    monkeypatch.setattr(subprocess, "run", fake_run)
    for name in ("call", "check_call"):
        monkeypatch.setattr(subprocess, name, rec_as(name, 0))
    monkeypatch.setattr(subprocess, "check_output", rec_as("check_output", b""))
    monkeypatch.setattr(subprocess, "getoutput", rec_as("getoutput", ""))
    monkeypatch.setattr(os, "system", rec_as("system", 0))
    monkeypatch.setattr(os, "popen", rec_as("popen", None))
    monkeypatch.setattr(os, "startfile", rec_as("startfile", None), raising=False)
    for name in dir(os):
        if name.startswith(("exec", "spawn", "posix_spawn")) and callable(getattr(os, name)):
            monkeypatch.setattr(os, name, rec_as(name, 0))
    import webbrowser
    for name in ("open", "open_new", "open_new_tab"):
        monkeypatch.setattr(webbrowser, name, rec_as("webbrowser." + name, True))
    return rec


@pytest.fixture
def home(monkeypatch, tmp_path):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    monkeypatch.delenv("BROWSER", raising=False)
    import tempfile
    t = tmp_path / "temp"
    t.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(t))
    return h


def _platform(monkeypatch, kind, tmp_path):
    """Simulate one OS branch of _browser_open."""
    import shutil
    monkeypatch.setattr(amdx, "_no_browser_reason", lambda force=False: None)
    if kind == "darwin":
        monkeypatch.setattr(amdx.sys, "platform", "darwin")
        return
    if kind.startswith("win"):        # sys.platform comes from the `win` fixture
        root = tmp_path / "Windows"
        (root / "System32").mkdir(parents=True)
        (root / "System32" / "rundll32.exe").write_text("")   # there, and never used
        if kind in ("win-explorer", "win-explorer-fails"):
            (root / "explorer.exe").write_text("")
        monkeypatch.setenv("SystemRoot", str(root))
        return
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    if kind == "linux-xdg":
        monkeypatch.setattr(amdx, "_browser_wsl", lambda: False)
        monkeypatch.setattr(amdx, "_xdg_open_path", lambda: "/usr/bin/xdg-open")
    elif kind == "linux-webbrowser":
        monkeypatch.setattr(amdx, "_browser_wsl", lambda: False)
        monkeypatch.setattr(amdx, "_xdg_open_path", lambda: None)
    elif kind == "browser-var":
        monkeypatch.setattr(amdx, "_browser_wsl", lambda: False)
        monkeypatch.setenv("BROWSER", "/opt/bin/mybrowser")
    elif kind == "wsl-wslview":
        monkeypatch.setattr(amdx, "_browser_wsl", lambda: True)
        monkeypatch.setattr(shutil, "which", lambda n, *a, **k: "/usr/bin/wslview" if n == "wslview" else None)
    elif kind == "wsl-explorer":
        monkeypatch.setattr(amdx, "_browser_wsl", lambda: True)
        monkeypatch.setattr(shutil, "which", lambda n, *a, **k: {"explorer.exe": "/mnt/c/Windows/explorer.exe",
                                                                 "wslpath": "/usr/bin/wslpath"}.get(n))
    else:
        raise AssertionError(kind)


def _login(monkeypatch, tmp_path, poll=None):
    calls = []

    def fake_http(method, host, path, token=None, body=None, **kw):
        calls.append(path)
        if path == "/auth/cli/start":
            return 200, {"login_url": URL, "code": CODE, "expires_in": 600,
                         "short_url": "https://h.example/auth/cli/d/AAAA-BBBB", "user_code": "AAAA-BBBB"}
        if path.startswith("/auth/cli/poll"):
            if poll is not None:
                return poll()
            return 200, {"session": "ge_sess_test"}
        return 200, {}
    _login_setup(monkeypatch, tmp_path, fake_http)
    rc = amdx.cmd_login(types.SimpleNamespace(base="h.example", token=None, provider=None, no_browser=False))
    return rc, calls


def _login_setup(monkeypatch, tmp_path, fake_http):
    cfg = tmp_path / "cfg"
    cfg.mkdir(exist_ok=True)
    monkeypatch.setattr(amdx, "_http", fake_http)
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "LIB_FILE", str(cfg / "library.json"))
    monkeypatch.setattr(amdx, "_login_base", lambda a: "h.example")
    monkeypatch.setattr(amdx, "_login_ask_cells", lambda a: None)
    monkeypatch.setattr(amdx, "_login_signin_stored", lambda: True)
    monkeypatch.setattr(amdx, "_save_session", lambda s: None)
    monkeypatch.setattr(amdx, "_save_lib", lambda d: None)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)


def _assert_no_code_in_argv(spawned):
    for kind, argv in spawned.calls:
        for t in argv:
            assert CODE not in t and URL not in t and "auth/cli" not in t, (kind, argv)


def _assert_private(page):
    """The page is 0600 exactly, in a dir that is 0700 exactly."""
    assert stat.S_IMODE(os.lstat(page).st_mode) == 0o600, oct(os.lstat(page).st_mode)
    assert stat.S_IMODE(os.lstat(os.path.dirname(page)).st_mode) == 0o700


def _leftovers(*dirs):
    return [os.path.join(d, n) for d in dirs for n in os.listdir(d) if n.startswith(amdx.LOGIN_REDIRECT_PREFIX)]


POSIX_KINDS = ["linux-xdg", "linux-webbrowser", "browser-var", "wsl-wslview", "wsl-explorer"]


# --- no argv carries the link, on any OS branch ------------------------------------------------------------------

@pytest.mark.parametrize("kind", POSIX_KINDS)
def test_posix_login_opens_a_private_page_and_no_argv_holds_the_link(monkeypatch, tmp_path, home, spawned, kind,
                                                                    capsys, caplog):
    _platform(monkeypatch, kind, tmp_path)
    caplog.set_level(logging.DEBUG)
    rc, calls = _login(monkeypatch, tmp_path)
    assert rc == 0 and f"/auth/cli/poll?code={CODE}" in calls
    assert spawned.calls, "the browser was started"
    _assert_no_code_in_argv(spawned)
    if kind != "wsl-explorer":     # explorer.exe gets the Windows form of the page's path (from wslpath)
        (page, content), = spawned.pages
        assert os.path.dirname(os.path.dirname(page)) == str(home)
        assert html.escape(URL, quote=True) in content and "<script" not in content.lower()
    assert _leftovers(str(home)) == []                                  # gone once the sign-in ended
    assert URL in capsys.readouterr().out                               # the person's own terminal still shows it
    assert not any(CODE in r.getMessage() for r in caplog.records)      # no log line holds the code
    for root, _d, files in os.walk(tmp_path):
        for n in files:
            with open(os.path.join(root, n), "rb") as f:
                assert CODE.encode() not in f.read(), os.path.join(root, n)


CHROME = r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --single-argument %1'
EDGE = r'"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --single-argument %1'
FIREFOX = r'"C:\Program Files\Mozilla Firefox\firefox.exe" -osint -url "%1"'
BARE = r'"C:\Program Files\Other\other.exe" --new-tab %1'


def _fake_winreg(monkeypatch, command, progid="ChromeHTML", exes=None, where="choice", latest_progid="MSEdgeHTM",
                 latest_command=None):
    """winreg as Windows answers for a person whose default https browser runs `command` (None: no open command,
    e.g. DDE only); `where`: the choice under UserChoice ("choice"), UserChoiceLatest's ProgId value ("latest") or
    its ProgId subkey ("latest-sub"), or both keys ("both": UserChoiceLatest -> `latest_progid` running
    `latest_command`); `exes`: the executables that exist (default: each template's first token)."""
    import sys
    m = types.ModuleType("winreg")
    m.HKEY_CURRENT_USER, m.HKEY_CLASSES_ROOT = "HKCU", "HKCR"
    vals = {}
    if where in ("choice", "both"):
        vals[("HKCU", amdx._WIN_HTTPS_USERCHOICE, "ProgId")] = progid
    if where == "latest":
        vals[("HKCU", amdx._WIN_HTTPS_USERCHOICE_LATEST, "ProgId")] = progid
    if where == "latest-sub":
        vals[("HKCU", amdx._WIN_HTTPS_USERCHOICE_LATEST + "\\ProgId", "ProgId")] = progid
    if where == "both":
        vals[("HKCU", amdx._WIN_HTTPS_USERCHOICE_LATEST, "ProgId")] = latest_progid
        vals[("HKCR", latest_progid + r"\shell\open\command", "")] = latest_command
    if command is not None:
        vals[("HKCR", progid + r"\shell\open\command", "")] = command

    class Key:
        def __init__(self, root, sub):
            self.k = (root, sub)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def open_key(root, sub, *a):
        if not any(k[:2] == (root, sub) for k in vals):
            raise FileNotFoundError(2, "no such key")
        return Key(root, sub)

    def query(key, name):
        try:
            return vals[key.k + (name,)], 1
        except KeyError:
            raise FileNotFoundError(2, "no such value") from None
    m.OpenKey, m.QueryValueEx = open_key, query
    monkeypatch.setitem(sys.modules, "winreg", m)
    if exes is None:
        exes = {c.split('"')[1] for c in (command, latest_command) if c and c.startswith('"')}
    monkeypatch.setattr(amdx, "_win_regular_file", lambda p: p in exes)


def _temp_dir(monkeypatch, tmp_path, name):
    import tempfile
    t = tmp_path / name
    t.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(t))
    return t


@pytest.mark.parametrize("space", [False, True])
@pytest.mark.parametrize("command, line", [
    (CHROME, r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --single-argument {p}'),
    (EDGE, r'"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --single-argument {p}'),
    (FIREFOX, r'"C:\Program Files\Mozilla Firefox\firefox.exe" -osint -url "{p}"'),
    (BARE, r'"C:\Program Files\Other\other.exe" --new-tab {q}'),
], ids=["chrome", "edge", "firefox", "bare-%1"])
def test_windows_starts_the_default_browser_with_the_page_path_in_its_own_template(
        monkeypatch, tmp_path, home, spawned, win, command, line, space, capsys):
    """review #3379 round 3 (A), agy's Win11 check: the template's own command line with the page's path for its %1,
    started raw (CreateProcess with the exe). Raw after --single-argument (Chromium takes the rest verbatim: a quoted
    path fails in Chrome and Edge), as-is inside the template's quotes, quoted when bare only if it holds a space."""
    _platform(monkeypatch, "win-explorer", tmp_path)
    t = _temp_dir(monkeypatch, tmp_path, "John Smith" if space else "JohnSmith")
    _fake_winreg(monkeypatch, command)
    flags = []
    real = amdx._pf_win_popen_breakaway
    monkeypatch.setattr(amdx, "_pf_win_popen_breakaway",
                        lambda argv, fl, **kw: flags.append(fl) or real(argv, fl, **kw))
    rc, _calls = _login(monkeypatch, tmp_path)
    assert rc == 0
    _assert_no_code_in_argv(spawned)
    (kind_called, (cmdline,)), = spawned.calls
    (page, content), = spawned.pages
    assert os.path.basename(page) == "login.html" and os.path.dirname(os.path.dirname(page)) == str(t)
    q = f'"{page}"' if space else page
    assert kind_called == "Popen" and cmdline == line.format(p=page, q=q)
    assert spawned.executables == [command.split('"')[1]] and flags == [amdx.PF_WIN_CREATE_NO_WINDOW]
    assert html.escape(URL, quote=True) in content and "<script" not in content.lower()
    assert (os.path.dirname(page), True) in win.made and (page, False) in win.made   # the private ACL at create
    out = capsys.readouterr().out
    assert URL in out and "AAAA-BBBB" in out                       # On Windows the pairing is always shown
    assert _leftovers(str(t)) == []


def test_the_exact_chrome_line_for_a_path_with_a_space(monkeypatch):
    """agy (Win11): unquoted after `--single-argument `, even with a space, is what opens the page."""
    exe = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    monkeypatch.setattr(amdx, "_win_regular_file", lambda p: p == exe)
    page = r"C:\Users\John Smith\AppData\Local\Temp\a4sx-login-0123456789abcdef\login.html"
    assert amdx._win_browser_cmdline(CHROME, page) == (exe, (
        r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --single-argument '
        r'C:\Users\John Smith\AppData\Local\Temp\a4sx-login-0123456789abcdef\login.html'))
    assert amdx._win_browser_cmdline(FIREFOX.replace("firefox.exe", "chrome.exe").replace(
        "Mozilla Firefox", r"Google\Chrome\Application"), page)[1].endswith(f'-url "{page}"')
    unquoted_exe = r"C:\Apps\b.exe %1"
    monkeypatch.setattr(amdx, "_win_regular_file", lambda p: p == r"C:\Apps\b.exe")
    assert amdx._win_browser_cmdline(unquoted_exe, page) == (r"C:\Apps\b.exe", rf'C:\Apps\b.exe "{page}"')


@pytest.mark.parametrize("where", ["choice", "latest", "latest-sub"])
def test_the_default_is_read_from_user_choice_latest_then_user_choice(monkeypatch, tmp_path, home, spawned, win,
                                                                      where):
    _platform(monkeypatch, "win-explorer", tmp_path)
    _fake_winreg(monkeypatch, CHROME, where=where)
    try:
        assert amdx._browser_open(URL) is True
    finally:
        amdx._login_redirect_cleanup()
    assert spawned.executables == [CHROME.split('"')[1]]


def test_user_choice_latest_wins_over_user_choice(monkeypatch, tmp_path, home, spawned, win):
    _platform(monkeypatch, "win-explorer", tmp_path)
    _fake_winreg(monkeypatch, CHROME, where="both", latest_command=EDGE)
    try:
        assert amdx._browser_open(URL) is True
    finally:
        amdx._login_redirect_cleanup()
    assert spawned.executables == [EDGE.split('"')[1]]


REFUSED = {
    "no-%1": r'"C:\B\b.exe" --new-window',
    "not-exe": r'"C:\B\b.bat" %1',
    "rundll32": r'"C:\Windows\System32\rundll32.exe" url.dll,FileProtocolHandler %1',
    "relative": r'chrome.exe --single-argument %1',
    "unc": r'"\\server\share\b.exe" %1',
    "%-in-exe": r'"C:\B%x\b.exe" %1',
    "%2": r'"C:\B\b.exe" %1 %2',
    "%*": r'"C:\B\b.exe" %*',
    "two-%1": r'"C:\B\b.exe" %1 %1',
    "env-var": r'"%ProgramFiles%\B\b.exe" %1',
    "odd-quote": r'"C:\B\b.exe --single-argument %1',
    "control-char": '"C:\\B\\b.exe" --x\x01 %1',
    "tab": '"C:\\B\\b.exe"\t%1',
    "nbsp": '"C:\\B\\b.exe"\u00a0%1',
    "backslash-quote": r'"C:\B\b.exe" --x=\"y\" %1',
    "glued-quote": r'"C:\B\b.exe"%1',
    "dde-only": None,
    "missing-exe": r'"C:\B\gone.exe" %1',
}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_a_refused_default_browser_without_a_poll_token_opens_the_page_with_explorer(monkeypatch, tmp_path, home,
                                                                                     spawned, win, case, capsys):
    """Odd templates (and none at all) don't resolve. This sign-in has no poll_token (an older
    server): explorer.exe with the page's path, never the .url; the pairing is printed too."""
    _platform(monkeypatch, "win-explorer", tmp_path)
    _fake_winreg(monkeypatch, REFUSED[case], exes=set() if case == "missing-exe" else None)
    rc, _calls = _login(monkeypatch, tmp_path)
    assert rc == 0
    _assert_no_code_in_argv(spawned)
    (kind_called, argv), = spawned.calls
    (page, _content), = spawned.pages
    assert kind_called == "Popen" and argv == [str(tmp_path / "Windows" / "explorer.exe"), page]
    assert os.path.basename(page) == "login.html"
    out = capsys.readouterr().out
    assert URL in out and "AAAA-BBBB" in out
    assert _leftovers(str(tmp_path / "temp")) == []


def test_a_bad_page_path_never_resolves(monkeypatch):
    monkeypatch.setattr(amdx, "_win_regular_file", lambda p: True)
    assert amdx._win_browser_cmdline(CHROME, 'C:\\T\\a"b\\login.html') is None
    assert amdx._win_browser_cmdline(CHROME, "C:\\T\\a\x01b\\login.html") is None


def _assert_shortcut_opened(spawned, win, tmp_path, temp=None):
    """The .url fallback: explorer.exe with the shortcut's path as its one argument; the link is in the shortcut."""
    (kind_called, argv), = spawned.calls
    (shortcut, content), = spawned.pages
    assert kind_called == "Popen" and argv == [str(tmp_path / "Windows" / "explorer.exe"), shortcut]
    assert os.path.basename(shortcut) == amdx.LOGIN_REDIRECT_URL_FILE
    assert os.path.dirname(os.path.dirname(shortcut)) == str(temp or tmp_path / "temp")
    assert content == f"[InternetShortcut]\nURL={URL}\n"             # read in text mode: CRLF -> LF
    assert (shortcut, False) in win.made                              # the private ACL at create


@pytest.mark.parametrize("case", ["dde-only", "no-%1", "rundll32"])
def test_a_refused_default_browser_with_a_poll_token_falls_back_to_the_internet_shortcut(monkeypatch, tmp_path, home,
                                                                                         spawned, win, case):
    """With a poll_token a logged link can't collect the session alone: the .url."""
    _platform(monkeypatch, "win-explorer", tmp_path)
    _fake_winreg(monkeypatch, REFUSED[case])
    try:
        assert amdx._browser_open(URL, have_poll_token=True) is True
    finally:
        amdx._login_redirect_cleanup()
    _assert_shortcut_opened(spawned, win, tmp_path)
    _assert_no_code_in_argv(spawned)


@pytest.mark.parametrize("token", [False, True])
def test_no_default_browser_at_all(monkeypatch, tmp_path, home, spawned, win, token):
    import sys
    _platform(monkeypatch, "win-explorer", tmp_path)
    monkeypatch.setitem(sys.modules, "winreg", None)            # import winreg -> ImportError: nothing resolves
    try:
        assert amdx._browser_open(URL, have_poll_token=token) is True
        d, = _leftovers(str(tmp_path / "temp"))
        assert sorted(os.listdir(d)) == (["a4sx-login.url", "login.html"] if token else ["login.html"])
    finally:
        amdx._login_redirect_cleanup()
    _assert_no_code_in_argv(spawned)
    if token:
        _assert_shortcut_opened(spawned, win, tmp_path)
    else:
        (_k, argv), = spawned.calls
        assert argv[1].endswith("login.html")


@pytest.mark.parametrize("token", [False, True])
def test_a_resolved_browser_never_writes_the_shortcut(monkeypatch, tmp_path, home, spawned, win, token):
    _platform(monkeypatch, "win-explorer", tmp_path)
    _fake_winreg(monkeypatch, CHROME)
    try:
        assert amdx._browser_open(URL, have_poll_token=token) is True
        d, = _leftovers(str(tmp_path / "temp"))
        assert os.listdir(d) == ["login.html"]
    finally:
        amdx._login_redirect_cleanup()
    assert spawned.executables == [CHROME.split('"')[1]]


@pytest.mark.parametrize("token", [False, True])
def test_a_browser_that_cannot_start_falls_back(monkeypatch, tmp_path, home, spawned, win, token):
    _platform(monkeypatch, "win-explorer", tmp_path)
    _fake_winreg(monkeypatch, CHROME)
    real = amdx._pf_win_popen_breakaway

    def no_chrome(argv, fl, **kw):
        if kw.get("executable", "").endswith("chrome.exe"):
            raise OSError(2, "cannot start")
        return real(argv, fl, **kw)
    monkeypatch.setattr(amdx, "_pf_win_popen_breakaway", no_chrome)
    try:
        assert amdx._browser_open(URL, have_poll_token=token) is True
    finally:
        amdx._login_redirect_cleanup()
    if token:
        _assert_shortcut_opened(spawned, win, tmp_path)
    else:
        (_k, argv), = spawned.calls
        assert argv[0].endswith("explorer.exe") and argv[1].endswith("login.html")


def test_the_internet_shortcut_bytes_and_its_refusals(monkeypatch, tmp_path, home, win):
    d = tmp_path / "d"
    d.mkdir()
    path = amdx._login_redirect_url_write(str(d), "https://h.example/auth/cli/choose?code=a&b=c")
    with open(path, "rb") as f:
        assert f.read() == b"[InternetShortcut]\r\nURL=https://h.example/auth/cli/choose?code=a&b=c\r\n"
    for n, bad in enumerate(("https://h.example/x\r\nIconFile=\\\\evil\\i", "https://h.example/x\ny",
                             "https://h.example/\x00", "ftp://h.example/", "https://h.example/\u00e9",
                             "javascript:alert(1)")):
        e = tmp_path / f"e{n}"
        e.mkdir()
        assert amdx._login_redirect_url_write(str(e), bad) is None and os.listdir(e) == []


def test_a_link_with_a_line_break_never_reaches_a_shortcut_or_an_argv(monkeypatch, tmp_path, home, spawned, win):
    _platform(monkeypatch, "win-explorer", tmp_path)
    _fake_winreg(monkeypatch, None)
    url = "https://h.example/auth/cli/choose?code=" + CODE + "\r\nIconFile=x"
    try:
        assert amdx._browser_open(url, have_poll_token=True) is False
    finally:
        amdx._login_redirect_cleanup()
    assert spawned.calls == []


@pytest.mark.parametrize("token", [False, True])
def test_a_path_with_a_comma_goes_to_os_startfile_not_explorer(monkeypatch, tmp_path, home, spawned, win, token):
    """explorer.exe splits its command line at commas: such a path goes to os.startfile (one parameter)."""
    _platform(monkeypatch, "win-explorer", tmp_path)
    _temp_dir(monkeypatch, tmp_path, "smith,j")
    _fake_winreg(monkeypatch, None)
    try:
        assert amdx._browser_open(URL, have_poll_token=token) is True
    finally:
        amdx._login_redirect_cleanup()
    _assert_no_code_in_argv(spawned)
    (kind_called, argv), = spawned.calls
    name = amdx.LOGIN_REDIRECT_URL_FILE if token else amdx.LOGIN_REDIRECT_FILE
    assert kind_called == "startfile" and "," in argv[0] and argv[0].endswith(name)


def test_a_comma_in_the_page_path_is_fine_for_a_direct_browser_start(monkeypatch, tmp_path, home, spawned, win):
    _platform(monkeypatch, "win-explorer", tmp_path)
    t = _temp_dir(monkeypatch, tmp_path, "smith,j")
    _fake_winreg(monkeypatch, CHROME)
    try:
        assert amdx._browser_open(URL) is True
    finally:
        amdx._login_redirect_cleanup()
    (kind_called, (cmdline,)), = spawned.calls
    assert kind_called == "Popen" and f"--single-argument {t}" in cmdline and cmdline.endswith("login.html")
    _assert_no_code_in_argv(spawned)


def test_macos_hands_the_link_to_osascript_on_stdin(monkeypatch, tmp_path, home, spawned):
    _platform(monkeypatch, "darwin", tmp_path)
    rc, _calls = _login(monkeypatch, tmp_path)
    assert rc == 0
    assert spawned.calls == [("run", ["/usr/bin/osascript"])]
    assert spawned.stdin[0].startswith('open location "https://h.example/auth/cli/choose?code=' + CODE)
    assert '"<b>' not in spawned.stdin[0] and "%22<b>" in spawned.stdin[0]   # a `"` never ends the script's string
    assert spawned.pages == [] and _leftovers(str(home)) == []


def test_macos_whose_osascript_fails_opens_the_page_never_a_fallback_browser(monkeypatch, tmp_path, home, spawned):
    """review #3379 B1: webbrowser.open fell through to lynx/w3m/an X browser with the link in argv when osascript
    failed. The recorder sits below webbrowser here: the real module, its chain past osascript being a text browser
    (what it registers on a Mac with lynx on PATH), so any webbrowser.open(link) starts `lynx <link>`, recorded.
    The only things started are osascript (the link on stdin) and `open <page path>`."""
    _platform(monkeypatch, "darwin", tmp_path)
    for n, f in _REAL_WEBBROWSER.items():
        monkeypatch.setattr(webbrowser, n, f)
    monkeypatch.setattr(webbrowser, "_tryorder", ["lynx"])
    monkeypatch.setattr(webbrowser, "_browsers", {"lynx": [None, webbrowser.GenericBrowser("/usr/bin/lynx")]})
    spawned.rc["osascript"] = 1
    rc, _calls = _login(monkeypatch, tmp_path)
    assert rc == 0
    _assert_no_code_in_argv(spawned)
    (k1, a1), (k2, a2) = spawned.calls
    (page, content), = spawned.pages
    assert (k1, a1) == ("run", ["/usr/bin/osascript"]) and (k2, a2) == ("Popen", ["/usr/bin/open", page])
    assert html.escape(URL, quote=True) in content and _leftovers(str(home)) == []


def test_no_test_starts_a_real_browser_or_a_process_from_sign_in_code(tmp_path):
    """review #3379 S2 (tests/conftest.py): webbrowser.open* and os.startfile never run for real in a test, and no
    real process starts while sign-in or browser code is on the stack. Outside that code a test may still start one."""
    import subprocess

    def _browser_open(start):   # named like the sign-in code the guard looks for
        start()
    for start in (lambda: subprocess.Popen(["true"]), lambda: subprocess.run(["true"]), lambda: os.system("true"),
                  lambda: os.execv("/bin/true", ["true"])):
        with pytest.raises(pytest.fail.Exception):
            _browser_open(start)
    for start in (lambda: os.startfile("x"), lambda: webbrowser.open("https://h.example/")):
        with pytest.raises(pytest.fail.Exception):
            start()
    assert subprocess.run(["true"]).returncode == 0          # elsewhere: untouched
    assert isinstance(subprocess.Popen(["true"]), subprocess.Popen) and issubclass(subprocess.Popen, object)


def test_the_mesh_pairing_login_keeps_its_link_off_the_command_line_too(monkeypatch, tmp_path, home, spawned):
    _platform(monkeypatch, "linux-xdg", tmp_path)

    def fake_http(method, host, path, token=None, body=None, **kw):
        if path == "/auth/cli/start":
            return 200, {"login_url": URL, "code": CODE, "expires_in": 600, "user_code": "AAAA-BBBB"}
        return 200, {"token": "a4sx_k_x"}
    monkeypatch.setattr(amdx, "_http", fake_http)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    assert amdx._mesh_device_login("h.example", {}, False)["token"] == "a4sx_k_x"
    assert spawned.pages and spawned.calls
    _assert_no_code_in_argv(spawned)
    assert _leftovers(str(home)) == []


# --- the page ----------------------------------------------------------------------------------------------------

def test_the_page_is_0600_in_a_0700_dir_and_holds_only_the_escaped_link(monkeypatch, tmp_path, home):
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    path = amdx._login_redirect_file(URL)
    try:
        d = os.path.dirname(path)
        assert os.path.dirname(d) == str(home) and amdx.LOGIN_REDIRECT_NAME_RE.fullmatch(os.path.basename(d))
        _assert_private(path)
        assert os.listdir(d) == [amdx.LOGIN_REDIRECT_FILE]
        content = open(path, encoding="utf-8").read()
        assert html.escape(URL, quote=True) in content
        assert URL not in content and "<script" not in content.lower()
    finally:
        amdx._login_redirect_cleanup()
    assert not os.path.exists(path) and _leftovers(str(home)) == []


def test_a_link_planted_at_the_page_path_is_never_followed(monkeypatch, tmp_path, home):
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    target = tmp_path / "victim"
    target.write_text("keep")
    d = tmp_path / "d"
    d.mkdir(mode=0o700)
    os.symlink(target, d / amdx.LOGIN_REDIRECT_FILE)
    with pytest.raises(OSError):
        amdx._login_redirect_write(str(d), URL)
    assert target.read_text() == "keep"
    # and through the whole helper: the link appears right after the dir was made
    real = amdx.pf_mkdir_private

    def mk_and_plant(p):
        real(p)
        os.symlink(target, os.path.join(p, amdx.LOGIN_REDIRECT_FILE))
    monkeypatch.setattr(amdx, "pf_mkdir_private", mk_and_plant)
    assert amdx._login_redirect_file(URL) is None
    assert target.read_text() == "keep" and _leftovers(str(home)) == []


@pytest.mark.parametrize("how", ["exception", "ctrl-c", "timeout"])
def test_the_page_goes_when_the_sign_in_fails(monkeypatch, tmp_path, home, spawned, how):
    _platform(monkeypatch, "linux-xdg", tmp_path)
    monkeypatch.setattr(amdx, "_LOGIN_MAX_RESTARTS", 0)

    def poll():
        assert len(_leftovers(str(home))) == 1     # the page exists while the sign-in waits
        if how == "exception":
            raise RuntimeError("boom")
        if how == "ctrl-c":
            raise KeyboardInterrupt
        return 404, {}
    with pytest.raises(RuntimeError if how == "exception" else SystemExit):
        _login(monkeypatch, tmp_path, poll=poll)
    assert spawned.pages
    assert _leftovers(str(home)) == []


def test_a_browser_that_did_not_start_leaves_no_page_and_the_pairing_is_printed(monkeypatch, tmp_path, home,
                                                                              capsys):
    _platform(monkeypatch, "linux-xdg", tmp_path)

    def boom(*a, **k):
        raise OSError("no")
    monkeypatch.setattr(subprocess, "Popen", boom)
    rc, _calls = _login(monkeypatch, tmp_path)
    out = capsys.readouterr().out
    assert rc == 0 and "the browser could not be opened" in out and "/auth/cli/d/AAAA-BBBB" in out
    assert _leftovers(str(home)) == []


# --- the sweep of a killed run's pages ---------------------------------------------------------------------------

def _stale(parent, hexpart, age=amdx.LOGIN_REDIRECT_STALE_S + 60):
    d = os.path.join(parent, amdx.LOGIN_REDIRECT_PREFIX + hexpart)
    os.mkdir(d, 0o700)
    with open(os.path.join(d, amdx.LOGIN_REDIRECT_FILE), "w") as f:
        f.write("old")
    t = time.time() - age
    os.utime(d, (t, t))
    return d


def test_the_sweep_removes_only_real_dirs_of_ours(monkeypatch, tmp_path, home):
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    ours = _stale(str(home), "0" * 16)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / amdx.LOGIN_REDIRECT_FILE).write_text("keep")
    link = home / (amdx.LOGIN_REDIRECT_PREFIX + "1" * 16)
    os.symlink(elsewhere, link)
    a_file = home / (amdx.LOGIN_REDIRECT_PREFIX + "2" * 16)
    a_file.write_text("keep")
    other_name = home / (amdx.LOGIN_REDIRECT_PREFIX + "mine")
    other_name.mkdir()
    (other_name / amdx.LOGIN_REDIRECT_FILE).write_text("keep")
    amdx._login_redirect_sweep()
    assert not os.path.exists(ours)
    assert os.path.islink(link) and (elsewhere / amdx.LOGIN_REDIRECT_FILE).read_text() == "keep"
    assert a_file.read_text() == "keep" and (other_name / amdx.LOGIN_REDIRECT_FILE).read_text() == "keep"


def test_the_sweep_never_removes_a_dir_another_account_owns(monkeypatch, tmp_path, home):
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    foreign = _stale(str(home), "3" * 16)
    if os.geteuid() == 0:
        os.chown(foreign, 65534, 65534)
    else:
        real = os.getuid()
        monkeypatch.setattr(os, "getuid", lambda: real + 4242)
    amdx._login_redirect_sweep()
    assert os.path.isfile(os.path.join(foreign, amdx.LOGIN_REDIRECT_FILE))


def test_the_sweep_runs_at_the_start_of_every_sign_in(monkeypatch, tmp_path, home, spawned):
    _platform(monkeypatch, "linux-xdg", tmp_path)
    old = _stale(str(home), "4" * 16)
    assert _login(monkeypatch, tmp_path)[0] == 0
    assert not os.path.exists(old)


def test_the_windows_sweep_checks_the_owner_sid(monkeypatch, tmp_path, home, win):
    t = str(tmp_path / "temp")
    ours, foreign = _stale(t, "5" * 16), _stale(t, "6" * 16)
    win.acls[os.path.abspath(foreign)] = ("S-1-5-21-1111111111-2222222222-3333333333-1002", [])
    amdx._login_redirect_sweep()
    assert not os.path.exists(ours) and os.path.isdir(foreign)


def test_the_page_is_byte_for_byte_the_go_client_s(monkeypatch, tmp_path, home):
    """#3370 parity, text texts-3353-1: LF endings, html.escape(quote=True), one trailing newline."""
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    path = amdx._login_redirect_file('https://h.example/auth/cli/choose?code=a&b="c"<d>')
    try:
        with open(path, "rb") as f:
            got = f.read()
    finally:
        amdx._login_redirect_cleanup()
    u = "https://h.example/auth/cli/choose?code=a&amp;b=&quot;c&quot;&lt;d&gt;"
    assert got == (
        b'<!DOCTYPE html>\n'
        b'<html><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">\n'
        b'<meta http-equiv="refresh" content="0; url=' + u.encode() + b'">\n'
        b'<title>a4sx sign-in</title></head>\n'
        b'<body><a href="' + u.encode() + b'">Continue to the a4sx sign-in</a></body></html>\n')


def test_a_page_that_is_not_0600_fails_the_privacy_check(monkeypatch, tmp_path, home):
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    path = amdx._login_redirect_file(URL)
    try:
        _assert_private(path)
        os.chmod(path, 0o644)
        with pytest.raises(AssertionError):
            _assert_private(path)
    finally:
        amdx._login_redirect_cleanup()


def test_a_fresh_page_of_another_sign_in_survives_the_sweep(monkeypatch, tmp_path, home, spawned):
    """Two sign-ins at once: the second never removes the first one's page while it is in use."""
    _platform(monkeypatch, "linux-xdg", tmp_path)
    other = _stale(str(home), "7" * 16, age=60)
    old = _stale(str(home), "8" * 16)
    assert _login(monkeypatch, tmp_path)[0] == 0
    assert os.path.isfile(os.path.join(other, amdx.LOGIN_REDIRECT_FILE)) and not os.path.exists(old)


@pytest.mark.parametrize("name", ["SIGTERM", "SIGHUP"])
def test_the_page_goes_when_the_sign_in_is_terminated(monkeypatch, tmp_path, home, spawned, name):
    import signal
    sig = getattr(signal, name)
    _platform(monkeypatch, "linux-xdg", tmp_path)
    before = signal.signal(sig, signal.SIG_DFL)
    try:
        def poll():
            assert len(_leftovers(str(home))) == 1
            handler = signal.getsignal(sig)
            assert callable(handler)            # the sign-in turned the signal into SystemExit
            handler(sig, None)
        with pytest.raises(SystemExit) as e:
            _login(monkeypatch, tmp_path, poll=poll)
        assert e.value.code == 128 + sig
        assert _leftovers(str(home)) == [] and spawned.pages
        assert signal.getsignal(sig) == signal.SIG_DFL     # and handed back afterwards
    finally:
        signal.signal(sig, before)


def test_an_ignored_sighup_stays_ignored(monkeypatch, tmp_path, home, spawned):
    import signal
    _platform(monkeypatch, "linux-xdg", tmp_path)
    before = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        seen = []

        def poll():
            seen.append(signal.getsignal(signal.SIGHUP))
            return 200, {"session": "ge_sess_test"}
        assert _login(monkeypatch, tmp_path, poll=poll)[0] == 0
        assert seen == [signal.SIG_IGN]
    finally:
        signal.signal(signal.SIGHUP, before)


def _qrencode_here(monkeypatch):
    import shutil
    real = shutil.which
    monkeypatch.setattr(shutil, "which",
                        lambda n, *a, **k: "/usr/bin/qrencode" if n == "qrencode" else real(n, *a, **k))


@pytest.mark.parametrize("short", [True, False])
def test_the_qr_code_gets_the_link_on_stdin_on_the_no_browser_path(monkeypatch, tmp_path, home, spawned, short):
    """qrencode reads the text from stdin; with no short link from the server that text is the full login link."""
    _qrencode_here(monkeypatch)
    calls = []

    def fake_http(method, host, path, token=None, body=None, **kw):
        calls.append(path)
        if path == "/auth/cli/start":
            r = {"login_url": URL, "code": CODE, "expires_in": 600, "user_code": "AAAA-BBBB"}
            if short:
                r["short_url"] = f"https://h.example/auth/cli/d/{CODE}"   # even a short link that held the code
            return 200, r
        if path.startswith("/auth/cli/poll"):
            return 200, {"session": "ge_sess_test"}
        return 200, {}
    _login_setup(monkeypatch, tmp_path, fake_http)
    rc = amdx.cmd_login(types.SimpleNamespace(base="h.example", token=None, provider=None, no_browser=True))
    assert rc == 0
    qr = [argv for kind, argv in spawned.calls if argv and argv[0].endswith("qrencode")]
    assert qr == [["/usr/bin/qrencode", "-t", "UTF8", "-m", "1"]]
    assert CODE in spawned.stdin[0]                     # the text went in on stdin
    _assert_no_code_in_argv(spawned)
    assert spawned.pages == [] and _leftovers(str(home)) == []


def test_a_page_that_cannot_be_made_never_puts_the_link_on_a_command_line(monkeypatch, tmp_path, home, spawned,
                                                                          capsys):
    """No page, no browser: the pairing is printed (short link, QR code on stdin), never the link in argv."""
    _platform(monkeypatch, "linux-xdg", tmp_path)
    _qrencode_here(monkeypatch)

    def no_dir(p):
        raise PermissionError(13, "denied", p)
    monkeypatch.setattr(amdx, "pf_mkdir_private", no_dir)
    rc, _calls = _login(monkeypatch, tmp_path)
    assert rc == 0
    out = capsys.readouterr().out
    assert "the browser could not be opened" in out and "/auth/cli/d/AAAA-BBBB" in out
    assert [argv[0] for _k, argv in spawned.calls] == ["/usr/bin/qrencode"]   # no browser of any kind started
    _assert_no_code_in_argv(spawned)


@pytest.mark.parametrize("bad", ["symlink", "reparse", "not-ours", "relative", "unresolved", "other-name", "gone"])
def test_windows_refuses_anything_but_our_real_page_and_prints_the_pairing(monkeypatch, tmp_path, home, spawned,
                                                                           win, bad):
    """Checked just before the spawn; anything else is refused: nothing starts, and the link
    never goes on a command line."""
    _platform(monkeypatch, "win-explorer", tmp_path)
    page = amdx._login_redirect_file(URL)
    try:
        d = os.path.dirname(page)
        arg = page
        if bad == "symlink":
            os.unlink(page)
            target = tmp_path / "elsewhere.html"
            target.write_text("x")
            os.symlink(target, page)
        elif bad == "reparse":
            real_lstat = os.lstat

            class St:
                def __init__(self, st):
                    self._st = st
                    self.st_file_attributes = 0x400

                def __getattr__(self, n):
                    return getattr(self._st, n)
            monkeypatch.setattr(os, "lstat", lambda p, *a, **k: St(real_lstat(p, *a, **k)) if p == page
                                else real_lstat(p, *a, **k))
        elif bad == "not-ours":
            amdx._LOGIN_REDIRECT_DIRS.remove(d)
        elif bad == "relative":
            arg = os.path.relpath(page)
        elif bad == "unresolved":
            arg = os.path.join(d, "..", os.path.basename(d), amdx.LOGIN_REDIRECT_FILE)
        elif bad == "other-name":
            arg = os.path.join(d, "other.html")
            open(arg, "w").close()
        elif bad == "gone":
            os.unlink(page)
        assert amdx._browser_open_win(arg, URL) is False
        assert spawned.calls == []
    finally:
        if bad == "not-ours":
            amdx._LOGIN_REDIRECT_DIRS.append(d)
        for n in os.listdir(d):
            os.unlink(os.path.join(d, n))
        amdx._login_redirect_cleanup()


def test_a_windows_page_that_fails_the_check_falls_back_to_the_printed_pairing(monkeypatch, tmp_path, home, spawned,
                                                                               win, capsys):
    _platform(monkeypatch, "win-explorer", tmp_path)
    monkeypatch.setattr(amdx, "_login_redirect_page_ok", lambda p: False)
    monkeypatch.setattr(amdx, "_qr_lines", lambda text: [])   # shutil.which can't run under the Windows stand-in
    rc, _calls = _login(monkeypatch, tmp_path)
    out = capsys.readouterr().out
    assert rc == 0 and "the browser could not be opened" in out and "/auth/cli/d/AAAA-BBBB" in out
    assert spawned.calls == []


# --- review #3379: pins for the mutants that survived ------------------------------------

def test_the_applescript_string_escapes_a_backslash_and_a_quote(monkeypatch, spawned):
    assert amdx._browser_osascript('https://h.example/a\\b"c') is True
    assert spawned.calls == [("run", ["/usr/bin/osascript"])]
    assert spawned.stdin == ['open location "https://h.example/a%5Cb%22c"']


def test_an_osascript_that_times_out_may_have_opened_it_and_nothing_opens_it_again(monkeypatch, tmp_path, home,
                                                                                   spawned):
    import subprocess

    def slow(args, *a, **kw):
        spawned.add("run", args)
        raise subprocess.TimeoutExpired(args, kw.get("timeout"))
    monkeypatch.setattr(subprocess, "run", slow)
    _platform(monkeypatch, "darwin", tmp_path)
    assert amdx._browser_open(URL) is True
    assert spawned.calls == [("run", ["/usr/bin/osascript"])] and spawned.pages == [] and _leftovers(str(home)) == []


def test_the_sweep_age_is_two_hours(monkeypatch, tmp_path, home):
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    assert amdx.LOGIN_REDIRECT_STALE_S == 2 * 60 * 60
    young = _stale(str(home), "a" * 16, age=amdx.LOGIN_REDIRECT_STALE_S - 120)
    old = _stale(str(home), "b" * 16, age=amdx.LOGIN_REDIRECT_STALE_S + 120)
    amdx._login_redirect_sweep()
    assert os.path.isdir(young) and not os.path.exists(old)


def test_the_sweep_never_removes_a_reparse_point(monkeypatch, tmp_path, home):
    """A junction before Python 3.12 lstat's as a dir: its reparse-point attribute keeps it."""
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    junction = _stale(str(home), "c" * 16)
    real_lstat = os.lstat

    class St:
        def __init__(self, st):
            self._st = st
            self.st_file_attributes = 0x400

        def __getattr__(self, n):
            return getattr(self._st, n)
    monkeypatch.setattr(os, "lstat", lambda p, *a, **k: St(real_lstat(p, *a, **k)) if p == junction
                        else real_lstat(p, *a, **k))
    amdx._login_redirect_sweep()
    assert os.path.isfile(os.path.join(junction, amdx.LOGIN_REDIRECT_FILE))


@pytest.mark.parametrize("flow", ["login", "mesh"])
def test_the_page_is_gone_before_the_signal_handlers_go_back(monkeypatch, tmp_path, home, spawned, flow):
    """A SIGTERM after the handlers are restored would end the run before its `finally`: so the page goes first."""
    _platform(monkeypatch, "linux-xdg", tmp_path)
    at_restore = []
    monkeypatch.setattr(amdx, "_login_signals_raise", lambda: lambda: at_restore.append(_leftovers(str(home))))
    if flow == "login":
        assert _login(monkeypatch, tmp_path)[0] == 0
    else:
        def fake_http(method, host, path, token=None, body=None, **kw):
            if path == "/auth/cli/start":
                return 200, {"login_url": URL, "code": CODE, "expires_in": 600, "user_code": "AAAA-BBBB"}
            return 200, {"token": "a4sx_k_x"}
        monkeypatch.setattr(amdx, "_http", fake_http)
        monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
        amdx._mesh_device_login("h.example", {}, False)
    assert spawned.pages and at_restore == [[]]


def test_xdg_settings_never_runs_in_a_test():
    """review #3379: webbrowser asks xdg-settings for the default browser on a desktop; the suite stubs it."""
    import subprocess
    with pytest.raises(FileNotFoundError):
        subprocess.check_output(["xdg-settings", "get", "default-web-browser"])


def test_every_cli_copy_says_not_wsl_unless_a_test_says_so():
    assert amdx._browser_wsl() is False


# --- the one Windows command-line rule set shared with the Go client (#3370) --------------------------------------
# tests/fixtures/win_browser_cmdlines.json is a byte-identical copy of the Go client's
# ipcproxy-go/internal/logincmd/testdata/win_browser_cmdlines.json (#3370): one table, never a second one.
import pathlib as _pathlib  # noqa: E402

_REPO = _pathlib.Path(__file__).resolve().parents[1]
_SHARED_TABLE = _REPO / "tests" / "fixtures" / "win_browser_cmdlines.json"
_GO_TABLE = _REPO / "ipcproxy-go" / "internal" / "logincmd" / "testdata" / "win_browser_cmdlines.json"


def _shared_rows():
    import json
    return json.loads(_SHARED_TABLE.read_text(encoding="utf-8"))["rows"]


SHARED_ROWS = _shared_rows()


def test_the_shared_table_is_the_go_client_s_byte_for_byte():
    if not _GO_TABLE.exists():
        pytest.skip("the Go client's table isn't in this tree yet (#3370)")
    assert _SHARED_TABLE.read_bytes() == _GO_TABLE.read_bytes()


def test_the_shared_table_covers_every_agreed_rule():
    rules = {r["rule"].split(":")[0] for r in SHARED_ROWS if r.get("rule")}
    assert rules >= {"1", "2", "3", "4", "page", "env", "%"} and any(r["line"] != "refused" for r in SHARED_ROWS)
    assert len(SHARED_ROWS) >= 66


@pytest.mark.parametrize("row", SHARED_ROWS, ids=[f"{i:02d}" for i in range(len(SHARED_ROWS))])
def test_the_shared_windows_command_line_table(monkeypatch, row):
    """Every row of the shared table (every exe counts as an existing regular file; "refused": doesn't resolve). A row
    where Python differs is a bug on one side: never adjust the table here."""
    monkeypatch.setattr(amdx, "_win_regular_file", lambda p: True)
    got = amdx._win_browser_cmdline(row["template"], row["page"])
    assert (got[1] if got else "refused") == row["line"]


@pytest.mark.parametrize("with_token", [True, False])
def test_cmd_login_passes_have_poll_token(monkeypatch, tmp_path, home, with_token):
    """review #3379 S-r4-1 / #3383: cmd_login passes have_poll_token=True iff the server issued a poll_token."""
    seen = []
    monkeypatch.setattr(amdx, "_no_browser_reason", lambda force=False: None)
    monkeypatch.setattr(amdx, "_browser_open", lambda url, have_poll_token=False: seen.append(have_poll_token) or True)

    def fake_http(method, host, path, token=None, body=None, **kw):
        if path == "/auth/cli/start":
            resp = {"login_url": URL, "code": CODE, "expires_in": 600,
                    "short_url": "https://h.example/auth/cli/d/AAAA-BBBB", "user_code": "AAAA-BBBB"}
            if with_token:
                resp["poll_token"] = "pt_" + "x" * 32
            return 200, resp
        if path.startswith("/auth/cli/poll"):
            return 200, {"session": "ge_sess_test"}
        return 200, {}
    _login_setup(monkeypatch, tmp_path, fake_http)
    amdx.cmd_login(types.SimpleNamespace(base="h.example", token=None, provider=None, no_browser=False))
    assert seen == [with_token]


@pytest.mark.parametrize("with_token", [True, False])
def test_mesh_pairing_passes_have_poll_token(monkeypatch, tmp_path, home, with_token):
    """review #3379 N1 / #3383: mesh pairing passes have_poll_token=True iff the server issued a poll_token."""
    seen = []
    monkeypatch.setattr(amdx, "_no_browser_reason", lambda force=False: None)
    monkeypatch.setattr(amdx, "_browser_open", lambda url, have_poll_token=False: seen.append(have_poll_token) or True)

    def fake_http(method, host, path, token=None, body=None, **kw):
        if path == "/auth/cli/start":
            resp = {"login_url": URL, "code": CODE, "expires_in": 600, "user_code": "AAAA-BBBB"}
            if with_token:
                resp["poll_token"] = "pt_" + "x" * 32
            return 200, resp
        return 200, {"token": "a4sx_k_x"}
    monkeypatch.setattr(amdx, "_http", fake_http)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    amdx._mesh_device_login("h.example", {}, False)
    assert seen == [with_token]


# --- review #3379 S1: a mesh confirm link's page never stays behind ----------------------------------------------
CONFIRM = "https://h.example/meshes/confirm/int_0123456789abcdef"


def _confirm_run(monkeypatch, tmp_path):
    """A mesh command that opened a confirm link: its exit hook (captured instead of registered with atexit)."""
    import atexit
    _platform(monkeypatch, "linux-xdg", tmp_path)
    at_exit = []
    monkeypatch.setattr(atexit, "register", lambda fn, *a, **k: at_exit.append(fn) or fn)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: pytest.fail("the run waited at exit"))
    return at_exit


def test_a_quick_mesh_command_leaves_its_confirm_page_and_never_waits(monkeypatch, tmp_path, home, spawned):
    """A run that ends right after the open leaves the page (a browser may still be starting) for
    the next sweep, and ends at once."""
    import signal
    at_exit = _confirm_run(monkeypatch, tmp_path)
    before = signal.signal(signal.SIGTERM, signal.SIG_DFL)
    try:
        t0 = time.monotonic()
        assert amdx._mesh_open_url(CONFIRM, False) is True
        assert amdx._mesh_open_url(CONFIRM, False) is True        # a second link: still one exit hook
        assert at_exit == [amdx._login_redirect_at_exit]
        assert signal.getsignal(signal.SIGTERM) == signal.SIG_DFL       # N8: no handler stays for the run
        at_exit[0]()                                              # the run ends
        assert time.monotonic() - t0 < amdx.LOGIN_REDIRECT_GRACE_S / 5
        assert len(_leftovers(str(home))) == 2                    # left for the sweep
        assert signal.getsignal(signal.SIGTERM) == signal.SIG_DFL and amdx._LOGIN_REDIRECT_LATER == []
        assert amdx._LOGIN_REDIRECT_DIRS == []
    finally:
        signal.signal(signal.SIGTERM, before)
    _assert_no_code_in_argv(spawned)


def test_a_long_running_mesh_command_removes_its_confirm_page_at_the_end(monkeypatch, tmp_path, home, spawned):
    at_exit = _confirm_run(monkeypatch, tmp_path)
    assert amdx._mesh_open_url(CONFIRM, False) is True
    amdx._LOGIN_REDIRECT_LATER[0] -= amdx.LOGIN_REDIRECT_GRACE_S + 1   # it ran on (a --wait poll) past the grace
    at_exit[0]()
    assert _leftovers(str(home)) == [] and amdx._LOGIN_REDIRECT_LATER == []


def test_a_left_confirm_page_goes_with_a_later_sweep(monkeypatch, tmp_path, home, spawned):
    at_exit = _confirm_run(monkeypatch, tmp_path)
    assert amdx._mesh_open_url(CONFIRM, False) is True
    at_exit[0]()
    d, = _leftovers(str(home))
    amdx._login_redirect_sweep()
    assert _leftovers(str(home)) == [d]                           # young: a browser may still want it
    t = time.time() - amdx.LOGIN_REDIRECT_STALE_S - 60
    os.utime(d, (t, t))
    amdx._login_redirect_sweep()                                  # a later sign-in's
    assert _leftovers(str(home)) == []


def test_a_mesh_confirm_page_whose_browser_did_not_start_goes_at_once(monkeypatch, tmp_path, home):
    import subprocess
    _platform(monkeypatch, "linux-xdg", tmp_path)

    def boom(*a, **k):
        raise OSError("no")
    monkeypatch.setattr(subprocess, "Popen", boom)
    assert amdx._mesh_open_url(CONFIRM, False) is False
    assert _leftovers(str(home)) == [] and amdx._LOGIN_REDIRECT_LATER == []


def test_a_mesh_confirm_open_leaves_the_signal_handlers_alone(monkeypatch, tmp_path, home, spawned):
    """review #3379 N8: no SIGTERM/SIGHUP mapping for the rest of the run: a signal ends it as it always did, and the
    page it leaves is the next sweep's (only clutter in the person's own 0700 dir)."""
    import signal
    _confirm_run(monkeypatch, tmp_path)
    before = {sig: signal.signal(sig, signal.SIG_DFL) for sig in (signal.SIGTERM, signal.SIGHUP)}
    try:
        assert amdx._mesh_open_url(CONFIRM, False) is True
        assert all(signal.getsignal(sig) == signal.SIG_DFL for sig in before)
    finally:
        for sig, h in before.items():
            signal.signal(sig, h)


# --- review #3379 S2: the sweep is never recursive (Go GM12) -----------------------------------------------------
def test_the_sweep_never_empties_a_dir_by_force(monkeypatch, tmp_path, home):
    """A stale dir of ours holding anything unexpected: its page goes, everything else (a file, a subdir, a link in
    it) stays, and so does the dir (as the Go client's sweep: GM12)."""
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    crowded = _stale(str(home), "d" * 16)
    (_pathlib.Path(crowded) / "notes.txt").write_text("mine")
    sub = _pathlib.Path(crowded) / "sub"
    sub.mkdir()
    target = tmp_path / "target"
    target.mkdir()
    (target / "keep").write_text("k")
    os.symlink(target, sub / "into")
    t = time.time() - amdx.LOGIN_REDIRECT_STALE_S - 120
    os.utime(crowded, (t, t))
    amdx._login_redirect_sweep()
    assert not os.path.exists(os.path.join(crowded, amdx.LOGIN_REDIRECT_FILE))
    assert (_pathlib.Path(crowded) / "notes.txt").read_text() == "mine" and os.path.islink(sub / "into")
    assert (target / "keep").read_text() == "k"
