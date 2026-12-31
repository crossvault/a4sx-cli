"""CLI 0.59.163, two UX fixes.

(a) `a4sx login`: on a Linux desktop the browser starts through xdg-open, detached, with its stdin, stdout and stderr
on /dev/null. Python's webbrowser started xdg-open with our terminal's fds, and on Ubuntu 26.04 the browser's snap,
AppArmor and DRM warnings landed there and read like a failed sign-in. macOS, Windows, WSL and a person's $BROWSER
keep Python's webbrowser; the printed URL stays.

(b) `a4sx cell diagnose`: when messages flow and every proxy error is older than the list the proxy took since, the
errors are said to be earlier ones, not shown as if current.
"""
from __future__ import annotations

import pathlib
import subprocess
import time
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_login_quiet_diag", cache=False)

MESH = "msh_diag0001"
ME = "ins_" + "a" * 32


# --- (a) the browser ---------------------------------------------------------------------------------------------

class _FakePopen:
    calls: list = []

    def __init__(self, argv, **kw):
        type(self).calls.append((argv, kw))

    def wait(self, timeout=None):
        return 0


@pytest.fixture
def popen(monkeypatch):
    _FakePopen.calls = []
    monkeypatch.setattr(subprocess, "Popen", _FakePopen)
    return _FakePopen.calls


@pytest.fixture
def no_webbrowser(monkeypatch):
    import webbrowser
    monkeypatch.setattr(webbrowser, "open", lambda url, *a, **k: pytest.fail("webbrowser.open was used"))


@pytest.fixture(autouse=True)
def _home(monkeypatch, tmp_path):
    """#3353: the redirect page goes into the person's home; a test's own here."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    monkeypatch.setattr(amdx, "_browser_wsl", lambda: False)
    yield
    amdx._login_redirect_cleanup()


def test_linux_desktop_starts_xdg_open_detached_and_silent(monkeypatch, popen, no_webbrowser, tmp_path):
    monkeypatch.setattr(amdx, "_xdg_open_path", lambda: "/usr/bin/xdg-open")
    monkeypatch.setenv("A4SX_SESSION", "sess-secret")
    assert amdx._browser_open("https://h.example/auth/cli/choose?code=c1") is True
    (argv, kw), = popen
    assert argv[0] == "/usr/bin/xdg-open" and len(argv) == 2      # #3353: the redirect page's path, never the link
    assert argv[1].startswith(str(tmp_path / "a4sx-login-")) and argv[1].endswith("/login.html")
    assert kw["stdin"] is subprocess.DEVNULL and kw["stdout"] is subprocess.DEVNULL
    assert kw["stderr"] is subprocess.DEVNULL
    assert kw["start_new_session"] is True and kw["close_fds"] is True
    assert kw["env"] is not None and "A4SX_SESSION" not in kw["env"]   # the person's env, less a4sx's own


def test_xdg_open_that_cannot_start_is_a_browser_that_did_not_open(monkeypatch, no_webbrowser):
    monkeypatch.setattr(amdx, "_xdg_open_path", lambda: "/usr/bin/xdg-open")

    def boom(*a, **k):
        raise OSError("ENOENT")
    monkeypatch.setattr(subprocess, "Popen", boom)
    assert amdx._browser_open("https://h.example/") is False


def test_macos_hands_the_link_to_osascript_on_stdin(monkeypatch, popen):
    """#3353, review #3379 B1: osascript with the link on stdin, no webbrowser fallback chain."""
    monkeypatch.setattr(amdx.sys, "platform", "darwin")
    monkeypatch.delenv("BROWSER", raising=False)   # a Mac without $BROWSER (the test isolation sets one, #3381)
    ran = []
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: ran.append((argv, k.get("input")))
                        or subprocess.CompletedProcess(argv, 0, "", ""))
    assert amdx._xdg_open_path() is None
    assert amdx._browser_open("https://h.example/") is True
    assert ran == [(["/usr/bin/osascript"], 'open location "https://h.example/"')] and popen == []


def test_a_person_s_own_browser_variable_keeps_python_s_webbrowser(monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    monkeypatch.setenv("BROWSER", "firefox")
    assert amdx._xdg_open_path() is None


def test_linux_without_browser_variable_takes_xdg_open_from_path(monkeypatch):
    import shutil
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    monkeypatch.delenv("BROWSER", raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: "/opt/bin/" + name)
    real_open = open

    def fake_open(path, *a, **k):
        if path == "/proc/sys/kernel/osrelease":
            raise OSError("none")
        return real_open(path, *a, **k)
    monkeypatch.setattr("builtins.open", fake_open)
    assert amdx._xdg_open_path() == "/opt/bin/xdg-open"


def _login(monkeypatch, tmp_path):
    def fake_http(method, host, path, token=None, body=None, **kw):
        if path == "/auth/cli/start":
            return 200, {"login_url": f"https://{host}/auth/cli/choose?code=c", "code": "c", "expires_in": 5,
                         "short_url": f"https://{host}/auth/cli/d/AAAA-BBBB", "user_code": "AAAA-BBBB"}
        if path.startswith("/auth/cli/poll"):
            return 200, {"session": "ge_sess_test"}
        return 200, {}
    monkeypatch.setattr(amdx, "_http", fake_http)
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path))
    monkeypatch.setattr(amdx, "LIB_FILE", str(tmp_path / "library.json"))
    monkeypatch.setattr(amdx, "_save_session", lambda s: None)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    monkeypatch.setattr(amdx, "_no_browser_reason", lambda force=False: None)
    monkeypatch.setattr(amdx, "_xdg_open_path", lambda: "/usr/bin/xdg-open")
    return amdx.cmd_login(types.SimpleNamespace(base="h.example", token=None, provider=None))


def test_login_opens_through_the_silent_path_and_still_prints_the_url(monkeypatch, tmp_path, capsys, popen,
                                                                      no_webbrowser):
    assert _login(monkeypatch, tmp_path) == 0
    (argv, _kw), = popen
    assert argv[0] == "/usr/bin/xdg-open" and argv[1].endswith("/login.html")    # #3353: never the link itself
    assert "https://h.example/auth/cli/choose?code=c" in capsys.readouterr().out   # the URL fallback stays


def test_login_whose_browser_did_not_start_falls_back_to_the_short_link(monkeypatch, tmp_path, capsys,
                                                                         no_webbrowser):
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(OSError("no")))
    assert _login(monkeypatch, tmp_path) == 0
    out = capsys.readouterr().out
    assert "the browser could not be opened" in out and "/auth/cli/d/AAAA-BBBB" in out


# --- (b) diagnose: earlier errors ----------------------------------------------------------------------------------

def _doc(list_at: int, errors: list, **mesh) -> dict:
    return {"v": 1, "agent": "desk", "cli": amdx.__version__,
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "launch": {"cell": "desk", "mesh_id": MESH, "mesh_name": "my-mesh", "tier": "sandbox"},
            "meshes": [{"mesh_id": MESH, "instance_id": ME, "peers": [{"name": "laptop", "link": "relay"}],
                        "other_sessions": 0, "deliveries": [], "list_fresh": True, "list_at": list_at,
                        "traffic": "open", "publish": {"published": True}, **mesh}],
            "errors": errors}


def _hm(t: int) -> str:
    return time.strftime("%H:%M:%SZ", time.gmtime(t))


def test_errors_before_messages_flow_again_are_said_to_be_earlier():
    now = int(time.time())
    errs = [{"t": now - 600, "ev": "registry_error", "code": "pop_invalid"},
            {"t": now - 500, "ev": "mint_failed", "code": "member_token_invalid"}]
    text = "\n".join(amdx._cell_diag_report(_doc(now - 60, errs), None, True))
    assert "messages flow" in text
    assert f"no proxy errors since the registry's last list at {_hm(now - 60)}, and messages flow; earlier errors " \
           "(codes only):" in text
    assert "last proxy errors (codes only):" not in text
    assert "code=pop_invalid" in text and "code=member_token_invalid" in text   # still listed, as earlier ones


def test_an_error_after_the_last_list_is_a_last_error_as_before():
    now = int(time.time())
    errs = [{"t": now - 600, "ev": "registry_error", "code": "pop_invalid"},
            {"t": now - 10, "ev": "registry_error", "code": "pop_invalid"}]
    text = "\n".join(amdx._cell_diag_report(_doc(now - 60, errs), None, True))
    assert "last proxy errors (codes only):" in text and "earlier errors" not in text


@pytest.mark.parametrize("held", [{"list_fresh": False}, {"publish": {"published": True, "auth_error": "pop_invalid"}},
                                  {"list_at": None}])
def test_when_messages_do_not_flow_the_errors_are_last_errors_as_before(held):
    now = int(time.time())
    errs = [{"t": now - 600, "ev": "registry_error", "code": "pop_invalid"}]
    text = "\n".join(amdx._cell_diag_report(_doc(errors=errs, **{"list_at": now - 60, **held}), None, True))
    assert "last proxy errors (codes only):" in text and "earlier errors" not in text


def test_no_errors_is_none_as_before():
    now = int(time.time())
    text = "\n".join(amdx._cell_diag_report(_doc(now - 60, []), None, True))
    assert "last proxy errors: none since this cell started" in text


def test_the_earlier_errors_text_is_cell01s_verbatim():
    """The text exactly, with its stamp on the line above."""
    assert amdx.CELL_TEXT_DIAG_ERRORS_EARLIER == (
        "no proxy errors since the registry's last list at {when}, and messages flow; earlier errors (codes only):")
    src = (ROOT / "cli" / "amdx.py").read_text("utf-8")
    mark = "# tester-approved (cell01, 2026-12-16), verbatim — a4sx msg 440396f2\n"
    assert src.count(mark + "CELL_TEXT_DIAG_ERRORS_EARLIER = (") == 1
    assert "PENDING cell01" not in src


@pytest.mark.parametrize("b", [
    {"list_fresh": False},                                        # paused: no fresh list since list_at
    {"list_fresh": False, "list_at": None},                       # no list at all yet
    {"list_fresh": None, "registry": "warming"},                  # the server is starting up
    {"list_fresh": None, "registered": False},                    # not registered yet
], ids=["paused", "no_list", "warming", "unregistered"])
def test_one_mesh_flowing_and_another_held_keeps_the_last_errors_heading(b):
    """Review B1 of #3155: every mesh must flow; a held mesh's errors are never shown as earlier ones."""
    now = int(time.time())
    errs = [{"t": now - 600, "ev": "registry_error", "code": "pop_invalid"}]
    doc = _doc(now - 60, errs)
    other = {**doc["meshes"][0], "mesh_id": "msh_diag0002", "list_at": now - 60, "registry_at": now - 5, **b}
    doc["meshes"].append(other)
    text = "\n".join(amdx._cell_diag_report(doc, None, True))
    assert "messages flow" in text   # mesh A flows
    assert "last proxy errors (codes only):" in text and "earlier errors" not in text


@pytest.mark.parametrize("url", ["-a evil", "--help", "file:///etc/passwd", "javascript:x", "", None])
def test_only_an_http_url_reaches_a_browser(monkeypatch, popen, no_webbrowser, url):
    monkeypatch.setattr(amdx, "_xdg_open_path", lambda: "/usr/bin/xdg-open")
    assert amdx._browser_url_ok(url) is False and amdx._browser_open(url) is False and popen == []


def test_a_login_url_that_is_not_http_opens_nothing_and_is_printed(monkeypatch, tmp_path, capsys, popen,
                                                                   no_webbrowser):
    def fake_http(method, host, path, token=None, body=None, **kw):
        if path == "/auth/cli/start":
            return 200, {"login_url": "-oProxyCommand=x", "code": "c", "expires_in": 5,
                         "short_url": f"https://{host}/auth/cli/d/AAAA-BBBB", "user_code": "AAAA-BBBB"}
        return 200, {"session": "ge_sess_test"} if path.startswith("/auth/cli/poll") else {}
    _login(monkeypatch, tmp_path)   # sets the fixtures up; then once more with the odd URL
    monkeypatch.setattr(amdx, "_http", fake_http)
    capsys.readouterr()
    popen.clear()
    assert amdx.cmd_login(types.SimpleNamespace(base="h.example", token=None, provider=None)) == 0
    out = capsys.readouterr().out
    assert popen == []
    assert "the browser could not be opened" in out and "/auth/cli/d/AAAA-BBBB" in out


def test_a_mesh_link_that_is_not_http_opens_nothing(monkeypatch, popen, no_webbrowser):
    monkeypatch.setattr(amdx, "_no_browser_reason", lambda force=False: None)
    monkeypatch.setattr(amdx, "_xdg_open_path", lambda: "/usr/bin/xdg-open")
    assert amdx._mesh_open_url("-x", False) is False and popen == []
    assert amdx._MESH_LAST_NOT_OPENED[0] == amdx.MESH_TEXT_BROWSER_DIDNT_START
