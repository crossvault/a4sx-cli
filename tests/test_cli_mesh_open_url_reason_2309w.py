"""#2309 (w), the review on Omarchy: a cell approval run over ssh printed only the link, without saying why the browser
didn't open. The CLI's decision was right (an SSH session); it now says why."""
from __future__ import annotations

from tests._builders import load_python_module
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_open_url_2309w", cache=False)


def test_the_reason_is_kept_for_the_callers_line(monkeypatch):
    monkeypatch.setattr(amdx, "_no_browser_reason", lambda force=False: "this is an SSH session")
    assert amdx._mesh_open_url("https://x.example/meshes/claim#c", False) is False
    assert amdx._MESH_LAST_NOT_OPENED[0] == "this is an SSH session"


def test_a_browser_call_that_fails_is_said_too(monkeypatch):
    import webbrowser
    monkeypatch.setattr(amdx, "_no_browser_reason", lambda force=False: None)
    monkeypatch.setattr(webbrowser, "open", lambda url: False)
    monkeypatch.setattr(amdx, "_xdg_open_path", lambda: None)   # webbrowser's path, not xdg-open
    monkeypatch.setattr(amdx, "_browser_wsl", lambda: False)   # review #3379: never the real WSL opener
    assert amdx._mesh_open_url("https://x.example/", False) is False
    assert amdx._MESH_LAST_NOT_OPENED[0] == "the browser didn't start"
    monkeypatch.setattr(webbrowser, "open", lambda url: (_ for _ in ()).throw(OSError("no")))
    monkeypatch.setattr(amdx, "_xdg_open_path", lambda: None)   # webbrowser's path, not xdg-open
    amdx._MESH_LAST_NOT_OPENED[0] = ""
    assert amdx._mesh_open_url("https://x.example/", False) is False
    assert amdx._MESH_LAST_NOT_OPENED[0] == "the browser didn't start"


def test_an_opened_link_clears_it(monkeypatch):
    import webbrowser
    amdx._MESH_LAST_NOT_OPENED[0] = "stale"
    monkeypatch.setattr(amdx, "_no_browser_reason", lambda force=False: None)
    monkeypatch.setattr(webbrowser, "open", lambda url: True)
    monkeypatch.setattr(amdx, "_xdg_open_path", lambda: None)   # webbrowser's path, not xdg-open
    monkeypatch.setattr(amdx, "_browser_wsl", lambda: False)   # review #3379: never the real WSL opener
    assert amdx._mesh_open_url("https://x.example/", False) is True
    assert amdx._MESH_LAST_NOT_OPENED[0] == ""


def test_the_lines_as_approved():
    assert amdx.MESH_TEXT_NOT_OPENED_CLAIM.format(why="this is an SSH session") == (
        "(not opened here: this is an SSH session. Open it in a browser where you are signed in, on any device)")
    assert amdx.MESH_TEXT_NOT_OPENED_CONFIRM.format(why="--no-browser was given") == (
        "Not opened here: --no-browser was given. Open it in a browser where you are signed in.")


def test_both_callers_print_it():
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    assert src.count("MESH_TEXT_NOT_OPENED_CONFIRM.format(why=_MESH_LAST_NOT_OPENED[0]") == 1
    # the claim's lines are put together in one place (_claim_say), which gets the reason from its caller
    assert src.count('why_not = "" if opened else _MESH_LAST_NOT_OPENED[0] or MESH_TEXT_BROWSER_DIDNT_START') == 1
    assert src.count("MESH_TEXT_NOT_OPENED_CLAIM.format(why=why_not)") == src.count("MESH_TEXT_NOT_OPENED_CLAIM.format(") == 1
    assert "Open it in a browser where you are signed in.\"))" not in src
    assert "(open it in a browser where you are signed in, on any device)\\n" not in src


def test_the_needs_signin_step_says_why(monkeypatch, capsys):
    """The confirm-page path end to end: a needs_signin answer over ssh prints the link and the reason."""
    monkeypatch.setattr(amdx, "_no_browser_reason", lambda force=False: "this is an SSH session")
    base = "session-exchange.com"
    url = f"https://{base}/meshes/confirm/cfi_" + "a" * 24
    if not amdx._mesh_confirm_url_ok(url, base):
        import pytest
        pytest.skip("confirm-intent id format differs")
    r = {"error": {"code": "needs_signin", "details": {"confirm_url": url}}}
    a = type("A", (), {"no_browser": False, "wait": False})()
    rc = amdx._mesh_human_step(a, 409, r, "approve", base)
    out = capsys.readouterr().out
    assert rc is not None
    assert "Not opened here: this is an SSH session. Open it in a browser where you are signed in." in out
