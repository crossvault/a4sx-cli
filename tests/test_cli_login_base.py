"""amdx 0.8.6 (RR1-UX-004): `amdx login` honours AGENT_MDX_BASE.

Before, `login --base` defaulted to the apex and the env var was ignored, so
`AGENT_MDX_BASE=http://localhost:51521 amdx login` started a device login on PROD.
Also pins the RR1-UX-001 hint for `amdx launch <label>` (a blank session, not a resume).
"""
from __future__ import annotations

import pathlib
import types

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_login", cache=False)


def _run_login(monkeypatch, tmp_path, base_arg):
    seen = []

    def fake_http(method, host, path, token=None, body=None, **kw):
        seen.append((method, host, path))
        if path == "/auth/cli/start":
            return 200, {"login_url": f"http://{host}/auth/cli/choose?code=c", "code": "c", "expires_in": 5}
        if path.startswith("/auth/cli/poll"):
            return 200, {"session": "ge_sess_test"}
        return 200, {}

    monkeypatch.setattr(amdx, "_http", fake_http)
    monkeypatch.delenv("A4SX_BASE", raising=False)   # the suite's guard default (tests/conftest.py): AGENT_MDX_BASE alone
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path))
    monkeypatch.setattr(amdx, "LIB_FILE", str(tmp_path / "library.json"))
    monkeypatch.setattr(amdx, "_save_session", lambda s: None)
    monkeypatch.setattr(amdx.time, "sleep", lambda s: None)
    import webbrowser
    monkeypatch.setattr(webbrowser, "open", lambda url: True)
    monkeypatch.setattr(amdx, "_xdg_open_path", lambda: None)   # webbrowser's path, not xdg-open
    monkeypatch.setattr(amdx, "_browser_wsl", lambda: False)   # review #3379: never the real WSL opener
    assert amdx.cmd_login(types.SimpleNamespace(base=base_arg, token=None, provider=None)) == 0
    return seen


def test_login_uses_agent_mdx_base_when_no_flag(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("AGENT_MDX_BASE", "http://localhost:51521")
    seen = _run_login(monkeypatch, tmp_path, None)
    assert seen and all(h == "localhost:51521" for _, h, _ in seen), seen    # never the prod apex
    out = capsys.readouterr().out
    assert "signing in to http://localhost:51521" in out
    assert amdx.DEFAULT_BASE not in out
    assert '"localhost:51521"' in (tmp_path / "library.json").read_text()


def test_base_flag_beats_the_env_var(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_MDX_BASE", "http://localhost:51521")
    seen = _run_login(monkeypatch, tmp_path, "127.0.0.1:18080")
    assert {h for _, h, _ in seen} == {"127.0.0.1:18080"}


def test_no_flag_no_env_is_the_apex_and_says_so(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("AGENT_MDX_BASE", raising=False)
    seen = _run_login(monkeypatch, tmp_path, None)
    assert {h for _, h, _ in seen} == {amdx.DEFAULT_BASE}
    assert f"signing in to https://{amdx.DEFAULT_BASE}" in capsys.readouterr().out


def test_login_parser_default_is_not_hardwired_to_prod():
    # argparse must leave --base unset so the env var can apply
    import argparse
    import contextlib
    import io
    ap_calls = {}
    real = argparse.ArgumentParser.parse_args

    def grab(self, args=None, namespace=None):
        ns = real(self, args, namespace)
        ap_calls["ns"] = ns
        raise SystemExit(0)

    with pytest.MonkeyPatch.context() as m:
        m.setattr(argparse.ArgumentParser, "parse_args", grab)
        m.setattr("sys.argv", ["amdx", "login"])
        with contextlib.redirect_stdout(io.StringIO()), pytest.raises(SystemExit):
            amdx.main()
    assert ap_calls["ns"].base is None


@pytest.mark.parametrize("session,passthrough,hint", [
    (None, ["pytest-sqlite"], True),
    (None, ["col-abc123"], True),
    ("pytest-sqlite", ["pytest-sqlite"], False),     # a real resume — no hint
    (None, [], False),
    (None, ["fix the failing test please"], False),  # a prompt, not a label
    (None, ["--verbose"], False),
    (None, ["a", "b"], False),
])
def test_blank_launch_hint(session, passthrough, hint):
    got = amdx._blank_launch_hint(session, passthrough)
    assert bool(got) is hint
    if hint:
        assert f"{amdx.PROG} launch {amdx.SESSION_FLAG} {passthrough[0]}" in got   # follows the invoked name
