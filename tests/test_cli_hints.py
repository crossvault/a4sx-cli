"""amdx 0.8.5 next-step hints (roadmap P-16): one `next:` line on stderr after push / fetch / acquire /
craft / launch, only for a person at a terminal. stdout (the JSON scripts parse) never changes, and
with A4SX_HINTS=0 or a non-TTY stderr the output is exactly what 0.8.4 printed."""
import io
import json
import pathlib
import types

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_hints", cache=False)


class _Err(io.StringIO):
    def __init__(self, tty: bool):
        super().__init__()
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


PUSH_REPLY = {"collection": "c-abc123", "session": "s1", "version": "v1", "collection_version": "v1"}


def _push(monkeypatch, tmp_path, capsys, *, tty: bool, env: str | None, label: str | None = "my-base",
          reply: dict | None = None):
    f = tmp_path / "t.jsonl"
    f.write_text(json.dumps({"sessionId": "sid-1", "type": "user"}) + "\n")
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "http://localhost:1"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (201, dict(reply or PUSH_REPLY)))
    monkeypatch.setattr(amdx, "_read_lineage", lambda sid: None)
    if env is None:
        monkeypatch.delenv(amdx.HINTS_ENV, raising=False)
    else:
        monkeypatch.setenv(amdx.HINTS_ENV, env)
    err = _Err(tty)
    monkeypatch.setattr(amdx.sys, "stderr", err)
    a = types.SimpleNamespace(jsonl=str(f), latest=False, no_scrub=True, tag=None, id=None, desc=None,
                              label=label, title=None, into=None, parent=None, compact=False)
    assert amdx.cmd_push(a) == 0
    # amdx 0.8.9 always reports the client scrub + upload sha on stderr ("amdx push: ..." lines);
    # these tests are about the `next:` hint only, so set those report lines aside.
    rest = "".join(ln for ln in err.getvalue().splitlines(keepends=True) if not ln.startswith(f"{amdx.PROG} push: "))
    return capsys.readouterr().out, rest


def test_push_hint_on_a_terminal(monkeypatch, tmp_path, capsys):
    out, err = _push(monkeypatch, tmp_path, capsys, tty=True, env=None)
    assert json.loads(out)["collection"] == "c-abc123"                # stdout is still the JSON
    assert err.strip() == ("next: resume it any time with `a4sx launch --a4sx-session my-base` "
                           "· `a4sx list` shows your library")


def test_push_hint_claude_code_harness_still_suggests_launch(monkeypatch, tmp_path, capsys):
    _, err = _push(monkeypatch, tmp_path, capsys, tty=True, env=None,
                   reply={**PUSH_REPLY, "harness": {"id": "claude-code", "version": "2.1.3"}})
    assert err.strip() == ("next: resume it any time with `a4sx launch --a4sx-session my-base` "
                           "· `a4sx list` shows your library")


def test_push_hint_codex_session_never_suggests_launch(monkeypatch, tmp_path, capsys):
    # #1272: `launch` refuses a Codex CLI session, so the hint must not offer it.
    _, err = _push(monkeypatch, tmp_path, capsys, tty=True, env=None,
                   reply={**PUSH_REPLY, "harness": {"id": "codex-cli", "version": "0.142.4"}})
    assert "launch" not in err
    assert err.strip() == ("next: saved as a Codex CLI session; only Claude Code sessions resume today, "
                           "resume in Codex CLI is coming later · `a4sx list` shows your library")


def test_push_hint_falls_back_to_the_collection_id(monkeypatch, tmp_path, capsys):
    _, err = _push(monkeypatch, tmp_path, capsys, tty=True, env=None, label=None)
    assert "--a4sx-session c-abc123" in err


@pytest.mark.parametrize("tty,env", [(True, "0"), (True, "off"), (False, None), (False, "1")])
def test_no_hint_when_disabled_or_not_a_terminal(monkeypatch, tmp_path, capsys, tty, env):
    out, err = _push(monkeypatch, tmp_path, capsys, tty=tty, env=env)
    assert err == ""
    # stdout is the reply + the client-scrub report (0.8.9) + the status, indented JSON — hints never touch it
    body = json.loads(out)
    assert body.pop("client_scrub")["enabled"] is False
    assert body == {**PUSH_REPLY, "status": "staged (private)"}


def test_stdout_is_identical_with_and_without_hints(monkeypatch, tmp_path, capsys):
    on, _ = _push(monkeypatch, tmp_path, capsys, tty=True, env=None)
    off, _ = _push(monkeypatch, tmp_path, capsys, tty=True, env="0")
    assert on == off


def test_acquire_hint_follows_the_existing_resume_line(monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "http://localhost:1"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
    monkeypatch.setattr(amdx, "_acquire", lambda *a, **k: {"collection": "c-new", "acquired_from": {}})
    monkeypatch.delenv(amdx.HINTS_ENV, raising=False)
    err = _Err(True)
    monkeypatch.setattr(amdx.sys, "stderr", err)
    a = types.SimpleNamespace(cid="c-market", tenant="", version="")
    assert amdx.cmd_acquire(a) == 0
    lines = err.getvalue().strip().splitlines()
    assert lines[0] == "resume it:  a4sx launch --a4sx-session c-new"   # 0.8.4 line; name follows the invoked command
    assert lines[-1].startswith("next: after you work in it, `a4sx push --latest`")


def test_hint_helper_respects_env_values(monkeypatch):
    monkeypatch.setattr(amdx.sys, "stderr", _Err(True))
    for off in ("0", "false", "OFF", "no"):
        monkeypatch.setenv(amdx.HINTS_ENV, off)
        assert amdx._hints_on() is False
    monkeypatch.setenv(amdx.HINTS_ENV, "1")
    assert amdx._hints_on() is True
