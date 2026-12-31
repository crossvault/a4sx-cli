"""CLI 0.48.0: "Harness default" for model and effort.

- the built-in default profile «default» keeps local_login=true and sets no model and no effort: a fresh install's
  plain `launch` passes no --model, no --effort and no CLAUDE_CODE_EFFORT_LEVEL;
- any profile can say "harness default" for both: `profile --set model=harness-default` stores a blank model,
  `profile --set effort=LEVEL|harness-default` sets or removes the profile's env CLAUDE_CODE_EFFORT_LEVEL;
- `launch --explain` says when Claude Code picks.
"""
from __future__ import annotations

import pytest

from tests.test_cli_default_profile_local_login import _is_local, _pns, plain  # noqa: F401
from tests.test_cli_mesh_registry import amdx, out_of  # noqa: F401

PUT = "/library/profiles/default"


@pytest.fixture(autouse=True)
def _no_host_hints(monkeypatch):
    for k in ("AMDX_DEFAULT_MODEL", "A4SX_DEFAULT_MODEL", "CLAUDE_CODE_EFFORT_LEVEL", "ANTHROPIC_MODEL"):
        monkeypatch.delenv(k, raising=False)


def _no_model_no_effort(seen: dict) -> None:
    argv = seen["argv"]
    assert "--model" not in argv and not any(str(x).startswith("--model=") for x in argv)
    assert "--effort" not in argv and not any(str(x).startswith("--effort=") for x in argv)
    assert "CLAUDE_CODE_EFFORT_LEVEL" not in seen["env"]


def test_version():
    assert amdx.__version__ == "1.1.2"


def test_the_builtin_default_profile_keeps_local_login_and_sets_no_model_or_effort():
    assert amdx.BUILTIN_DEFAULT_PROFILE == {"local_login": True}
    assert amdx.DEFAULT_PROFILE["model"] == "" and amdx.DEFAULT_PROFILE["flags"] == []
    assert amdx.HARNESS_ENV_DEFAULTS["claude-code"] == {}


def test_a_new_user_gets_the_default_and_no_model_or_effort_is_passed(plain, capsys):
    plain.state.signed_in = False   # a fresh install: no a4sx sign-in, no profile anywhere
    assert amdx.cmd_launch(plain.ns()) in (0, None)
    assert _is_local(plain)   # the built-in default's local_login=true
    _no_model_no_effort(plain.seen)
    out = out_of(capsys)
    assert "the built-in default profile «default» has local_login=true" in out
    assert "on its own sign-in, model default" in out


def test_a_signed_in_local_login_profile_without_model_or_effort_passes_neither(plain):
    plain.cfg(default={"local_login": True})
    plain.answers["/library/profile"] = (200, {"profile": {"harness": "claude-code"}})
    amdx.cmd_launch(plain.ns())
    assert _is_local(plain)
    _no_model_no_effort(plain.seen)


def test_a_stored_harness_default_model_passes_no_model(plain):
    plain.cfg(default={"local_login": True})
    plain.answers["/library/profile"] = (200, {"profile": {"harness": "claude-code", "model": ""}})
    amdx.cmd_launch(plain.ns())
    _no_model_no_effort(plain.seen)


def test_a_profile_effort_and_model_still_apply_when_set(plain):
    plain.cfg(default={"local_login": True})
    plain.answers["/library/profile"] = (200, {"profile": {"model": "opus", "env": {"CLAUDE_CODE_EFFORT_LEVEL": "high"}}})
    amdx.cmd_launch(plain.ns())
    argv = plain.seen["argv"]
    assert argv[argv.index("--model") + 1] == "opus"
    assert plain.seen["env"]["CLAUDE_CODE_EFFORT_LEVEL"] == "high"


# ---- `profile --set` -------------------------------------------------------------------------------------------------
def _put_body(plain) -> dict:
    puts = [c for c in plain.calls if c[0] == "PUT"]
    assert len(puts) == 1 and puts[0][1] == PUT
    return puts[0][2]["profile"]


def _stored(plain, prof: dict) -> None:
    plain.answers["/library/profile?name=default"] = (200, {"profile": prof})
    plain.answers[PUT] = (200, {"profiles": {"default": prof}, "default": "default"})


def test_set_model_harness_default_stores_a_blank_model(plain):
    _stored(plain, {"model": "claude-opus-4-8", "base_url": "https://up.example"})
    assert amdx.cmd_profile(_pns(set=["model=harness-default"])) == 0
    body = _put_body(plain)
    assert body["model"] == "" and body["base_url"] == "https://up.example"


@pytest.mark.parametrize("level", ["low", "medium", "high", "xhigh", "max", "auto"])
def test_set_effort_stores_the_profile_env_and_keeps_other_env(plain, level):
    _stored(plain, {"model": "m", "env": {"API_TIMEOUT_MS": "600000"}})
    assert amdx.cmd_profile(_pns(set=[f"effort={level}"])) == 0
    body = _put_body(plain)
    assert body["env"] == {"API_TIMEOUT_MS": "600000", "CLAUDE_CODE_EFFORT_LEVEL": level}
    assert "effort" not in body   # never a profile field of its own: older CLIs and the server know only env


@pytest.mark.parametrize("value", ["harness-default", ""])
def test_set_effort_harness_default_removes_it(plain, value):
    _stored(plain, {"model": "m", "env": {"CLAUDE_CODE_EFFORT_LEVEL": "max", "API_TIMEOUT_MS": "600000"}})
    assert amdx.cmd_profile(_pns(set=[f"effort={value}"])) == 0
    body = _put_body(plain)
    assert body["env"] == {"API_TIMEOUT_MS": "600000"} and "effort" not in body


def test_set_both_to_harness_default_at_once(plain):
    _stored(plain, {"model": "opus", "env": {"CLAUDE_CODE_EFFORT_LEVEL": "max"}})
    assert amdx.cmd_profile(_pns(set=["model=harness-default", "effort=harness-default"])) == 0
    body = _put_body(plain)
    assert body["model"] == "" and body["env"] == {}


def test_a_bad_effort_is_refused_and_nothing_is_written(plain):
    _stored(plain, {"model": "m"})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["effort=turbo"]))
    assert "--set effort: one of low, medium, high, xhigh, max, auto or harness-default" in str(e.value)
    assert "nothing was changed" in str(e.value)
    assert not [c for c in plain.calls if c[0] == "PUT"]


def test_an_effort_launch_flag_is_named_when_effort_is_set(plain, capsys):
    _stored(plain, {"flags": ["--verbose", "--effort", "max"]})
    assert amdx.cmd_profile(_pns(set=["effort=harness-default"])) == 0
    assert "this profile's launch flags pass --effort max, which Claude Code uses over the effort setting" in \
        out_of(capsys)


def test_no_effort_note_without_an_effort_flag(plain, capsys):
    _stored(plain, {"flags": ["--verbose"]})
    assert amdx.cmd_profile(_pns(set=["effort=high"])) == 0
    assert "--effort" not in out_of(capsys).split("saved profile")[0]


@pytest.mark.parametrize("flags,want", [(["--effort", "low"], "low"), (["--effort=high"], "high"),
                                        (["--verbose"], None), ([], None), (None, None), (["--effort"], None)])
def test_profile_effort_flag(flags, want):
    assert amdx._profile_effort_flag(flags) == want


# ---- `launch --explain` -----------------------------------------------------------------------------------------------
def test_explain_says_the_harness_picks_model_and_effort(plain, capsys):
    plain.state.signed_in = False
    assert amdx.cmd_launch(plain.ns(explain=True)) == 0
    out = out_of(capsys)
    assert "  model: harness default (no --model; Claude Code picks)" in out
    assert "  effort: harness default (no --effort, no CLAUDE_CODE_EFFORT_LEVEL; Claude Code picks)" in out


def test_explain_names_a_set_effort_and_model(plain, capsys):
    plain.answers["/library/profile"] = (200, {"profile": {"model": "opus", "base_url": "https://up.example",
                                                           "env": {"CLAUDE_CODE_EFFORT_LEVEL": "high"}}})
    assert amdx.cmd_launch(plain.ns(explain=True)) == 0
    out = out_of(capsys)
    assert "model: harness default" not in out and "effort: harness default" not in out
    assert "  effort = high    [" in out


def test_explain_names_an_effort_flag(plain, capsys):
    plain.answers["/library/profile"] = (200, {"profile": {"base_url": "https://up.example",
                                                           "flags": ["--effort", "xhigh"]}})
    assert amdx.cmd_launch(plain.ns(explain=True)) == 0
    assert "  effort = xhigh    [--effort in the launch flags]" in out_of(capsys)


# ---- the server keeps what the editor and the CLI write ----------------------------------------------------------


# ---- review round 1 ---------------------------------------------------------------------------------------------
def test_harness_default_effort_keeps_a_stored_null(plain):
    """A null keeps presets out; it is harness default as well and stays (as the web editor keeps it)."""
    _stored(plain, {"env": {"CLAUDE_CODE_EFFORT_LEVEL": None, "API_TIMEOUT_MS": "1"}})
    assert amdx.cmd_profile(_pns(set=["effort=harness-default"])) == 0
    assert _put_body(plain)["env"] == {"CLAUDE_CODE_EFFORT_LEVEL": None, "API_TIMEOUT_MS": "1"}


def test_effort_on_a_codex_profile_is_refused_with_the_why_and_nothing_is_written(plain):
    _stored(plain, {"harness": "codex"})
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(_pns(set=["effort=high"]))
    msg = str(e.value)
    assert "--set effort works for Claude Code profiles only" in msg and "harness is codex" in msg
    assert "nothing was changed" in msg and "model_reasoning_effort" in msg
    assert not [c for c in plain.calls if c[0] == "PUT"]


def test_the_effort_note_cleans_a_stored_flag_value(plain, capsys):
    _stored(plain, {"flags": ["--effort", "\x1b[31mmax"]})
    assert amdx.cmd_profile(_pns(set=["effort=low"])) == 0
    assert "\x1b" not in out_of(capsys)


def test_explain_names_an_effort_flag_from_a_preset():
    a = amdx.argparse.Namespace(model=None, passthrough=[])
    lines = amdx._explain_harness_picks(a, {"model": "opus", "flags": []}, {"env": {}, "flags": ["--effort=max"]})
    assert lines == ["  effort = max    [--effort from a preset]"]
    # the profile's own --effort wins over the preset's, as at launch (the profile's flags come last)
    lines = amdx._explain_harness_picks(a, {"flags": ["--effort", "low"]}, {"env": {}, "flags": ["--effort=max"]})
    assert lines[-1] == "  effort = low    [--effort in the launch flags]"


def test_the_first_run_setup_with_a_blank_model_stores_no_model(monkeypatch):
    answers = iter(["claude-code", "1", ""])
    monkeypatch.setattr("builtins.input", lambda *a: next(answers))
    calls = []
    monkeypatch.setattr(amdx, "cmd_profile", lambda ns: calls.append(ns) or 0)
    amdx._launch_onboard("https://srv.example", "tok")
    sets = calls[0].set
    assert not any(s.startswith("model=") for s in sets) and "harness=claude-code" in sets
    assert not any(s.startswith("effort=") for s in sets)
