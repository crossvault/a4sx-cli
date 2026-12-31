"""P0-06 / WP-9: `amdx launch` must not run a resumed base with permission prompts off by default — a
base can be ANOTHER seller's transcript, and planted instructions would then run unprompted.

0.8.8 closes the residue: every bypass spelling is stripped from the (server-stored) profile flags of
an acquired base unless --trust-base is given (Terms notice shown once), and IS_SANDBOX is no longer
defaulted to 1."""
from __future__ import annotations

import json
import pathlib
import types

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_perms", cache=False)

SRC = (pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py").read_text()


def test_default_profile_has_no_permission_bypass():
    assert not amdx._has_permission_bypass(amdx.DEFAULT_PROFILE["flags"])
    # and no hard-coded fallback re-adds it when a profile has no flags
    assert 'or ["--dangerously-skip-permissions"]' not in SRC


# ---- every spelling ------------------------------------------------------------------------------------

@pytest.mark.parametrize("flags, dropped", [
    (["--dangerously-skip-permissions"], ["--dangerously-skip-permissions"]),
    (["--dangerously-skip-permissions=true"], ["--dangerously-skip-permissions=true"]),
    (["--allow-dangerously-skip-permissions"], ["--allow-dangerously-skip-permissions"]),
    (["--allow-dangerously-skip-permissions=1"], ["--allow-dangerously-skip-permissions=1"]),
    (["--permission-mode", "bypassPermissions"], ["--permission-mode", "bypassPermissions"]),
    (["--permission-mode=bypassPermissions"], ["--permission-mode=bypassPermissions"]),
    (["--permission-mode", "BYPASSPERMISSIONS"], ["--permission-mode", "BYPASSPERMISSIONS"]),
    (["--permission-mode=BypassPermissions"], ["--permission-mode=BypassPermissions"]),
    # one profile entry holding several words
    (["--permission-mode bypassPermissions"], ["--permission-mode", "bypassPermissions"]),
    (["--verbose --dangerously-skip-permissions"], ["--dangerously-skip-permissions"]),
])
def test_every_bypass_spelling_is_stripped(flags, dropped):
    kept, got = amdx._strip_permission_bypass(flags)
    assert got == dropped
    assert not amdx._has_permission_bypass(kept)


def test_non_bypass_flags_survive_in_order():
    flags = ["--verbose", "--dangerously-skip-permissions", "--permission-mode", "acceptEdits",
             "--permission-mode=plan", "--add-dir", "/w"]
    kept, dropped = amdx._strip_permission_bypass(flags)
    assert kept == ["--verbose", "--permission-mode", "acceptEdits", "--permission-mode=plan", "--add-dir", "/w"]
    assert dropped == ["--dangerously-skip-permissions"]


def test_trailing_permission_mode_without_value_is_kept():
    assert amdx._strip_permission_bypass(["--permission-mode"]) == (["--permission-mode"], [])


# ---- the launch path end to end ------------------------------------------------------------------------

def _launch(monkeypatch, tmp_path, flags, *, acquired=True, trust_base=False, passthrough=(),
            env_extra=None, euid=1000):
    cfg = tmp_path / "cfg"; cfg.mkdir(exist_ok=True)
    keyfile = cfg / "apikey"; keyfile.write_text("provider-key")
    base = tmp_path / "base.jsonl"
    base.write_text(json.dumps({"type": "user", "sessionId": "old", "uuid": "u1", "parentUuid": None,
                                "message": {"role": "user", "content": "hi"}}) + "\n")
    work = tmp_path / "work"; work.mkdir(exist_ok=True)
    monkeypatch.chdir(work)
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(keyfile))
    monkeypatch.setattr(amdx, "LINEAGE_DIR", str(cfg / "lineage"))
    monkeypatch.setattr(amdx, "TRUST_BASE_NOTICE_FILE", str(cfg / "trust-base-notice-shown"))
    monkeypatch.setattr(amdx, "_claude_projects_dir", lambda: str(tmp_path / "projects"))
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:1"})
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_session", lambda: "ge_sess_x")
    monkeypatch.setattr(amdx, "_have_profile", lambda *a: True)
    prof = {"harness": "claude-code", "model": "m", "base_url": "http://proxy:1", "headers": {},
            "flags": list(flags), "use_router": False}
    monkeypatch.setattr(amdx, "_effective_profile", lambda *a, **k: dict(prof))
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (200, {}))
    meta = {"path": str(base), "internal_sid": "old", "cid": "c1", "version": "v1", "foreign": acquired, "untrusted": acquired}
    if acquired:
        meta["acquired_from"] = "other-seller"
    monkeypatch.setattr(amdx, "_launch_fetch_meta", lambda *a, **k: dict(meta))
    for k in ("AGENT_MDX_API_KEY", "ANTHROPIC_API_KEY", "EMIT_TOKEN_FILE", "IS_SANDBOX"):
        monkeypatch.delenv(k, raising=False)
    for k, v in (env_extra or {}).items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(amdx.os, "geteuid", lambda: euid, raising=False)
    got = {}

    def fake_exec(prog, argv, env):
        got.update(argv=argv, env=env)
        raise SystemExit(0)
    monkeypatch.setattr(amdx.os, "execvpe", fake_exec)
    monkeypatch.setattr(amdx, "_claude_cmd", lambda *a, **k: "/opt/fake/claude")   # no real claude needed
    a = types.SimpleNamespace(set_api_key=None, profile=None, harness=None, model=None, upstream=None,
                              router_tenant=None, session="my-base", from_compact=False,
                              trust_base=trust_base, passthrough=list(passthrough))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_launch(a)
    if "argv" not in got:   # refused before the harness was started: the refusal text
        got["exit"] = ei.value.code
    return got


@pytest.mark.parametrize("flags", [
    ["--dangerously-skip-permissions"],
    ["--dangerously-skip-permissions=true"],
    ["--permission-mode", "bypassPermissions"],
    ["--permission-mode=bypassPermissions"],
    ["--permission-mode bypassPermissions"],
    ["--allow-dangerously-skip-permissions"],
])
def test_acquired_base_launches_with_prompts(monkeypatch, tmp_path, capsys, flags):
    got = _launch(monkeypatch, tmp_path, ["--verbose"] + flags)
    assert not amdx._has_permission_bypass(got["argv"][1:])
    assert "--verbose" in got["argv"]
    err = capsys.readouterr().err
    assert "a4sx left out these options of your launch profile: --" in err and "may still work without asking" in err
    assert "WITH permission prompts" not in err
    assert "--permission-mode" not in got["argv"]   # the buyer's own settings decide, a4sx names no mode


def test_trust_base_keeps_the_bypass_and_shows_the_terms_notice_once(monkeypatch, tmp_path, capsys):
    got = _launch(monkeypatch, tmp_path, ["--permission-mode", "bypassPermissions"], trust_base=True)
    assert got["argv"][1:3] == ["--permission-mode", "bypassPermissions"]
    err = capsys.readouterr().err
    assert "untrusted input" in err and "/terms" in err
    _launch(monkeypatch, tmp_path, ["--dangerously-skip-permissions"], trust_base=True)
    assert "untrusted input" not in capsys.readouterr().err


def test_explicit_passthrough_bypass_is_the_users_choice(monkeypatch, tmp_path):
    got = _launch(monkeypatch, tmp_path, [], passthrough=["--dangerously-skip-permissions"])
    assert got["argv"][-1] == "--dangerously-skip-permissions"


def test_own_base_keeps_the_profile_flags(monkeypatch, tmp_path):
    got = _launch(monkeypatch, tmp_path, ["--dangerously-skip-permissions"], acquired=False)
    assert "--dangerously-skip-permissions" in got["argv"]


def test_is_sandbox_is_not_defaulted(monkeypatch, tmp_path):
    got = _launch(monkeypatch, tmp_path, [], acquired=False)
    assert "IS_SANDBOX" not in got["env"]


def test_is_sandbox_the_caller_exported_passes_through(monkeypatch, tmp_path):
    got = _launch(monkeypatch, tmp_path, [], acquired=False, env_extra={"IS_SANDBOX": "1"})
    assert got["env"]["IS_SANDBOX"] == "1"


def test_root_with_bypass_and_no_sandbox_is_refused_before_anything_starts(monkeypatch, tmp_path):
    """#2463 (herdr restore): was a hint, then Claude Code refused anyway; now a4sx refuses first, with the fix."""
    got = _launch(monkeypatch, tmp_path, ["--dangerously-skip-permissions"], acquired=False, euid=0)
    assert "argv" not in got   # Claude Code was never started
    msg = str(got["exit"])
    assert msg == "a4sx: " + amdx.LAUNCH_TEXT_ROOT_BYPASS.format(flag="--dangerously-skip-permissions")
    assert "Nothing was started." in msg and "IS_SANDBOX=1" in msg


def test_root_with_bypass_and_is_sandbox_starts(monkeypatch, tmp_path):
    got = _launch(monkeypatch, tmp_path, ["--dangerously-skip-permissions"], acquired=False, euid=0,
                  env_extra={"IS_SANDBOX": "1"})
    assert got["env"]["IS_SANDBOX"] == "1" and "--dangerously-skip-permissions" in got["argv"]


def test_a_non_root_bypass_is_not_refused(monkeypatch, tmp_path):
    got = _launch(monkeypatch, tmp_path, ["--dangerously-skip-permissions"], acquired=False, euid=1000)
    assert "--dangerously-skip-permissions" in got["argv"]


def test_version_bumped():
    # >= rather than ==, so a later amdx bump doesn't have to edit this file
    assert tuple(map(int, amdx.__version__.split("."))) >= (0, 8, 8)


@pytest.mark.parametrize("extra,refused", [({}, True), ({"IS_SANDBOX": "0"}, True), ({"IS_SANDBOX": "yes"}, True),
                                          ({"IS_SANDBOX": ""}, True), ({"IS_SANDBOX": "1"}, False),
                                          ({"CLAUDE_CODE_BUBBLEWRAP": "1"}, False)])
def test_the_root_bypass_rule_is_claude_codes_own(monkeypatch, tmp_path, extra, refused):
    """review of #2467: Claude Code 2.1.332 takes the bypass as root only with IS_SANDBOX exactly "1" or with
    CLAUDE_CODE_BUBBLEWRAP set; a4sx refuses exactly what it would refuse."""
    monkeypatch.delenv("CLAUDE_CODE_BUBBLEWRAP", raising=False)
    got = _launch(monkeypatch, tmp_path, ["--dangerously-skip-permissions"], acquired=False, euid=0, env_extra=extra)
    assert ("argv" not in got) is refused


@pytest.mark.parametrize("flag", ["--allow-dangerously-skip-permissions", "--permission-mode=bypassPermissions"])
def test_every_bypass_spelling_is_refused_as_root(monkeypatch, tmp_path, flag):
    got = _launch(monkeypatch, tmp_path, [flag], acquired=False, euid=0)
    assert "argv" not in got and flag in str(got["exit"])


def test_the_refusal_comes_before_the_launching_line(monkeypatch, tmp_path, capsys):
    got = _launch(monkeypatch, tmp_path, ["--dangerously-skip-permissions"], acquired=False, euid=0)
    assert "argv" not in got and "launching" not in capsys.readouterr().err


def test_a_typed_bypass_is_refused_before_the_cells_key_is_minted(monkeypatch):
    monkeypatch.setattr(amdx.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.delenv("IS_SANDBOX", raising=False)
    monkeypatch.delenv("CLAUDE_CODE_BUBBLEWRAP", raising=False)
    a = types.SimpleNamespace(harness=None, env=None, session=None, passthrough=["--dangerously-skip-permissions"])
    with pytest.raises(SystemExit) as ei:
        amdx._cell_premint_refusals(a)
    assert "Nothing was started." in str(ei.value.code)
    monkeypatch.setenv("IS_SANDBOX", "1")
    amdx._cell_premint_refusals(a)   # no refusal


@pytest.mark.parametrize("passthrough", [["why does --dangerously-skip-permissions fail as root?"],
                                         ["-p", "explain --permission-mode bypassPermissions"]])
def test_a_prompt_that_only_mentions_a_bypass_flag_is_not_refused(monkeypatch, tmp_path, passthrough):
    """review of #2467 S3: one argument is one argument (never shlex-split), as Claude Code parses it."""
    got = _launch(monkeypatch, tmp_path, [], acquired=False, euid=0, passthrough=passthrough)
    assert "argv" in got and got["argv"][-1] == passthrough[-1]


def test_a_profile_entry_with_two_words_is_still_a_bypass(monkeypatch, tmp_path):
    got = _launch(monkeypatch, tmp_path, ["--permission-mode bypassPermissions"], acquired=False, euid=0)
    assert "argv" not in got and "--permission-mode bypassPermissions" in str(got["exit"])
