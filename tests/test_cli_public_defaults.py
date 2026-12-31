"""amdx 0.9.1: the public CLI bakes in no fleet config.

cli/amdx.py is served to every user at /cli/amdx.py. Its built-in launch defaults used to carry
a header and a model id of our own setup. Now: no headers, no model
(the harness picks its own, no `--model` is passed). A fleet host opts back in with
A4SX_DEFAULT_HEADERS / A4SX_DEFAULT_MODEL, or — preferred — a launch profile.
Precedence per field: launch flag > profile > env default > built-in (none).
"""
from __future__ import annotations

import pathlib
import types

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_public_defaults", cache=False)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for v in ("A4SX_DEFAULT_HEADERS", "A4SX_DEFAULT_MODEL", "A4SX_FLEET_ROUTER_HOSTS",
              "AMDX_DEFAULT_HEADERS", "AMDX_DEFAULT_MODEL", "AMDX_FLEET_ROUTER_HOSTS",
              "A4SX_REASONING_UPSTREAM", "A4SX_REASONING_KIND", "A4SX_REASONING_KEY_REF", "A4SX_REASONING_PROXY",
              "ANTHROPIC_CUSTOM_HEADERS", "AGENT_MDX_API_KEY", "ANTHROPIC_API_KEY", "EMIT_TOKEN_FILE"):
        monkeypatch.delenv(v, raising=False)


def test_version_is_hotfix_bumped():
    assert amdx.__version__ == "1.1.0"


# ---- built-ins ---------------------------------------------------------------------------------------
def test_builtin_defaults_carry_no_fleet_config():
    assert amdx.DEFAULT_PROFILE["headers"] == {}
    assert not amdx.DEFAULT_PROFILE["model"]
    assert "opus-4.8" not in repr(amdx.DEFAULT_PROFILE)


def test_client_defaults_without_env_are_the_builtins():
    d = amdx._client_defaults()
    assert d["headers"] == {} and d["model"] == ""


# ---- A4SX_DEFAULT_HEADERS / A4SX_DEFAULT_MODEL ---------------------------------------------------------
def test_env_headers_json(monkeypatch):
    monkeypatch.setenv("A4SX_DEFAULT_HEADERS", '{"X-Fleet-Operator":"dev-container"}')
    assert amdx._client_defaults()["headers"] == {"X-Fleet-Operator": "dev-container"}


def test_env_headers_semicolon_pairs():
    assert amdx._parse_default_headers("X-Fleet-Operator: dev ; X-Trace: a:b;") == \
        {"X-Fleet-Operator": "dev", "X-Trace": "a:b"}


def test_env_headers_malformed_is_ignored_not_fatal(capsys):
    assert amdx._parse_default_headers("{not json") == {}
    assert amdx._parse_default_headers('["a"]') == {}
    assert amdx._parse_default_headers("novalue; X-Ok: 1") == {"X-Ok": "1"}
    assert "A4SX_DEFAULT_HEADERS" in capsys.readouterr().err


def test_env_model(monkeypatch):
    monkeypatch.setenv("A4SX_DEFAULT_MODEL", "claude-opus-4.8[1m]")
    assert amdx._client_defaults()["model"] == "claude-opus-4.8[1m]"


def _serve_profile(monkeypatch, srv: dict | None):
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:1"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "sess")
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (200, {"profile": srv}))


def test_profile_beats_env_per_field_and_per_header(monkeypatch):
    monkeypatch.setenv("A4SX_DEFAULT_HEADERS", "X-Fleet-Operator: env; X-Env: 1")
    monkeypatch.setenv("A4SX_DEFAULT_MODEL", "env-model")
    _serve_profile(monkeypatch, {"model": "profile-model", "headers": {"X-Fleet-Operator": "profile"}})
    eff = amdx._effective_profile()
    assert eff["model"] == "profile-model"
    assert eff["headers"] == {"X-Fleet-Operator": "profile", "X-Env": "1"}


def test_env_fills_what_the_profile_leaves_blank(monkeypatch):
    monkeypatch.setenv("A4SX_DEFAULT_MODEL", "env-model")
    _serve_profile(monkeypatch, {"model": "", "base_url": "https://api.anthropic.com"})
    assert amdx._effective_profile()["model"] == "env-model"


# ---- cmd_launch: what reaches the harness -------------------------------------------------------------
def _launch(monkeypatch, tmp_path, srv: dict, model_flag=None):
    keyfile = tmp_path / "apikey"
    keyfile.write_text("saved-provider-key")
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(keyfile))
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path))
    # its own state dir: the launch lock lives there, and a launch test in another process (another xdist worker or
    # another worktree's gate) holding the same agent's lock in the real ~/.local/state refused this launch
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_have_profile", lambda *a: True)
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False, raising=False)
    _serve_profile(monkeypatch, srv)
    got = {}

    def fake_exec(prog, argv, env):
        got.update(env=env, argv=argv)
        raise SystemExit(0)
    monkeypatch.setattr(amdx.os, "execvpe", fake_exec)
    monkeypatch.setattr(amdx, "_pf_win_harness_run", lambda argv, env: fake_exec(argv[0], argv, env))
    a = types.SimpleNamespace(set_api_key=None, profile=None, harness=None, model=model_flag, upstream=None,
                              router_tenant=None, session=None, from_compact=False, rest=[], extra=[],
                              passthrough=[])
    with pytest.raises(SystemExit):
        amdx.cmd_launch(a)
    return got


_PUBLIC = {"base_url": "https://api.anthropic.com"}
_FLEET = {"base_url": "http://192.168.77.14:8078"}


def test_blank_model_passes_no_model_flag(monkeypatch, tmp_path):
    got = _launch(monkeypatch, tmp_path, dict(_PUBLIC))
    assert "--model" not in got["argv"]
    assert "ANTHROPIC_CUSTOM_HEADERS" not in got["env"]


def test_model_precedence_flag_profile_env(monkeypatch, tmp_path):
    monkeypatch.setenv("A4SX_DEFAULT_MODEL", "env-model")
    argv = _launch(monkeypatch, tmp_path, dict(_PUBLIC))["argv"]
    assert argv[argv.index("--model") + 1] == "env-model"
    argv = _launch(monkeypatch, tmp_path, dict(_PUBLIC, model="profile-model"))["argv"]
    assert argv[argv.index("--model") + 1] == "profile-model"
    argv = _launch(monkeypatch, tmp_path, dict(_PUBLIC, model="profile-model"), model_flag="flag-model")["argv"]
    assert argv[argv.index("--model") + 1] == "flag-model"


def test_env_headers_reach_the_harness(monkeypatch, tmp_path):
    monkeypatch.setenv("A4SX_DEFAULT_HEADERS", '{"X-Fleet-Operator":"dev-container"}')
    env = _launch(monkeypatch, tmp_path, dict(_FLEET))["env"]
    assert env["ANTHROPIC_CUSTOM_HEADERS"] == "X-Fleet-Operator: dev-container"


def test_a_profile_with_two_headers_reaches_the_harness_one_per_line(monkeypatch, tmp_path):
    """0.10.61: Claude Code wants one `Name: Value` per line; the old ", " join sent one mangled header."""
    srv = dict(_FLEET, headers={"X-Fleet-Operator": "dev-container-glm", "X-Fleet-Model": "local_glm"})
    env = _launch(monkeypatch, tmp_path, srv)["env"]
    assert env["ANTHROPIC_CUSTOM_HEADERS"] == "X-Fleet-Operator: dev-container-glm\nX-Fleet-Model: local_glm"


def test_an_inherited_value_still_wins_over_a_multi_header_profile(monkeypatch, tmp_path):
    monkeypatch.setenv("ANTHROPIC_CUSTOM_HEADERS", "X-Fleet-Operator: container")
    srv = dict(_FLEET, headers={"X-Fleet-Operator": "p", "X-Fleet-Model": "m"})
    assert _launch(monkeypatch, tmp_path, srv)["env"]["ANTHROPIC_CUSTOM_HEADERS"] == "X-Fleet-Operator: container"


# ---- the fleet-router hint ----------------------------------------------------------------------------
_HINT = "launching via a fleet router without X-Fleet-Operator"


def test_internal_fleet_router_without_header_hints_once(monkeypatch, tmp_path, capsys):
    _launch(monkeypatch, tmp_path, dict(_FLEET))
    assert capsys.readouterr().err.count(_HINT) == 1


def test_public_router_never_hints(monkeypatch, tmp_path, capsys):
    _launch(monkeypatch, tmp_path, {"base_url": "https://router.example.com"})
    _launch(monkeypatch, tmp_path, dict(_PUBLIC))
    assert _HINT not in capsys.readouterr().err


def test_no_hint_when_the_header_is_set(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("A4SX_DEFAULT_HEADERS", "X-Fleet-Operator: dev-container")
    _launch(monkeypatch, tmp_path, dict(_FLEET))
    _launch(monkeypatch, tmp_path, dict(_FLEET, headers={"x-fleet-operator": "p"}))
    assert _HINT not in capsys.readouterr().err


@pytest.mark.parametrize("inh", ["X-Fleet-Operator: container",
                                 "X-Trace: t\nX-Fleet-Operator: container",     # newline form, not first
                                 "X-Trace: a, b, X-Fleet-Operator: container"])  # legacy ", " form
def test_no_hint_when_inherited_custom_headers_identify(monkeypatch, tmp_path, capsys, inh):
    monkeypatch.setenv("ANTHROPIC_CUSTOM_HEADERS", inh)
    _launch(monkeypatch, tmp_path, dict(_FLEET))
    assert _HINT not in capsys.readouterr().err


@pytest.mark.parametrize("url,want", [
    ("http://192.168.77.14:8078", True),
    ("http://10.1.2.3:8077/v1", True),
    ("http://127.0.0.1:8078", True),
    ("http://192.168.77.14:8080", False),     # private, but not a fleet-router port
    ("http://8.8.8.8:8078", False),            # router port, but a public address
    ("https://router.example.com", False),
    ("", False),
])
def test_internal_fleet_router_detection(url, want):
    assert amdx._is_internal_fleet_router(url) is want


def test_fleet_router_hosts_env(monkeypatch):
    assert not amdx._is_internal_fleet_router("http://router.internal:9000")
    monkeypatch.setenv("A4SX_FLEET_ROUTER_HOSTS", "other, router.internal")
    assert amdx._is_internal_fleet_router("http://router.internal:9000")
    monkeypatch.setenv("A4SX_FLEET_ROUTER_HOSTS", "router.internal:9001")
    assert not amdx._is_internal_fleet_router("http://router.internal:9000")


def test_malformed_entry_note_names_the_entry_by_name_token_or_position(capsys):
    # The stderr note for a malformed A4SX_DEFAULT_HEADERS entry shows the leading token of the NAME
    # side (before `:`) and the entry's position — nothing else. An entry without a `:` shows no text
    # (`<unnamed entry>`): its name/value boundary is unknown, and `=` is not trusted as one here
    # because a `;`-split base64 fragment ends in `=` padding (#1491 review B4). The
    # leak inputs themselves are table-driven in test_cli_launch_headers.py.
    amdx._parse_default_headers("X-Auth-Token: ; X-Ok: 1")          # empty value
    assert capsys.readouterr().err.strip() == (
        "a4sx: ignoring A4SX_DEFAULT_HEADERS entry #1 (X-Auth-Token): want 'Name: value'")
    amdx._parse_default_headers("X-Ok: 1; X-Auth-Token=v")          # `=` instead of `:`
    assert "entry #2 (<unnamed entry>)" in capsys.readouterr().err
    amdx._parse_default_headers("X-Bad\x07\x1b 1")                  # no separator, control chars
    err = capsys.readouterr().err
    assert "entry #1 (<unnamed entry>)" in err and "\x07" not in err and "\x1b" not in err
    # the curl-style `--header` mistake still names its header
    assert amdx._header_name_for_error("Authorization: Bearer x", "=:") == "Authorization"
    assert amdx._header_name_for_error("A B: x", "=:") == "<unnamed entry>"
