"""`amdx launch` must pass the profile's headers to the harness.

It did not. The launcher read `prof.get("headers_raw")` — a key NOTHING in the CLI or the
server profile ever writes — so the expression was always None and fell through to the
inherited environment. With nothing inherited it set ANTHROPIC_CUSTOM_HEADERS to the empty
string, which is worse than leaving it alone: a container that HAD identified itself lost
that identity by going through the launcher.

This matters beyond tidiness. X-Fleet-Operator is how the fleet-router attributes a call to
an agent, so a dropped header turns an identified caller into an anonymous one.
"""
from __future__ import annotations

import os
import pathlib

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_headers", cache=False)


def _render(headers: dict, prof: dict | None = None, inherited: str | None = None) -> dict:
    """The launcher's header resolution — the CLI's own helper, not a copy of it."""
    env: dict[str, str] = {}
    prof = prof if prof is not None else {"headers": headers}
    value = amdx._resolve_custom_headers(headers, inherited or "", prof.get("headers_raw"))
    if value:
        env["ANTHROPIC_CUSTOM_HEADERS"] = value
    else:
        env.pop("ANTHROPIC_CUSTOM_HEADERS", None)
    return env


def test_the_profiles_headers_reach_the_harness():
    env = _render({"X-Fleet-Operator": "dev-container"})
    assert env["ANTHROPIC_CUSTOM_HEADERS"] == "X-Fleet-Operator: dev-container"


def test_several_headers_render_one_per_line():
    """Claude Code reads ANTHROPIC_CUSTOM_HEADERS as `Name: Value`, newline-separated. The old ", " join
    made it one header named X-Fleet-Operator whose value swallowed the rest."""
    env = _render({"X-Fleet-Operator": "a", "X-Trace": "b"})
    assert env["ANTHROPIC_CUSTOM_HEADERS"] == "X-Fleet-Operator: a\nX-Trace: b"


def test_two_headers_are_two_lines():
    env = _render({"X-Fleet-Operator": "dev-container-glm", "X-Fleet-Model": "local_glm"})
    assert env["ANTHROPIC_CUSTOM_HEADERS"].splitlines() == [
        "X-Fleet-Operator: dev-container-glm", "X-Fleet-Model: local_glm"]


def test_a_value_with_a_comma_stays_one_header():
    env = _render({"X-List": "a, b, c", "X-Other": "d"})
    assert env["ANTHROPIC_CUSTOM_HEADERS"].splitlines() == ["X-List: a, b, c", "X-Other: d"]


def test_a_single_header_is_unchanged():
    assert _render({"X-Fleet-Operator": "dev"})["ANTHROPIC_CUSTOM_HEADERS"] == "X-Fleet-Operator: dev"


@pytest.mark.parametrize("bad", [
    {"X-Fleet-Operator": "dev\r\nX-Injected: 1"},
    {"X-Fleet-Operator": "dev\nX-Injected: 1"},
    {"X-Fleet-Operator": "dev\rX-Injected: 1"},
    {"X-Bad\nX-Injected": "1"},
    {"X Bad": "1"},                     # not an HTTP token
])
def test_line_breaks_and_bad_names_are_dropped_not_passed_through(bad, capsys):
    env = _render({**bad, "X-Ok": "v"})
    assert env["ANTHROPIC_CUSTOM_HEADERS"] == "X-Ok: v"
    err = capsys.readouterr().err
    assert "dropping header" in err and "X-Injected: 1" not in err and "dev" not in err   # value never echoed


def test_only_injected_headers_leave_the_variable_unset(capsys):
    assert "ANTHROPIC_CUSTOM_HEADERS" not in _render({"X-A": "v\nX-B: w"})


def test_profile_set_rejects_a_header_with_a_line_break(monkeypatch):
    import types
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:1"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "sess")
    calls = []
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: calls.append(a) or (200, {"profile": {}}))
    a = types.SimpleNamespace(name=None, set_default=None, delete=None, set=None, flag=None,
                              header=["X-Fleet-Operator=dev\r\nX-Injected: 1"], exports=False, effective=False)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_profile(a)
    assert "line break" in str(e.value)
    assert not any(c[0] == "PUT" for c in calls)


def test_profile_set_rejects_a_non_token_header_name(monkeypatch):
    # A non-token name used to be saved, then silently dropped at every launch (_render_custom_headers
    # filters it); refusing AT SET TIME surfaces the mistake where the operator is typing.
    import types
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:1"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "sess")
    calls = []
    monkeypatch.setattr(amdx, "_http",
                        lambda *a, **k: calls.append((a, k)) or (200, {"profile": {}}))
    for bad in ("X Bad", "X(1)", "X-Bad\nName", "X-Bad\rName"):
        a = types.SimpleNamespace(name=None, set_default=None, delete=None, set=None, flag=None,
                                  header=[f"{bad}=v"], exports=False, effective=False)
        with pytest.raises(SystemExit) as e:
            amdx.cmd_profile(a)
        assert "token" in str(e.value) or "line break" in str(e.value), bad
    assert not any(c[0][0] == "PUT" for c in calls)      # nothing saved
    # a valid token name still goes through and PUTs exactly that header in the profile body
    a = types.SimpleNamespace(name=None, set_default=None, delete=None, set=None, flag=None,
                              header=["X-Fleet-Operator=dev"], exports=False, effective=False)
    amdx.cmd_profile(a)
    puts = [c for c in calls if c[0][0] == "PUT" and c[0][2] == "/library/profiles/default"]
    assert len(puts) == 1
    assert puts[0][1]["body"]["profile"]["headers"] == {"X-Fleet-Operator": "dev"}


def test_an_explicit_newline_environment_value_wins_verbatim():
    inh = "X-Fleet-Operator: container\nX-Fleet-Model: m"
    env = _render({"X-Fleet-Operator": "profile", "X-Other": "p"}, inherited=inh)
    assert env["ANTHROPIC_CUSTOM_HEADERS"] == inh


@pytest.mark.parametrize("inh,names", [
    ("X-Fleet-Operator: a\nX-Fleet-Model: b", {"x-fleet-operator", "x-fleet-model"}),
    ("X-Fleet-Operator: a, X-Fleet-Model: b", {"x-fleet-operator", "x-fleet-model"}),   # legacy form
    ("X-List: a, b\nX-Fleet-Operator: c", {"x-list", "x-fleet-operator"}),             # comma in a value
    ("X-Note: has X-Fleet-Operator inside", {"x-note"}),                             # name only in a value
    ("", set()),
])
def test_inherited_header_names_read_both_forms(inh, names):
    assert amdx._custom_header_names(inh) == names


def test_an_explicit_environment_value_wins_over_the_profile():
    """A container that sets its own identity must not be overridden by a shared profile."""
    env = _render({"X-Fleet-Operator": "profile"}, inherited="X-Fleet-Operator: container")
    assert env["ANTHROPIC_CUSTOM_HEADERS"] == "X-Fleet-Operator: container"


def test_no_headers_leaves_the_variable_unset_rather_than_empty():
    assert "ANTHROPIC_CUSTOM_HEADERS" not in _render({})


def test_blank_entries_are_not_rendered():
    env = _render({"X-Fleet-Operator": "", "X-Real": "v"})
    assert env["ANTHROPIC_CUSTOM_HEADERS"] == "X-Real: v"


def test_the_public_default_profile_carries_no_fleet_header():
    """The CLI is public: identification is opt-in (profile or A4SX_DEFAULT_HEADERS), never baked in."""
    assert amdx.DEFAULT_PROFILE["headers"] == {}


def test_the_launcher_no_longer_reads_a_key_nothing_writes():
    """The regression itself: `headers_raw` must not be the only source of the value."""
    src = (pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py").read_text()
    assert 'prof.get("headers_raw") or env.get("ANTHROPIC_CUSTOM_HEADERS", "")' not in src


def test_exports_route_headers_through_the_render_filter(monkeypatch, capsys):
    # `profile --exports` used to join headers with a bare f-string, bypassing the CR/LF/token
    # filter: a profile edited directly on the server could carry a bad name or a line break and
    # the export (shell source) would carry it. Through _render_custom_headers the bad one is
    # dropped with a note and the good one renders.
    import types
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:1"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "sess")
    calls = []
    monkeypatch.setattr(amdx, "_http",
                        lambda *a, **k: calls.append(a) or (200, {"profile": {"headers": {
                            "X-Fleet-Operator": "dev", "X Bad": "1", "X-Brk": "a\r\nb"}}}))
    a = types.SimpleNamespace(name=None, set_default=None, delete=None, set=None, flag=None,
                              header=None, exports=True, effective=False)
    import io, contextlib
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        amdx.cmd_profile(a)
    printed = out.getvalue()
    err = capsys.readouterr().err
    assert "dropping header" in err
    assert "X Bad" not in printed and "a\r\nb" not in printed
    assert "X-Fleet-Operator: dev" in printed


def test_legacy_one_line_inherited_value_gets_a_stderr_hint(monkeypatch, tmp_path, capsys):
    # 0.10.60 and earlier joined headers with ", " — an inherited value in that form reaches the
    # harness verbatim and reads as ONE mangled header. The launcher never mangles it further,
    # but it now says so on stderr (one line; the value still wins as today).
    import types
    legacy = "X-Fleet-Operator: container, X-Fleet-Model: m"
    hint = amdx._legacy_custom_headers_hint(legacy)
    assert hint and "legacy" in hint and "ONE header" in hint

    # Through `launch` itself: the hint reaches stderr once, and the inherited value still wins verbatim.
    cfg = tmp_path / "cfg"; cfg.mkdir()
    keyfile = cfg / "apikey"; keyfile.write_text("provider-key")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(keyfile))
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:1"})
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_session", lambda: "sess")
    monkeypatch.setattr(amdx, "_have_profile", lambda *a: True)
    monkeypatch.setattr(amdx, "_effective_profile", lambda *a, **k: {
        "harness": "claude-code", "model": "m", "base_url": "http://proxy:1",
        "headers": {"X-Fleet-Operator": "profile"}, "flags": [], "use_router": False})
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (200, {}))
    for k in ("A4SX_API_KEY", "AGENT_MDX_API_KEY", "ANTHROPIC_API_KEY", "EMIT_TOKEN_FILE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False, raising=False)
    got = {}

    def fake_exec(prog, argv, env):
        got.update(env=env)
        raise SystemExit(0)
    monkeypatch.setattr(amdx.os, "execvpe", fake_exec)
    monkeypatch.setattr(amdx, "_claude_cmd", lambda *a, **k: "/opt/fake/claude")   # no real claude needed

    def launch(inherited):
        monkeypatch.setenv("ANTHROPIC_CUSTOM_HEADERS", inherited)
        a = types.SimpleNamespace(set_api_key=None, profile=None, harness=None, model=None, upstream=None,
                                  router_tenant=None, session=None, from_compact=False, trust_base=False,
                                  passthrough=[])
        with pytest.raises(SystemExit):
            amdx.cmd_launch(a)
        return got["env"]["ANTHROPIC_CUSTOM_HEADERS"], capsys.readouterr().err

    value, err = launch(legacy)
    assert value == legacy                       # the inherited value wins, never re-mangled
    assert err.count(hint) == 1                  # and launch says why it reads as one header
    value, err = launch("X-Fleet-Operator: container\nX-Fleet-Model: m")
    assert value == "X-Fleet-Operator: container\nX-Fleet-Model: m" and hint not in err
    # the modern newline form and a value whose commas don't precede a Name: get no hint
    assert amdx._legacy_custom_headers_hint("X-Fleet-Operator: container\nX-Fleet-Model: m") is None
    assert amdx._legacy_custom_headers_hint("X-List: a, b") is None
    assert amdx._legacy_custom_headers_hint("") is None


# ---- #1491 review B1-B3: no error path echoes header text past the NAME's leading token ---------------

_FAKE = "sk-FAKEMARKER123"
_LEAKS = [
    pytest.param(f"Authorization\t{_FAKE}", id="tab"),
    pytest.param(f"Authorization {_FAKE}", id="nbsp"),
    pytest.param(f"Autorisierungü {_FAKE}", id="non-ascii-name"),
    pytest.param(f"Authorization={_FAKE}", id="equals"),
    pytest.param(f"Cookie: a=1; sid={_FAKE}", id="semicolon-in-value"),
    pytest.param(f"Authorization Bearer {_FAKE}:", id="empty-value-secret-in-name"),
    pytest.param(f"   {_FAKE} trailing", id="value-only-fragment"),
    pytest.param(f"Authorization: Bearer {_FAKE}", id="curl-style"),
    pytest.param(f"Authorization Bearer {_FAKE}=x", id="curl-style-with-equals"),
    pytest.param("X-Auth: v1;c2stRkFLRU1BUktFUjEyMw==", id="semicolon-split-base64-fragment"),
    pytest.param("X-Auth: v1;c2stRkFLRU1BUktFUjEyMw==: x", id="base64-fragment-as-header-name"),
]


def _via_env_parse(monkeypatch, entry):
    monkeypatch.setenv("A4SX_DEFAULT_HEADERS", entry)
    amdx._client_defaults()
    return ""


def _via_profile_header(monkeypatch, entry):
    import types
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "localhost:1"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "sess")
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (200, {"profile": {}}))
    a = types.SimpleNamespace(name=None, set_default=None, delete=None, set=None, flag=None,
                              header=[entry], exports=False, effective=False)
    try:
        amdx.cmd_profile(a)
    except SystemExit as e:
        return str(e.code)          # an uncaught sys.exit(msg) prints exactly this on stderr
    return ""


def _via_line_break_refusal(monkeypatch, entry):
    msg = _via_profile_header(monkeypatch, entry + "\nX-Injected: 1")
    assert "line break" in msg      # this path really is the refusal
    return msg


def _via_launch_render(monkeypatch, entry):
    amdx._render_custom_headers({entry: "v", "X-Ok": entry + "\r\n"})
    return ""


@pytest.mark.parametrize("path", [_via_env_parse, _via_profile_header, _via_line_break_refusal,
                                  _via_launch_render],
                         ids=["env-parse", "profile-header", "line-break-refusal", "launch-render"])
@pytest.mark.parametrize("entry", _LEAKS)
def test_no_header_error_path_echoes_a_credential(monkeypatch, capsys, path, entry):
    exit_msg = path(monkeypatch, entry)
    out, err = capsys.readouterr()
    for stream in (out, err, exit_msg):
        assert _FAKE not in stream and "trailing" not in stream and "Bearer" not in stream
        assert "c2stRkFLRU1BUktFUjEyMw" not in stream          # base64 of the fake secret (B4)


def test_env_fragment_parsed_as_a_name_is_not_echoed_when_launch_drops_it(monkeypatch, capsys):
    # #1491 review N1: a `;`-split base64 fragment followed by `: x` parses into a header whose NAME is
    # the fragment; the launch-time drop note must not print it (it is not one HTTP token).
    monkeypatch.setenv("A4SX_DEFAULT_HEADERS", "X-Auth: v1;c2stRkFLRU1BUktFUjEyMw==: x")
    headers = amdx._client_defaults().get("headers") or amdx._parse_default_headers(
        "X-Auth: v1;c2stRkFLRU1BUktFUjEyMw==: x")
    amdx._render_custom_headers(headers)
    out, err = capsys.readouterr()
    assert "c2stRkFLRU1BUktFUjEyMw" not in out + err
