"""the review's live probe: an OpenCode cell's reasoning proxy dropped the profile's
headers, so the router saw no X-Fleet-Operator and used its default route. Now the proxy injects them as the Claude
Code path does (_rproxy_profile_inject: an RFC 9110 token name, the kind's filter), never a credential or a
hop-by-hop header, and never a value with a control character (dropped whole)."""
from __future__ import annotations

import types

import pytest

from tests import test_reasoning_proxy_p1 as p1

amdx = p1.amdx
_Upstream, _call, UPSTREAM_KEY = p1._Upstream, p1._call, p1.UPSTREAM_KEY


def test_the_fleet_headers_pass_and_nothing_else_does():
    got = amdx._rproxy_profile_inject({
        "X-Fleet-Operator": "dev-container-codex", "X-Fleet-Model": "claude-x", "X-Title": "t",
        "Authorization": "Bearer x", "Cookie": "a=b", "X-Fleet-Token": "forged", "x-api-key": "k",
        "Connection": "close", "Transfer-Encoding": "chunked", "Host": "evil", "Content-Length": "1",
        "Proxy-Authorization": "Basic x", "Upgrade": "h2c"}, None)
    assert got == [("X-Fleet-Operator", "dev-container-codex"), ("X-Fleet-Model", "claude-x"), ("X-Title", "t")]


@pytest.mark.parametrize("name,value", [
    ("X-Fleet-Operator", "ops\r\nX-Fleet-Token: forged"),     # CRLF injection
    ("X-Fleet-Operator", "ops\nx-api-key: k"),
    ("X-Fleet-Operator", "ops\x00"),
    ("X-Fleet-Operator", "ops\x1b[2J"),
    ("X-Fleet-Operator", "ops\x7f"),
    ("X-Fleet Operator", "ops"),                              # not a token name
    ("X-Fleet-Operator:", "ops"),
    ("X-Fleet-Operator\r\nX-Evil", "ops"),
])
def test_injection_attempts_are_refused_whole(name, value):
    assert amdx._rproxy_profile_inject({name: value}, None) == []


def test_a_third_party_upstream_never_gets_fleet_headers():
    assert amdx._rproxy_profile_inject({"X-Fleet-Operator": "o", "X-Trace": "t"}, "anthropic") == [("X-Trace", "t")]


def test_no_headers_and_odd_shapes():
    assert amdx._rproxy_profile_inject(None, None) == [] and amdx._rproxy_profile_inject({}, None) == []
    assert amdx._rproxy_profile_inject({"X-A": 1, 2: "b", "X-B": " v "}, None) == [("X-B", "v")]


# ---- end to end: the header reaches the upstream stub; a non-allowed one doesn't --------------------------------
def test_the_profile_header_reaches_the_router_through_the_proxy():
    up = _Upstream()
    inject = amdx._rproxy_profile_inject({"X-Fleet-Operator": "dev-container-codex", "Cookie": "a=b",
                                          "X-Bad": "v\r\nX-Fleet-Token: forged"}, None)
    srv, port, secret = amdx.start_reasoning_proxy(up.url, UPSTREAM_KEY, inject, fleet_token=True,
                                                   fleet_hosts={f"127.0.0.1:{up.port}"})
    try:
        r, _out, _ = _call(port, headers={"x-api-key": secret, "content-type": "application/json"})
        assert r.status == 200
        h = up.seen[-1]["headers"]
        assert h["x-fleet-operator"] == "dev-container-codex"
        assert "cookie" not in h and "x-bad" not in h and h["x-fleet-token"] == UPSTREAM_KEY
    finally:
        srv.shutdown()
        up.release.set()
        up.srv.shutdown()


# ---- _launch_opencode passes them (both routes) -------------------------------------------------------------------
@pytest.mark.parametrize("route", ["router", "upstream"])
def test_launch_opencode_injects_the_profile_headers(monkeypatch, route):
    seen = {}
    monkeypatch.delenv("ANTHROPIC_CUSTOM_HEADERS", raising=False)

    def start(upstream, key, inject, fleet_token=False, log=None, kind=None, **kw):
        seen.update(inject=list(inject), kind=kind, fleet_token=fleet_token)
        raise SystemExit("stop here")
    monkeypatch.setattr(amdx, "start_reasoning_proxy", start)
    monkeypatch.setattr(amdx, "_opencode_preflight", lambda a: {"exe": "/x/opencode", "version": "2.6.1", "any": False,
                                                                "gen": 2})
    monkeypatch.setattr(amdx, "_opencode_route", lambda a: route)
    monkeypatch.setattr(amdx, "_choose_router", lambda *a, **k: "http://10.0.0.1:8078")
    monkeypatch.setattr(amdx, "_opencode_upstream", lambda a, cfg: ("https://api.example.com", "k", "env:K", "cfg"))
    a = types.SimpleNamespace(mesh_cell={"name": "oc"}, model="claude-x")
    prof = {"headers": {"X-Fleet-Operator": "dev-container-codex", "Authorization": "Bearer x"}}
    cell_rt = {"token": "t", "base_url": "http://10.0.0.1:8078"}
    with pytest.raises(SystemExit):
        amdx._launch_opencode(a, None, {"name": "oc"}, prof, cell_rt=cell_rt)
    if route == "router":
        assert seen["inject"] == [("X-Fleet-Operator", "dev-container-codex")] and seen["fleet_token"]
    else:   # a third party (kind anthropic): no X-Fleet-*, no credential
        assert seen["inject"] == [] and seen["kind"] == "anthropic"


# ---- review: S1 (an inherited ANTHROPIC_CUSTOM_HEADERS wins), N1, N2, N4 ------------------------------
def test_s1_the_containers_operator_wins_over_the_profiles():
    got = amdx._rproxy_profile_inject({"X-Fleet-Operator": "profile-op", "X-Fleet-Model": "m"}, None,
                                      "X-Fleet-Operator: container-op\nCookie: a=b\nX-Bad: v\x01")
    assert got == [("X-Fleet-Operator", "container-op")]    # the profile's set isn't merged in, as on the Claude path
    assert amdx._rproxy_profile_inject({"X-Fleet-Operator": "profile-op"}, None, "  \n ") == [
        ("X-Fleet-Operator", "profile-op")]                  # a blank inherited value: the profile's


@pytest.mark.parametrize("route", ["router", "upstream"])
def test_s1_launch_opencode_uses_the_inherited_value(monkeypatch, route):
    seen = {}
    monkeypatch.setenv("ANTHROPIC_CUSTOM_HEADERS", "X-Fleet-Operator: container-op\nX-Trace: t")

    def start(upstream, key, inject, fleet_token=False, log=None, kind=None, **kw):
        seen.update(inject=list(inject))
        raise SystemExit("stop here")
    monkeypatch.setattr(amdx, "start_reasoning_proxy", start)
    monkeypatch.setattr(amdx, "_opencode_preflight", lambda a: {"exe": "/x/opencode", "version": "2.6.1", "any": False,
                                                                "gen": 2})
    monkeypatch.setattr(amdx, "_opencode_route", lambda a: route)
    monkeypatch.setattr(amdx, "_choose_router", lambda *a, **k: "http://10.0.0.1:8078")
    monkeypatch.setattr(amdx, "_opencode_upstream", lambda a, cfg: ("https://api.example.com", "k", "env:K", "cfg"))
    a = types.SimpleNamespace(mesh_cell={"name": "oc"}, model="claude-x")
    with pytest.raises(SystemExit):
        amdx._launch_opencode(a, None, {"name": "oc"}, {"headers": {"X-Fleet-Operator": "profile-op"}},
                              cell_rt={"token": "t", "base_url": "http://10.0.0.1:8078"})
    assert seen["inject"] == ([("X-Fleet-Operator", "container-op"), ("X-Trace", "t")] if route == "router"
                              else [("X-Trace", "t")])


@pytest.mark.parametrize("value", ["caf\u00e9", "\u2603", "ops\u200b"])
def test_n1_a_non_ascii_value_is_dropped_whole(value):
    assert amdx._rproxy_profile_inject({"X-Fleet-Operator": value, "X-Ok": "v"}, None) == [("X-Ok", "v")]


def test_n2_blank_names_and_values_are_skipped():
    assert amdx._rproxy_profile_inject({"": "v", "  ": "v", "X-Empty": "", "X-Space": "   ", "X-Ok": "v"}, None) == [
        ("X-Ok", "v")]


def test_n4_content_encoding_is_never_forwarded():
    assert amdx._rproxy_profile_inject({"Content-Encoding": "gzip", "X-Ok": "v"}, None) == [("X-Ok", "v")]


# ---- the review: an OpenCode cell's route-model lines, and only --model beats the route ----------------------
_RT = {"profile": {"model": "claude-a", "name": "p1"}, "route": {"operator": "ops", "model": "claude-b"}}


def test_the_opencode_texts_are_cell01s_verbatim():
    assert amdx.MESH_TEXT_CELL_ROUTE_MODEL_OPENCODE == (
        "--cell: the launch profile \u00ab{profile}\u00bb names the model {pmodel}, but its route \u00ab{route}\u00bb "
        "serves {model}, so OpenCode in this cell uses {model} through a4sx's model access.")
    assert amdx.MESH_TEXT_CELL_ROUTE_MODEL_GIVEN_OPENCODE == (
        "--cell: the route \u00ab{route}\u00bb serves {model}, but OpenCode in this cell uses {given} through a4sx's "
        "model access ({source}).")
    src = open(amdx.__file__, encoding="utf-8").read().splitlines()
    for n in ("MESH_TEXT_CELL_ROUTE_MODEL_OPENCODE", "MESH_TEXT_CELL_ROUTE_MODEL_GIVEN_OPENCODE"):
        i = next(j for j, ln in enumerate(src) if ln.startswith(f"{n} = "))
        assert src[i - 1] == "#: tester-approved (cell01, 2026-12-18), verbatim \u2014 a4sx msg 7ae0b6dc", n


@pytest.mark.parametrize("oc,flag,said", [(True, None, True), (True, "claude-c", False), (False, "claude-c", True)])
def test_n5_an_opencode_cell_with_model_skips_the_profile_note(monkeypatch, capsys, oc, flag, said):
    monkeypatch.setattr(amdx, "_OPENCODE_CELL", [oc])
    monkeypatch.setattr(amdx, "_cell_route_model", lambda r: "claude-b")
    amdx._cell_profile_notes(types.SimpleNamespace(model=flag), _RT)
    assert ("names the model claude-a" in capsys.readouterr().err) is said


@pytest.mark.parametrize("oc", [True, False])
def test_the_route_model_line_names_the_harness(monkeypatch, capsys, oc):
    monkeypatch.setattr(amdx, "_OPENCODE_CELL", [oc])
    monkeypatch.setattr(amdx, "_cell_route_model", lambda r: "claude-b")
    amdx._cell_profile_notes(types.SimpleNamespace(), _RT)
    err = capsys.readouterr().err
    if oc:
        assert amdx.MESH_TEXT_CELL_ROUTE_MODEL_OPENCODE.format(profile="p1", pmodel="claude-a", route="ops",
                                                               model="claude-b") in err
        assert "Claude Code" not in err and "--model" not in err
    else:
        assert amdx.MESH_TEXT_CELL_ROUTE_MODEL.format(profile="p1", pmodel="claude-a", route="ops",
                                                      model="claude-b") in err


@pytest.mark.parametrize("oc,flag,launch_model,source,want", [
    (True, "claude-c", "claude-c", "command line", "oc"),     # OpenCode: --model beats the route, said
    (True, None, "claude-a", "server profile", ""),           # OpenCode: a profile's model never does: no line
    (True, "claude-b", "claude-b", "command line", ""),       # the route's own model: no line
    (False, None, "claude-a", "server profile", "cc"),        # Claude Code: unchanged (the profile's model wins)
    (False, "claude-c", "claude-c", "command line", "cc"),
])
def test_the_given_model_line_and_its_precedence(monkeypatch, oc, flag, launch_model, source, want):
    monkeypatch.setattr(amdx, "_OPENCODE_CELL", [oc])
    a = types.SimpleNamespace(model=flag)
    got = amdx._cell_given_model_line(a, {"use_router": True}, "claude-b", launch_model, source, "ops")
    if want == "oc":
        assert got == amdx.MESH_TEXT_CELL_ROUTE_MODEL_GIVEN_OPENCODE.format(route="ops", model="claude-b",
                                                                            given=flag, source="from --model")
    elif want == "cc":
        assert got == amdx.MESH_TEXT_CELL_ROUTE_MODEL_GIVEN.format(
            route="ops", model="claude-b", given=launch_model,
            source=amdx.MESH_TEXT_CELL_MODEL_SOURCES.get(source, amdx.MESH_TEXT_CELL_MODEL_SOURCE_OTHER))
    else:
        assert got == ""


@pytest.mark.parametrize("flag,want", [("claude-c", "claude-c"), (None, "claude-b")])
def test_opencode_runs_the_route_model_unless_model_is_given(monkeypatch, flag, want):
    """_launch_opencode: --model, then the route, then the profile's model (never the profile's over the route)."""
    seen = {}
    monkeypatch.setattr(amdx, "start_reasoning_proxy", lambda *a, **k: (_ for _ in ()).throw(SystemExit("stop")))
    monkeypatch.setattr(amdx, "_opencode_preflight", lambda a: {"exe": "/x/opencode", "version": "2.6.1", "any": False,
                                                                "gen": 2})
    monkeypatch.setattr(amdx, "_opencode_route", lambda a: "router")
    monkeypatch.setattr(amdx, "_cell_route_model", lambda rt: "claude-b")

    def choose(*a, **k):
        seen["chosen"] = True
        return "http://10.0.0.1:8078"
    monkeypatch.setattr(amdx, "_choose_router", choose)
    real_re = amdx.AGY_MODEL_RE

    class _Spy:
        def fullmatch(self, m):
            seen["model"] = m
            return real_re.fullmatch(m)
    monkeypatch.setattr(amdx, "AGY_MODEL_RE", _Spy())
    a = types.SimpleNamespace(mesh_cell={"name": "oc"}, model=flag)
    with pytest.raises(SystemExit):
        amdx._launch_opencode(a, None, {"name": "oc"}, {}, cell_rt={"token": "t", "base_url": "http://10.0.0.1:8078",
                                                                    "profile": {"model": "claude-a"}})
    assert seen["model"] == want
