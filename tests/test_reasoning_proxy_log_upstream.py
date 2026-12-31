"""The reasoning proxy's startup line names the upstream / router it forwards to, as scheme://host:port only.

From a Codex end-to-end run: neither the cell's launch output nor reasoning-proxy.log said which router a cell's
proxy used. The line must never carry the URL's userinfo, path, query or any key."""
from __future__ import annotations

import pathlib

import pytest
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_rproxy_log_upstream", cache=False)


UPSTREAM_KEY = "upstream-key-for-tests-only"
SECRETS = ("pa55word", "user:", "tok-in-path", "key=", "qsecret", UPSTREAM_KEY)


def _start(upstream, **kw):
    lines = []
    srv, port, secret = amdx.start_reasoning_proxy(upstream, UPSTREAM_KEY, [], log=lines.append, **kw)
    srv.shutdown()
    srv.server_close()
    return lines, port, secret


def test_userinfo_path_and_query_never_reach_the_startup_line():
    lines, port, secret = _start("https://user:pa55word@router.example:8443/tok-in-path/v1?key=qsecret#frag")
    assert lines == [f"start 127.0.0.1:{port} -> https://router.example:8443"]
    for s in SECRETS + (secret, "frag", "/v1"):
        assert s not in lines[0]


def test_the_file_log_records_the_upstream(tmp_path):
    path = tmp_path / "reasoning-proxy.log"
    srv, port, _ = amdx.start_reasoning_proxy("https://up.example/v1?x=qsecret", UPSTREAM_KEY, [],
                                              log=amdx._rproxy_file_log(str(path)))
    srv.shutdown()
    srv.server_close()
    text = path.read_text()
    assert text.rstrip().endswith(f" start 127.0.0.1:{port} -> https://up.example")
    assert "qsecret" not in text and UPSTREAM_KEY not in text


def test_a_fleet_router_upstream_logs_its_host():
    lines, port, _ = _start("http://tok:pa55word@192.168.77.14:8078/v1", fleet_token=True)
    assert lines == [f"start 127.0.0.1:{port} -> http://192.168.77.14:8078"]


def _wire(monkeypatch, tmp_path, prof, mint_base="http://192.168.77.14:8077"):
    """cmd_launch with every server call stubbed (as in test_reasoning_proxy_p1); the proxy is not started."""
    calls = {}
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "https://collector.example"})
    monkeypatch.setattr(amdx, "_have_token", lambda: True)
    monkeypatch.setattr(amdx, "_load_session", lambda: "session-token")
    monkeypatch.setattr(amdx, "_have_profile", lambda b, t: True)
    monkeypatch.setattr(amdx, "_effective_profile", lambda pid: dict(prof))
    monkeypatch.setattr(amdx, "_hint", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "APIKEY_FILE", str(tmp_path / "apikey"))
    monkeypatch.setattr(amdx, "CFG_DIR", str(tmp_path))
    monkeypatch.setattr(amdx, "_mint_router_token_full",
                        lambda *a, **k: ("minted-router-token", mint_base, {}, ""))
    monkeypatch.setattr(amdx, "_has_router_catalogue", lambda r: False)
    claude = tmp_path / "claude-bin" / "claude"
    claude.parent.mkdir(parents=True, exist_ok=True)
    claude.write_text("#!/bin/sh\n")
    claude.chmod(0o755)
    monkeypatch.setenv("A4SX_CLAUDE", str(claude))

    def start(upstream, key, inject, fleet_token=False, log=None, **kw):
        calls["proxy"] = (upstream, key, inject, fleet_token)
        return object(), 5555, "launch-secret"

    monkeypatch.setattr(amdx, "start_reasoning_proxy", start)
    monkeypatch.setattr(amdx, "_rproxy_supervise", lambda argv, env: 7)
    monkeypatch.delenv("ANTHROPIC_CUSTOM_HEADERS", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    for var in ("A4SX_CONFIG", "A4SX_REASONING_UPSTREAM", "A4SX_REASONING_KIND", "A4SX_REASONING_KEY_REF",
                "A4SX_REASONING_PROXY"):
        monkeypatch.delenv(var, raising=False)
    return calls


def _launch_err(monkeypatch, tmp_path, capsys, prof, mint_base="http://192.168.77.14:8077", **ns):
    import argparse
    calls = _wire(monkeypatch, tmp_path, prof, mint_base)
    assert amdx.cmd_launch(argparse.Namespace(**{"reasoning_proxy": "on", "passthrough": [], **ns})) == 7
    err = capsys.readouterr().err
    line = next(ln for ln in err.splitlines() if "reasoning-proxy on 127.0.0.1:5555 -> " in ln)
    return calls, line, err


def test_the_router_case_launch_line_names_the_router(monkeypatch, tmp_path, capsys):
    calls, line, err = _launch_err(monkeypatch, tmp_path, capsys,
                                   {"use_router": True, "headers": {"X-Fleet-Operator": "ip-mesh-test"}})
    assert "-> http://192.168.77.14:8077 (" in line
    assert "minted-router-token" not in err


def test_the_upstream_case_launch_line_names_the_upstream(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("A4SX_API_KEY", UPSTREAM_KEY)
    calls, line, err = _launch_err(monkeypatch, tmp_path, capsys, {"headers": {"X-Fleet-Operator": "ip-mesh-test"}},
                                   upstream="https://user:pa55word@up.example/tok-in-path?key=qsecret")
    assert calls["proxy"][0] == "https://user:pa55word@up.example/tok-in-path?key=qsecret"   # only the log changes
    assert "-> https://up.example (" in line
    for s in SECRETS:
        assert s not in line


# --- #2669 review: every line of the launch's stderr shows an upstream / router / base_url as its origin only ---
LEAKS = ("pa55word", "user:", "tok:", "***@", "tok-in-path", "?", "key=", "qsecret", "#frag", "frag",
         UPSTREAM_KEY, "minted-router-token", "launch-secret")
DIRTY = "{scheme}://user:pa55word@{host}/tok-in-path/v1?key=qsecret#frag"


def _no_leak(text):
    for s in LEAKS:
        assert s not in text, (s, text)


def test_the_router_case_stderr_never_shows_userinfo_path_query_or_fragment(monkeypatch, tmp_path, capsys):
    mint = DIRTY.format(scheme="http", host="192.168.77.14:8077")
    calls, line, err = _launch_err(monkeypatch, tmp_path, capsys,
                                   {"use_router": True, "headers": {"X-Fleet-Operator": "ip-mesh-test"}}, mint)
    assert calls["proxy"][0] == mint   # only what is shown changes
    assert "@ http://192.168.77.14:8077 model" in err and "-> http://192.168.77.14:8077 (" in line
    _no_leak(err)


def test_the_upstream_case_stderr_never_shows_userinfo_path_query_or_fragment(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("A4SX_API_KEY", UPSTREAM_KEY)
    up = DIRTY.format(scheme="https", host="up.example")
    calls, line, err = _launch_err(monkeypatch, tmp_path, capsys, {"headers": {"X-Fleet-Operator": "ip-mesh-test"}},
                                   upstream=up)
    assert calls["proxy"][0] == up
    assert "@ https://up.example model" in err and "-> https://up.example (" in line
    _no_leak(err)


def test_the_profile_base_url_case_stderr_never_shows_userinfo_path_query_or_fragment(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("A4SX_API_KEY", UPSTREAM_KEY)
    base = DIRTY.format(scheme="https", host="base.example:9443")
    calls, line, err = _launch_err(monkeypatch, tmp_path, capsys,
                                   {"base_url": base, "headers": {"X-Fleet-Operator": "ip-mesh-test"}})
    assert calls["proxy"][0] == base
    assert "@ https://base.example:9443 model" in err and "-> https://base.example:9443 (" in line
    _no_leak(err)


def test_the_profile_base_url_router_fallback_line_shows_the_origin_only(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("A4SX_API_KEY", UPSTREAM_KEY)
    base = DIRTY.format(scheme="https", host="base.example")
    _wire(monkeypatch, tmp_path, {"use_router": True, "base_url": base,
                                  "headers": {"X-Fleet-Operator": "ip-mesh-test"}})

    def unavailable(*a, **k):
        raise amdx.RouterUnavailable("down")
    monkeypatch.setattr(amdx, "_mint_router_token_full", unavailable)
    import argparse
    assert amdx.cmd_launch(argparse.Namespace(reasoning_proxy="on", passthrough=[])) == 7
    err = capsys.readouterr().err
    assert "launching via your profile base_url https://base.example with" in err
    _no_leak(err)


def test_the_catalogue_fallback_line_shows_the_origin_only(monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_first_healthy", lambda urls, tried: "")
    fb = DIRTY.format(scheme="https", host="fallback.example")
    assert amdx._choose_router("b", "t", "", {}, fb, urls=[], refresh=False) == fb
    err = capsys.readouterr().err
    assert "launching via https://fallback.example." in err
    _no_leak(err)


def test_the_proxy_file_log_never_shows_userinfo_path_query_or_fragment(tmp_path):
    path = tmp_path / "reasoning-proxy.log"
    for up in (DIRTY.format(scheme="https", host="up.example"), DIRTY.format(scheme="http", host="10.0.0.5:8078")):
        srv, _port, secret = amdx.start_reasoning_proxy(up, UPSTREAM_KEY, [], log=amdx._rproxy_file_log(str(path)))
        srv.shutdown()
        srv.server_close()
        assert secret not in path.read_text()
    text = path.read_text()
    assert "-> https://up.example\n" in text and "-> http://10.0.0.5:8078\n" in text
    _no_leak(text)


@pytest.mark.parametrize("url,want", [
    ("http://[::1]:8080/v1?k=x", "http://[::1]:8080"),
    ("https://user:pw@[FD00::5]/p", "https://[fd00::5]:443"),
    ("http://192.168.77.14:8078", "http://192.168.77.14:8078"),
    ("https://Router.Example/v1", "https://router.example:443"),
    ("ftp://user:pa55word@x", "ftp://x"),
    ("", ""), ("http://", "")])
def test_origin_brackets_ipv6_and_drops_everything_but_scheme_host_port(url, want):
    assert amdx._origin(url) == want


def test_shown_url_leaves_out_only_the_default_port():
    assert amdx._shown_url("https://u:p@Router.Example:443/v1?k=x") == "https://router.example"
    assert amdx._shown_url("http://10.0.0.5:80/v1") == "http://10.0.0.5"
    assert amdx._shown_url("http://10.0.0.5:443/") == "http://10.0.0.5:443"
    assert amdx._shown_url("https://[::1]:8443/x") == "https://[::1]:8443"


def test_shown_url_never_is_empty():
    assert amdx._shown_url("http://x:notaport/") == "<unparseable url>"
    assert amdx._shown_url(None) == "<unparseable url>"


def test_an_ipv6_router_the_collector_handed_out_is_still_trusted():
    router = "http://[fd00::5]:8078/v1"
    assert amdx._fleet_host_ok(router, {amdx._origin(router)})
    assert not amdx._fleet_host_ok("http://[fd00::6]:8078", {amdx._origin(router)})


def test_an_ipv6_upstream_is_bracketed_in_the_proxy_log():
    lines, port, _ = _start("http://user:pa55word@[::1]:9/tok-in-path?key=qsecret")
    assert lines == [f"start 127.0.0.1:{port} -> http://[::1]:9"]


@pytest.mark.parametrize("url", ["https://up.example", "https://up.example/", "http://10.0.0.5:8078",
                                 "https://[::1]:8443/"])
def test_a_clean_upstream_is_repeated_as_typed_in_a_rerun_command(url):
    import argparse
    assert amdx._upstream_in_cmd(url) == url
    import shlex   # still shell-quoted: an IPv6 literal's brackets are a glob
    assert amdx._cell_kept_flags(argparse.Namespace(upstream=url)) == f" --upstream {shlex.quote(url)}"


@pytest.mark.parametrize("url", ["https://user:pa55word@up.example", "https://tok@up.example/",
                                 "https://up.example/tok-in-path", "https://up.example/v1",
                                 "https://up.example?key=qsecret", "https://up.example/?", "https://up.example#frag",
                                 "https://up.example:notaport", "ftp://up.example", "up.example", ""])
def test_anything_else_becomes_the_placeholder_in_a_rerun_command(url):
    import argparse
    assert amdx._upstream_in_cmd(url) == "<your upstream URL>"
    flags = amdx._cell_kept_flags(argparse.Namespace(upstream=url))
    assert flags == (" --upstream <your upstream URL>" if url else "")
    for s in ("pa55word", "tok", "qsecret", "frag", "v1"):
        assert s not in flags
