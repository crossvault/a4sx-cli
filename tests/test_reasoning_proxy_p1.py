"""`a4sx launch --reasoning-proxy`: a thin loopback pass-through between the harness and the upstream.

The point is that the upstream credential and the profile headers (X-Fleet-Operator) never enter the
harness environment, while the request body reaches the upstream byte-for-byte (an OAuth upstream
answers 429 to a system prompt that is not verbatim) and streamed responses arrive as they are made.
Everything here runs against a fake upstream on 127.0.0.1; nothing leaves the machine.
"""
from __future__ import annotations

import hashlib
import http.client
import http.server
import json
import pathlib
import sys
import threading
import time

import pytest
from tests._netguard import guarded_env
from tests._builders import load_python_module

amdx = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_cli_rproxy", cache=False)

UPSTREAM_KEY = "upstream-key-for-tests-only"


class _Upstream:
    def __init__(self):
        self.seen: list[dict] = []
        self.release = threading.Event()
        up = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                up.seen.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                "raw_headers": list(self.headers.items()), "body": body})
                if "gz=1" in self.path:
                    import gzip
                    out = gzip.compress(b'{"zipped":true}', mtime=0)
                    up.gz = out
                    self.send_response(200)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-encoding", "gzip")
                    self.send_header("content-length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                    return
                if json.loads(body or b"{}").get("stream"):
                    self.send_response(200)
                    self.send_header("content-type", "text/event-stream")
                    self.send_header("retry-after", "7")
                    self.send_header("connection", "close")
                    self.end_headers()
                    self.wfile.write(b"event: ping\ndata: {\"type\":\"ping\"}\n\n")
                    self.wfile.flush()
                    up.release.wait(5)
                    self.wfile.write(b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
                    self.wfile.flush()
                    self.close_connection = True
                    return
                out = b'{"id":"msg_1","type":"message","content":[{"type":"text","text":"hi"}]}'
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"


@pytest.fixture
def upstream():
    u = _Upstream()
    yield u
    u.release.set()
    u.srv.shutdown()
    u.srv.server_close()


@pytest.fixture
def proxy(upstream):
    # The fake router listens on a random loopback port, so it is listed as a trusted fleet host (a fleet
    # token only goes to a private IP on :8078 or to a host the local config names; :8077 is fleetcache).
    srv, port, secret = amdx.start_reasoning_proxy(upstream.url, UPSTREAM_KEY,
                                                   [("X-Fleet-Operator", "ip-mesh-test")], fleet_token=True,
                                                   fleet_hosts={f"127.0.0.1:{upstream.port}"})
    yield port, secret
    srv.shutdown()


def _call(port, method="POST", path="/v1/messages", body=b"{}", headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(method, path, body=body if method == "POST" else None, headers=headers or {})
    r = c.getresponse()
    return r, r.read(), c


def test_body_reaches_the_upstream_byte_for_byte(upstream, proxy):
    port, secret = proxy
    body = '{"system":  "  exact\\n prompt é  ",\n "messages":[ ]}'.encode()
    r, out, _ = _call(port, path="/v1/messages?beta=true", body=body,
                      headers={"x-api-key": secret, "content-type": "application/json"})
    assert r.status == 200 and b'"text":"hi"' in out
    seen = upstream.seen[-1]
    assert hashlib.sha256(seen["body"]).hexdigest() == hashlib.sha256(body).hexdigest()
    assert seen["path"] == "/v1/messages?beta=true"


def test_client_credentials_are_stripped_and_profile_identity_injected(upstream, proxy):
    port, secret = proxy
    _call(port, headers={"x-api-key": secret, "authorization": "Bearer stolen", "X-Fleet-Token": "forged",
                         "X-Fleet-Operator": "forged-operator", "cookie": "a=b", "anthropic-version": "2023-06-01",
                         "anthropic-beta": "x", "x-claude-code-session-id": "s1", "x-random": "dropped"})
    h = upstream.seen[-1]["headers"]
    assert h["x-api-key"] == UPSTREAM_KEY and h["x-fleet-token"] == UPSTREAM_KEY
    assert h["x-fleet-operator"] == "ip-mesh-test"
    names = [k.lower() for k, _ in upstream.seen[-1]["raw_headers"]]
    assert names.count("x-fleet-operator") == 1 and names.count("x-api-key") == 1
    assert "authorization" not in h and "cookie" not in h and "x-random" not in h
    assert h["anthropic-version"] == "2023-06-01" and h["anthropic-beta"] == "x"
    assert h["x-claude-code-session-id"] == "s1"
    assert secret not in json.dumps(h)


def test_no_fleet_token_header_for_a_plain_upstream(upstream):
    srv, port, secret = amdx.start_reasoning_proxy(upstream.url, UPSTREAM_KEY, [], fleet_token=False)
    try:
        _call(port, headers={"x-api-key": secret})
        h = upstream.seen[-1]["headers"]
        assert h["x-api-key"] == UPSTREAM_KEY and "x-fleet-token" not in h
    finally:
        srv.shutdown()


@pytest.mark.parametrize("hdrs", [{}, {"x-api-key": "wrong"}, {"authorization": "Bearer wrong"}])
def test_wrong_or_missing_secret_is_401_and_not_forwarded(upstream, proxy, hdrs):
    port, _ = proxy
    r, out, _ = _call(port, headers=hdrs)
    assert r.status == 401 and json.loads(out)["type"] == "error"
    assert upstream.seen == []


def test_bearer_secret_is_accepted(upstream, proxy):
    port, secret = proxy
    r, _, _ = _call(port, headers={"authorization": f"Bearer {secret}"})
    assert r.status == 200 and len(upstream.seen) == 1


def test_wrong_host_is_refused(upstream, proxy):
    port, secret = proxy
    r, _, _ = _call(port, headers={"x-api-key": secret, "Host": "evil.example:80"})
    assert r.status == 421 and upstream.seen == []


@pytest.mark.parametrize("method,path,code", [("POST", "/v1/messages/count_tokens", 404), ("GET", "/v1/models", 404),
                                              ("POST", "/admin", 404), ("HEAD", "/api/hello", 200),
                                              ("GET", "/_a4sx/health", 200)])
def test_local_endpoints_are_not_forwarded(upstream, proxy, method, path, code):
    port, secret = proxy
    r, _, _ = _call(port, method=method, path=path, headers={"x-api-key": secret})
    assert r.status == code and upstream.seen == []


def test_stream_chunks_arrive_before_the_response_ends(upstream, proxy):
    port, secret = proxy
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("POST", "/v1/messages", body=b'{"stream":true}', headers={"x-api-key": secret})
    r = c.getresponse()
    assert r.status == 200 and r.getheader("retry-after") == "7"
    first = r.read1(65536)
    assert b"ping" in first and b"message_stop" not in first
    upstream.release.set()
    rest = r.read()
    assert rest.endswith(b"message_stop\"}\n\n")


def test_upstream_down_is_an_anthropic_shaped_502():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    dead = s.getsockname()[1]
    s.close()
    srv, port, secret = amdx.start_reasoning_proxy(f"http://127.0.0.1:{dead}", UPSTREAM_KEY, [])
    try:
        r, out, _ = _call(port, headers={"x-api-key": secret})
        assert r.status == 502 and json.loads(out)["error"]["type"] == "api_error"
    finally:
        srv.shutdown()


@pytest.mark.parametrize("url,ok", [("https://router.example", True), ("http://127.0.0.1:9", True),
                                    ("http://localhost:9", True), ("http://192.168.77.14:8077", True),
                                    ("http://10.1.2.3:9999", True), ("http://router.example", False),
                                    ("http://fleet-router.internal:8077", False), ("http://8.8.8.8:8077", False),
                                    ("ftp://x", False)])
def test_plain_http_only_to_loopback_or_a_private_ip_literal(url, ok, monkeypatch):
    monkeypatch.setenv("A4SX_FLEET_ROUTER_HOSTS", "fleet-router.internal:8077")
    if ok:
        amdx._rproxy_check_upstream(url)
    else:
        with pytest.raises(ValueError):
            amdx._rproxy_check_upstream(url)


def test_the_harness_env_never_holds_the_upstream_key_or_headers():
    env = {"ANTHROPIC_API_KEY": UPSTREAM_KEY, "A4SX_API_KEY": UPSTREAM_KEY, "ANTHROPIC_AUTH_TOKEN": "t",
           "ANTHROPIC_CUSTOM_HEADERS": "X-Fleet-Operator: x", "EMIT_TOKEN_FILE": "/some/file",
           "ANTHROPIC_BASE_URL": "http://192.168.77.14:8077", "NO_PROXY": "corp.example", "HOME": "/h"}
    env["SOME_URL"] = f"https://user:{UPSTREAM_KEY}@host/"
    child = amdx._rproxy_child_env(env, 4321, "the-secret", UPSTREAM_KEY)
    assert not any(UPSTREAM_KEY in v for v in child.values())
    for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_CUSTOM_HEADERS", "EMIT_TOKEN_FILE", "A4SX_API_KEY", "SOME_URL"):
        assert k not in child
    assert child["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:4321" and child["ANTHROPIC_AUTH_TOKEN"] == "the-secret"
    assert child["NO_PROXY"] == "corp.example,127.0.0.1,localhost" and child["HOME"] == "/h"
    assert child["no_proxy"] == "127.0.0.1,localhost"


def test_custom_header_lines_parse_and_reject_injection():
    got = amdx._rproxy_parse_headers("X-Fleet-Operator: ip-mesh-test\nX-Fleet-Model: m\nbad header: v\nnocolon")
    assert got == [("X-Fleet-Operator", "ip-mesh-test"), ("X-Fleet-Model", "m")]


def test_supervisor_returns_the_child_exit_code():
    import signal
    old = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGTERM, signal.SIGHUP)}
    try:
        env = guarded_env({"PATH": "/usr/bin"})
        assert amdx._rproxy_supervise([sys.executable, "-c", "raise SystemExit(3)"], env) == 3
        assert amdx._rproxy_supervise([sys.executable, "-c", "import os,signal;os.kill(os.getpid(),signal.SIGTERM)"],
                                      env) == 143
    finally:
        for s, h in old.items():
            signal.signal(s, h)



def test_a_chunked_request_body_is_forwarded_whole(upstream, proxy):
    port, secret = proxy
    parts = [b'{"system":"a', b' b ', b'c","messages":[]}']
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("POST", "/v1/messages", body=iter(parts), headers={"x-api-key": secret}, encode_chunked=True)
    r = c.getresponse()
    r.read()
    assert r.status == 200 and upstream.seen[-1]["body"] == b"".join(parts)


def test_a_large_body_is_forwarded_byte_for_byte(upstream, proxy):
    port, secret = proxy
    body = b'{"messages":[{"role":"user","content":"' + ("x\u00e9 ".encode() * 700_000) + b'"}]}'
    r, _, _ = _call(port, body=body, headers={"x-api-key": secret})
    assert r.status == 200 and upstream.seen[-1]["body"] == body and len(body) > 2_000_000


def test_a_gzip_response_passes_through_byte_identical(upstream, proxy):
    port, secret = proxy
    r, out, _ = _call(port, path="/v1/messages?gz=1", headers={"x-api-key": secret, "accept-encoding": "gzip"})
    assert r.status == 200 and r.getheader("content-encoding") == "gzip" and out == upstream.gz
    assert upstream.seen[-1]["headers"]["accept-encoding"] == "gzip"


@pytest.mark.parametrize("cli,profile,want,warns", [(None, None, "off", False), (None, "on", "on", False),
                                                    (None, "off", "off", False), (None, "auto", "off", True),
                                                    (None, True, "off", True), ("on", "auto", "on", False),
                                                    ("off", "on", "off", False)])
def test_profile_values_other_than_on_off_mean_off_with_one_warning(cli, profile, want, warns, capsys):
    assert amdx._rproxy_mode(cli, profile) == want
    err = capsys.readouterr().err
    assert (err.count("reasoning_proxy=") == 1) if warns else (err == "")


class _Launched(Exception):
    pass


def _wire(monkeypatch, tmp_path, prof):
    """cmd_launch with every server call stubbed; records whether it exec'd or supervised."""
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
                        lambda *a, **k: ("minted-router-token", "http://192.168.77.14:8077", {}, ""))
    monkeypatch.setattr(amdx, "_has_router_catalogue", lambda r: False)
    claude = tmp_path / "claude-bin" / "claude"   # 0.21.1: the launch starts the resolved claude (test_cli_0211_*)
    claude.parent.mkdir(parents=True, exist_ok=True)
    claude.write_text("#!/bin/sh\n")
    claude.chmod(0o755)
    monkeypatch.setenv("A4SX_CLAUDE", str(claude))
    calls["claude"] = str(claude)

    def execvpe(f, argv, env):
        calls["exec"] = env
        raise _Launched()

    def start(upstream, key, inject, fleet_token=False, log=None, **kw):
        calls["proxy"] = (upstream, key, inject, fleet_token)
        calls["proxy_kw"] = kw
        return object(), 5555, "launch-secret"

    def supervise(argv, env):
        calls["supervise"] = (argv, env)
        return 7
    monkeypatch.setattr(amdx.os, "execvpe", execvpe)
    monkeypatch.setattr(amdx, "start_reasoning_proxy", start)
    monkeypatch.setattr(amdx, "_rproxy_supervise", supervise)
    monkeypatch.delenv("ANTHROPIC_CUSTOM_HEADERS", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    for var in ("A4SX_CONFIG", "A4SX_REASONING_UPSTREAM", "A4SX_REASONING_KIND", "A4SX_REASONING_KEY_REF",
                "A4SX_REASONING_PROXY"):
        monkeypatch.delenv(var, raising=False)
    return calls


def _ns(**kw):
    import argparse
    return argparse.Namespace(**{"reasoning_proxy": None, "passthrough": [], **kw})


BASE_PROF = {"base_url": "http://192.168.77.14:8077", "headers": {"X-Fleet-Operator": "ip-mesh-test"}}


def test_default_launch_still_execs_the_harness(monkeypatch, tmp_path):
    calls = _wire(monkeypatch, tmp_path, BASE_PROF)
    monkeypatch.setenv("A4SX_API_KEY", UPSTREAM_KEY)
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns())
    assert "proxy" not in calls and "supervise" not in calls
    env = calls["exec"]
    assert env["ANTHROPIC_API_KEY"] == UPSTREAM_KEY and env["ANTHROPIC_BASE_URL"] == BASE_PROF["base_url"]
    assert env["ANTHROPIC_CUSTOM_HEADERS"] == "X-Fleet-Operator: ip-mesh-test"


@pytest.mark.parametrize("cli,prof_value", [("on", None), (None, "on")])
def test_flag_or_profile_on_starts_the_proxy_and_supervises(monkeypatch, tmp_path, cli, prof_value):
    calls = _wire(monkeypatch, tmp_path, dict(BASE_PROF, reasoning_proxy=prof_value))
    monkeypatch.setenv("A4SX_API_KEY", UPSTREAM_KEY)
    assert amdx.cmd_launch(_ns(reasoning_proxy=cli)) == 7
    assert "exec" not in calls
    upstream, key, inject, fleet = calls["proxy"]
    assert (upstream, key, inject, fleet) == (BASE_PROF["base_url"], UPSTREAM_KEY,
                                               [("X-Fleet-Operator", "ip-mesh-test")], False)
    argv, env = calls["supervise"]
    assert argv[0] == calls["claude"] and env["ANTHROPIC_AUTH_TOKEN"] == "launch-secret"   # the resolved claude
    assert env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:5555"
    assert "ANTHROPIC_API_KEY" not in env and "ANTHROPIC_CUSTOM_HEADERS" not in env
    assert not any(UPSTREAM_KEY in v for v in env.values())


@pytest.mark.parametrize("bad", ["auto", True, "yes"])
def test_an_invalid_profile_value_warns_and_launches_without_the_proxy(monkeypatch, tmp_path, capsys, bad):
    calls = _wire(monkeypatch, tmp_path, dict(BASE_PROF, reasoning_proxy=bad))
    monkeypatch.setenv("A4SX_API_KEY", UPSTREAM_KEY)
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns())
    assert "proxy" not in calls and capsys.readouterr().err.count("is not on/off") == 1


def test_router_token_is_not_saved_to_disk_in_proxy_mode(monkeypatch, tmp_path):
    calls = _wire(monkeypatch, tmp_path, {"use_router": True, "headers": {"X-Fleet-Operator": "ip-mesh-test"}})
    assert amdx.cmd_launch(_ns(reasoning_proxy="on")) == 7
    assert not (tmp_path / "apikey").exists()
    assert calls["proxy"][1] == "minted-router-token" and calls["proxy"][3] is True
    assert not any("minted-router-token" in v for v in calls["supervise"][1].values())


def test_router_token_is_still_saved_without_the_proxy(monkeypatch, tmp_path):
    _wire(monkeypatch, tmp_path, {"use_router": True})
    with pytest.raises(_Launched):
        amdx.cmd_launch(_ns())
    assert (tmp_path / "apikey").read_text() == "minted-router-token"


@pytest.mark.parametrize("key,bearer,code", [("sk-stored-other", "SECRET", 200), ("SECRET", "other", 200),
                                             ("sk-stored-other", "wrong", 401), ("", "", 401)])
def test_either_header_may_carry_the_secret(upstream, proxy, key, bearer, code):
    port, secret = proxy
    hdrs = {}
    if key:
        hdrs["x-api-key"] = secret if key == "SECRET" else key
    if bearer:
        hdrs["authorization"] = "Bearer " + (secret if bearer == "SECRET" else bearer)
    r, _, _ = _call(port, headers=hdrs)
    assert r.status == code
    assert len(upstream.seen) == (1 if code == 200 else 0)


# --- pinned guarantees (#1520 review): each of these fails if the guarantee is mutated away ---------

def test_the_proxy_binds_exactly_the_loopback_address(upstream):
    srv, port, _secret = amdx.start_reasoning_proxy(upstream.url, UPSTREAM_KEY, [])
    try:
        assert srv.server_address[0] == "127.0.0.1"
        assert srv.socket.getsockname()[0] == "127.0.0.1"
    finally:
        srv.shutdown()


def test_https_upstreams_verify_certificates_and_hostnames(monkeypatch):
    import ssl
    seen = {}

    class FakeHTTPS:
        def __init__(self, host, port, timeout=None, context=None):
            seen.update(host=host, port=port, context=context)

        def connect(self):
            raise OSError("no network in tests")

        def close(self):
            pass
    monkeypatch.setattr(http.client, "HTTPSConnection", FakeHTTPS)
    srv, port, secret = amdx.start_reasoning_proxy("https://router.example", UPSTREAM_KEY, [])
    try:
        r, _, _ = _call(port, headers={"x-api-key": secret})
        assert r.status == 502
    finally:
        srv.shutdown()
    ctx = seen["context"]
    assert seen["host"] == "router.example" and isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True


def test_the_upstream_key_and_the_secret_never_reach_the_proxy_log(upstream, tmp_path):
    lines = []
    srv, port, secret = amdx.start_reasoning_proxy(upstream.url, UPSTREAM_KEY, [("X-Fleet-Operator", "op")],
                                                   fleet_token=True, log=lines.append,
                                                   fleet_hosts={f"127.0.0.1:{upstream.port}"})
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    dead = s.getsockname()[1]
    s.close()
    dsrv, dport, dsecret = amdx.start_reasoning_proxy(f"http://127.0.0.1:{dead}", UPSTREAM_KEY, [],
                                                      log=lines.append)
    try:
        _call(port, headers={"x-api-key": secret})                                   # 200
        _call(port, method="GET", path="/v1/models", headers={"x-api-key": secret})  # 404 local
        _call(port, headers={"x-api-key": "wrong"})                                  # 401
        _call(dport, headers={"x-api-key": dsecret})                                 # 502
    finally:
        srv.shutdown()
        dsrv.shutdown()
    text = "\n".join(lines)
    assert any(" 200 " in ln for ln in lines) and any(" 502 " in ln for ln in lines)
    assert UPSTREAM_KEY not in text and secret not in text and dsecret not in text


@pytest.mark.parametrize("url,want", [
    ("https://user:pa55@router.example/v1", "https://***@router.example/v1"),
    ("http://tok@192.168.77.14:8078", "http://***@192.168.77.14:8078"),
    ("https://router.example", "https://router.example"),
    ("http://127.0.0.1:9/a@b", "http://127.0.0.1:9/a@b")])
def test_userinfo_is_redacted_from_upstream_urls(url, want):
    assert amdx._redact_userinfo(url) == want


def test_the_startup_lines_never_print_upstream_userinfo(monkeypatch, tmp_path, capsys):
    calls = _wire(monkeypatch, tmp_path, {"base_url": "https://user:pa55word@router.example",
                                          "headers": {"X-Fleet-Operator": "ip-mesh-test"}})
    monkeypatch.setenv("A4SX_API_KEY", UPSTREAM_KEY)
    assert amdx.cmd_launch(_ns(reasoning_proxy="on")) == 7
    err = capsys.readouterr().err
    assert "pa55word" not in err and "user:" not in err
    assert "-> https://router.example " in err and "reasoning-proxy on 127.0.0.1:5555" in err
    assert calls["proxy"][0] == "https://user:pa55word@router.example"   # only the printed form changes
    with pytest.raises(ValueError) as e:
        amdx._rproxy_check_upstream("ftp://user:pa55word@x")
    assert "pa55word" not in str(e.value)


def test_the_proxy_log_is_0600_and_capped(tmp_path):
    import os
    import stat
    path = tmp_path / "reasoning-proxy.log"
    path.write_text("old line\n")
    os.chmod(path, 0o644)
    log = amdx._rproxy_file_log(str(path), max_bytes=2048)
    log("POST /v1/messages 200 ttfb=0.10s operator=x")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    for i in range(200):
        log(f"POST /v1/messages 200 ttfb=0.10s operator=line-{i:04d}")
    assert os.path.getsize(path) < 2048 + 200
    rotated = tmp_path / "reasoning-proxy.log.1"
    assert rotated.exists() and os.path.getsize(rotated) >= 2048
    assert stat.S_IMODE(os.stat(rotated).st_mode) == 0o600
    assert "line-0199" in path.read_text()


def test_an_old_0644_log_over_the_limit_is_0600_before_it_is_rotated(tmp_path):
    import os
    import stat
    path = tmp_path / "reasoning-proxy.log"
    path.write_text("x" * 4096)
    os.chmod(path, 0o644)
    amdx._rproxy_file_log(str(path), max_bytes=2048)("POST /v1/messages 200")
    rotated = tmp_path / "reasoning-proxy.log.1"
    assert rotated.read_text() == "x" * 4096
    assert stat.S_IMODE(os.stat(rotated).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_an_old_0644_rotated_log_is_tightened_when_the_log_opens(tmp_path):
    import os
    import stat
    path = tmp_path / "reasoning-proxy.log"
    rotated = tmp_path / "reasoning-proxy.log.1"
    rotated.write_text("old rotated\n")
    os.chmod(rotated, 0o644)
    amdx._rproxy_file_log(str(path))
    assert stat.S_IMODE(os.stat(rotated).st_mode) == 0o600
    assert rotated.read_text() == "old rotated\n"


def test_a_symlinked_rotated_log_is_not_followed(tmp_path):
    import os
    import stat
    target = tmp_path / "elsewhere"
    target.write_text("")
    os.chmod(target, 0o644)
    os.symlink(target, tmp_path / "reasoning-proxy.log.1")
    amdx._rproxy_file_log(str(tmp_path / "reasoning-proxy.log"))
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o644


def test_the_proxy_log_does_not_follow_a_symlink(tmp_path):
    import os
    target = tmp_path / "elsewhere"
    target.write_text("")
    link = tmp_path / "reasoning-proxy.log"
    os.symlink(target, link)
    amdx._rproxy_file_log(str(link))("POST /v1/messages 200")
    assert target.read_text() == ""


def test_the_effective_profile_carries_reasoning_proxy_from_the_server(monkeypatch):
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "https://collector.example"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "session-token")
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (200, {"profile": {"reasoning_proxy": "on",
                                                                            "model": "m"}}))
    eff = amdx._effective_profile(None)
    assert eff["reasoning_proxy"] == "on" and eff["model"] == "m"


# --- supervisor signals (Linux: PR_SET_PDEATHSIG) ------------------------------------------------

_SUPERVISOR = r"""
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("amdx_sup", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
child = [sys.executable, "-c",
         "import os,sys,time; open(sys.argv[1],'w').write(str(os.getpid())); time.sleep(60)", sys.argv[2]]
sys.exit(m._rproxy_supervise(child, json.loads(sys.argv[3])))
"""


def _gone(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] in ("Z", "X")
    except FileNotFoundError:
        return True


def _start_supervisor(tmp_path):
    import subprocess
    pidfile = tmp_path / "child.pid"
    amdx_path = str(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py")
    env = json.dumps(guarded_env({"PATH": "/usr/bin:/bin"}))   # the child's env: the suite's network guard too
    sup = subprocess.Popen([sys.executable, "-c", _SUPERVISOR, amdx_path, str(pidfile), env])
    for _ in range(200):
        if pidfile.exists() and pidfile.read_text():
            return sup, int(pidfile.read_text())
        time.sleep(0.05)
    sup.kill()
    raise AssertionError("child did not start")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="PR_SET_PDEATHSIG is Linux-only")
def test_sigterm_to_the_supervisor_reaches_the_child_and_exits_143(tmp_path):
    import os
    import signal
    sup, child = _start_supervisor(tmp_path)
    os.kill(sup.pid, signal.SIGTERM)
    assert sup.wait(timeout=10) == 143
    assert _gone(child)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="PR_SET_PDEATHSIG is Linux-only")
def test_killing_the_supervisor_kills_the_child(tmp_path):
    import os
    import signal
    sup, child = _start_supervisor(tmp_path)
    os.kill(sup.pid, signal.SIGKILL)
    sup.wait(timeout=10)
    for _ in range(100):
        if _gone(child):
            break
        time.sleep(0.05)
    else:
        os.kill(child, signal.SIGKILL)
        raise AssertionError("child survived its supervisor")
