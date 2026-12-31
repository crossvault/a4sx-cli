"""Mesh M2, B2 (core): the browser cell's filtering proxy, its address and URL checks, and the DevTools pipe client
(cli/browser_host.py). Design note M2, review additions 1, 2 and 5 (binding): every spelling of a local address is
refused after the host's own lookup, the connection goes to the checked address, only the browser (with this start's
secret) may use the proxy, and the schemes that never reach a proxy are refused by url_scope."""
from __future__ import annotations

import json
import os
import pathlib
import socket
import threading
import time

import pytest
from tests._builders import load_python_module
from tests._servers import Listener

ROOT = pathlib.Path(__file__).resolve().parents[1]
bh = load_python_module(ROOT / "cli" / "browser_host.py", "browser_host_b2", cache=False)


# ---- addresses: every spelling in rule 5 ---------------------------------------------------------------------------
@pytest.mark.parametrize("spelling", ["127.1", "2130706433", "0x7f000001", "017700000001", "127.0.0.1", "0.0.0.0",
                                      "0", "10.1.2.3", "172.16.0.9", "192.168.1.1", "100.64.0.1", "169.254.169.254"])
def test_odd_ipv4_spellings_resolve_to_what_they_mean_and_are_refused(spelling):
    """The system resolver turns the spelling into the address it means; that address is what's checked."""
    addr, why = bh.resolve_checked(spelling, 443)
    assert addr is None and why == bh.WHY_LOCAL, (spelling, addr)


@pytest.mark.parametrize("addr", ["::1", "::", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::7f00:1",
                                  "64:ff9b::a00:1", "64:ff9b:1::7f00:1", "2002:7f00:1::1", "2002:c0a8:101::1",
                                  "fe80::1", "fe80::1%eth0", "fc00::1", "fd12:3456::1", "ff02::1", "224.0.0.1",
                                  "255.255.255.255", "198.18.0.1", "240.0.0.1",
                                  # deprecated forms (B2 review S3): IPv4-compatible ::/96, SIIT, site-local
                                  "::7f00:1", "::127.0.0.1", "::a00:1", "::8.8.8.8", "::ffff:0:7f00:1",
                                  "::ffff:0:a00:1", "::ffff:0:808:808", "fec0::1", "feff::1"])
def test_ipv6_and_special_ranges_are_refused(addr):
    assert bh.address_refused(addr) == bh.WHY_LOCAL, addr


@pytest.mark.parametrize("addr", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"])
def test_public_addresses_pass(addr):
    assert bh.address_refused(addr) is None, addr


def test_a_name_with_one_local_address_is_refused_whole():
    def resolve(host, port, fam, typ):
        return [(socket.AF_INET, typ, 6, "", ("8.8.8.8", port)), (socket.AF_INET, typ, 6, "", ("127.0.0.1", port))]
    assert bh.resolve_checked("mixed.example", 443, resolve) == (None, bh.WHY_LOCAL)


@pytest.mark.parametrize("name", ["localhost", "a.localhost", "printer.local", "db.internal", "router.home.arpa",
                                  "LOCALHOST.", ""])
def test_names_refused_before_any_lookup(name):
    called = []
    bh.resolve_checked(name, 80, lambda *a: called.append(a) or [])
    assert called == [] and bh.name_refused(name) is not None


# ---- schemes (they never reach a proxy) -----------------------------------------------------------------------------
@pytest.mark.parametrize("url", ["file:///etc/passwd", "chrome://settings", "chrome-extension://abc/x.html",
                                 "devtools://devtools/x", "about:config", "data:text/html,<b>x</b>", "javascript:alert(1)",
                                 "blob:https://example.com/1", "view-source:https://example.com", "ftp://example.com/",
                                 "https://user:pw@example.com/", "http://localhost:8080/", "https://x.internal/"])
def test_url_scope_refuses(url):
    assert bh.url_scope(url) is not None, url


@pytest.mark.parametrize("url", ["https://example.com/", "http://example.com/a?b=c", "about:blank"])
def test_url_scope_allows(url):
    assert bh.url_scope(url) is None


# ---- the proxy, end to end -------------------------------------------------------------------------------------------
@pytest.fixture
def origin():
    """A tiny HTTP server on loopback standing in for a public site (the injected check lets only it through)."""
    srv = Listener()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    got = []

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            data = c.recv(65536)
            got.append(data)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
            c.close()
    threading.Thread(target=serve, daemon=True).start()
    yield port, got
    srv.close()


def _resolver(port_map):
    def resolve(host, port, fam, typ):
        return [(socket.AF_INET, typ, 6, "", (port_map.get(host, "127.0.0.1"), port))]
    return resolve


def _proxy(**kw):
    events = []
    p = bh.FilterProxy(on_event=lambda kind, **k: events.append((kind, k)), **kw)
    port = p.start()
    return p, port, events


def _ask(port, head: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(head)
        out = b""
        while True:
            d = s.recv(65536)
            if not d:
                return out
            out += d
            if out.startswith(b"HTTP/1.1 200 Connection Established"):
                return out


def test_the_default_check_refuses_a_loopback_target(origin):
    port, got = origin
    p, pport, events = _proxy(resolve=_resolver({}))
    try:
        r = _ask(pport, f"GET http://site.example:{port}/ HTTP/1.1\r\nHost: site.example\r\n"
                        f"Proxy-Authorization: {p.auth_header}\r\n\r\n".encode())
        assert r.startswith(b"HTTP/1.1 403") and got == []
        assert events and events[-1][0] == "refused" and events[-1][1]["why"] == bh.WHY_LOCAL
    finally:
        p.stop()


def test_a_checked_target_is_reached_and_proxy_headers_are_dropped(origin):
    port, got = origin
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None if a == "127.0.0.1" else "no")
    try:
        r = _ask(pport, f"GET http://site.example:{port}/a?b=1 HTTP/1.1\r\nHost: site.example\r\n"
                        f"Proxy-Authorization: {p.auth_header}\r\nX-Keep: 1\r\n\r\n".encode())
        assert r.endswith(b"hello")
        sent = got[-1].decode()
        assert sent.startswith("GET /a?b=1 HTTP/1.1") and "Proxy-Authorization" not in sent and "X-Keep: 1" in sent
    finally:
        p.stop()


def test_connect_goes_to_the_checked_address_only(origin):
    port, got = origin
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None if a == "127.0.0.1" else "no")
    try:
        r = _ask(pport, f"CONNECT site.example:{port} HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n\r\n".encode())
        assert r.startswith(b"HTTP/1.1 200 Connection Established")
    finally:
        p.stop()


@pytest.mark.parametrize("auth", [None, "Basic " + "x" * 20, "Basic YTRzeDp3cm9uZw=="])
def test_without_this_starts_secret_it_is_407(origin, auth):
    port, got = origin
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None)
    try:
        hdr = f"Proxy-Authorization: {auth}\r\n" if auth else ""
        r = _ask(pport, f"CONNECT site.example:{port} HTTP/1.1\r\n{hdr}\r\n".encode())
        assert r.startswith(b"HTTP/1.1 407") and got == []
    finally:
        p.stop()


def test_a_scheme_or_name_is_refused_before_any_connection(origin):
    port, got = origin
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None)
    try:
        for target in (f"http://localhost:{port}/", "ftp://example.com/"):
            r = _ask(pport, f"GET {target} HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n\r\n".encode())
            assert r.startswith(b"HTTP/1.1 403")
        assert got == []
    finally:
        p.stop()


def test_the_proxy_listens_on_loopback_only():
    p, pport, _ = _proxy()
    try:
        assert p.sock.getsockname()[0] == "127.0.0.1"
    finally:
        p.stop()


# ---- the DevTools pipe ----------------------------------------------------------------------------------------------
def test_the_pipe_client_matches_answers_and_passes_events():
    to_browser_r, to_browser_w = os.pipe()
    from_browser_r, from_browser_w = os.pipe()
    events = []
    cdp = bh.CdpPipe(to_browser_w, from_browser_r, on_event=lambda m, p, s: events.append((m, p, s)))

    def fake_browser():
        buf = b""
        while True:
            d = os.read(to_browser_r, 65536)
            if not d:
                return
            buf += d
            while b"\0" in buf:
                raw, buf = buf.split(b"\0", 1)
                msg = json.loads(raw)
                try:
                    os.write(from_browser_w, json.dumps({"method": "Page.loadEventFired", "params": {"t": 1},
                                                         "sessionId": "S"}).encode() + b"\0")
                except OSError:                                      # the test closed the browser's side
                    return
                if msg["method"] == "Target.closeTarget":
                    out = {"id": msg["id"], "error": {"message": "not found"}}
                else:
                    out = {"id": msg["id"], "result": {"echo": msg["method"], "sid": msg.get("sessionId")}}
                os.write(from_browser_w, json.dumps(out).encode() + b"\0")
    threading.Thread(target=fake_browser, daemon=True).start()
    assert cdp.call("Target.getTargets") == {"echo": "Target.getTargets", "sid": None}
    assert cdp.call("Page.navigate", {"url": "https://example.com/"}, session_id="S1")["sid"] == "S1"
    with pytest.raises(RuntimeError):
        cdp.call("Target.closeTarget", {"targetId": "X"})
    assert ("Page.loadEventFired", {"t": 1}, "S") in events
    os.close(from_browser_w)
    assert cdp.closed.wait(3)
    with pytest.raises((RuntimeError, TimeoutError)):
        cdp.call("Target.getTargets", timeout=0.5)


# ---- the DevTools allowlist (B2 review S6) ---------------------------------------------------------------------------
@pytest.mark.parametrize("method,params", [("Network.getCookies", {}), ("Storage.getCookies", {}),
                                           ("Runtime.evaluate", {"expression": "document.cookie"}),
                                           ("Runtime.evaluate", {}), ("Page.captureScreenshot", {}),
                                           ("Target.exposeDevToolsProtocol", {"targetId": "T"}), ("Bad.method", None)])
def test_a_call_outside_the_allowlist_raises_and_is_never_sent(method, params):
    to_r, to_w = os.pipe()
    from_r, from_w = os.pipe()
    cdp = bh.CdpPipe(to_w, from_r)
    try:
        with pytest.raises(bh.CdpNotAllowed):
            cdp.call(method, params, timeout=0.5)
        os.set_blocking(to_r, False)
        with pytest.raises(BlockingIOError):
            os.read(to_r, 10)                                        # nothing was written to the browser
        assert cdp.next_id == 0
    finally:
        for fd in (to_r, to_w, from_w):
            os.close(fd)


def test_the_allowlist_is_what_the_host_uses():
    assert bh.cdp_allowed("Runtime.evaluate", {"expression": bh.EXPR_SNAPSHOT})
    assert bh.cdp_allowed("Runtime.evaluate", {"expression": bh.EXPR_HREF})
    assert bh.cdp_allowed("Fetch.continueWithAuth", {}) and not bh.cdp_allowed("Fetch.fulfillRequest", {})


# ---- one request per plain-http connection (B2 review BLOCK 1) -------------------------------------------------------
def _keepalive_upstream(first_response):
    """An upstream that answers the first request keep-alive (or as given) and records every byte it ever gets."""
    srv = Listener()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    got = {"data": b"", "conns": 0, "done": threading.Event()}

    def up():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            got["conns"] += 1
            c.settimeout(3)
            answered = False
            try:
                while True:
                    d = c.recv(65536)
                    if not d:
                        break
                    got["data"] += d
                    if not answered and b"\r\n\r\n" in got["data"]:
                        answered = True
                        c.sendall(first_response)
            except OSError:
                pass
            got["done"].set()
            c.close()
    threading.Thread(target=up, daemon=True).start()
    return srv, got


def test_a_kept_alive_connection_never_carries_a_second_request():
    srv, got = _keepalive_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
    up_port = srv.getsockname()[1]
    p, pport, events = _proxy(resolve=_resolver({}), check=lambda a: None if a == "127.0.0.1" else "no")
    try:
        c = socket.create_connection(("127.0.0.1", pport), timeout=5)
        first = (f"GET http://fixture.example:{up_port}/ HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                 f"Proxy-Authorization: {p.auth_header}\r\nProxy-Connection: keep-alive\r\n"
                 "Connection: keep-alive\r\n\r\n")
        second = (f"GET http://other.example/secret HTTP/1.1\r\nHost: other.example\r\nCookie: sid=PERSON\r\n"
                  f"Proxy-Authorization: {p.auth_header}\r\n\r\n")
        c.sendall(first.encode() + second.encode())                 # pipelined in one write
        out = b""
        while True:
            try:
                d = c.recv(65536)
            except ConnectionResetError:
                break
            if not d:
                break                                                # the proxy closed after the one response
            out += d
            try:
                c.sendall(second.encode())                           # and once more on the open connection
            except OSError:
                pass
        c.close()
        assert out.startswith(b"HTTP/1.1 200 OK") and out.endswith(b"ok")
        assert b"Connection: close" in out and b"keep-alive" not in out.lower()
        assert got["done"].wait(5)
        seen = got["data"]
        assert seen.count(b"GET ") == 1 and seen.startswith(b"GET / HTTP/1.1\r\n")
        for leak in (b"other.example", b"Proxy-Authorization", b"Proxy-Connection", b"sid=PERSON",
                     p.secret.encode(), b"keep-alive"):
            assert leak not in seen, leak
        assert b"Connection: close\r\n" in seen and b"Host: fixture.example:%d" % up_port in seen
        assert got["conns"] == 1
    finally:
        p.stop()
        srv.close()


@pytest.mark.parametrize("resp", [
    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=x\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n",
])
def test_an_upstream_407_is_a_plain_502_never_this_proxys_challenge(resp):
    srv, got = _keepalive_upstream(resp)
    up_port = srv.getsockname()[1]
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None if a == "127.0.0.1" else "no")
    try:
        r = _ask(pport, f"GET http://fixture.example:{up_port}/ HTTP/1.1\r\nHost: fixture.example\r\n"
                        f"Proxy-Authorization: {p.auth_header}\r\n\r\n".encode())
        assert b"407" not in r and b"Proxy-Authenticate" not in r and b"HTTP/1.1 502" in r, r
    finally:
        p.stop()
        srv.close()


def test_a_proxy_authenticate_in_any_response_never_reaches_the_browser():
    srv, _got = _keepalive_upstream(b"HTTP/1.1 200 OK\r\nProxy-Authenticate: Basic\r\nContent-Length: 2\r\n\r\nok")
    up_port = srv.getsockname()[1]
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None if a == "127.0.0.1" else "no")
    try:
        r = _ask(pport, f"GET http://fixture.example:{up_port}/ HTTP/1.1\r\n"
                        f"Proxy-Authorization: {p.auth_header}\r\n\r\n".encode())
        assert r.startswith(b"HTTP/1.1 200 OK") and b"Proxy-Authenticate" not in r and r.endswith(b"ok")
    finally:
        p.stop()
        srv.close()


@pytest.mark.parametrize("extra,code", [("Transfer-Encoding: chunked\r\n", b"411"),
                                        ("Content-Length: 1\r\nContent-Length: 2\r\n", b"411"),
                                        ("Content-Length: \xb2\r\n", b"411"),
                                        ("X-A: 1\nProxy-Authorization: x\r\n", b"400"),
                                        (" folded\r\n", b"400")])
def test_a_body_without_one_exact_length_or_an_odd_header_is_refused(origin, extra, code):
    port, got = origin
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None)
    try:
        r = _ask(pport, f"POST http://site.example:{port}/ HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n"
                        f"{extra}\r\n".encode())
        assert r.startswith(b"HTTP/1.1 " + code) and got == []
    finally:
        p.stop()


def test_a_body_is_forwarded_by_its_length_only(origin):
    port, got = origin
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None)
    try:
        r = _ask(pport, f"POST http://site.example:{port}/f HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n"
                        "Content-Length: 3\r\n\r\nabcGET http://x.example/ HTTP/1.1\r\n\r\n".encode())
        assert r.endswith(b"hello")
        assert got[-1].endswith(b"\r\n\r\nabc") and b"x.example" not in got[-1]
    finally:
        p.stop()


# ---- round 2: status and request lines checked whole, deadlines, caps (B2 review round 2) ---------------------------
@pytest.mark.parametrize("resp", [
    # the reviewer's probe shapes: a bare LF in the status line hides a second head / extra headers
    b"HTTP/1.1 100 Continue\n\nHTTP/1.1 407 Proxy Auth\nProxy-Authenticate: Basic realm=\"x\"\nConnection: keep-alive\n"
    b"Content-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\nConnection: keep-alive\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\x1b]52;c;eA==\x07\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nX-A: 1\x0bProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n",
    b"HTTP/2 200 OK\r\n\r\n", b"HTTP/1.1 20 OK\r\n\r\n",
])
def test_a_status_line_that_isnt_one_is_a_502_and_nothing_of_it_passes(resp):
    srv, _got = _keepalive_upstream(resp)
    up_port = srv.getsockname()[1]
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None if a == "127.0.0.1" else "no")
    try:
        r = _ask(pport, f"GET http://fixture.example:{up_port}/ HTTP/1.1\r\n"
                        f"Proxy-Authorization: {p.auth_header}\r\n\r\n".encode())
        assert r.startswith(b"HTTP/1.1 502 Bad Gateway\r\n"), r
        assert b"407" not in r and b"Proxy-Authenticate" not in r and b"keep-alive" not in r and b"\x1b" not in r
    finally:
        p.stop()
        srv.close()


def test_a_status_line_is_rebuilt_from_its_checked_parts():
    assert bh.status_line("HTTP/1.1 200 OK") == "HTTP/1.1 200 OK"
    assert bh.status_line("HTTP/1.0 404") == "HTTP/1.0 404"
    assert bh.status_line("HTTP/1.1 204 ") == "HTTP/1.1 204"
    for bad in ("HTTP/1.1 200 OK\nX: 1", "HTTP/1.1 200 OK\r", "HTTP/1.1 200 O\x00K", "HTTP/1.1  200 OK",
                "HTTP/1.1 600 X", "http/1.1 200 OK", "HTTP/1.1 200 OK\x1b[2J", "HTTP/1.1 200 \x7f"):
        assert bh.status_line(bad) is None, bad
    # R3-3: a reason RFC 9112 allows but that isn't printable ASCII is dropped, the status kept
    for odd in ("HTTP/1.1 200 \u00e4rger", "HTTP/1.1 200 a\tb", "HTTP/1.1 200 " + "x" * 300):
        assert bh.status_line(odd) == "HTTP/1.1 200", odd


@pytest.mark.parametrize("line", ["GET\nX-Inj:1 http://fixture.example/ HTTP/1.1", "G ET http://f.example/ HTTP/1.1",
                                  "GET http://f.example/\x1b HTTP/1.1", "GET http://f.example/ HTTP/2",
                                  "GET http://f.example/ HTTP/1.1\nX: 1", "GE(T http://f.example/ HTTP/1.1",
                                  "GET http://example.com:a\x1bb/ HTTP/1.1"])
def test_a_request_line_that_isnt_one_is_a_400_and_reaches_nobody(origin, line):
    port, got = origin
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None)
    try:
        r = _ask(pport, (line.replace("fixture.example/", f"fixture.example:{port}/") +
                         f"\r\nProxy-Authorization: {p.auth_header}\r\n\r\n").encode("latin-1"))
        assert r.startswith(b"HTTP/1.1 400") and got == []
    finally:
        p.stop()


def test_a_bad_port_is_a_400_and_an_exception_one_safe_line(origin):
    port, got = origin
    logged = []

    def boom(a):
        raise KeyError("x\x1b[2J")
    p = bh.FilterProxy(resolve=_resolver({}), check=boom, log=logged.append)
    pport = p.start()
    try:
        r = _ask(pport, f"GET http://site.example:abc/ HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n\r\n"
                 .encode())
        assert r.startswith(b"HTTP/1.1 400")
        _ask(pport, f"GET http://site.example:{port}/ HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n\r\n"
             .encode())
        assert logged == ["the browser's filter dropped a request it couldn't handle (KeyError)"]
    finally:
        p.stop()


def test_an_early_refusal_arrives_even_with_a_body_still_coming():
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None)
    try:
        with socket.create_connection(("127.0.0.1", pport), timeout=5) as s:
            s.sendall(f"POST http://localhost/ HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n"
                      "Content-Length: 300000\r\n\r\n".encode() + b"z" * 300000)
            out = b""
            while True:
                d = s.recv(65536)
                if not d:
                    break
                out += d
        assert out.startswith(b"HTTP/1.1 403")
    finally:
        p.stop()


def test_a_head_has_an_overall_deadline_and_body_bytes_dont_count():
    p = bh.FilterProxy()
    a, b = socket.socketpair()
    stop = threading.Event()

    def dribble():
        while not stop.is_set():
            try:
                b.sendall(b"G")
            except OSError:
                return
            time.sleep(0.1)
    threading.Thread(target=dribble, daemon=True).start()
    t0 = time.monotonic()
    assert p._read_head(a, timeout=0.6) is None
    assert time.monotonic() - t0 < 2.0                               # not reset by every byte
    stop.set()
    a.close()
    b.close()
    a, b = socket.socketpair()
    head = b"GET http://e.example/ HTTP/1.1\r\nX: " + b"y" * (bh.PROXY_HEAD_MAX - 60) + b"\r\n\r\n"
    assert len(head) <= bh.PROXY_HEAD_MAX
    b.sendall(head + b"B" * 3000)                                    # the body's first bytes in the same reads
    got = p._read_head(a, timeout=2)
    assert got is not None and got.startswith(head)
    a.close()
    b.close()


def test_when_full_the_oldest_connection_without_the_secret_goes(origin, monkeypatch):
    """R3-1: any local process can fill the cap; the browser's new connection still gets through, the oldest goes."""
    port, got = origin
    monkeypatch.setattr(bh, "PROXY_UNAUTHED_MAX", 2)
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None)
    held = []
    try:
        # Open sequentially and wait for each socket to register in p.unauthed so held[0] is deterministically oldest.
        for want in (1, 2):
            held.append(socket.create_connection(("127.0.0.1", pport), timeout=5))
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                with p.unauthed_lock:
                    if len(p.unauthed) >= want:
                        break
                time.sleep(0.01)
            with p.unauthed_lock:
                assert len(p.unauthed) == want, f"expected {want} unauthed connections, got {len(p.unauthed)}"
        r = _ask(pport, f"GET http://site.example:{port}/ HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n\r\n"
                 .encode())
        assert r.endswith(b"hello")                                  # the newest (the browser's) is served
        held[0].settimeout(5.0)
        assert held[0].recv(10) == b""                               # the oldest was let go
    finally:
        for s in held:
            s.close()
        p.stop()


def test_a_refused_connection_keeps_its_slot_through_its_linger(monkeypatch):
    p, pport, _ = _proxy()
    s = socket.create_connection(("127.0.0.1", pport), timeout=5)
    s.sendall(b"GET http://e.example/ HTTP/1.1\r\n\r\n")             # no secret: 407, then the linger
    assert s.recv(100).startswith(b"HTTP/1.1 407")
    time.sleep(0.2)
    assert len(p.unauthed) == 1                                      # still counted while it lingers
    s.close()
    deadline = time.monotonic() + 3
    while p.unauthed and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not p.unauthed
    p.stop()


def test_a_head_before_the_secret_has_two_seconds(monkeypatch):
    p, pport, _ = _proxy()
    try:
        s = socket.create_connection(("127.0.0.1", pport), timeout=5)
        t0 = time.monotonic()
        s.sendall(b"GET http://e.example/ HTTP/1.1\r\n")             # never finished
        assert s.recv(100) == b""
        assert 1.5 < time.monotonic() - t0 < 4.5
        s.close()
    finally:
        p.stop()


def test_headers_named_in_connection_are_not_forwarded(origin):
    port, got = origin
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None)
    try:
        _ask(pport, f"GET http://site.example:{port}/ HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n"
                    "Connection: X-Secret, keep-alive\r\nX-Secret: 1\r\nX-Keep: 2\r\n\r\n".encode())
        assert b"X-Secret" not in got[-1] and b"X-Keep: 2" in got[-1]
    finally:
        p.stop()


@pytest.mark.parametrize("url", ["https://bad host.example/", "https://e\x1b[2j.example/", "https://bänk.example/",
                                 # R3-4: number-like hosts, only one canonical IPv4 spelling passes the name check
                                 "http://0x7f.1/", "http://2130706433/", "http://127.000.0.1/", "http://8.8.8.010/",
                                 "http://1.2.3/", "http://example.0x10/", "http://example.123/",
                                 "http://[fe80::1%25eth0]/"])
def test_a_host_a_browser_never_sends_is_refused(url):
    assert bh.url_scope(url) is not None and bh.origin_of(url) is None



@pytest.mark.parametrize("url,origin", [("http://[2606:4700::1]:8080/", "http://[2606:4700::1]:8080"),
                                        ("http://[2606:4700::1:8080]/", "http://[2606:4700::1:8080]"),
                                        ("https://[2001:db8::1]/", "https://[2001:db8::1]"),
                                        ("http://8.8.8.8/", "http://8.8.8.8"), ("https://Example.COM/", "https://example.com")])
def test_origins_are_unambiguous(url, origin):
    assert bh.origin_of(url) == origin


# ---- round 4 ---------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("host,ok", [(".", False), ("a..b", False), (".a", False), ("a.", True), ("example.com.", True),
                                     ("..", False), ("a.b", True)])
def test_empty_labels_are_no_hosts_name(host, ok):
    assert bh.host_ok(host) is ok


def test_an_authorized_tunnel_is_never_evicted(origin, monkeypatch):
    port, _got = origin
    monkeypatch.setattr(bh, "PROXY_UNAUTHED_MAX", 1)
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None)
    try:
        t = socket.create_connection(("127.0.0.1", pport), timeout=5)
        t.sendall(f"CONNECT site.example:{port} HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n\r\n".encode())
        assert t.recv(100).startswith(b"HTTP/1.1 200 Connection Established")
        flood = [socket.create_connection(("127.0.0.1", pport), timeout=5) for _ in range(5)]   # each evicts the last
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            with p.unauthed_lock:
                if len(p.unauthed) == 1:
                    break
            time.sleep(0.01)
        with p.unauthed_lock:
            assert not any(s is t for s in p.unauthed) and len(p.unauthed) <= 1
        t.sendall(b"GET / HTTP/1.1\r\nHost: site.example\r\n\r\n")
        out = b""
        while not out.endswith(b"hello"):
            d = t.recv(100)
            if not d:
                break
            out += d
        assert out.endswith(b"hello")                                # the tunnel still carries
        for s in flood + [t]:
            s.close()
    finally:
        p.stop()


# ---- B7 F7 / F9 at the proxy ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("host", ["www.google.com", "clients2.google.com", "update.googleapis.com", "fonts.gstatic.com",
                                  "redirector.gvt1.com", "WWW.GOOGLE.COM."])
def test_the_browsers_background_hosts_are_refused_unless_allowed(origin, host):
    port, got = origin
    p, pport, events = _proxy(resolve=_resolver({}), check=lambda a: None)
    try:
        r = _ask(pport, f"CONNECT {host}:{port} HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n\r\n".encode())
        assert r.startswith(b"HTTP/1.1 403") and events[-1][1]["why"] == bh.WHY_BACKGROUND
    finally:
        p.stop()
    p, pport, _ = _proxy(resolve=_resolver({}), check=lambda a: None, background_ok=lambda h: True)
    try:
        r = _ask(pport, f"CONNECT {host}:{port} HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n\r\n".encode())
        assert r.startswith(b"HTTP/1.1 200")
    finally:
        p.stop()
    assert not bh.background_host("google.com.evil.example") and not bh.background_host("notgoogle.com")


def _flood_upstream(chunk_s=0.0, total=None):
    srv = Listener()
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)

    def run():
        c, _ = srv.accept()
        c.recv(65536)
        try:
            c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            sent = 0
            while total is None or sent < total:
                c.sendall(b"x" * 65536)
                sent += 65536
                if chunk_s:
                    time.sleep(chunk_s)
        except OSError:
            pass
        c.close()
    threading.Thread(target=run, daemon=True).start()
    return srv


@pytest.mark.parametrize("cap", ["bytes", "time"])
def test_an_endless_response_is_cut(monkeypatch, cap):
    if cap == "bytes":
        monkeypatch.setattr(bh, "PROXY_CONN_MAX_BYTES", 1 << 20)
        srv = _flood_upstream()
    else:
        monkeypatch.setattr(bh, "PROXY_CONN_MAX_S", 0.5)
        srv = _flood_upstream(chunk_s=0.05)
    up_port = srv.getsockname()[1]
    p, pport, events = _proxy(resolve=_resolver({}), check=lambda a: None)
    try:
        t0 = time.monotonic()
        with socket.create_connection(("127.0.0.1", pport), timeout=10) as s:
            s.sendall(f"GET http://fixture.example:{up_port}/ HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n\r\n"
                      .encode())
            n = 0
            while True:
                d = s.recv(65536)
                if not d:
                    break
                n += len(d)
        assert time.monotonic() - t0 < 8
        assert any(k == "cut" for k, _ in events)
        if cap == "bytes":
            assert n < (1 << 20) + 3 * 65536
    finally:
        p.stop()
        srv.close()



# ---- B7 re-walk F7 b: the wall-clock cap fires with no bytes flowing ------------------------------------------------
def _silent_upstream():
    srv = Listener()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    held = []

    def run():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            held.append(c)                                           # reads nothing, sends nothing, never closes
    threading.Thread(target=run, daemon=True).start()
    return srv, held


@pytest.mark.parametrize("kind", ["plain", "connect"])
def test_a_silent_upstream_is_cut_at_the_wall_clock_cap(monkeypatch, kind):
    monkeypatch.setattr(bh, "PROXY_CONN_MAX_S", 0.6)
    srv, _held = _silent_upstream()
    port = srv.getsockname()[1]
    p, pport, events = _proxy(resolve=_resolver({}), check=lambda a: None)
    try:
        t0 = time.monotonic()
        with socket.create_connection(("127.0.0.1", pport), timeout=10) as s:
            if kind == "plain":
                s.sendall(f"GET http://fixture.example:{port}/ HTTP/1.1\r\nProxy-Authorization: {p.auth_header}"
                          "\r\n\r\n".encode())
            else:
                s.sendall(f"CONNECT fixture.example:{port} HTTP/1.1\r\nProxy-Authorization: {p.auth_header}"
                          "\r\n\r\n".encode())
            out = b""
            while True:
                d = s.recv(4096)
                if not d:
                    break
                out += d
        took = time.monotonic() - t0
        assert took < 5, took                                        # not PROXY_IDLE_S, not "never"
        assert any(k == "cut" for k, _kw in events)
        if kind == "plain":
            assert out.startswith(b"HTTP/1.1 504")
        else:
            assert out.startswith(b"HTTP/1.1 200 Connection Established")
    finally:
        p.stop()
        srv.close()
