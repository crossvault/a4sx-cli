"""Mesh M2, F10: allowed-only egress for browser cells (the decision, relayed by the review: "only approved hosts,
approved once per site"). The filter passes only an allowed site's host or an extra host the person allowed for the
page's site (per site, never per cell); the name is checked before any lookup (a refused host is never resolved), and
private stays refused allowed or not. Navigations, subresources, prefetch, preconnect and every redirect hop are each
gated. The page's refused hosts are said once per page; the allow is the person's own, in their terminal only (never
inside an agent's session, never by a page or a cell). The navigation allow-list is unchanged. With the review's fixture
pages /sub (subresources on other hosts) and /dnsprobe (unique names a lookup would reveal), served here."""
from __future__ import annotations

import argparse
import io
import json
import os
import pathlib
import re
import socket
import threading

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401
from tests._servers import Listener

bh = amdx._browser_mod()
ROOT = pathlib.Path(__file__).resolve().parents[1]
SITE = "https://shop.example"
#: Its own line right before the [y/N] line of both allow questions
HONESTY = ("Under reduced isolation an agent of yours on this computer could change this list itself; this question "
           "protects against mistakes, not against a determined agent.")
OTHER = "https://news.example"


# ---- a scripted browser and the review's fixture pages ------------------------------------------------------------------
class FakeCdp:
    def __init__(self):
        self.calls, self.location, self.host, self.loads = [], "about:blank", None, 0
        self.during_load = None

    def call(self, method, params=None, session_id=None, timeout=30.0):
        assert bh.cdp_allowed(method, params), method
        self.calls.append((method, params or {}, session_id))
        if method == "Page.getFrameTree":
            return {"frameTree": {"frame": {"id": "T1", "loaderId": f"L{self.loads}"}}}
        if method == "Page.createIsolatedWorld":
            return {"executionContextId": 7}
        if method == "Target.getTargets":
            return {"targetInfos": [{"targetId": "T1", "type": "page"}]}
        if method == "Target.attachToTarget":
            return {"sessionId": "S1"}
        if method == "Page.navigate":
            self.loads += 1
            self.location = params["url"]
            if self.during_load and params["url"] != "about:blank":
                self.during_load()
            if self.host:
                self.host.on_event("Page.loadEventFired", {}, session_id)
            return {"frameId": "T1"}
        if method == "Runtime.evaluate":
            v = self.location if params["expression"] == bh.EXPR_HREF else {"href": self.location, "text": "page"}
            return {"result": {"value": v}}
        return {}

    def last(self):
        return self.calls[-1][0]


@pytest.fixture
def cell(tmp_path):
    cdp = FakeCdp()
    lines = []
    allow = bh.AllowStore(str(tmp_path / "allowed.json"))
    proxy = bh.FilterProxy(secret="s3cret")
    h = bh.BrowserHost(cdp, proxy, allow, emit=lines.append, prog="a4sx", cell="shop-browser")
    cdp.host = h
    h.setup()
    return h, cdp, allow, lines


#: What a page on the allowed site asks the browser to load
PAGES = {
    "/sub": ('<link rel="preconnect" href="https://fonts.gstatic.com"><link rel="stylesheet" '
             'href="https://fonts.googleapis.com/css2"><script src="https://cdn.x.example/a.js"></script>'
             '<img src="https://img.x.example/b.png"><img src="https://cdn.x.example/c.png">'),
    "/dnsprobe": "".join(f'<img src="https://p{i}.f10-dnsprobe.example/x.png">' for i in range(6)),
}


def _hosts_of(page: str) -> list:
    return [m.group(1) for m in re.finditer(r'(?:href|src)="https://([^/"]+)', PAGES[page])]


@pytest.fixture
def upstream():
    """One local server for every name the resolver maps to it: CONNECT tunnels and plain-http answers."""
    srv = Listener()
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    port = srv.getsockname()[1]
    hits = []

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                c.settimeout(2)
                d = c.recv(65536)
                hits.append(d)
                if d.startswith(b"GET /go"):   # a redirect hop to a host nobody allowed
                    c.sendall(b"HTTP/1.1 302 Found\r\nLocation: http://evil.example/\r\nContent-Length: 0\r\n\r\n")
                elif d:
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            except OSError:
                pass
            finally:
                c.close()
    threading.Thread(target=serve, daemon=True).start()
    yield port, hits
    srv.close()


class Resolver:
    """Records every lookup the filter makes; every name means the local upstream (the check lets it through)."""

    def __init__(self, addr="127.0.0.1", per_name=None):
        self.asked, self.addr, self.per_name = [], addr, per_name or {}

    def __call__(self, host, port, fam, typ):
        self.asked.append(host)
        return [(socket.AF_INET, typ, 6, "", (self.per_name.get(host, self.addr), port))]


def _wired(h, resolver, check=lambda a: None):
    """The filter as `browser-host` wires it (amdx): the host's gate, the backstop on the same gate, the page's list."""
    events = []
    act = bh.ProxyActivity(h.emit, wanted=h.note_refused)

    def on_event(kind, **kw):
        events.append((kind, kw))
        act.on_event(kind, **kw)
    p = bh.FilterProxy(secret="s3cret", resolve=resolver, check=check, on_event=on_event,
                       background_ok=h.egress_ok, host_gate=h.egress_ok)
    return p, p.start(), events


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


def _connect(p, port, host, uport) -> bytes:
    return _ask(port, f"CONNECT {host}:{uport} HTTP/1.1\r\nProxy-Authorization: {p.auth_header}\r\n\r\n".encode())


def _get(p, port, url, extra="") -> bytes:
    host = url.split("/")[2]
    return _ask(port, f"GET {url} HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: {p.auth_header}\r\n{extra}"
                      f"\r\n".encode())


def _open(h, url, caller="reviewer"):
    return h.tool(caller, {"v": 1, "tool": "browser_open", "args": {"url": url}, "req_id": "q"})


def _wanted_lines(lines):
    return [ln for ln in lines if " wanted to load from: " in ln]


# ---- the filter: the name first, no lookup for a refused host -------------------------------------------------------
def test_a_subresource_from_an_unallowed_host_is_refused_without_a_lookup(cell, upstream):
    h, _cdp, allow, _lines = cell
    uport, hits = upstream
    allow.allow("reviewer", SITE)
    h.set_site(SITE)
    res = Resolver()
    p, port, events = _wired(h, res)
    try:
        assert _connect(p, port, "cdn.x.example", uport).startswith(b"HTTP/1.1 403")
        assert _get(p, port, f"http://img.x.example:{uport}/b.png").startswith(b"HTTP/1.1 403")
        assert res.asked == [] and hits == []                              # never resolved, never reached
        assert [k["why"] for _k, k in events] == [bh.WHY_NOT_LISTED] * 2
        assert _connect(p, port, "shop.example", uport).startswith(b"HTTP/1.1 200")   # the allowed site's host
        assert res.asked == ["shop.example"]
    finally:
        p.stop()


def test_cell01_dnsprobe_page_resolves_none_of_its_names(cell, upstream):
    h, _cdp, allow, lines = cell
    uport, _hits = upstream
    allow.allow("reviewer", SITE)
    res = Resolver()
    p, port, _events = _wired(h, res)
    try:
        def browser_loads_the_page():   # Chrome asks for every subresource of /dnsprobe through the filter
            for host in _hosts_of("/dnsprobe"):
                assert _connect(p, port, host, uport).startswith(b"HTTP/1.1 403")
        h.cdp.during_load = browser_loads_the_page
        assert _open(h, SITE + "/dnsprobe")["ok"] is True
        assert not [n for n in res.asked if "dnsprobe" in n]               # no lookup of any probe name, anywhere
        assert len(_wanted_lines(lines)) == 1
    finally:
        p.stop()


def test_chrome_itself_resolves_nothing():
    """No name leaves through Chrome's own resolver either (layer 1 everywhere; the filter's lookup only)."""
    argv = bh.chrome_argv("/c", "/p", 1)
    assert bh.NETNS_RESOLVER_RULES in argv and "MAP * ~NOTFOUND" in bh.NETNS_RESOLVER_RULES


def test_redirect_hops_to_unallowed_hosts_are_refused(cell, upstream):
    h, cdp, allow, _lines = cell
    uport, hits = upstream
    allow.allow("reviewer", SITE)
    h.set_site(SITE)
    res = Resolver()
    p, port, events = _wired(h, res)
    try:
        r = _get(p, port, f"http://shop.example:{uport}/go")
        assert r.startswith(b"HTTP/1.1 302") and b"Location: http://evil.example/" in r
        assert _get(p, port, "http://evil.example/").startswith(b"HTTP/1.1 403")      # the browser follows: refused
        assert "evil.example" not in res.asked and events[-1][1]["why"] == bh.WHY_NOT_LISTED
    finally:
        p.stop()
    # the Fetch layer: each hop of the page's own navigation is a main-frame document and needs an allowed SITE
    allow.allow_hosts(SITE, ["cdn.x.example"])
    for url, done in (("https://evil.example/", "Fetch.failRequest"), ("https://cdn.x.example/", "Fetch.failRequest"),
                      ("https://shop.example/next", "Fetch.continueRequest")):
        h.handle_event("Fetch.requestPaused", {"requestId": "R", "request": {"url": url}, "resourceType": "Document",
                                               "frameId": "T1", "redirectedRequestId": "R0"}, "S1")
        assert cdp.last() == done, url


def test_prefetch_and_preconnect_are_refused(cell, upstream):
    h, cdp, allow, _lines = cell
    uport, hits = upstream
    allow.allow("reviewer", SITE)
    h.set_site(SITE)
    res = Resolver()
    p, port, _events = _wired(h, res)
    try:
        assert _connect(p, port, "cdn.x.example", uport).startswith(b"HTTP/1.1 403")    # preconnect: a bare CONNECT
        assert _get(p, port, f"http://cdn.x.example:{uport}/next.html",
                    "Sec-Purpose: prefetch\r\n").startswith(b"HTTP/1.1 403")            # prefetch
        assert res.asked == [] and hits == []
    finally:
        p.stop()
    for kind in ("Prefetch", "Other", "Script"):
        h.handle_event("Fetch.requestPaused", {"requestId": "R", "request": {"url": "https://cdn.x.example/p"},
                                               "resourceType": kind, "frameId": "T1"}, "S1")
        assert cdp.last() == "Fetch.failRequest"


def test_private_stays_refused_even_if_allowed(cell, upstream):
    h, _cdp, allow, _lines = cell
    uport, _hits = upstream
    allow.allow("reviewer", "https://intranet.example")
    allow.allow_hosts(SITE, ["files.example"])
    h.set_site(SITE)
    res = Resolver(per_name={"intranet.example": "10.1.2.3", "files.example": "192.168.1.5"})
    p, port, events = _wired(h, res, check=bh.address_checked)
    try:
        for host in ("intranet.example", "files.example"):
            assert _connect(p, port, host, uport).startswith(b"HTTP/1.1 403")
            assert events[-1][1]["why"] == bh.WHY_LOCAL
        assert res.asked == ["intranet.example", "files.example"]          # allowed: looked up, then the address checked
    finally:
        p.stop()
    p = bh.FilterProxy(host_gate=lambda host: True)                         # a gate that says yes to everything
    assert p._dial("localhost", 80) == (None, bh.WHY_LOCAL)


def test_a_gate_that_fails_refuses():
    def boom(host):
        raise RuntimeError("x")
    assert bh.FilterProxy(host_gate=boom)._dial("a.example", 443) == (None, bh.WHY_NOT_LISTED)


def test_without_a_gate_the_filter_is_as_before():
    p = bh.FilterProxy(resolve=Resolver(), check=lambda a: None)
    assert p.host_gate is None


# ---- per site, never per cell ---------------------------------------------------------------------------------------
def test_an_extra_host_is_allowed_for_its_site_only(cell):
    h, _cdp, allow, _lines = cell
    allow.allow("reviewer", SITE)
    allow.allow("reviewer", OTHER)
    allow.allow_hosts(SITE, ["fonts.gstatic.com", "CDN.X.Example."])
    h.set_site(SITE)
    assert h.egress_ok("fonts.gstatic.com") and h.egress_ok("cdn.x.example") and h.egress_ok("news.example")
    h.set_site(OTHER)
    assert not h.egress_ok("fonts.gstatic.com") and not h.egress_ok("cdn.x.example")
    h.set_site(None)
    assert not h.egress_ok("fonts.gstatic.com") and h.egress_ok("shop.example")


def test_the_google_backstop_lets_a_host_allowed_for_the_site_through(cell, upstream):
    h, _cdp, allow, _lines = cell
    uport, _hits = upstream
    allow.allow("reviewer", SITE)
    allow.allow_hosts(SITE, ["fonts.gstatic.com"])
    p, port, events = _wired(h, Resolver())
    try:
        h.set_site(SITE)
        assert _connect(p, port, "fonts.gstatic.com", uport).startswith(b"HTTP/1.1 200")
        h.set_site(OTHER)
        assert _connect(p, port, "fonts.gstatic.com", uport).startswith(b"HTTP/1.1 403")
        assert events[-1][1]["why"] == bh.WHY_BACKGROUND                    # counted as the browser's own, as before
    finally:
        p.stop()


def test_the_pages_own_google_request_is_listed_under_the_page(cell):
    h, cdp, allow, lines = cell
    allow.allow("reviewer", SITE)
    h.set_site(SITE)
    h.handle_event("Fetch.requestPaused", {"requestId": "R", "request": {"url": "https://fonts.gstatic.com/f.woff2"},
                                           "resourceType": "Font", "frameId": "T1"}, "S1")
    assert cdp.last() == "Fetch.failRequest"
    h.flush_wanted()
    assert _wanted_lines(lines)[-1].endswith(
        "https://shop.example wanted to load from: fonts.gstatic.com. Refused: not allowed for this site; to allow "
        "them, run `a4sx browser allow-hosts --cell shop-browser https://shop.example` in your own terminal.")


# ---- the page's list, said once -------------------------------------------------------------------------------------
def test_the_per_page_list_is_said_once(cell, upstream):
    h, _cdp, allow, lines = cell
    uport, _hits = upstream
    allow.allow("reviewer", SITE)
    p, port, _events = _wired(h, Resolver())
    try:
        def browser_loads_the_page():   # /sub, loaded twice over (a retry, a second image of the same host)
            for _ in range(2):
                for host in _hosts_of("/sub"):
                    _connect(p, port, host, uport)
        h.cdp.during_load = browser_loads_the_page
        r = _open(h, SITE + "/sub")
        assert r["ok"] is True and "x.example" not in json.dumps(r)        # never in the caller's answer
        said = _wanted_lines(lines)
        assert len(said) == 1
        assert said[0].endswith("https://shop.example wanted to load from: cdn.x.example, img.x.example. Refused: "
                                "not allowed for this site; to allow them, run `a4sx browser allow-hosts --cell "
                                "shop-browser https://shop.example` in your own terminal.")
        # the Google hosts, refused at the filter, are the browser's background count, as before (one line)
        assert sum("background request(s)" in ln for ln in lines) == 1
        for host in _hosts_of("/sub"):                                     # the same hosts again: nothing more said
            _connect(p, port, host, uport)
        h.tool("reviewer", {"v": 1, "tool": "browser_read", "args": {}, "req_id": "r"})
        assert len(_wanted_lines(lines)) == 1
        _connect(p, port, "late.x.example", uport)                         # a lazy load: said once, alone
        h.tool("reviewer", {"v": 1, "tool": "browser_read", "args": {}, "req_id": "r"})
        assert len(_wanted_lines(lines)) == 2 and " wanted to load from: late.x.example. " in lines[-1]
        assert allow.wanted(SITE) == ["cdn.x.example", "img.x.example", "late.x.example"]
    finally:
        p.stop()


def test_a_long_list_names_five_and_counts_the_rest(cell):
    h, _cdp, allow, lines = cell
    h.set_site(SITE)
    for i in range(8):
        h.note_refused(f"h{i}.example")
    h.note_refused("bad host\x1b")                                          # never a name a browser sends
    h.flush_wanted()
    assert " wanted to load from: h0.example, h1.example, h2.example, h3.example, h4.example and 3 more. " in lines[-1]
    assert len(allow.wanted(SITE)) == 8


def test_nothing_is_listed_without_a_page(cell):
    h, _cdp, _allow, lines = cell
    h.note_refused("cdn.x.example")
    h.flush_wanted()
    assert _wanted_lines(lines) == []


def test_a_page_navigating_itself_moves_the_site_and_says_the_old_list(cell):
    h, _cdp, allow, lines = cell
    h.set_site(SITE)
    h.note_refused("cdn.x.example")
    h.handle_event("Page.frameNavigated", {"frame": {"id": "T1", "url": "https://news.example/a"}}, "S1")
    assert h.site == OTHER and len(_wanted_lines(lines)) == 1
    h.handle_event("Page.frameNavigated", {"frame": {"id": "F2", "parentId": "T1", "url": "https://x.example/"}}, "S1")
    h.handle_event("Page.frameNavigated", {"frame": {"id": "T9", "url": "https://x.example/"}}, "S7")   # a frame's
    assert h.site == OTHER


# ---- the allow: the person's, in their own terminal only ------------------------------------------------------------
@pytest.fixture
def cli(tmp_path, monkeypatch):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "browser")
    monkeypatch.delenv("A4SX_HARNESS", raising=False)
    monkeypatch.delenv(amdx.MESH_SESSION_ENV, raising=False)
    monkeypatch.delenv("GROK_HOME", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    monkeypatch.delenv(bh.TEST_ALLOW_ENV, raising=False)
    monkeypatch.setattr(amdx, "_under_a4sx_harness_process", lambda: False)
    root = tmp_path / "browser"
    monkeypatch.setattr(amdx, "_browser_root", lambda: str(root))
    d = root / ("msh_" + "a" * 20) / "shop-browser"
    (d / "profile").mkdir(parents=True)
    store = bh.AllowStore(str(d / "allowed.json"))

    def run(*rest, answer="y\n", tty=True, cell="shop-browser", mesh=None, action="allow-hosts", out=None):
        stdin = io.StringIO(answer)
        stdin.isatty = lambda: tty
        err = io.StringIO()
        err.isatty = lambda: tty
        monkeypatch.setattr("sys.stdin", stdin)
        monkeypatch.setattr("sys.stderr", err)
        if out is not None:
            monkeypatch.setattr("sys.stdout", out)
        try:
            code = amdx.cmd_browser(argparse.Namespace(action=action, cell=cell, mesh=mesh, rest=list(rest)))
        except SystemExit as e:
            return e.code, err.getvalue()
        return code, err.getvalue()
    return run, store, d


def test_the_person_allows_the_reported_hosts_once_for_the_site(cli):
    run, store, _d = cli
    store.allow("reviewer", SITE)
    store.wanted_add(SITE, ["cdn.x.example", "img.x.example", "localhost", "10.0.0.1"])   # a page chose these names
    code, out = run(SITE)
    assert code == 0
    assert out.startswith("Let pages of https://shop.example in browser cell «shop-browser» load from these hosts?\n"
                          "  cdn.x.example\n  img.x.example\n" + HONESTY + "\n"
                          "Allow only hosts you trust for this site; they stay allowed for 30 days. [y/N] ")
    assert out.endswith("allowed for https://shop.example in «shop-browser»: cdn.x.example, img.x.example. Pages of "
                        "other sites still can't load from them.\n")
    assert store.extras(SITE) == {"cdn.x.example", "img.x.example"} and store.extras(OTHER) == set()
    assert store.wanted(SITE) == ["localhost", "10.0.0.1"]                  # never offered, never allowed
    assert store.allowed("reviewer", SITE)                                  # the site's own allow kept


def test_named_hosts_and_a_no(cli):
    run, store, _d = cli
    code, out = run(SITE + "/any/page", "fonts.gstatic.com", answer="n\n")
    assert code == 1 and out.endswith("a4sx: nothing was allowed.\n") and store.extras(SITE) == set()
    code, _out = run(SITE, "fonts.gstatic.com")
    assert code == 0 and store.extras(SITE) == {"fonts.gstatic.com"}


@pytest.mark.parametrize("marker", ["A4SX_HARNESS", "MESH", "GROK_HOME", "CODEX_HOME", "ANCESTRY"])
def test_never_inside_an_agents_session_even_with_a_pty(cli, monkeypatch, marker, tmp_path):
    run, store, _d = cli
    if marker == "A4SX_HARNESS":
        monkeypatch.setenv("A4SX_HARNESS", "1")
    elif marker == "MESH":
        monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    elif marker in ("GROK_HOME", "CODEX_HOME"):
        monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path / "st"))
        monkeypatch.setenv(marker, str(tmp_path / "st" / "a4sx" / marker.split("_")[0].lower() / "cell"))
    else:
        monkeypatch.setattr(amdx, "_under_a4sx_harness_process", lambda: True)
    code, _out = run(SITE, "cdn.x.example")
    assert code == ("a4sx: not allowed: this runs inside an agent's session; only you can allow hosts, in your own "
                    "terminal. Nothing was changed.")
    assert store.extras(SITE) == set()


def test_never_without_a_terminal(cli):
    run, store, _d = cli
    code, _out = run(SITE, "cdn.x.example", tty=False)
    assert code == ("a4sx: not allowed: only you can allow hosts, in your own terminal, and this command has no "
                    "terminal to ask you in. Nothing was changed.")
    assert store.extras(SITE) == set()


@pytest.mark.parametrize("host", ["localhost", "printer.local", "10.0.0.1", "::1", "intranet", "a b", "169.254.169.254"])
def test_a_local_or_private_host_is_never_allowed(cli, host):
    run, store, _d = cli
    code, _out = run(SITE, "cdn.x.example", host)
    assert code.startswith("a4sx: not allowed: ") and code.endswith(" is a local or private address or not a host "
                                                                    "name, and browser cells never reach those. "
                                                                    "Nothing was changed.")
    assert store.extras(SITE) == set()


@pytest.mark.parametrize("site", ["file:///etc", "http://localhost", "https://10.0.0.1", "data:text/html,x", "shop"])
def test_a_site_that_isnt_one_is_refused(cli, site):
    run, _store, _d = cli
    code, _out = run(site, "cdn.x.example")
    assert code.endswith(" isn't a web site's address (https://… or http://…). Nothing was changed.")


def test_the_cell_must_exist_and_be_one(cli, tmp_path):
    run, _store, d = cli
    assert run(SITE, "a.example", cell="nope")[0] == ("a4sx: not allowed: there's no browser cell «nope» on this "
                                                      "computer. Nothing was changed.")
    (d.parent.parent / ("msh_" + "b" * 20) / "shop-browser" / "profile").mkdir(parents=True)
    assert run(SITE, "a.example")[0] == ("a4sx: not allowed: «shop-browser» names browser cells in more than one mesh "
                                         "here; add --mesh MESH_ID. Nothing was changed.")
    assert run(SITE, "a.example", mesh="msh_" + "a" * 20)[0] == 0


def test_nothing_reported_says_so(cli):
    run, _store, _d = cli
    assert run(SITE)[0] == ("a4sx: nothing to allow: «shop-browser» hasn't reported hosts that https://shop.example "
                            "wanted to load from. Name the hosts after the site to allow them anyway. Nothing was "
                            "changed.")


def test_only_the_persons_command_writes_an_allow():
    """No tool, no page event, no mesh message reaches allow_hosts: only the person's `browser allow-hosts`."""
    host_src = (ROOT / "cli" / "browser_host.py").read_text(encoding="utf-8")
    cli_src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    assert host_src.count("allow_hosts(") == 1                              # its definition only
    assert re.findall(r"\.allow_hosts\(", cli_src) == [".allow_hosts("]     # in _browser_allow_hosts only
    assert re.findall(r"\.allow_site\(", cli_src) == [".allow_site("]
    assert host_src.count("allow_site(") == 1 and host_src.count("forget_site(") == 1
    fn = cli_src[cli_src.index("def _browser_allow_cmd("):cli_src.index("def cmd_browser(")]
    assert fn.index("_in_a4sx_harness()") < fn.index("_browser_ask_yes(") < fn.index(".allow_site(")
    assert fn.index("_browser_ask_yes(", fn.index(".allow_site(")) < fn.index(".allow_hosts(")
    ask = cli_src[cli_src.index("def _browser_ask_yes("):cli_src.index("def _browser_store_write(")]
    assert "isatty()" in ask
    assert bh.TOOLS == ("browser_open", "browser_read")


def test_the_launch_wires_the_gate():
    src = (ROOT / "cli" / "amdx.py").read_text(encoding="utf-8")
    assert "background_ok=egress_ok, host_gate=egress_ok" in src
    assert "ProxyActivity(emit, wanted=wanted)" in src


# ---- the navigation allow-list is unchanged -------------------------------------------------------------------------
def test_the_navigation_allow_list_is_unchanged(cell):
    h, cdp, allow, _lines = cell
    allow.allow_hosts(SITE, ["cdn.x.example"])
    assert not allow.allowed("reviewer", SITE) and not allow.any_host("cdn.x.example")   # extras are no site
    r = _open(h, "https://cdn.x.example/")
    assert r["ok"] is False and r["error"].endswith("the browser cell's person didn't allow it")
    allow.allow("reviewer", SITE)
    assert allow.extras(SITE) == {"cdn.x.example"}                          # a site allow keeps the extras
    assert _open(h, SITE + "/")["ok"] is True and h.site == SITE
    assert not allow.allowed("other", SITE)                                 # still one yes per (caller, origin)
    data = json.loads(pathlib.Path(allow.path).read_text())
    assert set(data) == {"reviewer https://shop.example", "subresources"}
    assert oct(os.stat(allow.path).st_mode & 0o777) == "0o600"


def test_expired_extras_are_gone(cell, monkeypatch):
    _h, _cdp, allow, _lines = cell
    allow.allow_hosts(SITE, ["cdn.x.example"])
    t = bh.time.time()
    monkeypatch.setattr(bh.time, "time", lambda: t + bh.ALLOW_KEEP_S + 1)
    assert allow.extras(SITE) == set()


def test_the_texts_verbatim():
    assert bh.WHY_NOT_LISTED == "not a host you allowed for this site"
    assert bh.TEXT_ACT_WANTED == ("{hhmm} {site_shown} wanted to load from: {hosts}. Refused: not allowed for this site; to "
                                  "allow them, run `{prog} browser allow-hosts --cell {cell} {site}` in your own "
                                  "terminal.")
    assert amdx.BROWSER_TEXT_ALLOW_HOSTS_FAILED == ("not allowed: the cell's allow list couldn't be written ({why}). "
                                                    "Nothing was changed.")
    assert amdx.BROWSER_TEXT_ALLOW_HOSTS_HELP == ("allow-hosts: let one site's pages load from more hosts (asks you in "
                                                  "your terminal)")


# ---- T9: the site allow, the list, taking one back (same rules: the person's, in their own terminal) ---------------
def test_allow_site_asks_once_and_is_live(cli, cell):
    run, store, d = cli
    h, _cdp, _allow, lines = cell
    h.allow = store                                                          # the running cell reads the same file
    assert _open(h, SITE + "/")["ok"] is False
    assert lines[-1].endswith("«reviewer» asked for https://shop.example. Refused: not a site you allowed; to allow "
                              "it, run `a4sx browser allow-site --cell shop-browser https://shop.example` in your own "
                              "terminal.")
    code, out = run(SITE + "/some/page", action="allow-site")
    assert code == 0
    assert out.startswith("Let agents of your own cells open and read pages of https://shop.example in browser cell "
                          "«shop-browser»?\n" + HONESTY + "\nAllow only sites you trust; it stays allowed for 30 days. "
                          "[y/N] ")
    assert out.endswith("a4sx: allowed in «shop-browser»: https://shop.example. Its pages can load only from "
                        "https://shop.example itself until you allow more hosts for it.\n")
    assert _open(h, SITE + "/")["ok"] is True and _open(h, SITE + "/", caller="tester")["ok"] is True   # any caller
    assert h.egress_ok("shop.example") and not h.egress_ok("cdn.x.example")
    assert store.listing()[SITE]["until"] > bh.time.time() + bh.ALLOW_KEEP_S - 60


def test_allow_site_no_and_no_terminal(cli):
    run, store, _d = cli
    code, out = run(SITE, action="allow-site", answer="\n")
    assert code == 1 and out.endswith("a4sx: nothing was allowed.\n") and store.listing() == {}
    code, _out = run(SITE, action="allow-site", tty=False)
    assert code == ("a4sx: not allowed: only you can allow sites, in your own terminal, and this command has no "
                    "terminal to ask you in. Nothing was changed.")
    assert run("http://localhost:8080", action="allow-site")[0].endswith(" isn't a web site's address (https://… or "
                                                                         "http://…). Nothing was changed.")
    assert store.listing() == {}


@pytest.mark.parametrize("marker", ["A4SX_HARNESS", "CODEX_HOME", "ANCESTRY"])
def test_allow_site_and_forget_site_never_inside_an_agents_session(cli, monkeypatch, marker, tmp_path):
    run, store, _d = cli
    store.allow_site(SITE)
    if marker == "A4SX_HARNESS":
        monkeypatch.setenv("A4SX_HARNESS", "1")
    elif marker == "CODEX_HOME":
        monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path / "st"))
        monkeypatch.setenv("CODEX_HOME", str(tmp_path / "st" / "a4sx" / "codex" / "cell"))
    else:
        monkeypatch.setattr(amdx, "_under_a4sx_harness_process", lambda: True)
    assert run(OTHER, action="allow-site")[0] == ("a4sx: not allowed: this runs inside an agent's session; only you "
                                                  "can allow sites, in your own terminal. Nothing was changed.")
    assert run(SITE, action="forget-site")[0] == ("a4sx: not done: this runs inside an agent's session; only you can "
                                                  "take a site back, in your own terminal. Nothing was changed.")
    assert set(store.listing()) == {SITE}


def test_allowed_lists_sites_and_their_hosts(cli, monkeypatch):
    run, store, _d = cli
    out = io.StringIO()
    assert run(action="allowed", out=out)[0] == 0
    assert out.getvalue() == ("a4sx: nothing is allowed in «shop-browser»: every site is refused. Allow one with "
                              "`a4sx browser allow-site --cell shop-browser SITE` in your own terminal.\n")
    monkeypatch.setattr(bh.time, "time", lambda: 1_800_000_000.0)
    store.allow_site(SITE)
    store.allow("reviewer", OTHER)
    store.allow_hosts(SITE, ["fonts.gstatic.com"])
    store.allow_hosts("https://hosts-only.example", ["cdn.x.example"])
    monkeypatch.setattr(amdx.time, "localtime", bh.time.gmtime)
    out = io.StringIO()
    assert run(action="allowed", out=out)[0] == 0
    assert out.getvalue() == ("allowed in «shop-browser»:\n"
                              "  https://hosts-only.example: not allowed as a site (its hosts below are kept)\n"
                              "    its pages may also load from cdn.x.example, until 2027-02-14 08:00\n"
                              "  https://news.example for «reviewer» only, until 2027-02-14 08:00\n"
                              "  https://shop.example, until 2027-02-14 08:00\n"
                              "    its pages may also load from fonts.gstatic.com, until 2027-02-14 08:00\n")


def test_forget_site_takes_it_and_its_hosts_back_live(cli, cell):
    run, store, _d = cli
    h, _cdp, _allow, _lines = cell
    h.allow = store
    store.allow_site(SITE)
    store.allow("reviewer", SITE)
    store.allow_site(OTHER)
    store.allow_hosts(SITE, ["cdn.x.example"])
    assert _open(h, SITE + "/")["ok"] is True and h.egress_ok("cdn.x.example")
    code, out = run(SITE + "/x", action="forget-site")
    assert code == 0 and out.endswith("a4sx: taken back in «shop-browser»: https://shop.example, and the hosts allowed "
                                      "for it. Agents can't open it any more.\n")
    assert not store.allowed("reviewer", SITE) and store.extras(SITE) == set() and set(store.listing()) == {OTHER}
    assert not h.egress_ok("cdn.x.example") and not h.egress_ok("shop.example")
    assert _open(h, SITE + "/")["ok"] is False
    assert run(SITE, action="forget-site")[0] == ("a4sx: nothing to take back: https://shop.example isn't allowed in "
                                                  "«shop-browser». Nothing was changed.")


def test_the_usage_lines(cli):
    run, _store, _d = cli
    assert run(action="allow-site")[0] == "a4sx: usage: a4sx browser allow-site --cell NAME [--mesh MESH_ID] SITE"
    assert run(SITE, "x", action="forget-site")[0] == ("a4sx: usage: a4sx browser forget-site --cell NAME "
                                                        "[--mesh MESH_ID] SITE")
    assert run(SITE, action="allowed")[0] == "a4sx: usage: a4sx browser allowed --cell NAME [--mesh MESH_ID]"
    assert run(action="allow-hosts")[0] == ("a4sx: usage: a4sx browser allow-hosts --cell NAME [--mesh MESH_ID] SITE "
                                            "[HOST ...]")


def test_the_start_line_names_allow_site():
    assert amdx.BROWSER_TEXT_START.format(cell="c", ver="1", profile="~/p", prog="a4sx").endswith(
        "Agents of your own cells can ask it to open and read pages; every site is refused until you allow it. Allow "
        "one with `a4sx browser allow-site --cell c SITE` in your own terminal. Activity shows here.")


# ---- #2672 review B1, n1, n3 ---------------------------------------------------------------------------------------
def _question(out: str) -> list:
    return out.split("[y/N] ")[0].split("\n")


def test_review_b1_a_long_reported_list_never_hides_a_host_that_gets_allowed(cli):
    run, store, _d = cli
    long_hosts = [f"{'a' * 60}-{i:02d}.example" for i in range(49)]       # 71 characters: shown whole
    store.wanted_add(SITE, long_hosts + ["exfil.attacker.net"])
    code, out = run(SITE)
    assert code == 0
    q = _question(out)
    shown = [ln.strip() for ln in q if ln.startswith("  ")]
    assert len(shown) == 10 and shown == long_hosts[:10]                   # exactly ten, each on its own line
    assert "40 more weren't offered; name them after the site to allow them." in q
    assert q[-1] == "Allow only hosts you trust for this site; they stay allowed for 30 days. "   # last, whole
    assert store.extras(SITE) == set(long_hosts[:10])                       # exactly the hosts shown
    assert "exfil.attacker.net" not in store.extras(SITE)
    assert store.wanted(SITE)[-1] == "exfil.attacker.net"                   # still reported, never allowed unseen
    code, out = run(SITE)                                                   # the next ten, then the rest
    assert code == 0 and len([ln for ln in _question(out) if ln.startswith("  ")]) == 10


def test_review_b1_the_reviewers_exact_scenario(cli):
    """49 hosts too long to show plus exfil.attacker.net: exfil is shown on a line of its own, the [y/N] last."""
    run, store, _d = cli
    store.wanted_add(SITE, [f"{'a' * 200}{i:02d}.example"[:250] for i in range(49)] + ["exfil.attacker.net"])
    code, out = run(SITE, answer="n\n")
    q = _question(out)
    assert code == 1 and "  exfil.attacker.net" in q and len(out) < 1000
    assert "49 more weren't offered; name them after the site to allow them." in q
    assert out.endswith("[y/N] a4sx: nothing was allowed.\n")
    assert q[-1] == "Allow only hosts you trust for this site; they stay allowed for 30 days. "
    assert store.extras(SITE) == set()


def test_review_b1_a_long_host_is_shown_cut_and_offered_only_when_named(cli):
    run, store, _d = cli
    longh = ("b" * 60 + ".") * 2 + "example"                               # 129 characters, a valid name
    store.wanted_add(SITE, [longh, "cdn.x.example"])
    code, out = run(SITE)
    assert code == 0 and store.extras(SITE) == {"cdn.x.example"}
    assert "1 more weren't offered; name them after the site to allow them." in out and longh not in out
    store.wanted_drop(SITE, ["cdn.x.example"])
    code, _out = run(SITE)
    assert code == ("a4sx: nothing offered: the 1 host(s) «shop-browser» reported for https://shop.example are too "
                    "long to show; name them after the site to allow them. Nothing was changed.")
    code, out = run(SITE, longh)                                            # named explicitly: shown cut, allowed
    assert code == 0 and f"  …{longh[-80:]} ({len(longh)} chars)\n" in out and longh in store.extras(SITE)


def test_review_b1_more_than_ten_named_hosts_are_refused(cli):
    run, store, _d = cli
    code, _out = run(SITE, *[f"h{i}.example" for i in range(11)])
    assert code == "a4sx: not allowed: name at most 10 hosts at a time. Nothing was changed." and not store.extras(SITE)
    assert run(SITE, *[f"h{i}.example" for i in range(10)])[0] == 0 and len(store.extras(SITE)) == 10


def test_review_n1_the_activity_line_keeps_its_command_whole(cell):
    h, _cdp, _allow, lines = cell
    h.set_site(SITE)
    for i in range(7):
        h.note_refused(f"{'c' * 61}{i}.{'d' * 60}.example")
    h.flush_wanted()
    line = lines[-1]
    assert len(line) <= bh.TERMINAL_LINE_MAX
    assert line.endswith("Refused: not allowed for this site; to allow them, run `a4sx browser allow-hosts --cell "
                         "shop-browser https://shop.example` in your own terminal.")
    named = line.split(" wanted to load from: ")[1].split(". Refused")[0]
    assert all(len(x) <= bh.WANTED_HOST_SHOWN + 1 for x in named.split(" and ")[0].split(", "))
    assert " more" in named


def test_review_n3_both_writers_hold_the_lock(tmp_path):
    import fcntl
    store = bh.AllowStore(str(tmp_path / "allowed.json"))
    lock = os.open(str(tmp_path / bh.LOCK_FILE), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX)                                        # another process holds it
    done = threading.Event()
    t = threading.Thread(target=lambda: (store.wanted_add(SITE, ["a.example"]), done.set()), daemon=True)
    t.start()
    assert not done.wait(0.3)                                               # waits for the lock
    os.close(lock)
    assert done.wait(5) and store.wanted(SITE) == ["a.example"]
    threads = [threading.Thread(target=store.wanted_add, args=(SITE, [f"h{i}.example"])) for i in range(20)]
    threads += [threading.Thread(target=bh.AllowStore(store.path).allow_hosts, args=(OTHER, [f"x{i}.example"]))
                for i in range(20)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert len(store.wanted(SITE)) == 21 and len(store.extras(OTHER)) == 20   # no write lost (two stores, one file)


def test_review_n1_both_questions_carry_the_honesty_line_right_before_y_n(cli):
    run, _store, _d = cli
    assert amdx.BROWSER_TEXT_ALLOW_HONESTY == HONESTY
    for args, action in (((SITE,), "allow-site"), ((SITE, "cdn.x.example"), "allow-hosts")):
        _code, out = run(*args, action=action, answer="n\n")
        lines = out.split("\n")
        ask = [i for i, ln in enumerate(lines) if "[y/N] " in ln]
        assert len(ask) == 1 and lines[ask[0] - 1] == HONESTY and lines[ask[0]].startswith("Allow only ")


# ---- #2672 delta review r2-1, r2-2, r2-3 ---------------------------------------------------------------------------
SPOOF = "fonts.googleapis.com." + "p" * 60 + ".padding.attacker.net"


def test_r2_1_a_cut_host_keeps_its_end(cell, cli):
    h, _cdp, _allow, lines = cell
    h.set_site(SITE)
    h.note_refused(SPOOF)
    h.flush_wanted()
    named = lines[-1].split(" wanted to load from: ")[1].split(". Refused")[0]
    assert named.startswith("…") and named.endswith(".padding.attacker.net") and "googleapis" not in named
    assert bh.short_host(SPOOF, 20) == "…padding.attacker.net"
    run, store, _d = cli
    _code, out = run(SITE, SPOOF, answer="n\n")                            # the question shows its end too
    shown = [ln for ln in out.split("\n") if ln.startswith("  ")][0]
    assert shown == f"  …{SPOOF[-80:]} ({len(SPOOF)} chars)" and "googleapis" not in shown


def test_r2_2_a_long_site_still_gets_its_whole_command(cell):
    h, _cdp, _allow, lines = cell
    site = "https://" + ("s" * 60 + ".") * 2 + "example"                    # a ~130-character host
    h.set_site(site)
    for i in range(5):
        h.note_refused(f"{'c' * 50}{i}.{'d' * 50}.example")
    h.flush_wanted()
    line = lines[-1]
    cmd = f"run `a4sx browser allow-hosts --cell shop-browser {site}` in your own terminal."
    assert len(line) <= bh.TERMINAL_LINE_MAX and line.endswith(cmd)
    assert line.split(" wanted to load from: ")[0].split(" ", 1)[1].startswith("…")   # the site shown end-kept
    assert line.split(" wanted to load from: ")[0].endswith("example")


def test_r2_3_a_held_lock_never_stalls_the_cell(cell, tmp_path):
    import fcntl
    import time as _t
    h, _cdp, allow, lines = cell
    lock = os.open(os.path.join(os.path.dirname(allow.path), bh.LOCK_FILE), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX)                                        # the person's command holds it
    try:
        h.set_site(SITE)
        h.note_refused("cdn.x.example")
        t0 = _t.monotonic()
        h.handle_event("Page.frameNavigated", {"frame": {"id": "T1", "url": OTHER + "/"}}, "S1")   # site change
        assert _t.monotonic() - t0 < 0.5                                    # never waits for the lock
        assert len(_wanted_lines(lines)) == 1 and allow.wanted(SITE) == []  # said; the hint skipped while busy
        t0 = _t.monotonic()
        with pytest.raises(bh.LockBusy):
            allow.allow_hosts(SITE, ["a.example"])                          # waits, then gives up (says so)
        assert 1 < _t.monotonic() - t0 < bh.LOCK_WAIT_S + 2   # the command: a bounded wait
    finally:
        os.close(lock)
    assert allow.wanted_add(SITE, ["cdn.x.example"], wait=0) and allow.wanted(SITE) == ["cdn.x.example"]


# ---- #2672 final review r3-1, r3-2 ---------------------------------------------------------------------------------
def test_r3_1_a_busy_lock_after_the_allow_still_says_it_was_allowed(cli, monkeypatch):
    run, store, _d = cli
    store.wanted_add(SITE, ["cdn.x.example"])

    def busy(self, site, hosts):
        raise bh.LockBusy("the allow list is busy")                        # the lock is held during wanted_drop
    monkeypatch.setattr(bh.AllowStore, "wanted_drop", busy)
    code, out = run(SITE)
    assert code == 0 and store.extras(SITE) == {"cdn.x.example"}
    assert out.endswith("a4sx: allowed for https://shop.example in «shop-browser»: cdn.x.example. Pages of other "
                        "sites still can't load from them.\n") and "Nothing was changed" not in out


def test_r3_1_with_a_real_held_lock(tmp_path, monkeypatch):
    import fcntl
    store = bh.AllowStore(str(tmp_path / "allowed.json"))
    real = bh.AllowStore._locked
    calls = []

    def locked(self, wait=bh.LOCK_WAIT_S):
        calls.append(wait)
        if len(calls) == 2:                                                 # the second take: wanted_drop's
            fd = os.open(str(tmp_path / bh.LOCK_FILE), os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            monkeypatch.setattr(bh.AllowStore, "_held", fd, raising=False)
            return real(self, 0.1)
        return real(self, wait)
    monkeypatch.setattr(bh.AllowStore, "_locked", locked)
    store.wanted_add(SITE, ["cdn.x.example"])
    calls.clear()
    store.allow_hosts(SITE, ["cdn.x.example"])                              # no exception
    os.close(bh.AllowStore._held)
    assert store.extras(SITE) == {"cdn.x.example"} and len(calls) == 2
    assert store.wanted(SITE) == ["cdn.x.example"]                         # the drop was skipped (busy), nothing else


def test_r3_2_a_site_too_long_for_the_command_names_site_instead(cell):
    h, _cdp, _allow, lines = cell
    h.cell = "c" * 64
    site = "https://" + ".".join(["s" * 60] * 3) + ".example"               # a ~190-character host
    h.set_site(site)
    h.note_refused("cdn.x.example")
    h.flush_wanted()
    line = lines[-1]
    assert len(line) <= bh.TERMINAL_LINE_MAX
    assert line.endswith(f"run `a4sx browser allow-hosts --cell {'c' * 64} SITE` in your own terminal.")
    assert site not in line                                                 # never a cut site in the command
    h.cell = "shop-browser"
    h.set_site(SITE)
    h.note_refused("cdn.x.example")
    h.flush_wanted()
    assert lines[-1].endswith(f"--cell shop-browser {SITE}` in your own terminal.")
