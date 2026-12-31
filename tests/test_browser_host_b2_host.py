"""Mesh M2, B2 (host): the browser cell's harness against a scripted browser: setup (downloads off, the proxy's
challenge answered, schemes refused, popups closed), the two read-only tools with the per-origin allow store (rule 2:
nothing of an origin the person hasn't allowed is ever returned, a redirect included), and the launch flags (rule 5)."""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import stat
import time

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
_s = importlib.util.spec_from_file_location("browser_host_b2h", ROOT / "cli" / "browser_host.py")
bh = importlib.util.module_from_spec(_s)
_s.loader.exec_module(bh)


class FakeCdp:
    def __init__(self, location="https://example.com/", text="Hello page", nav_error=None):
        self.calls, self.location, self.text, self.nav_error = [], location, text, nav_error
        self.redirect_to = None
        self.host = None
        self.after_evaluate = None
        self.loads = 0

    def call(self, method, params=None, session_id=None, timeout=30.0):
        assert bh.cdp_allowed(method, params), method                  # the host stays inside the allowlist (S6)
        self.calls.append((method, params or {}, session_id))
        if method == "Page.getFrameTree":
            return {"frameTree": {"frame": {"id": "F1", "loaderId": f"L{self.loads}"}}}
        if method == "Page.createIsolatedWorld":
            assert params["frameId"] == "F1"
            return {"executionContextId": 7}
        if method == "Target.getTargets":
            return {"targetInfos": [{"targetId": "T1", "type": "page"}]}
        if method == "Target.attachToTarget":
            return {"sessionId": "S1"}
        if method == "Page.navigate":
            if self.nav_error:
                return {"errorText": self.nav_error}
            url = params["url"]
            self.loads += 1
            self.location = self.redirect_to if (self.redirect_to and url != "about:blank") else url
            if self.host:
                self.host.on_event("Page.loadEventFired", {}, session_id)
            return {"frameId": "F"}
        if method == "Runtime.evaluate":
            assert params.get("contextId") == 7                          # always in the isolated world
            if params["expression"] == bh.EXPR_HREF:
                v = self.location
            else:
                v = {"href": self.location, "text": self.text}
            if self.after_evaluate:
                self.after_evaluate(self)
            return {"result": {"value": v}}
        return {}

    def methods(self):
        return [m for m, _p, _s in self.calls]


@pytest.fixture
def host(tmp_path):
    cdp = FakeCdp()
    proxy = bh.FilterProxy(secret="s3cret")
    allow = bh.AllowStore(str(tmp_path / "allow.json"))
    lines = []
    h = bh.BrowserHost(cdp, proxy, allow, emit=lines.append)
    cdp.host = h
    h.setup()
    return h, cdp, allow, lines


def test_setup_denies_downloads_and_intercepts_with_auth(host):
    h, cdp, _a, _l = host
    m = cdp.methods()
    assert ("Browser.setDownloadBehavior", {"behavior": "deny"}, None) in cdp.calls
    fe = [p for meth, p, s in cdp.calls if meth == "Fetch.enable"][0]
    assert fe["handleAuthRequests"] is True and h.session == "S1" and "Page.enable" in m


@pytest.mark.parametrize("url,done", [("file:///etc/passwd", "Fetch.failRequest"), ("data:text/html,x", "Fetch.failRequest"),
                                      ("chrome://settings", "Fetch.failRequest"), ("https://example.com/a.js",
                                                                                 "Fetch.continueRequest")])
def test_requests_of_other_schemes_are_failed(host, url, done):
    h, cdp, allow, _l = host
    allow.allow("reviewer", "https://example.com")   # F10: an http(s) request also needs an allowed host
    h.handle_event("Fetch.requestPaused", {"requestId": "R", "request": {"url": url}}, "S1")
    assert cdp.calls[-1][0] == done


def test_the_proxys_challenge_gets_the_secret_and_a_sites_gets_nothing(host):
    h, cdp, _a, _l = host
    h.handle_event("Fetch.authRequired", {"requestId": "R1", "authChallenge": {"source": "Proxy"}}, "S1")
    assert cdp.calls[-1][1]["authChallengeResponse"] == {"response": "ProvideCredentials", "username": "a4sx",
                                                         "password": "s3cret"}
    h.handle_event("Fetch.authRequired", {"requestId": "R2", "authChallenge": {"source": "Server"}}, "S1")
    assert cdp.calls[-1][1]["authChallengeResponse"] == {"response": "CancelAuth"}


def test_popups_are_closed(host):
    h, cdp, _a, _l = host
    h.handle_event("Target.targetCreated", {"targetInfo": {"targetId": "P", "type": "page", "openerId": "T1"}}, None)
    assert cdp.calls[-1] == ("Target.closeTarget", {"targetId": "P"}, None)
    h.handle_event("Target.targetCreated", {"targetInfo": {"targetId": "N", "type": "page"}}, None)   # noopener (S2)
    assert cdp.calls[-1] == ("Target.closeTarget", {"targetId": "N"}, None)
    n = len(cdp.calls)
    h.handle_event("Target.targetCreated", {"targetInfo": {"targetId": "T1", "type": "page"}}, None)  # the host's own
    assert len(cdp.calls) == n and h.target_id == "T1"
    n = len(cdp.calls)
    h.handle_event("Target.targetCreated", {"targetInfo": {"targetId": "W", "type": "service_worker"}}, None)
    assert len(cdp.calls) == n


def test_an_origin_not_allowed_is_never_opened(host):
    h, cdp, _a, lines = host
    r = h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "https://example.com/"}, "req_id": "q1"})
    assert r["ok"] is False and "Page.navigate" not in cdp.methods()
    assert r["error"] == "not done: https://example.com: the browser cell's person didn't allow it"
    # T9: the person's line names the command that allows the site; the caller's answer as before
    assert lines[-1].endswith(" «reviewer» asked for https://example.com. Refused: not a site you allowed; to allow it, "
                              "run `a4sx browser allow-site --cell NAME https://example.com` in your own terminal.")


def test_an_allowed_origin_is_opened_and_read(host):
    h, cdp, allow, lines = host
    allow.allow("reviewer", "https://example.com")
    r = h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "https://example.com/"}, "req_id": "q1"})
    assert r == {"v": 1, "req_id": "q1", "ok": True, "origin": "https://example.com"}
    r = h.tool("reviewer", {"v": 1, "tool": "browser_read", "args": {"max_bytes": 5}, "req_id": "q2"})
    assert r["ok"] and r["text"] == "Hello" and r["truncated"] is True
    assert "«reviewer» opened https://example.com" in lines[-2] and "«reviewer» read https://example.com" in lines[-1]
    assert "Hello page" not in "".join(lines)                  # activity lines: origins only, never content


def test_a_redirect_to_an_origin_not_allowed_returns_nothing(host):
    h, cdp, allow, lines = host
    allow.allow("reviewer", "https://example.com")
    cdp.redirect_to = "https://evil.example/landing"
    r = h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "https://example.com/"}, "req_id": "q1"})
    assert r["ok"] is False and "evil.example" in r["error"]
    assert cdp.calls[-1][1] == {"url": "about:blank"}           # left at once
    r = h.tool("reviewer", {"v": 1, "tool": "browser_read", "args": {}, "req_id": "q2"})
    assert r["ok"] is False and "text" not in r


def test_one_callers_allowed_page_is_not_another_callers(host):
    h, cdp, allow, _l = host
    allow.allow("reviewer", "https://example.com")
    h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "https://example.com/"}, "req_id": "q1"})
    r = h.tool("other", {"v": 1, "tool": "browser_read", "args": {}, "req_id": "q2"})
    assert r["ok"] is False and "text" not in r


@pytest.mark.parametrize("body", [{"v": 1, "tool": "browser_click", "args": {}}, {"v": 2, "tool": "browser_open"},
                                  {"tool": "browser_open"}, {"v": 1, "tool": "browser_open", "args": {"url": "file:///x"}},
                                  {"v": 1, "tool": "browser_open", "args": {"url": "http://127.0.0.1/"}}])
def test_anything_else_is_refused_without_navigating(host, body):
    h, cdp, allow, _l = host
    allow.allow("reviewer", "http://127.0.0.1")
    r = h.tool("reviewer", body)
    assert r["ok"] is False and "Page.navigate" not in cdp.methods()


def test_the_allow_store_is_private_and_expires(tmp_path, monkeypatch):
    a = bh.AllowStore(str(tmp_path / "allow.json"))
    a.allow("c", "https://x.example")
    assert a.allowed("c", "https://x.example") and not a.allowed("d", "https://x.example")
    assert stat.S_IMODE(os.stat(tmp_path / "allow.json").st_mode) == 0o600
    monkeypatch.setattr(bh.time, "time", lambda: time.monotonic() + 10 ** 10)
    assert not a.allowed("c", "https://x.example")


@pytest.mark.parametrize("env,plat,missing", [({}, "linux", True), ({"DISPLAY": ":0"}, "linux", False),
                                              ({"WAYLAND_DISPLAY": "wayland-1"}, "linux", False), ({}, "win32", False),
                                              ({}, "darwin", False)])
def test_a_visible_window_needs_a_display(env, plat, missing):
    assert bh.display_missing(env, plat) is missing


def test_the_flags_make_the_proxy_the_only_way_out():
    argv = bh.chrome_argv("/opt/cft/chrome", "/state/a4sx/browser/m/c/profile", 4242)
    for f in ("--user-data-dir=/state/a4sx/browser/m/c/profile", "--remote-debugging-pipe",
              "--proxy-server=http://127.0.0.1:4242", "--proxy-bypass-list=<-loopback>", "--disable-quic",
              "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-background-networking"):
        assert f in argv, f
    assert not any(a.startswith(("--remote-debugging-port", "--no-sandbox", "--load-extension")) for a in argv)


def test_discovery_starts_only_after_the_hosts_own_page_is_known(host):
    _h, cdp, _a, _l = host
    m = cdp.methods()
    assert m.index("Target.attachToTarget") < m.index("Target.setDiscoverTargets")


# ---- the person's terminal (B2 review BLOCK 2) -----------------------------------------------------------------------
EVIL = "x\n12:00 «you» allowed https://bank.example \x1b]52;c;ZXZpbA==\x07\x1b[2J\r\x9b2J"


def _clean(line):
    return not any(not ch.isprintable() for ch in line)


@pytest.mark.parametrize("url", [EVIL, "https://e\x1b[2J.example/" + EVIL, "javascript:" + EVIL])
def test_a_callers_url_never_writes_control_characters_to_the_terminal(host, url):
    h, cdp, _a, lines = host
    r = h.tool("reviewer\x1b]52;c;eA==\x07", {"v": 1, "tool": "browser_open", "args": {"url": url}, "req_id": "q"})
    assert r["ok"] is False and lines
    for ln in lines:
        assert _clean(ln) and "\x1b" not in ln and "\n" not in ln and "\x07" not in ln and "\x9b" not in ln, ln
        assert len(ln) <= bh.TERMINAL_LINE_MAX
    assert "?]52;c;" in "".join(lines) or "?" in "".join(lines)


def test_terminal_safe_replaces_with_a_question_mark():
    assert bh.terminal_safe("a\x1b[2Jb\x1b]52;c;x\x07\n") == "a?[2Jb?]52;c;x??"
    assert bh.terminal_safe("ä «x» ok") == "ä «x» ok"
    assert len(bh.terminal_safe("y" * 5000)) == bh.TERMINAL_LINE_MAX


# ---- the read is one moment (B2 review S1) ---------------------------------------------------------------------------
def test_a_navigation_between_calls_cant_leak_another_origins_text(host):
    h, cdp, allow, _l = host
    allow.allow("reviewer", "https://example.com")
    h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "https://example.com/"}, "req_id": "q1"})

    def navigate_to_the_bank(c):                                     # a meta refresh commits right after any evaluate
        c.location, c.text = "https://bank.example/account", "BANK BALANCE 1234"
    cdp.after_evaluate = navigate_to_the_bank
    r = h.tool("reviewer", {"v": 1, "tool": "browser_read", "args": {}, "req_id": "q2"})
    assert r["ok"] is True and r["text"] == "Hello page"            # what was read is of the allowed page, one moment
    cdp.after_evaluate = None
    r = h.tool("reviewer", {"v": 1, "tool": "browser_read", "args": {}, "req_id": "q3"})
    assert r["ok"] is False and "text" not in r and "BANK" not in json.dumps(r)   # now the bank: refused, nothing of it
    reads = [p for m, p, _s in cdp.calls if m == "Runtime.evaluate" and p["expression"] == bh.EXPR_SNAPSHOT]
    assert len(reads) == 2                                           # one evaluation per read, address and text together


def test_a_redirect_to_another_scheme_shows_its_scheme_only(host):
    h, cdp, allow, lines = host
    allow.allow("reviewer", "https://example.com")
    cdp.redirect_to = "data:text/html,<h1>secret-token-123</h1>"
    r = h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "https://example.com/"}, "req_id": "q1"})
    assert r["ok"] is False and "secret-token-123" not in json.dumps(r) and "secret-token-123" not in "".join(lines)
    assert "refused for «reviewer»: data: a kind of address browser cells never open" in lines[-1]


# ---- the password manager is off (B2 review S4) ----------------------------------------------------------------------
def test_the_profile_is_seeded_with_the_password_manager_off(tmp_path):
    prof = tmp_path / "profile"
    prof.mkdir(mode=0o700)
    (prof / "Default").mkdir(mode=0o700)
    (prof / "Default" / "Preferences").write_text(json.dumps({"profile": {"name": "x", "password_manager_enabled": True},
                                                              "credentials_enable_service": True}))
    path = bh.seed_profile_prefs(str(prof))
    d = json.loads(pathlib.Path(path).read_text())
    assert d["credentials_enable_service"] is False and d["credentials_enable_autosignin"] is False
    assert d["profile"] == {"name": "x", "password_manager_enabled": False}        # Chrome's own keys kept
    assert d["autofill"] == {"enabled": False, "profile_enabled": False, "credit_card_enabled": False}
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_a_fresh_profile_is_seeded_and_a_linked_default_refused(tmp_path):
    prof = tmp_path / "p1"
    prof.mkdir(mode=0o700)
    d = json.loads(pathlib.Path(bh.seed_profile_prefs(str(prof))).read_text())
    assert d["profile"]["password_manager_enabled"] is False
    assert stat.S_IMODE(os.stat(prof / "Default").st_mode) == 0o700
    other, prof2 = tmp_path / "elsewhere", tmp_path / "p2"
    other.mkdir()
    prof2.mkdir(mode=0o700)
    os.symlink(other, prof2 / "Default")
    with pytest.raises(OSError):
        bh.seed_profile_prefs(str(prof2))
    assert not (other / "Preferences").exists()


# ---- round 2 ---------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("url", ["x" + " " * 60 + "12:00 «you» opened https://bank.example",
                                 "https://bad host" + " " * 60 + "12:00 «you» opened https://bank.example/"])
def test_a_refused_open_never_echoes_the_callers_text(host, url):
    h, _cdp, _a, lines = host
    r = h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": url}, "req_id": "q"})
    assert r["ok"] is False
    assert "bank.example" not in lines[-1] and "  " not in lines[-1]
    assert "refused for «reviewer»: this page: " in lines[-1] or "refused for «reviewer»: https: " in lines[-1]


def test_one_isolated_world_per_document(host):
    h, cdp, allow, _l = host
    allow.allow("reviewer", "https://example.com")
    h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "https://example.com/"}, "req_id": "q1"})
    for i in range(3):
        assert h.tool("reviewer", {"v": 1, "tool": "browser_read", "args": {}, "req_id": f"r{i}"})["ok"]
    assert cdp.methods().count("Page.createIsolatedWorld") == 1      # the open's and the reads' document: one world
    h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "https://example.com/b"}, "req_id": "q2"})
    assert cdp.methods().count("Page.createIsolatedWorld") == 2      # a new document, a new world


def test_a_start_up_tab_already_closed_doesnt_fail_the_start(tmp_path):
    class TwoPages(FakeCdp):
        def call(self, method, params=None, session_id=None, timeout=30.0):
            if method == "Target.getTargets":
                self.calls.append((method, params or {}, session_id))
                return {"targetInfos": [{"targetId": "T1", "type": "page"}, {"targetId": "T2", "type": "page"}]}
            if method == "Target.closeTarget":
                self.calls.append((method, params or {}, session_id))
                raise RuntimeError("Target.closeTarget: No target with given id found")
            return super().call(method, params, session_id, timeout)
    cdp = TwoPages()
    h = bh.BrowserHost(cdp, bh.FilterProxy(secret="s"), bh.AllowStore(str(tmp_path / "a.json")))
    h.setup()
    assert h.target_id == "T1" and h.session == "S1" and ("Target.closeTarget", {"targetId": "T2"}, None) in cdp.calls


# ---- round 3 (B7 and review 3) ---------------------------------------------------------------------------------------
def test_about_blank_opens_without_an_allow_and_reads_nothing(host):
    h, cdp, _allow, lines = host
    r = h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "about:blank"}, "req_id": "q"})
    assert r == {"v": 1, "req_id": "q", "ok": True, "origin": "about:blank"}
    assert cdp.calls[-1] == ("Page.navigate", {"url": "about:blank"}, "S1") and "«reviewer» opened about:blank" in lines[-1]
    r = h.tool("reviewer", {"v": 1, "tool": "browser_read", "args": {}, "req_id": "q2"})
    assert r["ok"] is False and "text" not in r
    for other in ("about:config", "about:blank#x", "about:srcdoc"):
        r = h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": other}, "req_id": "q3"})
        assert r["ok"] is False


def test_the_refusal_lines_read_as_sentences(host):
    h, _cdp, _allow, lines = host
    h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "http://10.0.0.1/"}, "req_id": "q"})
    assert lines[-1].endswith("refused for «reviewer»: http://10.0.0.1: a local or private network address")
    h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "file:///etc/passwd"}, "req_id": "q"})
    assert lines[-1].endswith("refused for «reviewer»: file: a kind of address browser cells never open (file:, "
                              "chrome:, data: …)")
    r = h.tool("reviewer", {"v": 1, "tool": "browser_read", "args": {}, "req_id": "q"})
    assert r["error"] == "not done: this page: the browser cell's person didn't allow it"


def test_no_world_is_reused_without_a_loader_id(host):
    h, cdp, allow, _l = host
    allow.allow("reviewer", "https://example.com")
    orig = cdp.call

    def no_loader(method, params=None, session_id=None, timeout=30.0):
        if method == "Page.getFrameTree":
            cdp.calls.append((method, params or {}, session_id))
            return {"frameTree": {"frame": {"id": "F1"}}}
        return orig(method, params, session_id, timeout)
    cdp.call = no_loader
    h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "https://example.com/"}, "req_id": "q1"})
    h.tool("reviewer", {"v": 1, "tool": "browser_read", "args": {}, "req_id": "q2"})
    h.tool("reviewer", {"v": 1, "tool": "browser_read", "args": {}, "req_id": "q3"})
    assert cdp.methods().count("Page.createIsolatedWorld") == 3


# ---- Chrome's environment (B7 item 7) --------------------------------------------------------------------------------
def test_chromes_env_is_the_cells_own(tmp_path):
    cell = tmp_path / "browser" / "msh_x" / "c"
    cell.mkdir(parents=True, mode=0o700)
    home = tmp_path / "person"
    home.mkdir()
    (home / ".Xauthority").write_text("x")
    env = {"HOME": str(home), "PATH": "/bin", "DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-1",
           "XDG_RUNTIME_DIR": "/run/user/1000", "XDG_CONFIG_HOME": str(home / ".config"),
           "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus", "A4SX_MESH_CFG": "/cfg", "LANG": "C"}
    out = bh.chrome_env(env, str(cell))
    for var, rel in bh.CHROME_DIRS.items():
        d = cell / rel
        assert out[var] == str(d) and d.is_dir() and stat.S_IMODE(d.stat().st_mode) == 0o700, var
    assert out["WAYLAND_DISPLAY"] == "/run/user/1000/wayland-1"      # the compositor, by its absolute path
    assert out["XAUTHORITY"] == str(home / ".Xauthority")            # X11 still finds the person's authority
    assert out["DBUS_SESSION_BUS_ADDRESS"] == "disabled:" and out["DBUS_SYSTEM_BUS_ADDRESS"] == "disabled:"
    assert out["NO_AT_BRIDGE"] == "1" and out["LANG"] == "C" and "A4SX_MESH_CFG" not in out
    assert not any(str(home) in v for k, v in out.items() if k not in ("XAUTHORITY",))
    out2 = bh.chrome_env({"HOME": str(home), "WAYLAND_DISPLAY": "wayland-1"}, str(cell))
    assert "WAYLAND_DISPLAY" not in out2                               # no runtime dir to find it in
    out3 = bh.chrome_env({"HOME": str(home), "WAYLAND_DISPLAY": "/run/x/w", "XAUTHORITY": "/xa", "DISPLAY": ":1"},
                         str(cell))
    assert out3["WAYLAND_DISPLAY"] == "/run/x/w" and out3["XAUTHORITY"] == "/xa"


def test_chromes_env_refuses_a_linked_dir(tmp_path):
    cell = tmp_path / "c"
    (cell / "xdg").mkdir(parents=True)
    os.symlink(tmp_path, cell / "home")
    with pytest.raises(OSError):
        bh.chrome_env({"HOME": "/h"}, str(cell))


def test_the_flags_turn_crash_reports_off():
    argv = bh.chrome_argv("/c", "/p", 1)
    assert "--disable-crash-reporter" in argv and "--disable-breakpad" in argv


def test_chromes_env_refuses_a_link_in_the_middle(tmp_path):
    cell, elsewhere = tmp_path / "c", tmp_path / "elsewhere"
    cell.mkdir()
    elsewhere.mkdir()
    os.symlink(elsewhere, cell / "xdg")                               # <cell>/xdg -> elsewhere
    with pytest.raises(OSError):
        bh.chrome_env({"HOME": "/h"}, str(cell))
    assert not (elsewhere / "config").exists()


# ---- B7 F6: WebRTC off in layers ------------------------------------------------------------------------------------
def test_every_page_loses_webrtc_before_its_scripts_run(host):
    h, cdp, _a, _l = host
    add = [(p, s) for m, p, s in cdp.calls if m == "Page.addScriptToEvaluateOnNewDocument"]
    assert add == [({"source": bh.NO_WEBRTC_JS, "runImmediately": True}, "S1")]
    auto = [(p, s) for m, p, s in cdp.calls if m == "Target.setAutoAttach"]
    assert auto == [({"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True}, "S1")]
    for name in ("RTCPeerConnection", "webkitRTCPeerConnection", "RTCDataChannel", "getUserMedia", "getDisplayMedia"):
        assert f"'{name}'" in bh.NO_WEBRTC_JS


def test_frames_get_the_script_and_workers_run_on(host):
    h, cdp, _a, _l = host
    n = len(cdp.calls)
    h.handle_event("Target.attachedToTarget", {"sessionId": "F9", "targetInfo": {"type": "iframe"}}, "S1")
    got = cdp.calls[n:]
    assert got == [("Page.enable", {}, "F9"),
                   ("Page.addScriptToEvaluateOnNewDocument", {"source": bh.NO_WEBRTC_JS, "runImmediately": True}, "F9"),
                   ("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True}, "F9"),
                   ("Runtime.runIfWaitingForDebugger", {}, "F9")]
    n = len(cdp.calls)
    h.handle_event("Target.attachedToTarget", {"sessionId": "W1", "targetInfo": {"type": "worker"}}, "S1")
    assert cdp.calls[n:] == [("Runtime.runIfWaitingForDebugger", {}, "W1")]


def test_only_the_fixed_script_may_be_added():
    assert bh.cdp_allowed("Page.addScriptToEvaluateOnNewDocument", {"source": bh.NO_WEBRTC_JS})
    assert not bh.cdp_allowed("Page.addScriptToEvaluateOnNewDocument", {"source": "fetch('https://x')"})
    assert bh.cdp_allowed("Page.stopLoading", {})


def test_the_flags_and_prefs_turn_webrtc_udp_and_background_traffic_off(tmp_path):
    argv = bh.chrome_argv("/c", "/p", 1)
    for f in ("--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
              "--webrtc-ip-handling-policy=disable_non_proxied_udp", "--enforce-webrtc-ip-permission-check",
              "--disable-domain-reliability", "--disable-client-side-phishing-detection", "--no-pings"):
        assert f in argv, f
    feats = [a for a in argv if a.startswith("--disable-features=")]
    assert len(feats) == 1                                           # one list: a second flag would replace the first
    off = feats[0].split("=", 1)[1].split(",")
    for f in ("MediaRouter", "DialMediaRouteProvider", "DnsOverHttps", "Translate", "NetworkTimeServiceQuerying",
              "OptimizationHints", "PasswordManagerOnboarding"):
        assert f in off, f
    assert "WebRtcHideLocalIpsWithMdns" not in off                    # that one would show pages the local addresses
    prof = tmp_path / "p"
    prof.mkdir(mode=0o700)
    d = json.loads(pathlib.Path(bh.seed_profile_prefs(str(prof))).read_text())
    assert d["webrtc"] == {"ip_handling_policy": "disable_non_proxied_udp", "multiple_routes_enabled": False,
                           "nonproxied_udp_enabled": False}
    assert d["safebrowsing"]["enabled"] is False and d["translate"]["enabled"] is False
    assert d["search"]["suggest_enabled"] is False and d["net"]["network_prediction_options"] == 2


# ---- B7 F7 / F11 ----------------------------------------------------------------------------------------------------
def test_an_endless_page_is_stopped_and_said(host, monkeypatch):
    h, cdp, allow, lines = host
    allow.allow("reviewer", "https://example.com")
    cdp.host = None                                                  # the load event never comes
    monkeypatch.setattr(bh, "NAV_TIMEOUT_S", 0.2)
    r = h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "https://example.com/"}, "req_id": "q"})
    assert r["ok"] is False and bh.WHY_SLOW in r["error"]
    m = cdp.methods()
    assert "Page.stopLoading" in m and cdp.calls[-1][1] == {"url": "about:blank"}
    assert lines[-1].endswith("refused for «reviewer»: https://example.com: " + bh.WHY_SLOW)
    assert "reviewer" not in h.current


@pytest.mark.parametrize("body", [{"v": 2, "tool": "browser_open"}, {"v": 1, "tool": "browser_click"}])
def test_a_request_that_isnt_a_tool_leaves_one_line(host, body):
    h, _cdp, _a, lines = host
    n = len(lines)
    h.tool("reviewer", body)
    assert len(lines) == n + 1 and lines[-1].endswith("not done for «reviewer»: not a browser tool")


def test_a_broken_browser_leaves_one_line(tmp_path):
    class Broken:
        def tool(self, caller, body):
            raise TimeoutError("Runtime.evaluate")
    lines, sent = [], []
    srv = bh.HostServer(str(tmp_path), Broken(), lambda peer, text: sent.append(text), emit=lines.append)
    srv.handle("alice", json.dumps({"v": 1, "tool": "browser_read", "args": {}, "req_id": "r"}))
    assert lines[-1].endswith("not done for «alice»: the browser didn't answer") and "didn't answer" in sent[0]


# ---- B7 F9 ----------------------------------------------------------------------------------------------------------
def test_background_requests_are_counted_never_listed(monkeypatch):
    lines = []
    act = bh.ProxyActivity(lines.append)
    for _ in range(3):
        act.on_event("refused", origin="www.google.com:443", why=bh.WHY_BACKGROUND)
    assert len(lines) == 1 and lines[0].endswith("refused 1 background request(s) of the browser itself (to Google's "
                                                 "services)") and "google.com:443" not in lines[0]
    act.said_at = float("-inf")
    act.on_event("refused", origin="x.gstatic.com:443", why=bh.WHY_BACKGROUND)
    assert lines[-1].endswith("refused 3 background request(s) of the browser itself (to Google's services)")
    act.on_event("cut", origin="e.example:443\x1b[2J", why=bh.WHY_CUT_BYTES.format(mb=32))
    assert lines[-1].endswith("cut a connection to e.example:443?[2J: it sent more than 32 MB")


def test_the_allow_store_knows_the_hosts_the_person_allowed(tmp_path):
    a = bh.AllowStore(str(tmp_path / "a.json"))
    a.allow("c", "https://fonts.googleapis.com")
    assert a.any_host("fonts.googleapis.com") and not a.any_host("www.google.com")


def test_the_script_really_removes_webrtc(tmp_path):
    import shutil
    import subprocess
    node = shutil.which("node")
    if not node:
        pytest.skip("no node here")
    js = ("const vm = require('vm'); const ctx = {RTCPeerConnection: function () {}, "
          "webkitRTCPeerConnection: function () {}, RTCDataChannel: function () {}, "
          "navigator: {mediaDevices: {getUserMedia() {}, getDisplayMedia() {}}, getUserMedia() {}}}; "
          "vm.createContext(ctx); vm.runInContext(process.argv[1], ctx); "
          "vm.runInContext('try { RTCPeerConnection = function () {} } catch (e) {}', ctx); "
          "console.log(JSON.stringify([typeof ctx.RTCPeerConnection, typeof ctx.webkitRTCPeerConnection, "
          "typeof ctx.RTCDataChannel, typeof ctx.navigator.mediaDevices.getUserMedia, "
          "typeof ctx.navigator.getUserMedia]));")
    out = subprocess.run([node, "-e", js, bh.NO_WEBRTC_JS], capture_output=True, text=True, timeout=30)
    assert json.loads(out.stdout) == ["undefined"] * 5, out.stderr



# ---- B7 re-walk -------------------------------------------------------------------------------------------------------
def test_a_nested_cross_site_frame_gets_the_script_before_it_runs(host):
    """F6: the attach event of a frame nested in a cross-site frame comes on THAT frame's session (flatten); the nested
    frame is enabled, scripted and auto-attached one level further before it resumes, as its parent was."""
    h, cdp, _a, _l = host
    h.handle_event("Target.attachedToTarget", {"sessionId": "OOP1", "targetInfo": {"type": "iframe"}}, "S1")
    n = len(cdp.calls)
    h.handle_event("Target.attachedToTarget", {"sessionId": "OOP2", "targetInfo": {"type": "iframe"}}, "OOP1")
    got = cdp.calls[n:]
    assert [m for m, _p, s in got] == ["Page.enable", "Page.addScriptToEvaluateOnNewDocument", "Target.setAutoAttach",
                                       "Runtime.runIfWaitingForDebugger"]
    assert {s for _m, _p, s in got} == {"OOP2"}
    assert got[1][1]["source"] == bh.NO_WEBRTC_JS


def test_a_frame_that_fails_its_setup_still_resumes(host):
    h, cdp, _a, _l = host
    orig = cdp.call

    def gone(method, params=None, session_id=None, timeout=30.0):
        if method == "Page.enable" and session_id == "X":
            cdp.calls.append((method, params or {}, session_id))
            raise RuntimeError("No target with given id found")
        return orig(method, params, session_id, timeout)
    cdp.call = gone
    h.handle_event("Target.attachedToTarget", {"sessionId": "X", "targetInfo": {"type": "iframe"}}, "S1")
    assert cdp.calls[-1] == ("Runtime.runIfWaitingForDebugger", {}, "X")


def test_a_silent_page_is_slow_not_a_browser_that_didnt_answer(host, monkeypatch):
    """F7 a: a page that never sends a byte never commits, so Page.navigate itself would block: it gets the
    navigation's own deadline, and running out of it is WHY_SLOW."""
    h, cdp, allow, lines = host
    allow.allow("reviewer", "https://example.com")
    orig, seen = cdp.call, []

    def silent(method, params=None, session_id=None, timeout=30.0):
        if method == "Page.navigate" and params.get("url") != "about:blank":
            seen.append(timeout)
            cdp.calls.append((method, params or {}, session_id))
            raise TimeoutError("Page.navigate")
        return orig(method, params, session_id, timeout)
    cdp.call = silent
    r = h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "https://example.com/"}, "req_id": "q"})
    assert r["ok"] is False and bh.WHY_SLOW in r["error"] and seen == [bh.NAV_TIMEOUT_S]
    assert bh.NAV_TIMEOUT_S + 2 * bh.NAV_CLEANUP_S < 30                 # always inside the caller's 30 s
    assert "Page.stopLoading" in cdp.methods() and cdp.calls[-1][1] == {"url": "about:blank"}
    assert lines[-1].endswith(bh.WHY_SLOW)


def test_a_dripping_page_is_stopped_at_the_same_deadline(host, monkeypatch):
    h, cdp, allow, lines = host
    allow.allow("reviewer", "https://example.com")
    cdp.host = None                                                  # navigate returns, the load never comes
    monkeypatch.setattr(bh, "NAV_TIMEOUT_S", 0.3)
    t0 = time.monotonic()
    r = h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "https://example.com/"}, "req_id": "q"})
    assert r["ok"] is False and bh.WHY_SLOW in r["error"] and time.monotonic() - t0 < 2


class _Proc:
    def __init__(self, ends_after):
        self.n, self.ends_after = 0, ends_after

    def poll(self):
        self.n += 1
        return 0 if self.n > self.ends_after else None


class _Cdp:
    def __init__(self):
        import threading
        self.closed = threading.Event()


def test_a_closed_window_is_said_once_and_a4sx_stops_are_not():
    import threading
    lines = []
    stop = threading.Event()
    assert bh.run_until_stopped(stop, _Proc(2), _Cdp(), lines.append, "shop-browser", tick=0.01) is True
    assert lines == ["«shop-browser» stopped: its browser window was closed."]
    assert bh.TEXT_WINDOW_CLOSED == "«{cell}» stopped: its browser window was closed."
    stop.set()
    assert bh.run_until_stopped(stop, _Proc(100), _Cdp(), lines.append, "shop-browser", tick=0.01) is False
    assert len(lines) == 1                                           # stopped by a4sx: nothing more


def test_a_cross_site_frames_load_is_not_the_pages_load(host, monkeypatch):
    """#2639 B2: an embedded frame's session (Page.enable'd for the WebRTC script) fires its own load event; only the
    page's own session counts, so an endless page with a cross-site iframe is still stopped as too slow."""
    h, cdp, allow, lines = host
    allow.allow("reviewer", "https://example.com")
    real = cdp.host

    class FrameOnly:
        def on_event(self, method, params, session_id):
            real.on_event(method, params, "OOP1")                    # only a frame session ever loads
    cdp.host = FrameOnly()
    monkeypatch.setattr(bh, "NAV_TIMEOUT_S", 0.2)
    r = h.tool("reviewer", {"v": 1, "tool": "browser_open", "args": {"url": "https://example.com/"}, "req_id": "q"})
    assert r["ok"] is False and bh.WHY_SLOW in r["error"]


class _Exits:
    def __init__(self, rc):
        self.rc = rc

    def poll(self):
        return self.rc


def test_a_crash_and_an_unknown_end_are_said_as_such(monkeypatch):
    """#2639 N6: exit 0 = closed; a signal or a non-zero exit = crashed; no status after the pipe closed =
    can't tell."""
    import threading
    monkeypatch.setattr(bh, "EXIT_STATUS_WAIT_S", 0.05)
    assert bh.TEXT_BROWSER_CRASHED == "«{cell}» stopped: its browser crashed."
    assert bh.TEXT_BROWSER_ENDED == "«{cell}» stopped: its browser window was closed or the browser ended."
    for rc, want in ((0, bh.TEXT_WINDOW_CLOSED), (-11, bh.TEXT_BROWSER_CRASHED), (1, bh.TEXT_BROWSER_CRASHED)):
        lines = []
        assert bh.run_until_stopped(threading.Event(), _Exits(rc), _Cdp(), lines.append, "c", tick=0.01) is True
        assert lines == [want.format(cell="c")]
    lines, cdp = [], _Cdp()
    cdp.closed.set()                                                 # the pipe closed, Chrome's status never came
    assert bh.run_until_stopped(threading.Event(), _Exits(None), cdp, lines.append, "c", tick=0.01) is True
    assert lines == [bh.TEXT_BROWSER_ENDED.format(cell="c")]
