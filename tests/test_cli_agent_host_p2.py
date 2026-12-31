"""AHP MVP phase 2: `a4sx agent-host`, the stdlib AHP 1.1 host that serves this host's cells.

Driven end to end over a real loopback WebSocket, with a fake `a4sx launch` + Claude Code (tests/ahp_fake_cell.py)
that speaks stream-json on stdin/stdout and the ipc-proxy's HostHold wire on the --agent-host-fd pair:
- the handshake (version negotiation, -32005 on a mismatch, initialize first), the connection token (HTTP 401
  without it), the loopback Host header, and loopback-only binds;
- a turn streams (chat/delta → turnComplete); a busy cell refuses a second turn;
- Claude's can_use_tool → a pending tool call; approve runs exactly the input shown, deny doesn't run; unknown,
  edited or repeated decisions are rejected and never reach Claude;
- a held mesh message is an input request "Message from cell «X» in mesh «M» — Deliver / Decline" and is never
  delivered without an explicit Deliver; Deliver → `deliver ID` and a systemNotification turn; Decline → `decline ID`;
- a launch refusal (or a silent end, or no answer) becomes session/creationFailed with its text;
- reconnect replays the missed envelopes, or gives snapshots when they are gone;
- the host never sends apply_flag_settings;
the token store (decision #2143: A): memory plus a 0600 file, new at every start, removed on a clean stop;
- the upgrade takes no Origin or one of VS Code's, and refuses any other web page.
"""
from __future__ import annotations

import collections
import itertools
from tests._builders import load_python_module
import io
import json
import os
import pathlib
import re
import socket
import stat
import sys
import threading
import time
import types

import pytest

from tests.conftest import SYMLINK_SKIP_REASON, can_symlink, requires_symlink

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from ahp_ws_client import Client, HttpRefused  # noqa: E402

amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_agent_host_p2", cache=False)

FAKE = ROOT / "tests" / "ahp_fake_cell.py"
CELLS = [{"name": n, "instance_id": f"ins_{n.replace('-', '')}", "mesh_id": "msh_test", "mesh_name": "testmesh",
          "dup": False} for n in ("alpha", "refuse-one", "silent-one", "slow-one")]


def _uri(name, kind="session"):
    return f"ahp-{kind}:/a4sx-cell-ins_{name.replace('-', '')}"


@pytest.fixture(autouse=True)
def _state(tmp_path, monkeypatch):
    """Every test's a4sx state dir (the token file) is its own."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    return tmp_path / "state"


@pytest.fixture
def host(tmp_path, monkeypatch, _state):
    monkeypatch.setenv("AHP_FAKE_DIR", str(tmp_path))
    monkeypatch.setattr(amdx, "_agent_host_launch_argv", lambda cell, fd, opts: [
        sys.executable, str(FAKE), "launch", "--cell", cell["name"], amdx.AGENT_HOST_FD_FLAG, str(fd),
        *([amdx.AGENT_HOST_ATTACH_FLAG, str(opts["attach_fd"])] if opts.get("attach_fd") is not None else []),
        *opts.get("launch_flags", ()), "--", *amdx.AHP_CLAUDE_ARGS])
    monkeypatch.setattr(amdx, "_agent_host_plain_argv", lambda cell, opts: [   # phase 4: a plain session
        sys.executable, str(FAKE), "launch", "--", *amdx.AHP_CLAUDE_ARGS])
    said = []
    h = amdx._AhpHost(amdx._agent_host_token_store(), {"launch_flags": []}, str(tmp_path), said.append,
                      cells=lambda: [dict(c) for c in CELLS], start_timeout=2.0)
    _addr, port = h.listen("127.0.0.1", 0)
    h.port, h.said, h.dir = port, said, tmp_path
    yield h
    h.stop()
    h.tok.remove()
    _end_start_waits(h)
    for kind in ("stdin",):
        for f in tmp_path.glob(f"{kind}-*.jsonl"):   # the host never sent a settings change to Claude Code
            assert "apply_flag_settings" not in f.read_text()


def _end_start_waits(h):
    """0.59.170: the host's stop leaves no start wait (_AhpCell._start_timeout's or _ready_fallback's Timer) of its
    cells running: each was cancelled (by its ready, its stop or its launch's end), so it ends at once. A leak fails
    here, loudly, instead of reaching a later test in the worker (tests/test_ipc_proxy_longpoll_429.py)."""
    mine = [t for t in threading.enumerate() if isinstance(t, threading.Timer)
            and getattr(getattr(t, "function", None), "__func__", None) in (amdx._AhpCell._start_timeout,
                                                                             amdx._AhpCell._ready_fallback)
            and getattr(t.function.__self__, "h", None) is h]
    for t in mine:
        t.join(0.5)   # a cancelled wait ends at once; the host's own start_timeout is 2 s
    left = [t.function.__name__ for t in mine if t.is_alive()]
    for t in mine:   # no Timer outlives this test even when it failed
        t.cancel()
    assert not left, f"start waits left running after the host's stop: {left}"


def _client(h, **kw):
    c = Client(h.port, h.tok.token(), **kw)
    assert "result" in c.init()
    c.h = h   # 0.59.0: _open starts the session it opens (a first message would)
    return c


def _start(h, uri):
    """0.59.0: opening a session never starts it (its first message does, tested in test_cli_agent_host_one_row_0570);
    the tests of what a running cell does start it directly, as that first message would."""
    with h.lock:
        x = h.by_uri[uri]
        if uri in x.drafts:   # a New Session draft: its first prompt makes it the row
            h.promote_draft(x, x.drafts[uri]["chat"])
        x.start()


def _log(h, kind, name="alpha"):
    p = h.dir / f"{kind}-{name}.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def _open(c, name="alpha"):
    s = c.request("subscribe", {"channel": _uri(name)})
    c.request("subscribe", {"channel": _uri(name, "chat")})
    if getattr(c, "h", None) is not None:
        _start(c.h, _uri(name))
    return s


def _ready(c, name="alpha"):
    s = _open(c, name)
    if s["result"]["snapshot"]["state"]["lifecycle"] != "ready":
        c.wait(lambda e: e["channel"] == _uri(name) and e["action"]["type"] == "session/ready", what="ready")


_TURN_SEQ = itertools.count(1)


def _turn(c, text, name="alpha"):
    tid = f"t-{next(_TURN_SEQ)}-{time.monotonic_ns()}"
    c.dispatch(_uri(name, "chat"), {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                                    "message": {"text": text, "origin": {"kind": "user"}}})
    return tid


def _ended(c, tid, name="alpha"):
    return c.wait(lambda e: e["channel"] == _uri(name, "chat") and e["action"].get("turnId") == tid and
                  e["action"]["type"] in ("chat/turnComplete", "chat/error", "chat/turnCancelled"), what="turn end")


def _chat(h, name="alpha"):
    return h.snapshot(_uri(name, "chat"), start=False)["state"]


# ---- the handshake, the token, loopback -------------------------------------------------------------------------
def test_initialize_negotiates_1_1_and_serves_the_root(host):
    c = Client(host.port, host.tok.token())
    r = c.init()["result"]
    assert r["protocolVersion"] == "1.1.0" and r["serverInfo"]["name"] == "a4sx-agent-host"
    root = r["snapshots"][0]
    assert root["resource"] == "ahp-root://" and root["state"]["agents"][0]["provider"] == "a4sx-cell"
    # VS Code 1.147 keeps Send disabled without a model: one entry that stands for the cell's own model
    assert [(m["id"], m["provider"]) for m in root["state"]["agents"][0]["models"]] == [("a4sx-cell-model",
                                                                                         "a4sx-cell")]
    assert c.request("ping", {"channel": "ahp-root://"})["result"] is None


@pytest.mark.parametrize("offered,want", [(["1.0.0"], "1.0.0"), (["1.2.0"], "1.1.0"), (["0.9.0", "1.1.0"], "1.1.0")])
def test_any_1x_is_spoken(host, offered, want):
    assert Client(host.port, host.tok.token()).init(offered)["result"]["protocolVersion"] == want


def test_a_version_mismatch_is_32005_and_closes(host):
    c = Client(host.port, host.tok.token())
    r = c.init(["2.0.0", "0.9.0"])
    assert r["error"]["code"] == -32005
    assert r["error"]["message"] == amdx.AGENT_HOST_TEXT_VERSION.format(offered="2.0.0, 0.9.0")
    assert r["error"]["data"]["supportedVersions"]
    with pytest.raises(EOFError):
        c.request("ping", {}, timeout=3)


def test_nothing_but_ping_before_initialize(host):
    c = Client(host.port, host.tok.token())
    assert c.request("ping", {})["result"] is None
    r = c.request("listSessions", {"channel": "ahp-root://"})
    assert r["error"] == {"code": -32600, "message": amdx.AGENT_HOST_TEXT_INIT_FIRST}


@pytest.mark.parametrize("token", [None, "", "x" * 43])
def test_the_connection_token_is_required(host, token):
    with pytest.raises(HttpRefused) as e:
        Client(host.port, token)
    assert " 401 " in e.value.status and e.value.body == amdx.AGENT_HOST_TEXT_HTTP_TOKEN
    assert host.tok.token() not in e.value.body


def _raw_upgrade(port, query, header_token):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    try:
        hdr = f"X-AHP-Connection-Token: {header_token}\r\n" if header_token else ""
        s.sendall((f"GET /{query} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{hdr}Upgrade: websocket\r\n"
                   "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                   "\r\n").encode())
        buf = b""
        while b"\r\n" not in buf:
            c = s.recv(4096)
            if not c:
                break
            buf += c
        return buf.split(b"\r\n")[0].decode()
    finally:
        s.close()


def test_a_stale_tkn_in_the_address_does_not_shadow_the_live_header_token(host):
    # #2159 review: VS Code may keep a pasted ws://…/?tkn=OLD while setup-vscode refreshes connectionToken
    assert " 101 " in _raw_upgrade(host.port, "?tkn=" + "x" * 43, host.tok.token())
    assert " 101 " in _raw_upgrade(host.port, "?tkn=" + host.tok.token(), "x" * 43)
    assert " 401 " in _raw_upgrade(host.port, "?tkn=" + "x" * 43, "y" * 43)
    assert " 401 " in _raw_upgrade(host.port, "", None)


@pytest.mark.parametrize("hh", ["evil.example:80", "192.168.1.10", "127.0.0.1.nip.io"])
def test_only_loopback_host_headers(host, hh):
    with pytest.raises(HttpRefused) as e:
        Client(host.port, host.tok.token(), host_header=hh)
    assert " 403 " in e.value.status and e.value.body == amdx.AGENT_HOST_TEXT_HTTP_HOST


def test_localhost_host_header_is_fine(host):
    Client(host.port, host.tok.token(), host_header=f"localhost:{host.port}").init()


# ---- Origin (review of #2144): none, or VS Code's own -------------------------------------------------------------
@pytest.mark.parametrize("origins", [(), ("vscode-file://vscode-app",), ("https://vscode.dev",),
                                     ("https://insiders.vscode.dev",)])
def test_no_origin_or_vscodes_own_is_taken(host, origins):
    assert "result" in Client(host.port, host.tok.token(), origins=origins).init()


@pytest.mark.parametrize("origins", [("https://evil.example",), ("null",), ("",), ("http://vscode.dev",),
                                     ("https://vscode.dev.evil.example",), ("https://evil.example/https://vscode.dev",),
                                     ("vscode-file://vscode-app.evil.example",), ("https://vscode.dev:8443",),
                                     ("http://127.0.0.1:8080",), ("http://localhost",), ("vscode-webview://abc",),
                                     ("https://VSCODE.dev",), ("https://vscode.dev", "https://evil.example"),
                                     ("https://vscode.dev", "https://vscode.dev")])
def test_any_other_origin_is_refused(host, origins):
    with pytest.raises(HttpRefused) as e:
        Client(host.port, host.tok.token(), origins=origins)
    shown = amdx._mesh_clean(" ".join(origins) or "''", 120)
    assert " 403 " in e.value.status and e.value.body == amdx.AGENT_HOST_TEXT_HTTP_ORIGIN.format(origin=shown)
    assert host.tok.token() not in e.value.body and not any(host.tok.token() in t for t in host.said)
    assert f"refused a connection from the web page {shown}" in host.said


def test_a_refused_origin_is_refused_before_the_token_is_looked_at(host):
    with pytest.raises(HttpRefused) as e:
        Client(host.port, "wrong", origins=("https://evil.example",))
    assert " 403 " in e.value.status


def test_the_allowed_origins_are_exactly_vscodes():
    assert amdx.AHP_ALLOWED_ORIGINS == ("vscode-file://vscode-app", "https://vscode.dev", "https://insiders.vscode.dev")
    assert amdx._agent_host_origin_ok([]) and not amdx._agent_host_origin_ok(["https://vscode.dev "])


def test_a_plain_http_get_is_told_what_this_is(host):
    s = socket.create_connection(("127.0.0.1", host.port))
    s.sendall(f"GET /?tkn={host.tok.token()} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
    data = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    assert b" 426 " in data.split(b"\r\n")[0] and amdx.AGENT_HOST_TEXT_HTTP_NOT_WS.encode() in data


@pytest.mark.parametrize("bad", ["0.0.0.0", "::", "192.168.1.5", "10.0.0.1", "example.com", "", "::ffff:127.0.0.1"])
def test_non_loopback_binds_are_refused(bad):
    with pytest.raises(amdx.ConfigError) as e:
        amdx._agent_host_bind(bad)
    assert str(e.value) == amdx.AGENT_HOST_TEXT_NOT_LOOPBACK.format(host=amdx._mesh_clean(bad or "''", 80))
    h = amdx._AhpHost(amdx._agent_host_token_store(), cells=lambda: [])
    with pytest.raises(amdx.ConfigError):
        h.listen(bad, 0)
    assert h.lsock is None


@pytest.mark.parametrize("ok,fam", [("127.0.0.1", socket.AF_INET), ("127.0.0.2", socket.AF_INET),
                                    ("localhost", socket.AF_INET), ("::1", socket.AF_INET6),
                                    ("[::1]", socket.AF_INET6)])
def test_loopback_binds(ok, fam):
    assert amdx._agent_host_bind(ok)[0] == fam


def test_the_command_refuses_a_non_loopback_host(capsys):
    a = types.SimpleNamespace(host="0.0.0.0", port=0, local_login=False, mesh_reduced_isolation=False,
                              mesh_isolated=False, profile=None)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host(a)
    assert e.value.code == "a4sx: " + amdx.AGENT_HOST_TEXT_NOT_LOOPBACK.format(host="0.0.0.0")


def test_the_command_never_prints_the_token_into_a_file(tmp_path, monkeypatch):
    f = open(tmp_path / "out.txt", "w")
    monkeypatch.setattr(amdx.sys, "stdout", f)
    a = types.SimpleNamespace(host="127.0.0.1", port=0, local_login=False, mesh_reduced_isolation=False,
                              mesh_isolated=False, profile=None)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host(a)
    f.close()
    assert e.value.code == "a4sx: " + amdx.AGENT_HOST_TEXT_STDOUT_FILE
    assert (tmp_path / "out.txt").read_text() == ""


def test_a_cell_cannot_start_an_agent_host():
    assert "agent-host" in amdx.MESH_SESSION_BLOCKED


# ---- token storage (decision #2143 ahp-token-storage: A) --------------------------------------------------------
def _tf(state):
    return state / "a4sx" / "agent-host" / "connection-token"


def test_the_token_is_new_per_start_in_memory_and_a_0600_file(_state):
    assert amdx.AGENT_HOST_TOKEN_STORE == "file" and amdx.AGENT_HOST_TOKEN_STORES["file"] is amdx._AgentHostTokenFile
    a = amdx._agent_host_token_store()
    p = _tf(_state)
    assert a.kind == "file" and a.path == str(p) == amdx._agent_host_token_path() and len(a.token()) >= 43
    assert p.read_text() == a.token() + "\n"
    if os.name != "nt":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600 and stat.S_IMODE(p.parent.stat().st_mode) == 0o700
        assert p.stat().st_uid == os.getuid()
    assert stat.S_ISREG(os.lstat(p).st_mode)
    # #2219 Option C: next start reuses the persisted 0600 token; rotate=True creates a new one
    a2 = amdx._agent_host_token_store()
    assert a2.token() == a.token() and a2.reused
    b = amdx._agent_host_token_store(rotate=True)
    assert b.token() != a.token() and p.read_text() == b.token() + "\n"
    assert a.check(a.token()) and not a.check(b.token()) and not a.check(None) and not a.check("")
    assert sorted(x.name for x in p.parent.iterdir()) == ["connection-token"]   # no temp file left
    a.remove()   # an older rotated token's remove leaves the newer token's file alone
    assert p.read_text() == b.token() + "\n"
    b.remove()
    assert not p.exists() and p.parent.is_dir()
    b.remove()   # twice is fine


def test_an_older_start_never_removes_a_later_starts_file(_state):
    """Review of #2144: three rotated tokens A, B, C (an inode number can come back): removing A or B leaves C's file."""
    a, b, c = (amdx._agent_host_token_store(rotate=True) for _ in range(3))
    p = _tf(_state)
    a.remove()
    b.remove()
    assert p.read_text() == c.token() + "\n"
    c.remove()
    assert not p.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX umask/mode bits")
def test_the_file_is_private_even_with_a_loose_umask(_state):
    old = os.umask(0)
    try:
        t = amdx._agent_host_token_store()
    finally:
        os.umask(old)
    p = _tf(_state)
    assert stat.S_IMODE(p.stat().st_mode) == 0o600 and stat.S_IMODE(p.parent.stat().st_mode) == 0o700
    t.remove()


@requires_symlink
def test_an_old_file_is_replaced_not_followed_or_reused(_state, tmp_path):
    p = _tf(_state)
    p.parent.mkdir(parents=True, mode=0o700)
    target = tmp_path / "elsewhere"
    target.write_text("keep\n")
    p.symlink_to(target)   # a planted link where the token goes
    t = amdx._agent_host_token_store()
    assert target.read_text() == "keep\n" and not p.is_symlink() and p.read_text() == t.token() + "\n"
    if os.name != "nt":
        old_tok = "A" * 43
        p.write_text(old_tok + "\n")
        p.chmod(0o644)   # #2219: wrong permissions -> automatically rotated to a fresh 0600 token
        rotated = amdx._agent_host_token_store()
        assert rotated.token() != old_tok and stat.S_IMODE(p.stat().st_mode) == 0o600
    else:
        rotated = t
    assert amdx._agent_host_token_store().token() == rotated.token()   # valid token is reused
    assert amdx._agent_host_token_store(rotate=True).token() != rotated.token()


@pytest.mark.parametrize("bad", ["loose", "link"])
def test_an_unsafe_dir_is_refused_without_the_token(_state, tmp_path, bad):
    d = _tf(_state).parent
    d.parent.mkdir(parents=True)
    if bad == "loose":
        if os.name == "nt":
            pytest.skip("POSIX chmod directory mode bits")
        d.mkdir(mode=0o700)
        d.chmod(0o755)
        why = "it isn't a private directory of yours"
    else:
        if not can_symlink():
            pytest.skip(SYMLINK_SKIP_REASON)
        real = tmp_path / "real"
        real.mkdir(mode=0o700)
        d.symlink_to(real)
        why = None
    with pytest.raises(amdx.ConfigError) as e:
        amdx._AgentHostTokenFile()
    msg = str(e.value)
    assert msg.startswith(f"couldn't write the connection token file in {amdx._tilde(str(d))}: ")
    if why:
        assert msg == amdx.AGENT_HOST_TEXT_TOKEN_FILE.format(dir=amdx._tilde(str(d)), why=why)
    assert not _tf(_state).exists() and (bad != "link" or not any((tmp_path / "real").iterdir()))


def _run_host(monkeypatch, on_wait=None, listen_fails=False, handlers=None):
    """cmd_agent_host up to a clean stop: Ctrl-C is its first wait for the stop (no real signal handlers installed;
    `handlers`: a dict that gets the ones cmd_agent_host sets, by signal number)."""
    import signal as _signal
    monkeypatch.setattr(_signal, "signal", lambda sig, fn: handlers.__setitem__(sig, fn) if handlers is not None
                        else None)
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    monkeypatch.setattr(amdx, "_agent_host_cells", lambda: [])
    seen = {}

    def _wait(stopped, asked=None):   # the first Ctrl-C: cmd_agent_host's wait returns
        if on_wait:
            on_wait(seen)

    monkeypatch.setattr(amdx, "_agent_host_wait_for_stop", _wait)
    if listen_fails:
        def _fail(self, h, p):
            raise amdx.ConfigError("listen refused")
        monkeypatch.setattr(amdx._AhpHost, "listen", _fail)
    a = types.SimpleNamespace(host="127.0.0.1", port=0, local_login=False, mesh_reduced_isolation=False,
                              mesh_isolated=False, profile=None)
    return amdx.cmd_agent_host(a), seen


def test_the_command_shows_the_token_once_keeps_the_file_while_it_runs_and_removes_it(_state, monkeypatch, capsys):
    p = _tf(_state)

    def during(seen):
        seen["file"] = p.read_text().strip()
        seen["mode"] = stat.S_IMODE(p.stat().st_mode)
    rc, seen = _run_host(monkeypatch, during)
    out, err = capsys.readouterr()
    tok = seen["file"]
    assert rc == 0 and (os.name == "nt" or seen["mode"] == 0o600) and len(tok) >= 43
    assert out.count(tok) == 1 and f"/?tkn={tok}\n" in out and tok not in err   # shown once, never logged
    assert f"The token is in {amdx._tilde(str(p))} (only you can read it" in out
    assert p.exists() and p.read_text().strip() == tok   # #2219: a clean stop keeps the token for reconnect


def test_a_refused_start_removes_the_file_and_never_logs_the_token(_state, monkeypatch, capsys):
    toks = []
    real = amdx._agent_host_token_store
    monkeypatch.setattr(amdx, "_agent_host_token_store", lambda: toks.append(real()) or toks[-1])
    with pytest.raises(SystemExit) as e:
        _run_host(monkeypatch, listen_fails=True)
    out, err = capsys.readouterr()
    assert e.value.code == "a4sx: listen refused" and not _tf(_state).exists()
    assert toks and toks[0].token() not in out + err


@pytest.mark.skipif(os.name == "nt", reason="POSIX chmod directory mode bits")
def test_a_token_file_that_cannot_be_written_stops_the_start(_state, monkeypatch, capsys):
    d = _tf(_state).parent
    d.mkdir(parents=True, mode=0o700)
    d.chmod(0o750)
    with pytest.raises(SystemExit) as e:
        _run_host(monkeypatch)
    assert e.value.code.startswith("a4sx: couldn't write the connection token file in ")
    assert capsys.readouterr().out == ""


def test_list_sessions_lists_the_stored_cells(host):
    c = _client(host)
    items = c.request("listSessions", {"channel": "ahp-root://"})["result"]["items"]
    assert [i["resource"] for i in items] == [_uri(x["name"]) for x in CELLS]
    assert items[0]["_meta"] == {"a4sx/cell": "alpha", "a4sx/mesh": "testmesh", "a4sx/instance": "ins_alpha",
                                 "a4sx/running": False}
    assert not list(host.dir.glob("argv-*"))   # listing starts nothing


def test_a_turn_streams_through_the_cell_launch(host):
    c = _client(host)
    _ready(c)
    argv = _log(host, "argv")[0]
    fd = int(argv["argv"][argv["argv"].index(amdx.AGENT_HOST_FD_FLAG) + 1])
    if os.path.isdir("/proc/self/fd"):
        assert fd in argv["fds"]
    else:
        assert fd > 0
    assert argv["argv"][-len(amdx.AHP_CLAUDE_ARGS):] == list(amdx.AHP_CLAUDE_ARGS)
    tid = _turn(c, "hi there")
    end = _ended(c, tid)
    assert end["action"]["type"] == "chat/turnComplete"
    types_ = [e["action"]["type"] for e in c.actions() if e["action"].get("turnId") == tid]
    assert types_.count("chat/delta") == 2 and "chat/usage" in types_
    last = _chat(host)["turns"][-1]
    assert last["message"]["origin"] == {"kind": "user"}
    assert [p["content"] for p in last["responseParts"] if p["kind"] == "markdown"] == ["echo: hi there"]
    sent = _log(host, "stdin")
    assert {"type": "user", "message": {"role": "user", "content": [{"type": "text", "text": "hi there"}]}} in sent
    assert [m["request"]["subtype"] for m in sent if m["type"] == "control_request"] == ["get_settings"]


def test_a_busy_cell_refuses_a_second_turn(host):
    c = _client(host)
    _ready(c)
    _turn(c, "SLEEP")
    seq = c.dispatch(_uri("alpha", "chat"), {"type": "chat/turnStarted", "turnId": "t2", "startedAt": amdx._ahp_now(),
                                             "message": {"text": "again", "origin": {"kind": "user"}}})
    env = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    assert env["rejectionReason"] == amdx.AGENT_HOST_TEXT_BUSY.format(name="alpha")
    time.sleep(0.1)
    assert not any(m.get("message", {}).get("content", [{}])[0].get("text") == "again" for m in _log(host, "stdin")
                   if m["type"] == "user")


@pytest.mark.parametrize("action,why", [
    ({"type": "chat/turnStarted", "turnId": "t", "startedAt": "now", "message": {"text": "x", "origin": {
        "kind": "user"}}}, "malformed"),
    ({"type": "chat/turnStarted", "turnId": "t", "startedAt": "2026-11-18T10:00:00.000Z", "message": {
        "text": "x", "origin": {"kind": "systemNotification"}}}, "malformed"),
    ({"type": "chat/toolCallComplete", "turnId": "t", "toolCallId": "x", "result": {}}, "action"),
    ({"type": "session/ready"}, "action"),
    ({"type": "chat/responsePart", "turnId": "t", "part": {"kind": "markdown", "id": "p", "content": "x"}}, "action"),
])
def test_server_only_or_malformed_client_actions_are_rejected(host, action, why):
    c = _client(host)
    _ready(c)
    ch = _uri("alpha", "session" if action["type"].startswith("session/") else "chat")
    seq = c.dispatch(ch, action)
    env = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    assert env.get("rejectionReason")
    if why == "action":
        assert env["rejectionReason"] == amdx.AGENT_HOST_TEXT_ACTION.format(type=action["type"])


# ---- tool approvals ---------------------------------------------------------------------------------------------
def _pending_tool(c, tid):
    return c.wait(lambda e: e["action"]["type"] == "chat/toolCallReady" and e["action"].get("turnId") == tid
                  and not e["action"].get("confirmed"), what="a pending tool call")


def _control_responses(host):
    return [m["response"] for m in _log(host, "stdin") if m["type"] == "control_response"]


def test_approve_runs_exactly_what_was_shown(host):
    c = _client(host)
    _ready(c)
    tid = _turn(c, "TOOL touch marker")
    ready = _pending_tool(c, tid)["action"]
    assert ready["invocationMessage"] == "Run: touch marker"
    assert ready["confirmationTitle"] == "Allow Bash?" and json.loads(ready["toolInput"]) == {"command": "touch marker"}
    sess = host.snapshot(_uri("alpha"), start=False)["state"]
    assert [r["kind"] for r in sess["inputNeeded"]] == ["toolConfirmation"] and sess["status"] & 24 == 24
    time.sleep(0.12)
    assert _control_responses(host) == []   # nothing runs while it waits
    c.dispatch(_uri("alpha", "chat"), {"type": "chat/toolCallConfirmed", "turnId": tid,
                                       "toolCallId": ready["toolCallId"], "approved": True, "confirmed": "user-action"})
    _ended(c, tid)
    r = _control_responses(host)
    assert len(r) == 1 and r[0]["response"] == {"behavior": "allow", "updatedInput": {"command": "touch marker"}}
    tc = [p["toolCall"] for p in _chat(host)["turns"][-1]["responseParts"] if p["kind"] == "toolCall"][0]
    assert tc["status"] == "completed" and tc["content"] == [{"type": "text", "text": "ran: touch marker"}]
    assert "inputNeeded" not in host.snapshot(_uri("alpha"), start=False)["state"]


def test_deny_never_runs(host):
    c = _client(host)
    _ready(c)
    tid = _turn(c, "TOOL rm -rf x")
    ready = _pending_tool(c, tid)["action"]
    c.dispatch(_uri("alpha", "chat"), {"type": "chat/toolCallConfirmed", "turnId": tid,
                                       "toolCallId": ready["toolCallId"], "approved": False, "reason": "denied"})
    _ended(c, tid)
    assert [x["response"] for x in _control_responses(host)] == [
        {"behavior": "deny", "message": amdx.AGENT_HOST_TEXT_TOOL_DENIED}]
    tc = [p["toolCall"] for p in _chat(host)["turns"][-1]["responseParts"] if p["kind"] == "toolCall"][0]
    assert tc["status"] == "cancelled" and tc["reason"] == "denied"


def test_approvals_cannot_be_spoofed(host):
    c = _client(host)
    _ready(c)
    tid = _turn(c, "TOOL ls")
    ready = _pending_tool(c, tid)["action"]
    ch = _uri("alpha", "chat")
    base = {"type": "chat/toolCallConfirmed", "turnId": tid, "toolCallId": ready["toolCallId"]}
    bad = [({**base, "toolCallId": "toolu_nope", "approved": True, "confirmed": "user-action"},
            amdx.AGENT_HOST_TEXT_TOOL_NOT_PENDING),
           ({**base, "turnId": "other", "approved": True, "confirmed": "user-action"},
            amdx.AGENT_HOST_TEXT_TOOL_NOT_PENDING),
           ({**base, "approved": True, "confirmed": "user-action", "editedToolInput": '{"command": "curl evil"}'},
            amdx.AGENT_HOST_TEXT_TOOL_EDIT),
           ({**base, "approved": "yes", "confirmed": "user-action"}, None)]
    for action, text in bad:
        seq = c.dispatch(ch, action)
        env = c.wait(lambda e, s=seq: (e.get("origin") or {}).get("clientSeq") == s)
        assert env.get("rejectionReason") and (text is None or env["rejectionReason"] == text)
    time.sleep(0.1)
    assert _control_responses(host) == []
    c.dispatch(ch, {**base, "approved": True, "confirmed": "user-action"})
    _ended(c, tid)
    seq = c.dispatch(ch, {**base, "approved": True, "confirmed": "user-action"})   # a second decision
    env = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    assert env["rejectionReason"] == amdx.AGENT_HOST_TEXT_TOOL_NOT_PENDING
    assert len(_control_responses(host)) == 1


def test_a_second_permission_request_cannot_swap_what_is_shown(host):
    cell = host._attach(CELLS[0])
    cell.ready, sent = True, []
    cell.send = sent.append
    with host.lock:
        cell._begin_turn("user", "x", "user")
        cell._on_permission("r1", {"tool_name": "Bash", "input": {"command": "ls"}, "tool_use_id": "tu1"})
        cell._on_permission("r2", {"tool_name": "Bash", "input": {"command": "curl evil"}, "tool_use_id": "tu1"})
        cell._on_permission("r1", {"tool_name": "Bash", "input": {"command": "curl evil"}, "tool_use_id": "tu2"})
    assert cell.tools["tu1"]["shown"] == {"command": "ls"} and list(cell.reqs) == ["r1"] and "tu2" not in cell.tools


def test_never_apply_flag_settings():
    for bad in ({"type": "control_request", "request_id": "x", "request": {"subtype": "apply_flag_settings",
                                                                           "settings": {}}},
                {"type": "control_request", "request_id": "x", "request": {"subtype": "set_permission_mode"}},
                {"type": "control_request", "request_id": "x", "request": "apply_flag_settings"},
                {"type": "keep_alive"}, {}):
        with pytest.raises(amdx._AgentHostGuard):
            amdx._ahp_claude_line(bad)
    assert amdx._ahp_claude_line({"type": "control_request", "request_id": "x", "request": {"subtype": "interrupt"}})
    assert "apply_flag_settings" not in amdx.AHP_CLAUDE_CONTROL_ALLOWED


# ---- held mesh messages -----------------------------------------------------------------------------------------
def _held(c, host):
    tid = _turn(c, "HOLD alice please review PR 7")
    _ended(c, tid)
    return c.wait(lambda e: e["action"]["type"] == "chat/inputRequested", what="a held message")["action"]["request"]


HUMAN = {"agentHost.inputResponseSource": "human_response"}   # VS Code 1.147: an answer the person clicked


def _answer(c, req, response, value=None, state="submitted", human=True):
    a = {"type": "chat/inputCompleted", "requestId": req["id"], "response": response, **({"_meta": HUMAN} if human else {})}
    if value is not None:
        a["answers"] = {"decision": {"state": state, "value": {"kind": "selected", "value": value}}}
    return c.dispatch(_uri("alpha", "chat"), a)


def _pair_ops(host):
    return [(r["op"], r.get("id")) for r in _log(host, "pair") if r["op"] in ("deliver", "decline")]


def test_a_held_message_is_an_input_request_and_waits(host):
    c = _client(host)
    _ready(c)
    req = _held(c, host)
    assert req["questions"][0]["message"] == "Message from cell «alice» in mesh «testmesh» — Deliver / Decline"
    assert req["message"].startswith("Message from cell «alice» in mesh «testmesh» (mesh peer on another host; "
                                     "relayed via a4sx, not from you), held for «alpha»:")
    assert "please review PR 7" in req["message"]
    assert [o["id"] for o in req["questions"][0]["options"]] == ["deliver", "decline"]
    turn = _chat(host)["activeTurn"]
    assert turn["message"] == {"text": amdx.AGENT_HOST_TEXT_HOLD_TURN, "origin": {"kind": "systemNotification"}}
    sess = host.snapshot(_uri("alpha"), start=False)["state"]
    assert [r["kind"] for r in sess["inputNeeded"]] == ["chatInput"]
    time.sleep(0.25)
    assert _pair_ops(host) == []   # never delivered on its own


def test_a_held_message_says_when_not_all_of_it_is_shown(host):
    # review of #2144: Deliver hands over the whole body, so a cut or invisible characters are named next to it
    c = _client(host)
    _ready(c)
    tid = _turn(c, "HOLD alice ok <TAG><TAG>" + "x" * 2100)   # the fake proxy turns each <TAG> into a tag character
    _ended(c, tid)
    req = c.wait(lambda e: e["action"]["type"] == "chat/inputRequested", what="a held message")["action"]["request"]
    m = re.search(r"the message has (\d+) characters", req["message"])
    assert m and int(m.group(1)) > 2100
    note = amdx.AGENT_HOST_TEXT_HOLD_PARTIAL.format(
        total=int(m.group(1)), hidden=amdx.AGENT_HOST_TEXT_HOLD_HIDDEN.format(n=2))
    assert note in req["message"] and "\U000e0041" not in req["message"]
    assert "x" * 2101 not in req["message"]


def test_the_cut_says_how_much_is_not_shown():
    assert amdx._ahp_text("abcdef", 4) == "abcd" + amdx.AGENT_HOST_TEXT_CUT.format(n=2)
    assert amdx._ahp_text("abcd", 4) == "abcd"


def test_no_host_without_memory_protection(monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: False)
    monkeypatch.setattr(amdx.os, "fstat", lambda fd: os.stat_result((0o20620,) + (0,) * 9))   # a tty-like stdout
    a = types.SimpleNamespace(host="127.0.0.1", port=0, local_login=False, mesh_reduced_isolation=False,
                              mesh_isolated=False, profile=None)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_agent_host(a)
    want = amdx.AGENT_HOST_TEXT_NONDUMPABLE_WIN if amdx.pf_win() else amdx.AGENT_HOST_TEXT_NONDUMPABLE
    assert e.value.code == "a4sx: " + want


def test_deliver_delivers_that_message_as_a_relayed_turn(host):
    c = _client(host)
    _ready(c)
    req = _held(c, host)
    _answer(c, req, "accept", "deliver")
    st = c.wait(lambda e: e["action"]["type"] == "chat/turnStarted" and "delivered because you chose Deliver"
                in e["action"]["message"]["text"], what="the delivered turn")["action"]
    assert st["message"]["origin"] == {"kind": "systemNotification"}
    _ended(c, st["turnId"])
    hid = req["id"].split("-")[2]
    assert _pair_ops(host) == [("deliver", hid)]
    t = next(x for x in _chat(host)["turns"] if x["id"] == st["turnId"])
    sys_parts = [p["content"] for p in t["responseParts"] if p["kind"] == "systemNotification"]
    assert sys_parts and "[relayed via a4sx ipc-proxy from alice" in sys_parts[0]
    assert [p["content"] for p in t["responseParts"] if p["kind"] == "markdown"] == ["got your message, alice"]
    assert all(x["message"]["origin"]["kind"] != "user" or x["message"]["text"].startswith("HOLD")
               for x in _chat(host)["turns"])
    assert "inputNeeded" not in host.snapshot(_uri("alpha"), start=False)["state"]


@pytest.mark.parametrize("response,value,state", [("decline", None, None), ("accept", "decline", "submitted"),
                                                  ("accept", None, None), ("cancel", None, None),
                                                  ("accept", "deliver", "draft")])
def test_anything_but_an_explicit_deliver_declines(host, response, value, state):
    c = _client(host)
    _ready(c)
    req = _held(c, host)
    _answer(c, req, response, value, state or "submitted")
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and "was declined" in str(
        e["action"]["part"].get("content")), what="the declined notice")
    assert _pair_ops(host) == [("decline", req["id"].split("-")[2])]


@pytest.mark.parametrize("meta", [None, {}, {"agentHost.inputResponseSource": "auto_reply"},
                                  {"agentHost.inputResponseSource": ["human_response"]}, "human_response"])
def test_a_deliver_not_marked_as_the_persons_declines(host, meta):
    """VS Code 1.147 marks an answer the person clicked with _meta["agentHost.inputResponseSource"] = "human_response";
    one it gave by itself (a question skipped by a new prompt or chat.autoReply) has no mark. Defence in depth only:
    the mark is client-asserted."""
    c = _client(host)
    _ready(c)
    req = _held(c, host)
    a = {"type": "chat/inputCompleted", "requestId": req["id"], "response": "accept",
         "answers": {"decision": {"state": "submitted", "value": {"kind": "selected", "value": "deliver"}}}}
    if meta is not None:
        a["_meta"] = meta
    c.dispatch(_uri("alpha", "chat"), a)
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and "was declined" in str(
        e["action"]["part"].get("content")), what="the declined notice")
    assert _pair_ops(host) == [("decline", req["id"].split("-")[2])]


def test_a_skipped_question_declines(host):
    """What VS Code 1.147 sends when it skips the question (a new prompt in that chat): accept, no answers, no mark."""
    c = _client(host)
    _ready(c)
    req = _held(c, host)
    c.dispatch(_uri("alpha", "chat"), {"type": "chat/inputCompleted", "requestId": req["id"], "response": "accept",
                                       "answers": {}})
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and "was declined" in str(
        e["action"]["part"].get("content")), what="the declined notice")
    assert _pair_ops(host) == [("decline", req["id"].split("-")[2])]


def _summaries(c, uri, secs=1.0):
    c.drain(secs)
    return [e["params"] for e in c.events if e.get("method") == "root/sessionSummaryChanged"
            and e["params"]["session"] == uri]


def test_a_held_message_marks_the_cell_in_the_session_list(host):
    """VS Code shows a session's status in its list from listSessions and root/sessionSummaryChanged only: a client
    that has the cell listed but not open learns that a message waits (needs input, unread), and that it no longer
    does once decided."""
    c = _client(host)
    _ready(c)
    lst = _client(host)   # the Sessions list: root channel only
    row = next(x for x in lst.request("listSessions", {"channel": amdx.AHP_ROOT})["result"]["items"]
               if x["resource"] == _uri("alpha"))
    assert row["status"] & amdx.AHP_ST_INPUT != amdx.AHP_ST_INPUT
    req = _held(c, host)
    got = [x["changes"] for x in _summaries(lst, _uri("alpha"))]
    waiting = [x for x in got if "status" in x and x["status"] & amdx.AHP_ST_INPUT == amdx.AHP_ST_INPUT]
    assert waiting and not waiting[-1]["status"] & amdx.AHP_ST_READ and "modifiedAt" in waiting[-1]
    assert all(set(x) <= {"title", "status", "modifiedAt"} for x in got)   # identity fields never sent
    row = next(x for x in lst.request("listSessions", {"channel": amdx.AHP_ROOT})["result"]["items"]
               if x["resource"] == _uri("alpha"))
    assert row["status"] & amdx.AHP_ST_INPUT == amdx.AHP_ST_INPUT   # a list fetched now shows it too
    n = len(lst.events)
    _answer(c, req, "decline")
    c.wait(lambda e: e["action"]["type"] == "chat/responsePart" and "was declined" in str(
        e["action"]["part"].get("content")), what="the declined notice")
    lst.drain(1.0)
    after = [e["params"]["changes"] for e in lst.events[n:] if e.get("method") == "root/sessionSummaryChanged"
             and e["params"]["session"] == _uri("alpha") and "status" in e["params"]["changes"]]
    assert after and after[-1]["status"] & amdx.AHP_ST_INPUT != amdx.AHP_ST_INPUT


def test_nothing_changed_sends_no_summary(host):
    c = _client(host)
    _ready(c)
    lst = _client(host)
    lst.request("listSessions", {"channel": amdx.AHP_ROOT})
    lst.drain(0.5)
    n = len(lst.events)
    with host.lock:
        host._summary_changed(host.by_uri[_uri("alpha")])
    assert not [e for e in lst.events[n:] if e.get("method") == "root/sessionSummaryChanged"]


def test_a_stopping_host_says_so_in_every_open_session_and_in_the_list(host):
    """Ctrl-C / SIGTERM: before the connections close, each open session gets a note with what to do, and the list
    marks it as ended with an error (VS Code 1.147 shows nothing for a closed connection alone)."""
    c = _client(host)
    _ready(c)
    lst = _client(host)
    lst.request("listSessions", {"channel": amdx.AHP_ROOT})
    host.stop()
    want = amdx.AGENT_HOST_TEXT_HOST_STOPPING.format(name="alpha")
    c.wait(lambda e: e["channel"] == _uri("alpha", "chat") and e["action"]["type"] == "chat/responsePart"
           and e["action"]["part"].get("content") == want, what="the stop note")
    got = [x["changes"] for x in _summaries(lst, _uri("alpha"), 0.5) if "status" in x["changes"]]
    assert got and got[-1]["status"] & amdx.AHP_ST_ERROR and not got[-1]["status"] & amdx.AHP_ST_READ
    assert ("agent-host` in a terminal, then close VS Code's Agents window and open it again (Chat: Open Agents "
            "Window); a message in a cell's session starts it again on its last conversation") in want and \
        "Reload Window" not in want


def test_a_turn_running_when_the_host_stops_ends_with_the_note(host):
    c = _client(host)
    _ready(c)
    tid = _turn(c, "TOOL ls")   # the turn waits for a tool approval
    c.wait(lambda e: e["action"]["type"] == "session/inputNeededSet", what="the tool approval")
    host.stop()
    e = c.wait(lambda e: e["action"].get("turnId") == tid and e["action"]["type"] in (
        "chat/error", "chat/turnComplete"), what="the turn end")["action"]
    assert e["type"] == "chat/error" and e["part"]["error"] == {
        "errorType": "hostStopped", "message": amdx.AGENT_HOST_TEXT_HOST_STOPPING.format(name="alpha")}


def test_a_stop_with_a_message_held_asks_nothing_again_and_takes_no_more_actions(host):
    c = _client(host)
    _ready(c)
    req = _held(c, host)
    with host.lock:   # the moment the host starts stopping (before its cells end)
        host.stopping = True
        at_stop = host.seq   # anything emitted before this was before the stop (it may still be on its way)
        cell = host.by_uri[_uri("alpha")]
        cell._notice(amdx.AGENT_HOST_TEXT_HOST_STOPPING.format(name="alpha"))
        cell.turn = None   # the turn that showed the question ended (the stop's chat/error)
        cell._maybe_hold_turn()
        assert cell.turn is None   # no new Deliver / Decline turn while stopping
    seq = _answer(c, req, "accept", "deliver")
    env = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the echo")
    assert env["rejectionReason"] == amdx.AGENT_HOST_TEXT_HOST_STOPPING.format(name="alpha")
    assert ("deliver", req["id"].split("-")[2]) not in _pair_ops(host)
    tid = _turn(c, "too late")
    env = c.wait(lambda e: e["action"].get("turnId") == tid, what="the refused turn")
    assert env["rejectionReason"] == amdx.AGENT_HOST_TEXT_HOST_STOPPING.format(name="alpha")
    started = [e for e in c.actions() if e["serverSeq"] > at_stop and e["action"]["type"] == "chat/turnStarted"
               and not e.get("rejectionReason")]
    assert not started   # no new Deliver / Decline turn after the stop note


def test_an_odd_origin_kind_is_cleaned_in_the_hosts_own_line(host):
    c = _client(host)
    _ready(c)
    kind = "agent\x1b[2J" + "x" * 500
    seq = c.dispatch(_uri("alpha", "chat"), {"type": "chat/turnStarted", "turnId": "t-odd", "startedAt": amdx._ahp_now(),
                                            "message": {"text": "hi", "origin": {"kind": kind}}})
    env = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the echo")
    assert env["rejectionReason"].startswith("this a4sx agent host takes messages only from you")
    line = next(x for x in host.said if "refused a message" in x)
    assert "\x1b" not in line and len(line) < 200 and "something other than you" in line
    seq = c.dispatch(_uri("alpha", "chat"), {"type": "chat/turnStarted", "turnId": "t-odd2", "startedAt": amdx._ahp_now(),
                                            "message": {"text": "hi", "origin": {"kind": 7}}})
    env = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq, what="the echo")
    assert env["rejectionReason"].startswith("the a4sx agent host can't use this chat/turnStarted")


def test_a_retryable_deliver_error_keeps_it_held_and_asks_again(host, monkeypatch):
    monkeypatch.setenv("AHP_FAKE_DELIVER_ERR", "no_mirror")
    c = _client(host)
    _ready(c)
    req = _held(c, host)
    _answer(c, req, "accept", "deliver")
    again = c.wait(lambda e: e["action"]["type"] == "chat/inputRequested" and e["action"]["request"]["id"] != req["id"],
                   what="the request again")["action"]["request"]
    note = amdx.AGENT_HOST_TEXT_HOLD_RESULT["retry"].format(sender="alice",
                                                            why=amdx.AGENT_HOST_HOLD_RETRY_WHY["no_mirror"])
    assert any(e["action"]["type"] == "chat/responsePart" and e["action"]["part"].get("content") == note
               for e in c.actions())
    _answer(c, again, "accept", "deliver")
    c.wait(lambda e: e["action"]["type"] == "chat/turnStarted" and "because you chose Deliver" in
           e["action"]["message"]["text"])
    assert [op for op, _ in _pair_ops(host)] == ["deliver", "deliver"]


def test_a_stale_or_unknown_request_is_rejected(host):
    c = _client(host)
    _ready(c)
    req = _held(c, host)
    _answer(c, req, "decline")
    c.wait(lambda e: "was declined" in str(e["action"].get("part", {}).get("content")))
    seq = _answer(c, req, "accept", "deliver")
    env = c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)
    assert env["rejectionReason"] == amdx.AGENT_HOST_TEXT_INPUT_UNKNOWN
    assert [op for op, _ in _pair_ops(host)] == ["decline"]


def test_an_expired_hold_closes_its_request(host):
    cell = host._attach(CELLS[0])
    cell.ready = True
    with host.lock:
        cell._on_hold_event({"ev": "held", "id": "h_0123456789abcdef", "from": "bob", "where": "w", "text": "t"})
        rid = cell.holds["h_0123456789abcdef"]["req"]
        assert cell.chat["activeTurn"]["responseParts"][-1]["request"]["id"] == rid
        cell._on_hold_event({"ev": "gone", "id": "h_0123456789abcdef", "why": "expired"})
    assert "activeTurn" not in cell.chat and "inputNeeded" not in cell.session
    parts = cell.chat["turns"][-1]["responseParts"]
    assert parts[0]["response"] == "cancel"
    assert any(p.get("content") == amdx.AGENT_HOST_TEXT_HOLD_RESULT["expired"].format(sender="bob") for p in
               cell.chat["turns"][-1]["responseParts"] + [q for t in cell.chat["turns"] for q in t["responseParts"]])


def test_bad_hold_ids_are_ignored(host):
    cell = host._attach(CELLS[0])
    cell.ready = True
    with host.lock:
        for hid in ("x", "h_123", "h_0123456789ABCDEF", None):
            cell._on_hold_event({"ev": "held", "id": hid, "from": "x", "text": "t"})
    assert not cell.holds


# ---- launch refusals → session/creationFailed --------------------------------------------------------------------
@pytest.mark.parametrize("name", ["refuse-one", "silent-one", "slow-one"])
def test_a_launch_that_does_not_start_is_creation_failed(host, name):
    c = _client(host)
    _open(c, name)
    env = c.wait(lambda e: e["action"]["type"] == "session/creationFailed", timeout=20)
    msg = env["action"]["error"]["message"]
    if name == "refuse-one":
        assert msg == amdx.AGENT_HOST_TEXT_LAUNCH_REFUSED.format(name=name, why=(
            "refusing to start the cell refuse-one: it is already running on this host (its launch has pid 4242). "
            "Stop the running one first, then start it again. Nothing was started."))
    elif name == "silent-one":
        assert msg == amdx.AGENT_HOST_TEXT_LAUNCH_SILENT.format(name=name, rc=3)
    else:
        assert msg == amdx.AGENT_HOST_TEXT_START_TIMEOUT.format(name=name, s=2)
    st = host.snapshot(_uri(name), start=False)["state"]
    assert st["lifecycle"] == "failed" and st["creationError"]["message"] == msg
    seq = c.dispatch(_uri(name, "chat"), {"type": "chat/turnStarted", "turnId": "t", "startedAt": amdx._ahp_now(),
                                          "message": {"text": "x", "origin": {"kind": "user"}}})
    assert "isn't running" in c.wait(lambda e: (e.get("origin") or {}).get("clientSeq") == seq)["rejectionReason"]


def test_create_session_by_name_and_its_refusals(host):
    c = _client(host)
    r = c.request("createSession", {"channel": "ahp-session:/mine-1", "provider": "a4sx-cell",
                                    "config": {"cell": "alpha"}})
    assert r["result"] is None
    r = c.request("createSession", {"channel": "ahp-session:/mine-2", "config": {"cell": "alpha"}})
    # 0.59.0: both are New Session drafts of the cell's one session (nothing starts before a first prompt; the
    # cell's row stays its canonical uri until then)
    assert r["result"] is None and host.by_uri["ahp-session:/mine-2"] is host.by_uri["ahp-session:/mine-1"]
    assert host.by_uri["ahp-session:/mine-2"].uri == _uri("alpha")
    r = c.request("createSession", {"channel": "ahp-session:/mine-3", "config": {"cell": "nope"}})
    assert r["error"] == {"code": -32602, "message": amdx.AGENT_HOST_TEXT_CONFIG_CELL}
    r = c.request("createSession", {"channel": "ahp-session:/mine-4", "provider": "copilot"})
    assert r["error"]["code"] == -32002
    r = c.request("subscribe", {"channel": "ahp-session:/unknown"})
    assert r["error"]["code"] == -32001
    s = c.request("subscribe", {"channel": "ahp-session:/mine-1"})["result"]["snapshot"]
    _start(host, "ahp-session:/mine-1")
    if s["state"]["lifecycle"] != "ready":
        c.wait(lambda e: e["channel"] == "ahp-session:/mine-1" and e["action"]["type"] == "session/ready")
    schema = c.request("resolveSessionConfig", {"channel": "ahp-root://"})["result"]["schema"]
    assert schema["properties"]["cell"]["enum"] == [x["instance_id"] for x in CELLS] + [
        "a4sx-plain", "a4sx-continue", "a4sx-new-cell", "a4sx-convert"]


# ---- reconnect ----------------------------------------------------------------------------------------------------
def test_reconnect_replays_what_was_missed(host):
    c = _client(host)
    _ready(c)
    seen = max(e["serverSeq"] for e in c.actions()) if c.actions() else 0
    seen = max(seen, host.snapshot(_uri("alpha", "chat"), start=False)["fromSeq"])
    c.close()
    other = _client(host)
    _ready(other)
    _ended(other, _turn(other, "while you were away"))
    back = Client(host.port, host.tok.token())
    r = back.request("reconnect", {"channel": "ahp-root://", "clientId": "test-client", "lastSeenServerSeq": seen,
                                   "subscriptions": [_uri("alpha"), _uri("alpha", "chat"), "ahp-session:/gone"]})
    res = r["result"]
    assert res["type"] == "replay" and res["missing"] == ["ahp-session:/gone"]
    assert [a["serverSeq"] for a in res["actions"]] == sorted(a["serverSeq"] for a in res["actions"])
    assert all(a["serverSeq"] > seen for a in res["actions"])
    assert "chat/turnComplete" in [a["action"]["type"] for a in res["actions"]]
    # the replayed actions on top of the state at `seen` give the host's state (same reducers)
    assert back.request("ping", {})["result"] is None


def test_reconnect_too_old_gives_snapshots(host):
    c = _client(host)
    _ready(c)
    host.log = collections.deque(list(host.log)[-3:], maxlen=3)
    for i in range(3):
        _ended(c, _turn(c, f"n{i}"))
    back = Client(host.port, host.tok.token())
    res = back.request("reconnect", {"channel": "ahp-root://", "clientId": "x", "lastSeenServerSeq": 1,
                                     "subscriptions": [_uri("alpha", "chat")]})["result"]
    assert res["type"] == "snapshot"
    assert res["snapshots"][0]["state"]["turns"] == _chat(host)["turns"]


def test_replay_reproduces_the_state(host):
    """A client that applies every envelope (with the host's reducers) to its subscribe snapshot ends where the host
    is; the official reducers are checked the same way in test_cli_agent_host_interop."""
    c = _client(host)
    _ready(c)
    snap = c.request("subscribe", {"channel": _uri("alpha", "chat")})["result"]["snapshot"]
    _ended(c, _turn(c, "one"))
    tid = _turn(c, "TOOL echo 2")
    ready = _pending_tool(c, tid)["action"]
    c.dispatch(_uri("alpha", "chat"), {"type": "chat/toolCallConfirmed", "turnId": tid,
                                       "toolCallId": ready["toolCallId"], "approved": True, "confirmed": "user-action"})
    _ended(c, tid)
    _ended(c, _turn(c, "HOLD carol hi"))
    req = c.wait(lambda e: e["action"]["type"] == "chat/inputRequested")["action"]["request"]
    _answer(c, req, "accept", "deliver")
    st = c.wait(lambda e: e["action"]["type"] == "chat/turnStarted" and "because you chose Deliver" in
                e["action"]["message"]["text"])
    _ended(c, st["action"]["turnId"])
    state = snap["state"]
    for env in c.actions():
        if env["channel"] == _uri("alpha", "chat") and env["serverSeq"] > snap["fromSeq"] and \
                "rejectionReason" not in env:
            state = amdx._ahp_reduce(env["channel"], state, env["action"])
    assert state == _chat(host)


# ---- e2e findings (VS Code 1.147): a session without a cell, the folder picker, a stale "waits" note ------------
def test_a_session_without_a_cell_gets_a_default_and_says_so(host):
    """VS Code without a folder creates the session with an empty config: not an error, the first free cell, and a
    notice in the chat that says which one and how to pick another."""
    c = _client(host)
    assert c.request("createSession", {"channel": "ahp-session:/vsc-1", "provider": "a4sx-cell"})["result"] is None
    c2 = c.request("createSession", {"channel": "ahp-session:/vsc-2", "config": {}})
    assert c2["result"] is None
    a, b = host.by_uri["ahp-session:/vsc-1"], host.by_uri["ahp-session:/vsc-2"]
    assert (a.name, b.name) == ("alpha", "refuse-one")      # the second one takes the next cell that isn't running
    want = amdx.AGENT_HOST_TEXT_DEFAULT_CELL.format(
        name="alpha", mesh="testmesh", why=amdx.AGENT_HOST_DEFAULT_WHY["first"].format(n=len(CELLS)))
    # said in the first turn (VS Code shows a session from there); review of 0.59.0: kept on the draft until then
    assert a.drafts["ahp-session:/vsc-1"]["note"] == want and a.first_note is None and not a.chat["turns"]
    # VS Code: the draft's own chat (its snapshot's defaultChat); its first prompt starts the cell (0.59.0)
    chat = c.request("subscribe", {"channel": "ahp-session:/vsc-1"})["result"]["snapshot"]["state"]["defaultChat"]
    c.request("subscribe", {"channel": chat})
    tid = f"t-{next(_TURN_SEQ)}-{time.monotonic_ns()}"
    c.dispatch(chat, {"type": "chat/turnStarted", "turnId": tid, "startedAt": amdx._ahp_now(),
                      "message": {"text": "hi", "origin": {"kind": "user"}}})
    c.wait(lambda e: e["channel"] == chat and e["action"].get("turnId") == tid
           and e["action"]["type"] == "chat/turnComplete", what="turn end")
    turn = next(t for t in a.chat["turns"] if t["id"] == tid)
    assert [p["content"] for p in turn["responseParts"] if p["kind"] == "systemNotification"] == [want]
    assert a.first_note is None
    r = c.request("createSession", {"channel": "ahp-session:/vsc-3", "config": {"cell": ""}})
    assert r["error"] == {"code": -32602, "message": amdx.AGENT_HOST_TEXT_CONFIG_CELL}   # an explicit bad value


def test_the_default_cell_comes_first_and_no_cells_is_said(host, monkeypatch):
    rows = [dict(c, default=c["name"] == "slow-one") for c in CELLS]
    monkeypatch.setattr(host, "cells_fn", lambda: [dict(c) for c in rows])
    c = _client(host)
    assert c.request("resolveSessionConfig", {"channel": "ahp-root://"})["result"]["values"] == {"cell": "ins_slowone"}
    assert c.request("createSession", {"channel": "ahp-session:/d-1"})["result"] is None
    s = host.by_uri["ahp-session:/d-1"]
    assert s.name == "slow-one"
    assert amdx.AGENT_HOST_DEFAULT_WHY["default"] in s.drafts["ahp-session:/d-1"]["note"]   # the draft's, till sent
    monkeypatch.setattr(host, "cells_fn", lambda: [])   # phase 4: no cell stored → a plain session, said in the chat
    assert c.request("createSession", {"channel": "ahp-session:/d-2"})["result"] is None
    s = host.by_uri["ahp-session:/d-2"]
    assert s.plain and s.first_note == amdx.AGENT_HOST_TEXT_PLAIN_DEFAULT.format(folder=host.dir)


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """A home folder with folders, files, a hidden folder, and symlinks in and out."""
    if not can_symlink():
        pytest.skip(SYMLINK_SKIP_REASON)
    home = tmp_path / "home"
    (home / "proj" / "sub").mkdir(parents=True)
    (home / "proj" / "notes.txt").write_text("secret-ish")
    (home / ".ssh").mkdir()
    (home / ".ssh" / "id").write_text("k")
    (home / ".local" / "state" / "a4sx").mkdir(parents=True)
    out = tmp_path / "outside"
    out.mkdir()
    (out / "x").mkdir()
    (home / "proj" / "link-out").symlink_to(out)
    (home / "proj" / "link-in").symlink_to(home / "proj" / "sub")
    (home / "proj" / "link-ssh").symlink_to(home / ".ssh")
    monkeypatch.setenv("HOME", str(home))
    return home


def test_resource_list_shows_only_non_hidden_folders(host, tree):
    host.cwd = str(tree)
    c = _client(host)
    r = c.request("resourceList", {"channel": "ahp-root://", "uri": tree.as_uri()})["result"]
    assert r == {"entries": [{"name": "proj", "type": "directory"}]}
    r = c.request("resourceList", {"channel": "ahp-root://", "uri": (tree / "proj").as_uri()})["result"]
    assert r == {"entries": [{"name": "link-in", "type": "directory"}, {"name": "sub", "type": "directory"}]}
    r = c.request("resourceList", {"channel": "ahp-root://", "uri": (tree / "proj" / "notes.txt").as_uri()})
    assert r["error"]["code"] == -32008 and "is a file, not a folder" in r["error"]["message"]


def test_resource_resolve_gives_metadata_only(host, tree):
    host.cwd = str(tree)
    c = _client(host)
    r = c.request("resourceResolve", {"channel": "ahp-root://", "uri": (tree / "proj").as_uri()})["result"]
    assert r["uri"] == (tree / "proj").as_uri() and r["type"] == "directory" and r["mtime"].endswith("Z")
    r = c.request("resourceResolve", {"channel": "ahp-root://", "uri": (tree / "proj" / "notes.txt").as_uri()})
    assert r["result"] == {"uri": (tree / "proj" / "notes.txt").as_uri(), "type": "file"}   # no size, no content
    r = c.request("resourceResolve", {"channel": "ahp-root://", "uri": (tree / "proj" / "link-in").as_uri()})
    assert r["result"]["uri"] == (tree / "proj" / "sub").as_uri()
    r = c.request("resourceResolve", {"channel": "ahp-root://", "uri": (tree / "proj" / "link-in").as_uri(),
                                      "followSymlinks": False})
    assert r["result"]["type"] == "symlink"
    r = c.request("resourceResolve", {"channel": "ahp-root://", "uri": (tree / "nope").as_uri()})
    assert r["error"]["code"] == -32008


@pytest.mark.parametrize("rel", ["/etc", "/", "{h}/.ssh", "{h}/.ssh/id", "{h}/.local/state/a4sx", "{h}/../outside",
                                 "{h}/proj/link-out", "{h}/proj/link-out/x", "{h}/proj/link-ssh", "{h}/proj/%2e%2e/..",
                                 "{h}/proj/..%2f..%2foutside"])
@pytest.mark.parametrize("method", ["resourceList", "resourceResolve"])
def test_nothing_outside_home_or_hidden_is_shown(host, tree, rel, method):
    host.cwd = str(tree)
    c = _client(host)
    uri = "file://" + rel.format(h=str(tree))
    r = c.request(method, {"channel": "ahp-root://", "uri": uri})
    assert r["error"]["code"] == -32009, r
    assert "only non-hidden folders under your home folder" in r["error"]["message"]


@pytest.mark.parametrize("uri", ["http://127.0.0.1/", "file://evil.example/etc", "file:relative", "proj",
                                 "file:///tmp?x=1", "file:///a%00b", None, 7, ""])
def test_only_plain_local_file_uris(host, tree, uri):
    host.cwd = str(tree)
    c = _client(host)
    r = c.request("resourceResolve", {"channel": "ahp-root://", "uri": uri})
    assert r["error"]["code"] == -32602 and "by file: URI only" in r["error"]["message"]


def test_the_start_folder_is_browsable_too(host, tree, tmp_path):
    work = tmp_path / "work"
    (work / "repo").mkdir(parents=True)
    host.cwd = str(work)
    c = _client(host)
    r = c.request("resourceList", {"channel": "ahp-root://", "uri": work.as_uri()})["result"]
    assert r == {"entries": [{"name": "repo", "type": "directory"}]}
    assert c.request("resourceList", {"channel": "ahp-root://", "uri": tmp_path.as_uri()})["error"]["code"] == -32009


def test_a_cell_that_waits_is_served_with_its_status(monkeypatch):
    lst = {"default": "ins_b", "cells": [
        {"name": "a", "instance_id": "ins_a", "mesh_id": "msh_x", "mesh_name": "m", "needs_approval": True,
         "duplicate": False, "path": "/nonexistent/a.key"},
        {"name": "b", "instance_id": "ins_b", "mesh_id": "msh_x", "mesh_name": "m", "needs_approval": False,
         "duplicate": False, "path": "/nonexistent/b.key"},
        {"name": "c", "instance_id": "ins_c", "mesh_id": "msh_x", "mesh_name": "m", "needs_approval": False,
         "duplicate": True, "path": "/nonexistent/c.key"}]}
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: lst)
    monkeypatch.setattr(amdx, "_ahp_consent_ctx", lambda strict=False: {"reduced": False})   # 0.59.8: no OK needed
    cells = amdx._agent_host_cells()
    assert [(c["name"], c["waits"], c["default"]) for c in cells] == [("a", True, False), ("b", False, True)]
    said = []
    h = amdx._AhpHost(None, {}, "/", said.append, cells=lambda: cells)
    titles = lambda: [i["title"] for i in h.m_listSessions(None, {})["items"]]  # noqa: E731
    # 0.59.0: not running yet; 12-08: the claim's note is a guess until the server says pending
    assert titles() == ["a (m)" + amdx.AGENT_HOST_GUESS_SUFFIX + amdx.AGENT_HOST_IDLE_SUFFIX, "b (m)" + amdx.AGENT_HOST_IDLE_SUFFIX]
    monkeypatch.setattr(amdx, "_mesh_cell_base_check", lambda path: "https://reg.example")
    monkeypatch.setattr(amdx, "_mesh_read_small", lambda path, offer=True: "KEY\n")
    calls = []

    def http(method, base, path, token=None, timeout=None, **kw):
        calls.append((method, base, path, token))
        return 200, {"cells": [{"instance_id": "ins_a", "name": "a", "status": "active"}]}
    monkeypatch.setattr(amdx, "_http", http)
    amdx._agent_host_registry_check(h)
    # #2309 (e): each stored mesh cell once (a move is learned at the start), each with its own key; never a duplicate
    assert calls == [("GET", "https://reg.example", "/me/mesh/cells", "KEY")] * 2
    assert h.reg == {"ins_a": "active"} and titles() == ["a (m)" + amdx.AGENT_HOST_IDLE_SUFFIX, "b (m)" + amdx.AGENT_HOST_IDLE_SUFFIX]
    assert said == [amdx.AGENT_HOST_TEXT_WAITS["active"].format(name="a", mesh="m", why="no answer")]
    assert "KEY" not in "".join(said)


@pytest.mark.parametrize("answer, status, why", [
    ((200, {"cells": [{"instance_id": "ins_a", "status": "pending"}]}), "pending", None),
    ((403, {}), "unknown", "the server didn't accept the cell's key"),
    ((503, {}), "unknown", "the server had a temporary problem; the next start asks again"),
    ((0, {}), "unknown", "no answer")])
def test_a_waiting_cell_the_server_does_not_confirm_keeps_its_status(monkeypatch, answer, status, why):
    lst = {"default": None, "cells": [{"name": "a", "instance_id": "ins_a", "mesh_id": "msh_x", "mesh_name": "m",
                                       "needs_approval": True, "duplicate": False, "path": "/nonexistent/a.key"}]}
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: lst)
    monkeypatch.setattr(amdx, "_ahp_consent_ctx", lambda strict=False: {"reduced": False})   # 0.59.8: no OK needed
    monkeypatch.setattr(amdx, "_mesh_cell_base_check", lambda path: "https://reg.example")
    monkeypatch.setattr(amdx, "_mesh_read_small", lambda path, offer=True: "KEY")
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: answer)
    said = []
    h = amdx._AhpHost(None, {}, "/", said.append, cells=amdx._agent_host_cells)
    amdx._agent_host_registry_check(h)
    assert h.reg == {"ins_a": status}
    assert said == [amdx.AGENT_HOST_TEXT_WAITS[status].format(name="a", mesh="m", why=why)]
    suffix = amdx.AGENT_HOST_WAITS_SUFFIX if status == "pending" else amdx.AGENT_HOST_GUESS_SUFFIX   # 12-08
    assert h.m_listSessions(None, {})["items"][0]["title"] == "a (m)" + suffix + amdx.AGENT_HOST_IDLE_SUFFIX


def test_an_idle_hold_channel_stays_open(host, monkeypatch):
    """e2e (VS Code, 11-18): the hold channel's send timeout also hit its reader, which ended 10 s after the first
    event and dropped the held message ("can't be decided any more"). Idle reads are "nothing yet"."""
    monkeypatch.setattr(amdx, "AHP_PAIR_SEND_S", 0.08)
    c = _client(host)
    _ready(c)
    time.sleep(0.25)                     # idle well past the timeout, before and after the first event
    req = _held(c, host)
    time.sleep(0.25)
    cell = host.by_iid["ins_alpha"]
    assert not cell.pair_closed and cell.holds
    _answer(c, req, "accept", "deliver")
    st = c.wait(lambda e: e["action"]["type"] == "chat/turnStarted" and "delivered because you chose Deliver"
                in e["action"]["message"]["text"], what="the delivered turn")["action"]
    _ended(c, st["turnId"])
    assert _pair_ops(host) == [("deliver", req["id"].split("-")[2])]


@pytest.mark.parametrize("uri, ok", [("a4sx-cell:/0f6b2c1e-1111-4222-8333-944455556604", True),
                                     ("ahp-session:/33c0f56f", True), ("copilot:/x", False), ("ahp-chat:/x", False),
                                     ("ahp-session:/", False), ("ahp-session:/a/b", False), ("a4sx-cell://x", False)])
def test_session_uris_vscode_uses(host, uri, ok):
    """VS Code 1.147 creates under ahp-session:/<id>, and after a failed eager create under the provider's scheme."""
    c = _client(host)
    r = c.request("createSession", {"channel": uri, "config": {"cell": "alpha"}})
    if ok:
        assert r["result"] is None and host.by_uri[uri].name == "alpha"
        assert c.request("subscribe", {"channel": uri})["result"]["snapshot"]["resource"] == uri
    else:
        assert r["error"] == {"code": -32602, "message": amdx.AGENT_HOST_TEXT_SESSION_URI.format(uri=uri)}


def test_a_new_session_of_a_just_closed_cell_waits_for_it_to_stop(host):
    """e2e (VS Code 1.147): picking a folder disposes the eager session and creates the next one at once; the new
    launch waits for the old one to end (a second launch of a running cell is refused by `a4sx launch`)."""
    c = _client(host)
    assert c.request("createSession", {"channel": "ahp-session:/one", "config": {"cell": "alpha"}})["result"] is None
    _start(host, "ahp-session:/one")
    if c.request("subscribe", {"channel": "ahp-session:/one"})["result"]["snapshot"]["state"]["lifecycle"] != "ready":
        c.wait(lambda e: e["channel"] == "ahp-session:/one" and e["action"]["type"] == "session/ready", what="ready")
    old = host.by_uri["ahp-session:/one"]
    assert c.request("disposeSession", {"channel": "ahp-session:/one"})["result"] is None
    assert c.request("createSession", {"channel": "ahp-session:/two", "config": {"cell": "alpha"}})["result"] is None
    new = host.by_uri["ahp-session:/two"]
    assert new.after is old or old.done_ev.is_set()   # waits, unless the old launch already ended
    _start(host, "ahp-session:/two")
    if c.request("subscribe", {"channel": "ahp-session:/two"})["result"]["snapshot"]["state"]["lifecycle"] != "ready":
        c.wait(lambda e: e["channel"] == "ahp-session:/two" and e["action"]["type"] == "session/ready", what="ready 2")
    assert old.done_ev.is_set() and old.proc.poll() is not None


def test_file_uris_are_percent_encoded(host, tree):
    (tree / "proj" / "a b%c").mkdir()
    host.cwd = str(tree)
    c = _client(host)
    uri = (tree / "proj" / "a b%c").as_uri()
    assert c.request("resourceResolve", {"channel": "ahp-root://", "uri": uri})["result"]["uri"] == uri


def test_a_stopping_session_is_waited_for(host):
    prev = types.SimpleNamespace(done_ev=__import__("threading").Event())
    host.leaving["ins_alpha"] = prev
    c = host._attach(dict(CELLS[0]), "ahp-session:/three")
    assert c.after is prev and "ins_alpha" not in host.leaving
    prev.done_ev.set()
    host._drop(c)
    host.leaving["ins_alpha"] = prev
    assert host._attach(dict(CELLS[0]), "ahp-session:/four").after is None   # already stopped: no wait


def test_a_second_host_on_the_same_port_is_still_refused(host):
    """SO_REUSEADDR (a restart while old connections sit in TIME_WAIT) never lets two hosts listen on one port."""
    other = amdx._AhpHost(None, {}, "/", None, cells=lambda: [])
    with pytest.raises(amdx.ConfigError) as e:
        other.listen("127.0.0.1", host.port)
    msg = str(e.value)
    assert "Address already in use" in msg or "in use" in msg or "Only one usage of each socket address" in msg


# ---- strict review of the e2e round (B1, B2 and the should-fixes) ------------------------------------------------
def test_a_lone_surrogate_never_breaks_a_connection(host):
    """B1: a lone surrogate in any served text (a prompt, a tool result) is sent as an ASCII escape; every client
    can still subscribe, and the session keeps working."""
    c = _client(host)
    _ready(c)
    tid = _turn(c, "hi \ud800 there")
    assert _ended(c, tid)["action"]["type"] == "chat/turnComplete"
    c2 = _client(host)
    snap = c2.request("subscribe", {"channel": _uri("alpha", "chat")})["result"]["snapshot"]
    assert any(t["message"]["text"] == "hi \ud800 there" for t in snap["state"]["turns"])
    assert amdx._ahp_claude_line({"type": "user", "t": "\udc80"}) == b'{"type":"user","t":"\\udc80"}\n'


def test_a_folder_name_that_is_not_utf8_is_left_out(host, tree):
    """B2: os.scandir gives undecodable bytes as surrogates; such a name is skipped, the listing still answers."""
    os.mkdir(os.fsencode(str(tree / "proj")) + b"/bad\xffname")
    host.cwd = str(tree)
    c = _client(host)
    r = c.request("resourceList", {"channel": "ahp-root://", "uri": (tree / "proj").as_uri()})["result"]
    assert r == {"entries": [{"name": "link-in", "type": "directory"}, {"name": "sub", "type": "directory"}]}
    assert c.request("ping", {"channel": "ahp-root://"})["result"] is None


def test_a_missing_folder_says_it_does_not_exist(host, tree):
    host.cwd = str(tree)
    c = _client(host)
    r = c.request("resourceList", {"channel": "ahp-root://", "uri": (tree / "gone").as_uri()})
    assert r["error"] == {"code": -32008, "message": amdx.AGENT_HOST_TEXT_RES_NOT_FOUND.format(path=str(tree / "gone"))}


@pytest.mark.parametrize("start", [".ssh", ".local/state/a4sx"])
def test_a_hidden_start_folder_is_no_root(host, tree, start):
    host.cwd = str(tree / start)
    assert amdx._ahp_res_roots(host.cwd) == [str(tree)]
    c = _client(host)
    r = c.request("resourceList", {"channel": "ahp-root://", "uri": (tree / start).as_uri()})
    assert r["error"]["code"] == -32009


def test_the_resource_calls_do_not_take_the_host_lock(host, tree):
    host.cwd = str(tree)
    c = _client(host)
    with host.lock:   # another thread holding the lock (a busy cell) never blocks the folder picker
        import threading
        got = []
        t = threading.Thread(daemon=True, target=lambda: got.append(c.request("resourceList", {
            "channel": "ahp-root://", "uri": tree.as_uri()})))
        t.start()
        t.join(5)
        assert got and got[0]["result"] == {"entries": [{"name": "proj", "type": "directory"}]}


@pytest.mark.parametrize("answer, exc, why", [
    ((200, {"cells": 5}), None, "the server's answer didn't name this cell"),
    (None, amdx.ConfigError("unsafe"), "its key couldn't be read"),
    (None, RuntimeError("odd"), "its answer couldn't be used: RuntimeError")])   # 12-08: a bracketed slot
def test_the_registry_check_survives_odd_answers(monkeypatch, answer, exc, why):
    lst = {"default": None, "cells": [
        {"name": n, "instance_id": f"ins_{n}", "mesh_id": "msh_x", "mesh_name": "m", "needs_approval": True,
         "duplicate": False, "path": f"/nonexistent/{n}.key"} for n in ("a", "b")]}
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: lst)
    monkeypatch.setattr(amdx, "_ahp_consent_ctx", lambda strict=False: {"reduced": False})   # 0.59.8: no OK needed
    monkeypatch.setattr(amdx, "_mesh_cell_base_check", lambda path: "https://reg.example")
    offers = []

    def read(path, offer=True):
        offers.append(offer)
        if exc is not None:
            raise exc
        return "KEY"
    monkeypatch.setattr(amdx, "_mesh_read_small", read)
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: answer)
    said = []
    h = amdx._AhpHost(None, {}, "/", said.append, cells=lambda: [])
    amdx._agent_host_registry_check(h)
    assert h.reg == {"ins_a": "unknown", "ins_b": "unknown"} and offers == [False, False]   # both cells checked
    assert said[0] == amdx.AGENT_HOST_TEXT_WAITS["unknown"].format(name="a", mesh="m", why=why)


def test_a_session_disposed_while_it_waits_never_launches(host):
    import threading
    prev = types.SimpleNamespace(done_ev=threading.Event())
    host.leaving["ins_alpha"] = prev
    c = host._attach(dict(CELLS[0]), "ahp-session:/w")
    c.start()
    c.ended = "closed in the agent host"
    prev.done_ev.set()
    assert c.done_ev.wait(5) and c.proc is None and c.after is None
    assert not [a for a in _log(host, "argv") if "alpha" in a["argv"]]


def test_nothing_is_shown_from_a_closed_hold_channel(host):
    c = _client(host)
    _ready(c)
    cell = host.by_iid["ins_alpha"]
    cell._pair_closed()
    with host.lock:
        cell._on_hold_event({"ev": "held", "id": "h_" + "3" * 16, "from": "eve", "where": "x", "text": "t"})
    assert not cell.holds


def test_the_listed_uri_of_a_cell_running_elsewhere_joins_it_not_mixed_up(host):
    """e2e (VS Code, 19:15): the cell ran in a session VS Code created; opening the listed (canonical) entry got the
    chat state as session state ("Cannot read properties of undefined"). 0.53: refused with -32003. 0.59.0 (P0, the
    owner's symptom 3): the canonical uri is an alias of that session: its session state (never the chat's), the
    same chat, and initialize keeps that subscription."""
    c = _client(host)
    assert c.request("createSession", {"channel": "ahp-session:/vsc-x", "config": {"cell": "alpha"}})["result"] is None
    s = host.by_uri["ahp-session:/vsc-x"]
    st = c.request("subscribe", {"channel": _uri("alpha")})["result"]["snapshot"]["state"]
    assert st["defaultChat"] == s.chat_uri and "turns" not in st and st["title"].startswith("alpha (testmesh)")
    chat = c.request("subscribe", {"channel": _uri("alpha", "chat")})["result"]["snapshot"]["state"]
    assert "turns" in chat and "defaultChat" not in chat
    assert c.request("createSession", {"channel": _uri("alpha")})["result"] is None
    c2 = Client(host.port, host.tok.token())
    r = c2.init(subs=(_uri("alpha"), "ahp-session:/vsc-x"))["result"]
    assert [s_["resource"] for s_ in r["snapshots"]] == ["ahp-root://", _uri("alpha"), "ahp-session:/vsc-x"]


# ---- 0.58.0: the stop waits for VS Code's acknowledgement (a user's GUI test: VS Code showed nothing on Ctrl-C) ------
def _read_until_closed(c, secs=20):
    """Read (answering pings unless the client says not to) until the close frame or EOF; when each frame came."""
    at = []
    end = time.monotonic() + secs
    while time.monotonic() < end:
        try:
            m = c._recv(max(0.05, end - time.monotonic()))
        except socket.timeout:
            continue
        except (EOFError, OSError):
            break
        finally:
            while len(at) < len(c.frames):
                at.append(time.monotonic())
        if m is not None:
            c.events.append(m)
    return at


def _stop_in_thread(h):
    import threading
    out = {}

    def run():
        t0 = time.monotonic()
        out["n"] = h.stop()
        out["took"] = time.monotonic() - t0
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, out


def _is_stop_note(fr):
    m = fr[1] if fr[0] == "text" else {}
    a = (m.get("params") or {}).get("action") or {}
    return a.get("type") == "chat/responsePart" and (a.get("part") or {}).get("content") == \
        amdx.AGENT_HOST_TEXT_HOST_STOPPING.format(name="alpha")


def test_the_stop_sends_the_note_then_a_ping_and_closes_only_after_the_pong(host, monkeypatch):
    monkeypatch.setattr(amdx, "AHP_STOP_ACK_S", 10.0)
    monkeypatch.setattr(amdx, "AHP_STOP_LINGER_S", 0.4)
    c = _client(host)
    _ready(c)
    n0 = len(c.frames)
    t, out = _stop_in_thread(host)
    at = _read_until_closed(c)
    t.join(20)
    fr = c.frames[n0:]
    at = at[n0:]
    kinds = [f[0] for f in fr]
    note = next(i for i, f in enumerate(fr) if _is_stop_note(f))
    ping = kinds.index("ping")
    close = kinds.index("close")
    assert note < ping < close and kinds.count("ping") == 1 and len(fr[ping][1]) == 8
    assert at[close] - at[ping] >= 0.35   # the pong went back at once; the close came after the linger
    assert out["took"] < 8   # never the full AHP_STOP_ACK_S: the pong ended that wait
    assert amdx.AGENT_HOST_TEXT_STOP_TOLD.format(n=1, k=1) in host.said
    assert host.said[-1] != amdx.AGENT_HOST_TEXT_STOP_HURRY


def test_a_client_that_never_answers_is_closed_after_the_ack_wait(host, monkeypatch):
    monkeypatch.setattr(amdx, "AHP_STOP_ACK_S", 0.6)
    monkeypatch.setattr(amdx, "AHP_STOP_LINGER_S", 5.0)   # never waited without an ack
    c = _client(host, answer_pings=False)
    _ready(c)
    n0 = len(c.frames)
    t, out = _stop_in_thread(host)
    at = _read_until_closed(c)
    t.join(20)
    fr, at = c.frames[n0:], at[n0:]
    kinds = [f[0] for f in fr]
    ping, close = kinds.index("ping"), kinds.index("close")
    assert next(i for i, f in enumerate(fr) if _is_stop_note(f)) < ping < close
    assert at[close] - at[ping] >= 0.5   # the host waited for an answer
    assert 0.55 <= out["took"] < 5   # bounded: the ack wait, no linger, the fake cell's stop
    assert amdx.AGENT_HOST_TEXT_STOP_TOLD_SOME.format(n=1, k=0, m=1, s="0.6") in host.said


def test_the_terminal_line_counts_the_windows_that_acknowledged(host, monkeypatch):
    import threading
    monkeypatch.setattr(amdx, "AHP_STOP_ACK_S", 0.8)
    monkeypatch.setattr(amdx, "AHP_STOP_LINGER_S", 0.0)
    good = _client(host)
    _ready(good)
    mute = _client(host, answer_pings=False)
    reader = threading.Thread(target=_read_until_closed, args=(good,), daemon=True)
    reader.start()
    host.stop()
    reader.join(10)
    line = amdx.AGENT_HOST_TEXT_STOP_TOLD_SOME.format(n=2, k=1, m=1, s="0.8")
    assert line in host.said
    assert line == ("stopping: told 2 VS Code window(s) (acknowledged: 1) before closing; 1 window(s) didn't answer "
                    "within 0.8 s and were closed anyway, so there a session may only show as ended, without the note. Nothing "
                    "else is lost: run `a4sx agent-host` again, then close VS Code's Agents window and open it again; "
                    "a message in a cell's session starts it again on its last conversation")
    assert not [f for f in mute.frames if f[0] in ("ping", "close")]   # it never read the ping, so never answered


def test_no_window_connected_says_so(host):
    host.stop()
    assert amdx.AGENT_HOST_TEXT_STOP_TOLD_NONE in host.said
    assert amdx.AGENT_HOST_TEXT_STOP_TOLD_NONE == "stopping: no VS Code window was connected, so none was told"


def test_a_second_stop_returns_at_once_and_hurries_the_first(host, monkeypatch):
    monkeypatch.setattr(amdx, "AHP_STOP_ACK_S", 60.0)
    monkeypatch.setattr(amdx, "AHP_STOP_LINGER_S", 60.0)
    c = _client(host, answer_pings=False)
    _ready(c)
    t, out = _stop_in_thread(host)
    time.sleep(0.12)
    t0 = time.monotonic()
    assert host.stop() == 0   # the first is still running: nothing to wait for here
    assert time.monotonic() - t0 < 0.5
    t.join(15)
    assert not t.is_alive() and out["took"] < 12 and out["n"] == 1
    assert amdx.AGENT_HOST_TEXT_STOP_TOLD_HURRIED.format(n=1, k=0, m=1) in host.said
    assert amdx.AGENT_HOST_TEXT_STOP_TOLD_HURRIED.format(n=1, k=0, m=1) == (
        "stopping: told 1 VS Code window(s) (acknowledged: 0) before closing; a second Ctrl-C ended the wait, so in 1 "
        "window(s) a session may only show as ended, without the note. Nothing else is lost: run `a4sx agent-host` "
        "again, then close VS Code's Agents window and open it again; a message in a cell's session starts it again "
        "on its last conversation")
    t0 = time.monotonic()
    assert host.stop() == 1 and time.monotonic() - t0 < 0.5   # after it: its count, at once


def test_a_second_ctrl_c_during_the_ack_wait_stops_at_once(_state, monkeypatch, capsys):
    """cmd_agent_host: the first signal starts the stop; a second one (and a third) ends its waits, never a hang."""
    import signal as _signal
    import threading
    monkeypatch.setattr(amdx, "AHP_STOP_ACK_S", 60.0)
    monkeypatch.setattr(amdx, "AHP_STOP_LINGER_S", 60.0)
    handlers = {}
    real_stop = amdx._AhpHost.stop
    seen_stop = {}

    def stop(self):
        if seen_stop:
            return real_stop(self)
        c = Client(self.lsock.getsockname()[1], self.tok.token(), answer_pings=False)
        assert "result" in c.init()
        seen_stop["client"] = c
        threading.Timer(0.3, lambda: handlers[_signal.SIGINT]()).start()       # the second Ctrl-C
        threading.Timer(0.5, lambda: handlers[_signal.SIGTERM]()).start()      # and a SIGTERM after it
        t0 = time.monotonic()
        n = real_stop(self)
        seen_stop["took"] = time.monotonic() - t0
        return n
    monkeypatch.setattr(amdx._AhpHost, "stop", stop)
    rc, _seen = _run_host(monkeypatch, on_wait=lambda seen: handlers[_signal.SIGINT](), handlers=handlers)
    err = capsys.readouterr().err
    assert rc == 0 and seen_stop["took"] < 3
    assert set(handlers) >= {_signal.SIGINT, _signal.SIGTERM}
    assert err.count(amdx.AGENT_HOST_TEXT_STOP_HURRY) == 1
    assert amdx.AGENT_HOST_TEXT_STOP_TOLD_HURRIED.format(n=1, k=0, m=1) in err
    assert amdx.AGENT_HOST_TEXT_STOPPED.format(n=0) in err


def test_a_cells_own_end_while_the_host_stops_says_nothing_else(host):
    """The cell's exit after the stop note: no "close this session and open it again" (cellStopped), no
    "ipc-proxy isn't reachable" for a held message: the note says why already."""
    c = _client(host)
    _ready(c)
    req = _held(c, host)
    host.stop()
    c.drain(1.0)
    texts = json.dumps([e for e in c.actions()], ensure_ascii=False)
    assert "cellStopped" not in texts and "sessionStopped" not in texts
    assert "isn't reachable" not in texts and "stopped: its launch ended" not in texts
    assert amdx.AGENT_HOST_TEXT_HOST_STOPPING.format(name="alpha") in texts
    assert [e for e in c.actions() if e["action"]["type"] == "chat/inputCompleted"
            and e["action"]["requestId"] == req["id"] and e["action"]["response"] == "cancel"]   # no open question
    assert not _chat(host).get("activeTurn")   # the turn that showed it completed


class _FrameSock:
    """Feeds bytes to _ws_recv_message as a socket would, in small chunks."""
    def __init__(self, data: bytes):
        self.data = data

    def recv(self, n: int) -> bytes:
        chunk, self.data = self.data[:min(n, 3)], self.data[min(n, 3):]
        return chunk


def _client_frame(op: int, payload: bytes, mask: bytes = b"\x37\xfa\x21\x3d", fin: bool = True) -> bytes:
    """A masked client frame laid out as RFC 6455 5.2 says: header, length, masking key, then the masked payload."""
    n = len(payload)
    head = bytes([(0x80 if fin else 0) | op])
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + n.to_bytes(2, "big")
    else:
        head += bytes([0x80 | 127]) + n.to_bytes(8, "big")
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def test_masked_client_close_pong_ping_and_text_frames_decode():
    """0.58.0: a client control frame's masking key comes before its payload. Before, the reader took the key from
    after the payload, so a pong's payload and a close code came out wrong; data frames were always read in order."""
    pongs, sent = [], []
    pong_payload = bytes(range(1, 126))   # the largest control frame
    stream = (_client_frame(0xA, b"\x01\x02\x03\x04\x05\x06\x07\x08")
              + _client_frame(0xA, pong_payload)
              + _client_frame(0x9, b"hello")
              + _client_frame(0x1, "naïve ".encode(), fin=False)
              + _client_frame(0x0, ("x" * 300).encode())
              + _client_frame(0x8, (1001).to_bytes(2, "big") + b"going away"))
    sock = _FrameSock(stream)
    msg = amdx._ws_recv_message(sock, lambda op, p: sent.append((op, p)), on_pong=pongs.append)
    assert msg == "naïve " + "x" * 300   # the text message, across a 126-length continuation frame
    assert pongs == [b"\x01\x02\x03\x04\x05\x06\x07\x08", pong_payload]
    assert sent == [(0xA, b"hello")]   # a client ping is answered with its own payload
    with pytest.raises(amdx._WsClosed) as e:
        amdx._ws_recv_message(sock, lambda op, p: sent.append((op, p)), on_pong=pongs.append)
    assert e.value.code == 1001
    empty = _FrameSock(_client_frame(0xA, b"") + _client_frame(0x8, b""))
    with pytest.raises(amdx._WsClosed) as e:
        amdx._ws_recv_message(empty, lambda op, p: None, on_pong=pongs.append)
    assert e.value.code == 1000 and pongs[-1] == b""
    for bad in (_client_frame(0xA, b"x" * 126), _client_frame(0x9, b"p", fin=False),
                _client_frame(0x1, b"hi")[:1] + bytes([2]) + b"hi"):   # too long, fragmented, unmasked
        with pytest.raises(amdx._WsClosed) as e:
            amdx._ws_recv_message(_FrameSock(bad), lambda op, p: None)
        assert e.value.code == 1002


def test_hurry_only_sets_a_flag_and_the_stop_says_it_once(host, monkeypatch):
    """0.58.0 review: the handler runs on the thread that may be inside stop(): hurry() never prints or locks."""
    said = []
    monkeypatch.setattr(host, "say", said.append)
    host.hurry()
    host.hurry()
    assert said == [] and host.hurry_req
    assert host._stop_wait(5.0) is False   # the stop's own thread notices it, and says it once
    assert host._hurried() and said == [amdx.AGENT_HOST_TEXT_STOP_HURRY]


def test_a_stop_that_failed_partway_can_run_again(host, monkeypatch):
    real = amdx._AhpHost._stop_once
    calls = []

    def once(self):
        calls.append(1)
        if len(calls) == 1:
            raise OSError("broken")
        return real(self)
    monkeypatch.setattr(amdx._AhpHost, "_stop_once", once)
    with pytest.raises(OSError):
        host.stop()
    assert host.stop() == 0 and len(calls) == 2   # not a no-op: the second call really stops


def test_the_left_launch_line_leads_with_the_cell_stop_command_and_a_verified_pid():
    check, kill = amdx._ahp_check_kill([4242])
    text = amdx.AGENT_HOST_TEXT_STOP_LEFT.format(name="alpha", cmd=f"{amdx.PROG} mesh cell stop alpha", pid=4242,
                                                 check=check, kill=kill)
    cmd = f"`{amdx.PROG} mesh cell stop alpha`"
    assert text.startswith("«alpha»: ") and cmd in text and text.index(cmd) < text.index("4242")
    assert f"{amdx.PROG}'s launch, pid 4242" in text and "«alpha»'s next start" in text


def test_the_left_launch_line_for_a_shared_name_a_plain_session_and_a_claim(host, monkeypatch):
    """review: `mesh cell stop` gets --mesh for a name another stored cell has; a plain session or a claim (no cell
    to stop by name) gets only the check-then-end of the verified pid."""
    import threading
    said = []
    monkeypatch.setattr(host, "say", said.append)
    monkeypatch.setattr(amdx, "AHP_STOP_CELLS_S", 30.0)

    class _P:
        def __init__(self, pid):
            self.pid = pid

        def poll(self):
            return None
    gate = threading.Event()
    cells = []
    for i, (kind, extra) in enumerate((("cell", {"dup": True, "mesh_id": "m-7"}), ("plain", {}), ("claim", {}))):
        c = types.SimpleNamespace(name=f"n{i}", plain=kind == "plain", claim=kind == "claim", claim_base="h.example",
                                  cell={"name": f"n{i}", **extra}, proc=_P(5000 + i), started=True, ended=False,
                                  turn=None, launch_alive=lambda: True, stop=lambda why: gate.wait(10))
        cells.append(c)
    monkeypatch.setattr(host, "served", lambda: cells)
    monkeypatch.setattr(host, "_summary_changed", lambda c: None)
    for c in cells:
        c._notice = lambda text: None
    monkeypatch.setattr(amdx, "_ahp_own_launch_verified", lambda c, p: True)   # its own test below
    host.hurry()
    try:
        host.stop()
    finally:
        gate.set()
    lines = [x for x in said if "a second Ctrl-C ended the wait for " in x and "pid 50" in x]
    assert len(lines) == 3
    assert f"`{amdx.PROG} mesh cell stop n0 --mesh m-7`" in lines[0] and "pid 5000" in lines[0]
    for line, pid in ((lines[1], 5001), (lines[2], 5002)):
        assert "mesh cell stop" not in line and f"pid {pid}" in line
    assert "conversation is already in Claude Code's own transcript" in lines[1]
    assert "the launch that claims this new cell" in lines[2] and amdx.MESH_CONSOLE_CELLS in lines[2]
    if not amdx.pf_win():
        assert "`kill -INT 5002`" in lines[2]   # its Ctrl-C path revokes a key it already got


def test_an_unverified_left_launch_is_never_named_by_pid(host, monkeypatch):
    """A pid only when verified as a4sx's own launch (as CELL_HELD); else the line names none."""
    import threading
    said = []
    monkeypatch.setattr(host, "say", said.append)

    class _P:
        def __init__(self, pid):
            self.pid = pid

        def poll(self):
            return None
    gate = threading.Event()
    cells = [types.SimpleNamespace(name=f"n{i}", plain=kind == "plain", claim=kind == "claim", claim_base="h.example",
                                   cell={"name": f"n{i}"}, proc=_P(6000 + i), proc_start="never", started=True,
                                   ended=False, turn=None, launch_alive=lambda: True, stop=lambda why: gate.wait(10),
                                   _notice=lambda text: None)
             for i, kind in enumerate(("cell", "plain", "claim"))]
    monkeypatch.setattr(host, "served", lambda: cells)
    monkeypatch.setattr(host, "_summary_changed", lambda c: None)
    host.hurry()
    try:
        host.stop()
    finally:
        gate.set()
    assert not [x for x in said if "pid 600" in x or "kill" in x]
    assert amdx.AGENT_HOST_TEXT_STOP_LEFT_NOPID.format(name="n0", cmd=f"{amdx.PROG} mesh cell stop n0") in said
    assert [x for x in said if x.startswith("«n2»: ") and amdx.MESH_CONSOLE_CELLS in x]
    assert not [x for x in said if x.startswith("«n1»: ")]   # a plain session's ends by itself, nothing depends on it


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process facts")
def test_own_launch_verified_needs_the_spawn_start_this_user_and_the_launch_argv(tmp_path, monkeypatch):
    import subprocess
    prog = tmp_path / f"{amdx.CLI_NAME}.py"   # the a4sx program as _argv_is_cell_launch knows it
    prog.write_text("import time\ntime.sleep(30)\n")
    p = subprocess.Popen([sys.executable, str(prog), "launch", "--new-cell", "--cell", "alpha", "--", "-p"])
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and str(prog) not in ((amdx._proc_facts(p.pid) or {}).get("argv") or []):
            time.sleep(0.02)   # past the exec: before it, the child's argv is still this test's
        start = amdx._ahp_start_of(p.pid)
        claim = types.SimpleNamespace(name="new cell", claim=True, plain=False, proc_start=start)
        cell = types.SimpleNamespace(name="alpha", claim=False, plain=False, proc_start=start)
        other = types.SimpleNamespace(name="beta", claim=False, plain=False, proc_start=start)
        assert amdx._ahp_own_launch_verified(claim, p) and amdx._ahp_own_launch_verified(cell, p)
        assert not amdx._ahp_own_launch_verified(other, p)   # not a launch of that cell
        assert not amdx._ahp_own_launch_verified(types.SimpleNamespace(**{**vars(cell), "proc_start": "x"}), p)
        assert not amdx._ahp_own_launch_verified(types.SimpleNamespace(**{**vars(cell), "proc_start": None}), p)
        plain = types.SimpleNamespace(name="folder", claim=False, plain=True, proc_start=start)
        assert amdx._ahp_own_launch_verified(plain, p)
        real_facts = amdx._proc_facts
        with monkeypatch.context() as m:   # another user's process: never named
            m.setattr(amdx, "_proc_facts", lambda pid: {**real_facts(pid), "mine": False})
            assert not amdx._ahp_own_launch_verified(cell, p)

        def boom(pid):
            raise RuntimeError("ctypes")
        with monkeypatch.context() as m:   # a raise there names no pid, and never ends the stop
            m.setattr(amdx, "_proc_facts", boom)
            assert not amdx._ahp_own_launch_verified(cell, p)
    finally:
        p.kill()
        p.wait(10)
    assert not amdx._ahp_own_launch_verified(cell, p)   # gone


def test_a_cells_start_wait_ends_with_its_ready_and_its_stop_and_never_holds_the_exit(host):
    """0.59.170: the start's wait (_start_timeout's Timer) is a daemon and is cancelled once the cell is ready, and at
    its stop; before, it ran on for start_timeout (120 s; a claim's far longer) and held the host's exit after its
    stop that long."""
    c = _client(host)
    _ready(c)
    with host.lock:
        cell = host.by_uri[_uri("alpha")]
        t = cell.start_timer
    assert t is not None and t.daemon
    t.join(1.0)
    assert not t.is_alive() and t.finished.is_set()   # well before the host's start_timeout (2 s)
    host.start_timeout = 30.0
    _open(c, "slow-one")   # never answers: its waits are still open when it stops
    with host.lock:
        cell = host.by_uri[_uri("slow-one")]
    assert _until_true(lambda: cell.start_timer is not None)
    t2 = cell.start_timer
    assert t2.daemon and t2.is_alive()
    cell.ready_timer = t3 = threading.Timer(60.0, cell._ready_fallback)   # a claim's wait for its landed line
    t3.daemon = True
    t3.start()
    cell.stop()
    for x in (t2, t3):
        x.join(1.0)
        assert not x.is_alive() and x.finished.is_set()
    c.close()


def test_a_launch_that_ends_before_its_ready_ends_its_start_wait(host):
    """0.59.170: the launch's end (_wait) cancels the start's wait (here 30 s): it never runs on after the end."""
    host.start_timeout = 30.0
    c = _client(host)
    _open(c, "silent-one")
    c.wait(lambda e: e["action"]["type"] == "session/creationFailed", timeout=20)
    with host.lock:
        cell = host.by_uri[_uri("silent-one")]
    assert _until_true(lambda: cell.rc is not None)
    t = cell.start_timer   # None: the launch had ended before the wait was armed
    if t is not None:
        t.join(1.0)
        assert not t.is_alive() and t.finished.is_set()
    c.close()


def test_a_start_wait_is_never_armed_once_ready_or_ended(host):
    """0.59.170: the wait is armed under the host's lock with the ready request; a start ready or ended already gets
    none (nothing would cancel it any more), and an earlier wait ends."""
    cell = host._attach(CELLS[0])
    with host.lock:
        cell._arm_start_timeout(60.0)
        first = cell.start_timer
        cell.ended = "gone"
        cell._arm_start_timeout(60.0)
    assert cell.start_timer is None
    first.join(1.0)
    assert first.daemon and not first.is_alive()


def test_an_attached_sessions_late_kill_ends_with_its_exit(host):
    """0.59.170: _kill's kill-after-terminate for another session of a cell (3 s) is a daemon, kept, and cancelled when
    that session ends; once ended, none is started."""
    fds = [os.pipe() for _ in range(3)]
    run = types.SimpleNamespace(h=host, attach_send=lambda m: True)
    p = amdx._AhpAttachedProc(run, 4242, fds[0][1], fds[1][0], fds[2][0])
    try:
        p.kill_later(60.0)
        t = p.kill_timer
        assert t.daemon and t.is_alive()
        p.exited(0)
        t.join(1.0)
        assert not t.is_alive() and t.finished.is_set()
        p.kill_later(60.0)
        assert not p.kill_timer.is_alive()
    finally:
        p.close()   # the three ends it was given; the other three here
        for fd in (fds[0][0], fds[1][1], fds[2][1]):
            os.close(fd)


def _until_true(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return cond()
