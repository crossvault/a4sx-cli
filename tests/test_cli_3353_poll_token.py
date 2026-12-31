"""#3353: CLI device login and mesh pairing poll_token support.

Verifies both `a4sx login` and mesh pairing (`cmd_mesh_pair` / `_mesh_device_login`) against a
local fake HTTP server:
  - Always sends `"poll_token": true` in `POST /auth/cli/start`.
  - When the server returns a non-empty string `"poll_token"`:
      * polls with `POST /auth/cli/poll`, `Content-Type: application/json`, JSON body `{"code": ...}`,
        and `X-CLI-Poll-Token: <poll_token>` header (never in query string or URL);
      * on restart (`replaces`), sends `"replaces_poll_token": <old_poll_token>` and `"poll_token": true`;
      * never exposes `poll_token` in stdout, stderr, logs, spawned argv, redirect pages, or stored files.
  - When the server omits `"poll_token"` (or returns an empty/non-string value):
      * falls back seamlessly to `GET /auth/cli/poll?code=...` without `X-CLI-Poll-Token`.
"""
from __future__ import annotations

import http.server
import json
import logging
import os
import pathlib
import subprocess
import tempfile
import threading
import types
from dataclasses import dataclass

import pytest

from tests._builders import load_python_module

amdx = load_python_module(
    pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py",
    "amdx_cli_3353_poll_token",
    cache=False,
)

PAIRING_KEY = "ge_read_mesh_pair_test_key_0123456789abcdef"


@dataclass
class RecordedReq:
    method: str
    path: str
    headers: dict[str, str]
    body_raw: bytes
    body: object


class FakeAuthServer:
    """Local HTTP server recording every wire request for /auth/cli/* and login/pairing follow-ups."""

    def __init__(self, handler_fn):
        self.calls: list[RecordedReq] = []
        self.errors: list[str] = []
        self._handler_fn = handler_fn
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length > 0 else b""
                try:
                    parsed = json.loads(raw.decode("utf-8")) if raw else None
                except Exception:
                    parsed = None
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                req = RecordedReq(
                    method=self.command,
                    path=self.path,
                    headers=hdrs,
                    body_raw=raw,
                    body=parsed,
                )
                parent.calls.append(req)
                try:
                    status, resp = parent._handler_fn(req, parent.base)
                except AssertionError as exc:
                    # Fail fast: terminate the CLI poll loop immediately instead of letting it retry
                    # until expires_in / pytest timeout.
                    parent.errors.append(str(exc))
                    status, resp = 200, {
                        "status": "ok",
                        "session": "fail_fast_abort",
                        "token": PAIRING_KEY,
                        "token_type": "library",
                        "scopes": ["mesh:join"],
                        "binding": "pairing",
                    }
                payload = json.dumps(resp).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                self._handle()

            def do_POST(self):
                self._handle()

            def log_message(self, fmt, *args):
                return

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        host, port = self._srv.server_address
        self.base = f"{host}:{port}"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    def close(self):
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=5)


class Spawned:
    """Captures every subprocess / browser launch argv and any redirect HTML written."""

    def __init__(self):
        self.calls: list[tuple[str, list[str]]] = []
        self.pages: list[tuple[str, str]] = []
        self.stdin: list[object] = []

    def add(self, kind: str, args):
        args = [args] if isinstance(args, (str, bytes, os.PathLike)) else list(args)
        argv = [os.fsdecode(a) if isinstance(a, (bytes, os.PathLike)) else str(a) for a in args]
        self.calls.append((kind, argv))
        for a in argv:
            if os.path.basename(a) == amdx.LOGIN_REDIRECT_FILE and os.path.isfile(a):
                with open(a, encoding="utf-8") as f:
                    self.pages.append((a, f.read()))

    def all_texts(self) -> list[str]:
        out = [t for _k, argv in self.calls for t in argv]
        out.extend(content for _p, content in self.pages)
        out.extend(str(s) for s in self.stdin if s is not None)
        return out


@pytest.fixture
def env(monkeypatch, tmp_path):
    """Isolate HOME/config/state/temp, stub sleep, and capture all spawned processes."""
    home = tmp_path / "home"
    cfg = tmp_path / "cfg"
    state = tmp_path / "state"
    tmp = tmp_path / "temp"
    for d in (home, cfg, state, tmp):
        d.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg))
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.delenv("A4SX_BASE", raising=False)
    monkeypatch.delenv("AGENT_MDX_BASE", raising=False)
    monkeypatch.delenv("BROWSER", raising=False)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp))
    monkeypatch.setattr(amdx, "CFG_DIR", str(cfg))
    monkeypatch.setattr(amdx, "LIB_FILE", str(cfg / "library.json"))
    monkeypatch.setattr(amdx, "SESSION_FILE", str(cfg / "session"))
    monkeypatch.setattr(amdx.time, "sleep", lambda _s: None)
    monkeypatch.setattr(amdx, "_login_cells_that_stop", lambda: [])
    monkeypatch.setattr(amdx, "_mesh_key_store_ask", lambda *a, **kw: None)
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", "1")
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)

    rec = Spawned()

    class FakePopen:
        returncode = 0
        pid = 4242

        def __init__(self, args, *a, **kw):
            rec.add("Popen", args)

        def wait(self, timeout=None):
            return 0

        def poll(self):
            return None

        def communicate(self, *a, **kw):
            return b"", b""

    def fake_run(args, *a, **kw):
        rec.add("run", args)
        rec.stdin.append(kw.get("input"))
        return subprocess.CompletedProcess(args, 0, stdout="" if kw.get("text") else b"",
                                           stderr="" if kw.get("text") else b"")

    def rec_as(kind, ret=None):
        def f(*args, **kw):
            items = [a for a in args if isinstance(a, (str, bytes, os.PathLike))]
            items.extend(x for a in args if isinstance(a, (list, tuple)) for x in a)
            rec.add(kind, items)
            return ret
        return f

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    monkeypatch.setattr(subprocess, "run", fake_run)
    for name in ("call", "check_call"):
        monkeypatch.setattr(subprocess, name, rec_as(name, 0))
    monkeypatch.setattr(subprocess, "check_output", rec_as("check_output", b""))
    monkeypatch.setattr(subprocess, "getoutput", rec_as("getoutput", ""))
    monkeypatch.setattr(os, "system", rec_as("system", 0))
    monkeypatch.setattr(os, "popen", rec_as("popen", None))
    monkeypatch.setattr(os, "startfile", rec_as("startfile", None), raising=False)
    import webbrowser
    for name in ("open", "open_new", "open_new_tab"):
        monkeypatch.setattr(webbrowser, name, rec_as("webbrowser." + name, True))

    return types.SimpleNamespace(home=home, cfg=cfg, state=state, tmp=tmp, root=tmp_path, spawned=rec)


def _assert_secret_never_leaked(secrets: list[str], *, capsys, caplog, spawned: Spawned,
                                server: FakeAuthServer, root: pathlib.Path):
    captured = capsys.readouterr()
    for secret in secrets:
        assert secret not in captured.out, "poll_token leaked to stdout"
        assert secret not in captured.err, "poll_token leaked to stderr"
        assert secret not in caplog.text, "poll_token leaked to logs"
        for text in spawned.all_texts():
            assert secret not in text, f"poll_token leaked to spawned argv/stdin/redirect: {text!r}"
        for req in server.calls:
            assert secret not in req.path, f"poll_token leaked into URL/query: {req.path!r}"
        for f in root.rglob("*"):
            if f.is_file():
                data = f.read_bytes()
                assert secret.encode("utf-8") not in data, f"poll_token written to disk file: {f}"


def _assert_post_poll_wire(req: RecordedReq, *, expected_code: str, expected_token: str) -> None:
    """Fast-fail wire assertion for POST /auth/cli/poll with X-CLI-Poll-Token."""
    assert req.method == "POST", f"expected POST poll, got {req.method} {req.path!r}"
    assert req.path == "/auth/cli/poll", f"poll path must have no query string, got {req.path!r}"
    assert expected_token not in req.path, f"poll_token appeared in URL/query: {req.path!r}"
    assert expected_code not in req.path, f"code appeared in URL/query: {req.path!r}"
    assert req.headers.get("content-type") == "application/json", f"bad Content-Type: {req.headers!r}"
    assert req.headers.get("x-cli-poll-token") == expected_token, (
        f"missing/mismatched X-CLI-Poll-Token header: {req.headers!r}"
    )
    assert req.body == {"code": expected_code}, f"unexpected poll body: {req.body!r}"


def test_login_poll_direct_post_and_header():
    """Fast-fail direct check on _login_poll: POST /auth/cli/poll, header token, no code/token in URL."""
    poll_tok = "ptok_direct_check_123456"
    code = "code_direct_1"

    def handle(req: RecordedReq, _base: str):
        _assert_post_poll_wire(req, expected_code=code, expected_token=poll_tok)
        return 200, {"status": "ok", "session": "ge_sess_direct"}

    srv = FakeAuthServer(handle)
    try:
        st, pr = amdx._login_poll(srv.base, code, poll_tok)
    finally:
        srv.close()

    assert not srv.errors, srv.errors[0]
    assert st == 200 and pr == {"status": "ok", "session": "ge_sess_direct"}
    assert len(srv.calls) == 1
    _assert_post_poll_wire(srv.calls[0], expected_code=code, expected_token=poll_tok)


def test_login_new_server_uses_post_poll_and_header(env, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    poll_tok = "ptok_login_secret_9a8b7c6d5e"
    poll_count = 0

    def handle(req: RecordedReq, base: str):
        nonlocal poll_count
        if req.method == "POST" and req.path == "/auth/cli/start":
            return 200, {
                "code": "code_new_1",
                "user_code": "ABCD-EFGH",
                "login_url": f"http://{base}/auth/cli/choose?code=code_new_1",
                "short_url": f"http://{base}/auth/cli/d/ABCD-EFGH",
                "expires_in": 60,
                "poll_token": poll_tok,
            }
        if req.path.startswith("/auth/cli/poll"):
            _assert_post_poll_wire(req, expected_code="code_new_1", expected_token=poll_tok)
            poll_count += 1
            if poll_count == 1:
                return 200, {"status": "pending"}
            return 200, {"status": "ok", "session": "ge_sess_new_1"}
        if req.method == "GET" and req.path == "/accounts/me":
            return 200, {"user_id": "u_1"}
        if req.method == "POST" and req.path == "/library/ensure":
            return 200, {"status": "ok"}
        raise AssertionError(f"unexpected request: {req}")

    srv = FakeAuthServer(handle)
    try:
        rc = amdx.cmd_login(types.SimpleNamespace(base=srv.base, token=None, provider=None, no_browser=False))
        assert rc == 0
    finally:
        srv.close()

    assert not srv.errors, srv.errors[0]

    starts = [c for c in srv.calls if c.path == "/auth/cli/start"]
    assert len(starts) == 1
    assert starts[0].method == "POST"
    assert starts[0].body == {"poll_token": True}

    polls = [c for c in srv.calls if c.path.startswith("/auth/cli/poll")]
    assert len(polls) == 2
    for p in polls:
        assert p.method == "POST"
        assert p.path == "/auth/cli/poll"
        assert p.headers.get("content-type") == "application/json"
        assert p.headers.get("x-cli-poll-token") == poll_tok
        assert p.body == {"code": "code_new_1"}

    _assert_secret_never_leaked([poll_tok], capsys=capsys, caplog=caplog,
                                spawned=env.spawned, server=srv, root=env.root)


def test_login_new_server_restart_sends_replaces_poll_token(env, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    tok1 = "ptok_restart_first_111111"
    tok2 = "ptok_restart_second_222222"
    start_n = 0

    def handle(req: RecordedReq, base: str):
        nonlocal start_n
        if req.method == "POST" and req.path == "/auth/cli/start":
            start_n += 1
            if start_n == 1:
                return 200, {
                    "code": "code_old",
                    "user_code": "AAAA-BBBB",
                    "login_url": f"http://{base}/auth/cli/choose?code=code_old",
                    "expires_in": 60,
                    "poll_token": tok1,
                }
            return 200, {
                "code": "code_fresh",
                "user_code": "CCCC-DDDD",
                "login_url": f"http://{base}/auth/cli/choose?code=code_fresh",
                "expires_in": 60,
                "poll_token": tok2,
            }
        if req.path.startswith("/auth/cli/poll"):
            if start_n == 1:
                _assert_post_poll_wire(req, expected_code="code_old", expected_token=tok1)
                return 404, {"error": {"code": "not_found", "message": "expired"}}
            _assert_post_poll_wire(req, expected_code="code_fresh", expected_token=tok2)
            return 200, {"status": "ok", "session": "ge_sess_after_restart"}
        if req.method == "GET" and req.path == "/accounts/me":
            return 200, {"user_id": "u_2"}
        if req.method == "POST" and req.path == "/library/ensure":
            return 200, {"status": "ok"}
        raise AssertionError(f"unexpected request: {req}")

    srv = FakeAuthServer(handle)
    try:
        rc = amdx.cmd_login(types.SimpleNamespace(base=srv.base, token=None, provider="github", no_browser=True))
        assert rc == 0
    finally:
        srv.close()

    assert not srv.errors, srv.errors[0]

    starts = [c for c in srv.calls if c.path == "/auth/cli/start"]
    assert len(starts) == 2
    assert starts[0].body == {"provider": "github", "poll_token": True}
    assert starts[1].body == {
        "provider": "github",
        "replaces": "code_old",
        "replaces_poll_token": tok1,
        "poll_token": True,
    }

    polls = [c for c in srv.calls if c.path.startswith("/auth/cli/poll")]
    assert len(polls) == 2
    assert polls[0].method == "POST" and polls[0].path == "/auth/cli/poll"
    assert polls[0].headers.get("x-cli-poll-token") == tok1
    assert polls[0].body == {"code": "code_old"}
    assert polls[1].method == "POST" and polls[1].path == "/auth/cli/poll"
    assert polls[1].headers.get("x-cli-poll-token") == tok2
    assert polls[1].body == {"code": "code_fresh"}

    _assert_secret_never_leaked([tok1, tok2], capsys=capsys, caplog=caplog,
                                spawned=env.spawned, server=srv, root=env.root)


def test_login_old_server_falls_back_to_get_and_restarts_without_replaces_poll_token(env):
    start_n = 0

    def handle(req: RecordedReq, base: str):
        nonlocal start_n
        if req.method == "POST" and req.path == "/auth/cli/start":
            start_n += 1
            code = "legacy_1" if start_n == 1 else "legacy_2"
            return 200, {
                "code": code,
                "user_code": "OLD1-OLD2",
                "login_url": f"http://{base}/auth/cli/choose?code={code}",
                "expires_in": 60,
            }
        if req.method == "GET" and req.path == "/auth/cli/poll?code=legacy_1":
            return 404, {"error": {"code": "not_found", "message": "expired"}}
        if req.method == "GET" and req.path == "/auth/cli/poll?code=legacy_2":
            return 200, {"status": "ok", "session": "ge_sess_legacy"}
        if req.method == "GET" and req.path == "/accounts/me":
            return 200, {"user_id": "u_old"}
        if req.method == "POST" and req.path == "/library/ensure":
            return 200, {"status": "ok"}
        raise AssertionError(f"unexpected request: {req}")

    srv = FakeAuthServer(handle)
    try:
        rc = amdx.cmd_login(types.SimpleNamespace(base=srv.base, token=None, provider=None, no_browser=True))
        assert rc == 0
    finally:
        srv.close()

    starts = [c for c in srv.calls if c.path == "/auth/cli/start"]
    assert len(starts) == 2
    assert starts[0].body == {"poll_token": True}
    assert starts[1].body == {"replaces": "legacy_1", "poll_token": True}
    assert "replaces_poll_token" not in starts[1].body

    polls = [c for c in srv.calls if c.path.startswith("/auth/cli/poll")]
    assert [(p.method, p.path) for p in polls] == [
        ("GET", "/auth/cli/poll?code=legacy_1"),
        ("GET", "/auth/cli/poll?code=legacy_2"),
    ]
    for p in polls:
        assert "x-cli-poll-token" not in p.headers


@pytest.mark.parametrize("bad_token", ["", "   ", None, 123, False])
def test_login_non_string_or_empty_poll_token_falls_back_to_get(env, bad_token):
    def handle(req: RecordedReq, base: str):
        if req.method == "POST" and req.path == "/auth/cli/start":
            return 200, {
                "code": "legacy_bad",
                "user_code": "BAD1-BAD2",
                "login_url": f"http://{base}/auth/cli/choose?code=legacy_bad",
                "expires_in": 60,
                "poll_token": bad_token,
            }
        if req.method == "GET" and req.path == "/auth/cli/poll?code=legacy_bad":
            return 200, {"status": "ok", "session": "ge_sess_fallback"}
        if req.method == "GET" and req.path == "/accounts/me":
            return 200, {"user_id": "u_fb"}
        if req.method == "POST" and req.path == "/library/ensure":
            return 200, {"status": "ok"}
        raise AssertionError(f"unexpected request: {req}")

    srv = FakeAuthServer(handle)
    try:
        rc = amdx.cmd_login(types.SimpleNamespace(base=srv.base, token=None, provider=None, no_browser=True))
        assert rc == 0
    finally:
        srv.close()

    polls = [c for c in srv.calls if c.path.startswith("/auth/cli/poll")]
    assert len(polls) == 1
    assert polls[0].method == "GET"
    assert polls[0].path == "/auth/cli/poll?code=legacy_bad"
    assert "x-cli-poll-token" not in polls[0].headers


def test_mesh_pairing_new_server_uses_post_poll_and_header(env, monkeypatch, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    poll_tok = "ptok_mesh_pair_secret_778899"
    poll_n = 0

    def handle(req: RecordedReq, base: str):
        nonlocal poll_n
        if req.method == "POST" and req.path == "/auth/cli/start":
            return 200, {
                "code": "dc_mesh_1",
                "user_code": "MESH-1234",
                "login_url": f"http://{base}/auth/cli/choose?code=dc_mesh_1",
                "expires_in": 60,
                "poll_token": poll_tok,
            }
        if req.path.startswith("/auth/cli/poll"):
            _assert_post_poll_wire(req, expected_code="dc_mesh_1", expected_token=poll_tok)
            poll_n += 1
            if poll_n == 1:
                return 200, {"status": "pending"}
            return 200, {
                "status": "ok",
                "token": PAIRING_KEY,
                "token_type": "library",
                "token_id": "lib_mesh_1",
                "scopes": ["mesh:join"],
                "binding": "pairing",
            }
        raise AssertionError(f"unexpected request: {req}")

    srv = FakeAuthServer(handle)
    try:
        monkeypatch.setenv("A4SX_BASE", f"http://{srv.base}")
        args = types.SimpleNamespace(base=srv.base, pinned=None, tier=None, rotate=False, no_browser=False)
        rc = amdx.cmd_mesh_pair(args)
        assert rc == 0
    finally:
        srv.close()

    assert not srv.errors, srv.errors[0]

    starts = [c for c in srv.calls if c.path == "/auth/cli/start"]
    assert len(starts) == 1
    assert starts[0].method == "POST"
    assert starts[0].body["poll_token"] is True
    assert starts[0].body["token_type"] == "library"
    assert starts[0].body["scopes"] == ["mesh:join"]
    assert starts[0].body["binding"] == "pairing"

    polls = [c for c in srv.calls if c.path.startswith("/auth/cli/poll")]
    assert len(polls) == 2
    for p in polls:
        assert p.method == "POST"
        assert p.path == "/auth/cli/poll"
        assert p.headers.get("content-type") == "application/json"
        assert p.headers.get("x-cli-poll-token") == poll_tok
        assert p.body == {"code": "dc_mesh_1"}

    key_file = env.state / "a4sx" / "keys" / "mesh-join.key"
    assert key_file.read_text(encoding="utf-8").strip() == PAIRING_KEY

    _assert_secret_never_leaked([poll_tok], capsys=capsys, caplog=caplog,
                                spawned=env.spawned, server=srv, root=env.root)


def test_mesh_pairing_old_server_falls_back_to_get(env, monkeypatch):
    def handle(req: RecordedReq, base: str):
        if req.method == "POST" and req.path == "/auth/cli/start":
            return 200, {
                "code": "dc_mesh_old",
                "user_code": "MESH-OLD1",
                "login_url": f"http://{base}/auth/cli/choose?code=dc_mesh_old",
                "expires_in": 60,
            }
        if req.method == "GET" and req.path == "/auth/cli/poll?code=dc_mesh_old":
            return 200, {
                "status": "ok",
                "token": PAIRING_KEY,
                "token_type": "library",
                "token_id": "lib_mesh_old",
                "scopes": ["mesh:join"],
                "binding": "pairing",
            }
        raise AssertionError(f"unexpected request: {req}")

    srv = FakeAuthServer(handle)
    try:
        monkeypatch.setenv("A4SX_BASE", f"http://{srv.base}")
        args = types.SimpleNamespace(base=srv.base, pinned=None, tier=None, rotate=False, no_browser=True)
        rc = amdx.cmd_mesh_pair(args)
        assert rc == 0
    finally:
        srv.close()

    starts = [c for c in srv.calls if c.path == "/auth/cli/start"]
    assert len(starts) == 1
    assert starts[0].body["poll_token"] is True

    polls = [c for c in srv.calls if c.path.startswith("/auth/cli/poll")]
    assert len(polls) == 1
    assert polls[0].method == "GET"
    assert polls[0].path == "/auth/cli/poll?code=dc_mesh_old"
    assert "x-cli-poll-token" not in polls[0].headers


@pytest.mark.parametrize("payload", [
    {"poll_token": "ptok_should_never_appear_in_die", "detail": "boom"},
    {"nested": {"poll_token": "ptok_should_never_appear_in_die", "ok": 1}},
    {"items": [{"poll_token": "ptok_should_never_appear_in_die"}, {"ok": 2}]},
])
def test_die_never_leaks_poll_token(payload):
    secret = "ptok_should_never_appear_in_die"
    with pytest.raises(SystemExit) as exc:
        amdx._die(500, payload, "login start")
    assert secret not in str(exc.value)


def test_login_restart_without_poll_token_stops_with_texts_3383_1(env, capsys, caplog):
    """Once a poll_token was issued in this login, a restart reply
    missing poll_token must stop with the stamped text and NEVER downgrade to GET ?code=."""
    caplog.set_level(logging.DEBUG)
    tok1 = "ptok_before_rollback_111111"
    start_n = 0

    def handle(req: RecordedReq, base: str):
        nonlocal start_n
        if req.method == "POST" and req.path == "/auth/cli/start":
            start_n += 1
            if start_n == 1:
                return 200, {
                    "code": "code_tok",
                    "user_code": "AAAA-BBBB",
                    "login_url": f"http://{base}/auth/cli/choose?code=code_tok",
                    "expires_in": 60,
                    "poll_token": tok1,
                }
            # Restart reply omits poll_token.
            return 200, {
                "code": "code_missing_after_restart",
                "user_code": "CCCC-DDDD",
                "login_url": f"http://{base}/auth/cli/choose?code=code_missing_after_restart",
                "expires_in": 60,
            }
        if req.path.startswith("/auth/cli/poll"):
            if start_n == 1:
                _assert_post_poll_wire(req, expected_code="code_tok", expected_token=tok1)
                return 404, {"error": {"code": "not_found", "message": "expired"}}
            raise AssertionError(f"must NEVER fall back to GET after poll_token was issued: {req}")
        raise AssertionError(f"unexpected request: {req}")

    srv = FakeAuthServer(handle)
    try:
        with pytest.raises(SystemExit) as exc:
            amdx.cmd_login(types.SimpleNamespace(base=srv.base, token=None, provider=None, no_browser=True))
    finally:
        srv.close()

    assert not srv.errors, srv.errors[0]
    assert str(exc.value) == (
        "a4sx: the sign-in server's reply was missing its security token, so sign-in stopped. "
        "Run `a4sx login` again."
    )
    starts = [c for c in srv.calls if c.path == "/auth/cli/start"]
    assert len(starts) == 2
    assert starts[1].body == {"replaces": "code_tok", "replaces_poll_token": tok1, "poll_token": True}
    polls = [c for c in srv.calls if c.path.startswith("/auth/cli/poll")]
    assert [(p.method, p.path) for p in polls] == [("POST", "/auth/cli/poll")]
    _assert_secret_never_leaked([tok1], capsys=capsys, caplog=caplog,
                                spawned=env.spawned, server=srv, root=env.root)


def test_login_post_poll_405_stops_with_texts_3383_1_and_never_falls_back_to_get(env, capsys, caplog):
    """Once a poll_token was issued in this login, a 405 Method Not
    Allowed on POST poll must stop with the stamped text and NEVER downgrade to GET ?code=."""
    caplog.set_level(logging.DEBUG)
    tok = "ptok_405_rollback_222222"

    def handle(req: RecordedReq, base: str):
        if req.method == "POST" and req.path == "/auth/cli/start":
            return 200, {
                "code": "code_405",
                "user_code": "M405-STOP",
                "login_url": f"http://{base}/auth/cli/choose?code=code_405",
                "expires_in": 60,
                "poll_token": tok,
            }
        if req.method == "POST" and req.path == "/auth/cli/poll":
            _assert_post_poll_wire(req, expected_code="code_405", expected_token=tok)
            return 405, {"error": {"code": "method_not_allowed", "message": "GET only"}}
        raise AssertionError(f"must NEVER fall back to GET on 405 after poll_token was issued: {req}")

    srv = FakeAuthServer(handle)
    try:
        with pytest.raises(SystemExit) as exc:
            amdx.cmd_login(types.SimpleNamespace(base=srv.base, token=None, provider=None, no_browser=True))
    finally:
        srv.close()

    assert not srv.errors, srv.errors[0]
    assert str(exc.value) == (
        "a4sx: the sign-in server's reply was missing its security token, so sign-in stopped. "
        "Run `a4sx login` again."
    )
    polls = [c for c in srv.calls if c.path.startswith("/auth/cli/poll")]
    assert [(p.method, p.path) for p in polls] == [("POST", "/auth/cli/poll")]
    _assert_secret_never_leaked([tok], capsys=capsys, caplog=caplog,
                                spawned=env.spawned, server=srv, root=env.root)


@pytest.mark.parametrize("refusal_status", [401, 403])
def test_login_post_poll_401_or_403_does_not_fall_back_to_get(env, refusal_status):
    tok = "ptok_rejected_333333"

    def handle(req: RecordedReq, base: str):
        if req.method == "POST" and req.path == "/auth/cli/poll":
            return refusal_status, {"error": {"code": "invalid_poll_token", "message": "denied"}}
        raise AssertionError(f"must not fall back to GET on {refusal_status}: {req}")

    srv = FakeAuthServer(handle)
    try:
        st, _pr = amdx._login_poll(srv.base, "code_auth_denied", tok)
        assert st == refusal_status
    finally:
        srv.close()

    assert [(c.method, c.path) for c in srv.calls] == [("POST", "/auth/cli/poll")]


def test_mesh_pairing_post_poll_405_stops_with_texts_3383_2_and_stores_nothing(
    env, monkeypatch, capsys, caplog
):
    """Once a poll_token was issued in `a4sx mesh pair`, a 405 Method Not
    Allowed on POST poll must stop with the pairing-specific stamped text, store nothing, and
    NEVER downgrade to GET ?code=."""
    caplog.set_level(logging.DEBUG)
    poll_tok = "ptok_mesh_pair_405_444444"

    def handle(req: RecordedReq, base: str):
        if req.method == "POST" and req.path == "/auth/cli/start":
            return 200, {
                "code": "dc_mesh_405",
                "user_code": "M405-PAIR",
                "login_url": f"http://{base}/auth/cli/choose?code=dc_mesh_405",
                "expires_in": 60,
                "poll_token": poll_tok,
            }
        if req.method == "POST" and req.path == "/auth/cli/poll":
            _assert_post_poll_wire(req, expected_code="dc_mesh_405", expected_token=poll_tok)
            return 405, {"error": {"code": "method_not_allowed", "message": "GET only"}}
        raise AssertionError(f"must NEVER fall back to GET on 405 after poll_token was issued: {req}")

    srv = FakeAuthServer(handle)
    try:
        monkeypatch.setenv("A4SX_BASE", f"http://{srv.base}")
        args = types.SimpleNamespace(base=srv.base, pinned=None, tier=None, rotate=False, no_browser=True)
        with pytest.raises(SystemExit) as exc:
            amdx.cmd_mesh_pair(args)
    finally:
        srv.close()

    assert not srv.errors, srv.errors[0]
    assert str(exc.value) == (
        "a4sx: the sign-in server's reply was missing its security token, so pairing stopped. "
        "Nothing was stored. Run `a4sx mesh pair` again."
    )
    polls = [c for c in srv.calls if c.path.startswith("/auth/cli/poll")]
    assert [(p.method, p.path) for p in polls] == [("POST", "/auth/cli/poll")]

    key_file = env.state / "a4sx" / "keys" / "mesh-join.key"
    assert not key_file.exists()
    assert not list(env.state.rglob("*mesh-join*"))
    assert not list(env.root.rglob("*.key"))

    _assert_secret_never_leaked([poll_tok], capsys=capsys, caplog=caplog,
                                spawned=env.spawned, server=srv, root=env.root)


def test_mesh_admin_key_post_poll_405_stops_with_texts_3383_2_and_stores_nothing(
    env, monkeypatch, capsys, caplog, tmp_path
):
    """Once a poll_token was issued in `a4sx mesh admin-key`, a 405 Method Not
    Allowed on POST poll must stop with the admin-key-specific stamped text, store nothing, and
    NEVER downgrade to GET ?code=."""
    caplog.set_level(logging.DEBUG)
    poll_tok = "ptok_mesh_admin_key_405_555555"
    mesh_id = "msh_" + "1" * 32
    out_file = tmp_path / "pnp-admin.key"

    def handle(req: RecordedReq, base: str):
        if req.method == "POST" and req.path == "/auth/cli/start":
            return 200, {
                "code": "dc_admin_405",
                "user_code": "A405-KEY",
                "login_url": f"http://{base}/auth/cli/choose?code=dc_admin_405",
                "expires_in": 60,
                "poll_token": poll_tok,
            }
        if req.method == "POST" and req.path == "/auth/cli/poll":
            _assert_post_poll_wire(req, expected_code="dc_admin_405", expected_token=poll_tok)
            return 405, {"error": {"code": "method_not_allowed", "message": "GET only"}}
        raise AssertionError(f"must NEVER fall back to GET on 405 after poll_token was issued: {req}")

    srv = FakeAuthServer(handle)
    try:
        monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
        monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: srv.base)
        monkeypatch.setattr(amdx, "_mesh_resolve_id", lambda a, ref: mesh_id)
        args = types.SimpleNamespace(
            mesh="pnp", out=str(out_file), days=None, label=None, no_browser=True
        )
        with pytest.raises(SystemExit) as exc:
            amdx.cmd_mesh_admin_key(args)
    finally:
        srv.close()

    assert not srv.errors, srv.errors[0]
    assert str(exc.value) == (
        "a4sx: the sign-in server's reply was missing its security token, so creating the admin key stopped. "
        f"Nothing was stored. Run `a4sx mesh admin-key pnp --out {out_file}` again."
    )
    polls = [c for c in srv.calls if c.path.startswith("/auth/cli/poll")]
    assert [(p.method, p.path) for p in polls] == [("POST", "/auth/cli/poll")]
    assert not out_file.exists()

    _assert_secret_never_leaked([poll_tok], capsys=capsys, caplog=caplog,
                                spawned=env.spawned, server=srv, root=env.root)
