"""Tests for cli/amdx.py, more repairs of 1.1.1: part 2."""
from __future__ import annotations

import argparse
import ast
import base64
import builtins
import http.server
import io
import json
import pathlib
import socket
import threading
import types

import pytest

from tests._builders import load_python_module

REPO = pathlib.Path(__file__).resolve().parents[1]
CLI = REPO / "cli" / "amdx.py"
amdx = load_python_module(CLI, "amdx_gr_r2_cli_02", cache=False)


# --- 1. _numbered_pick rejects 0 / negative indices ---

class _FakeTTY(io.StringIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


@pytest.mark.parametrize("choice", ["0", "-1", "-2", "3", "abc"])
def test_numbered_pick_rejects_out_of_range_and_non_positive(monkeypatch, choice):
    orig_open = builtins.open
    monkeypatch.setattr(
        builtins,
        "open",
        lambda *a, **kw: _FakeTTY(choice + "\n") if a and a[0] in ("/dev/tty", "CON") else orig_open(*a, **kw),
    )
    rows = [{"id": "first"}, {"id": "second"}]
    with pytest.raises(SystemExit, match="invalid selection"):
        amdx._numbered_pick(rows)


def test_numbered_pick_accepts_valid_1_based_indices(monkeypatch):
    orig_open = builtins.open
    monkeypatch.setattr(
        builtins,
        "open",
        lambda *a, **kw: _FakeTTY("2\n") if a and a[0] in ("/dev/tty", "CON") else orig_open(*a, **kw),
    )
    rows = [{"id": "first"}, {"id": "second"}]
    assert amdx._numbered_pick(rows) == {"id": "second"}


# --- 2. _fuzzy_pick closes /dev/tty handles when _dev is None ---

def test_fuzzy_pick_closes_tty_handles_on_tcgetattr_error(monkeypatch):
    opened: list[object] = []

    class _FakeStream:
        def __init__(self, mode):
            self.mode = mode
            self.closed = False

        def fileno(self):
            return 99

        def close(self):
            self.closed = True

    def fake_open(path, *a, **kw):
        if path == "/dev/tty":
            s = _FakeStream(a[0] if a else "r")
            opened.append(s)
            return s
        return orig_open(path, *a, **kw)

    orig_open = builtins.open
    monkeypatch.setattr(builtins, "open", fake_open)
    import termios
    monkeypatch.setattr(termios, "tcgetattr", lambda _fd: (_ for _ in ()).throw(termios.error("not a tty")))
    monkeypatch.setattr(amdx, "_numbered_pick", lambda rows: rows[0])

    assert amdx._fuzzy_pick([{"id": "only"}]) == {"id": "only"}
    assert len(opened) == 2
    assert all(s.closed for s in opened), "both /dev/tty handles must be closed on tcgetattr error"


def test_fuzzy_pick_closes_tty_handles_on_return(monkeypatch):
    opened: list[object] = []

    class _FakeIn:
        def __init__(self):
            self.closed = False

        def fileno(self):
            return 99

        def read(self, _n):
            return b"\r"

        def close(self):
            self.closed = True

    class _FakeOut:
        def __init__(self):
            self.closed = False

        def write(self, _s):
            return 0

        def flush(self):
            pass

        def close(self):
            self.closed = True

    def fake_open(path, *a, **kw):
        if path == "/dev/tty":
            s = _FakeIn() if (a and "b" in a[0]) else _FakeOut()
            opened.append(s)
            return s
        return orig_open(path, *a, **kw)

    orig_open = builtins.open
    monkeypatch.setattr(builtins, "open", fake_open)
    import termios, tty as _tty
    monkeypatch.setattr(termios, "tcgetattr", lambda _fd: [])
    monkeypatch.setattr(termios, "tcsetattr", lambda *_a: None)
    monkeypatch.setattr(_tty, "setraw", lambda _fd: None)

    assert amdx._fuzzy_pick([{"id": "only"}]) == {"id": "only"}
    assert len(opened) == 2
    assert all(s.closed for s in opened), "both /dev/tty handles must be closed on return"


# --- 3. _craft_guard & cmd_craft handle malformed JSONL gracefully ---

def test_craft_guard_handles_non_dict_records_and_unhashable_ids():
    records = [
        123,
        "text",
        None,
        {"message": "not-a-dict"},
        {"message": {"content": [
            {"type": "tool_use", "id": {"bad": 1}},
            {"type": "tool_use", "id": ["bad"]},
            {"type": "tool_result", "tool_use_id": {"bad": 1}},
            {"type": "tool_use", "id": "u1", "name": "ok"},
        ]}},
        {"message": {"content": [
            {"type": "tool_result", "tool_use_id": "u1", "content": "done"},
        ]}},
    ]
    out, rep = amdx._craft_guard(records)
    assert len(out) == 3
    assert rep["tool_use"] == 2
    assert rep["tool_result"] == 1


def test_cmd_craft_skips_non_dict_jsonl_lines(monkeypatch, tmp_path):
    src = tmp_path / "src.jsonl"
    src.write_text(
        "123\n"
        "\"hello\"\n"
        "[]\n"
        + json.dumps({"sessionId": "old-sid", "uuid": "u1", "parentUuid": None,
                      "message": {"role": "user", "content": [{"type": "text", "text": "hi"}]}})
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(amdx, "CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "example.test"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
    monkeypatch.setattr(amdx, "_push_upload", lambda *_a, **_kw: (200, {"collection": "c1"}))
    args = argparse.Namespace(sources=[str(src)], label=None, title=None, into=None, parent=None)
    assert amdx.cmd_craft(args) == 0


# --- 4. No bare unclosed open(...) calls in slice-2 helpers ---

@pytest.mark.parametrize("fn_name", ["_browser_wsl", "cmd_craft", "_read_routers_cache", "_recorded_router"])
def test_no_bare_open_calls_in_helpers(fn_name):
    tree = ast.parse(CLI.read_text(encoding="utf-8"))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == fn_name)
    with_opens: set[int] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.With):
            for item in node.items:
                for sub in ast.walk(item.context_expr):
                    if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "open":
                        with_opens.add(id(sub))
    bare = [
        node.lineno
        for node in ast.walk(fn)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "open"
        and id(node) not in with_opens
    ]
    assert bare == [], f"{fn_name} has unclosed open() calls at lines {bare}"


# --- 5. URL-encoding of cid / tenant path and query parameters ---

def test_http_paths_and_queries_are_url_encoded(monkeypatch, tmp_path):
    seen: list[tuple[str, str]] = []

    def fake_http(method, _base, path, **_kw):
        seen.append((method, path))
        if path.startswith("/library/fetch"):
            payload = base64.b64encode(
                (json.dumps({"sessionId": "sid1"}) + "\n").encode()
            ).decode()
            return 200, {"members": [{"kind": "session", "id": "m1",
                                      "files": [{"path": "s.jsonl", "content_b64": payload}]}]}
        return 200, {"ok": True}

    monkeypatch.setattr(amdx, "_http", fake_http)
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "example.test"})
    monkeypatch.setattr(amdx, "_load_session", lambda: "tok")
    monkeypatch.setattr(amdx, "_resolve_lib_or_acquire", lambda *_a, **_kw: {"id": "a&b#c/d"})
    monkeypatch.setattr(amdx, "_list_sessions", lambda *_a: [{"id": "a&b#c/d"}])
    monkeypatch.setattr(amdx, "CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(amdx, "_later_forget", lambda *_a: None)
    monkeypatch.setattr(amdx, "_router_open_for", lambda *_a: True)

    amdx._router_token_call("example.test", "tok", "t/1?x=2")
    amdx.cmd_router_config(argparse.Namespace(
        tenant="t/1?x=2", route="openrouter", model="m1", key="k1", key_file=None, secret_name=None
    ))
    amdx.cmd_fetch(argparse.Namespace(name="x", session=None))
    amdx._fetch_session_bytes("example.test", "tok", "x")
    amdx.cmd_delete(argparse.Namespace(name="a&b#c/d"))

    assert seen == [
        ("POST", "/library/router-token/t%2F1%3Fx%3D2"),
        ("POST", "/library/router-config/t%2F1%3Fx%3D2"),
        ("GET", "/library/fetch?cid=a%26b%23c%2Fd"),
        ("GET", "/library/fetch?cid=a%26b%23c%2Fd"),
        ("DELETE", "/library/session/a%26b%23c%2Fd"),
    ]


# --- 6. _token_stats / _token_stats_file ignore negative token counts ---

def test_token_stats_ignores_negative_usage_counts(tmp_path):
    line = json.dumps({"usage": {"input_tokens": -500, "cache_read_input_tokens": -10, "output_tokens": -7}}) + "\n"
    f = tmp_path / "s.jsonl"
    f.write_text(line, encoding="utf-8")
    want = {"turns": 1, "current": 0, "peak": 0, "output": 0,
            "has_usage": True, "est_tokens": None, "bytes": len(line.encode("utf-8"))}
    assert amdx._token_stats(line) == want
    assert amdx._token_stats_file(str(f), str(f)) == want


# --- 7. _read_body validates Content-Length / chunk framing for all proxy kinds ---

def _raw_request(port: int, payload: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        s.settimeout(2)
        chunks = []
        while True:
            try:
                data = s.recv(4096)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def _start_dummy_upstream():
    seen: list[bytes] = []

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            n = int(self.headers.get("content-length") or 0)
            seen.append(self.rfile.read(n))
            out = b'{"ok":true}'
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, seen


@pytest.mark.parametrize("raw_body_hdr", [
    b"Content-Length: -1\r\n\r\n{}",
    b"Content-Length: abc\r\n\r\n{}",
    b"Transfer-Encoding: chunked\r\n\r\n-10\r\nhello\r\n0\r\n\r\n",
    b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
    b"Transfer-Encoding: chunked\r\n\r\n   \r\n5\r\nhello\r\n0\r\n\r\n",
])
def test_rproxy_rejects_malformed_framing_when_limit_is_none(raw_body_hdr):
    up, seen = _start_dummy_upstream()
    srv, port, secret = amdx.start_reasoning_proxy(
        f"http://127.0.0.1:{up.server_address[1]}", "k", [], kind="anthropic"
    )
    try:
        req = (
            f"POST /v1/messages HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"x-api-key: {secret}\r\n"
            f"Connection: close\r\n"
        ).encode() + raw_body_hdr
        resp = _raw_request(port, req)
        assert resp.startswith(b"HTTP/1.1 400 "), resp[:120]
        assert seen == [], "malformed request must not be forwarded upstream"
    finally:
        srv.shutdown()
        srv.server_close()
        up.shutdown()
        up.server_close()


def test_rproxy_gemini_rejects_blank_chunk_size_line():
    up, seen = _start_dummy_upstream()
    srv, port, secret = amdx.start_reasoning_proxy(
        f"http://127.0.0.1:{up.server_address[1]}", "k", [], kind="gemini", pin_model="gemini-2.5-flash"
    )
    try:
        req = (
            f"POST /v1beta/models/m:generateContent HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"x-goog-api-key: {secret}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Connection: close\r\n\r\n"
            f"   \r\n5\r\nhello\r\n0\r\n\r\n"
        ).encode()
        resp = _raw_request(port, req)
        assert resp.startswith(b"HTTP/1.1 400 "), resp[:120]
        assert seen == [], "blank chunk-size line must not truncate and forward upstream"
    finally:
        srv.shutdown()
        srv.server_close()
        up.shutdown()
        up.server_close()
