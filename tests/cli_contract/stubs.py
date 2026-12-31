"""Loopback stub HTTP servers for attach endpoint (§41.I.2) and mesh registry contracts."""
from __future__ import annotations

import dataclasses
import http
import http.server
import json
import re
import socket
import threading
import time
from typing import Any, Callable

from tests._servers import Listener

_POLL_STEP_MAX_S = 0.05


def _reason_phrase(status: int) -> str:
    try:
        return http.HTTPStatus(status).phrase
    except ValueError:
        return "Status"


@dataclasses.dataclass
class StubHttpCall:
    method: str
    path: str
    headers: dict[str, str]
    auth: str | None
    body: Any


class StubAttachServer:
    """Loopback attach HTTP server enforcing Bearer auth, Origin rejection, and strict routing.

    Implements `/v1/status`, `/v1/peers`, `/v1/send`, and NDJSON streaming `/v1/watch`.
    Any request to an unknown path is recorded in `snapshot_unexpected()` and fails teardown.
    """

    def __init__(self, token: str = "a" * 64, *, strict_routes: bool = True):
        self.token = token
        self.strict_routes = strict_routes
        self._requests: list[StubHttpCall] = []
        self._unexpected: list[StubHttpCall] = []
        self.origin_rejected = 0
        self.auth_rejected = 0
        self.watch_conns: list[socket.socket] = []
        self.watch_status_code = 200
        self.watch_error_body: dict[str, Any] = {"error": "unbound"}
        self.status_handler: Callable[[StubHttpCall], tuple[int, dict[str, Any]]] = (
            lambda _req: (200, {"bound": True, "watching": False, "mesh": "up"})
        )
        self.peers_handler: Callable[[StubHttpCall], tuple[int, dict[str, Any]]] = (
            lambda _req: (200, {"peers": []})
        )
        self.send_handler: Callable[[StubHttpCall], tuple[int, dict[str, Any]]] = (
            lambda _req: (200, {"ok": True})
        )
        self.read_message_handler: Callable[[StubHttpCall], tuple[int, dict[str, Any]]] | None = None
        self._cond = threading.Condition()
        self._closed = False
        self._srv = Listener(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(32)
        self.port: int = int(self._srv.getsockname()[1])
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def snapshot_requests(self) -> list[StubHttpCall]:
        with self._cond:
            return list(self._requests)

    def snapshot_unexpected(self) -> list[StubHttpCall]:
        with self._cond:
            return list(self._unexpected)

    def watch_count(self) -> int:
        with self._cond:
            return len(self.watch_conns)

    def _accept_loop(self) -> None:
        while not self._closed:
            try:
                conn, _ = self._srv.accept()
            except OSError:
                return
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _send_json(self, conn: socket.socket, status: int, obj: dict[str, Any]) -> None:
        data = json.dumps(obj).encode("utf-8")
        phrase = _reason_phrase(status)
        resp = (
            f"HTTP/1.1 {status} {phrase}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(data)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + data
        try:
            conn.sendall(resp)
        except OSError:
            pass

    def _handle_client(self, conn: socket.socket) -> None:
        keep_open = False
        try:
            conn.settimeout(5.0)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf += chunk
            head, _, body = buf.partition(b"\r\n\r\n")
            lines = head.decode("iso-8859-1").split("\r\n")
            parts = lines[0].split(" ")
            method, path = parts[0], parts[1]
            headers = {k.lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:] if ":" in ln)}
            clen = int(headers.get("content-length") or "0")
            while len(body) < clen:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                body += chunk
            parsed_body = json.loads(body.decode("utf-8")) if body else None
            call = StubHttpCall(
                method=method,
                path=path,
                headers=headers,
                auth=headers.get("authorization"),
                body=parsed_body,
            )
            if "origin" in headers:
                with self._cond:
                    self.origin_rejected += 1
                    self._cond.notify_all()
                self._send_json(conn, 403, {"error": "origin_forbidden"})
                return
            if headers.get("authorization") != f"Bearer {self.token}":
                with self._cond:
                    self.auth_rejected += 1
                    self._cond.notify_all()
                self._send_json(conn, 401, {"error": "unauthorized"})
                return
            with self._cond:
                self._requests.append(call)
                self._cond.notify_all()
            if method == "GET" and path == "/v1/watch":
                if self.watch_status_code != 200:
                    self._send_json(conn, self.watch_status_code, self.watch_error_body)
                    return
                conn.settimeout(None)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\n\r\n")
                with self._cond:
                    self.watch_conns.append(conn)
                    self._cond.notify_all()
                keep_open = True
                return
            if method == "GET" and path == "/v1/status":
                st, obj = self.status_handler(call)
                self._send_json(conn, st, obj)
                return
            route = path.split("?", 1)[0]
            if method == "GET" and route == "/v1/peers":
                st, obj = self.peers_handler(call)
                self._send_json(conn, st, obj)
                return
            if method == "POST" and path == "/v1/send":
                st, obj = self.send_handler(call)
                self._send_json(conn, st, obj)
                return
            if method == "GET" and path.startswith("/v1/message/") and self.read_message_handler is not None:
                st, obj = self.read_message_handler(call)
                self._send_json(conn, st, obj)
                return
            with self._cond:
                self._unexpected.append(call)
                self._cond.notify_all()
            self._send_json(conn, 404, {"error": "not_found"})
        except OSError:
            pass
        finally:
            if not keep_open:
                try:
                    conn.close()
                except OSError:
                    pass

    def wait_for_watch(self, count: int = 1, timeout: float = 5.0) -> socket.socket:
        deadline = time.monotonic() + timeout
        with self._cond:
            while len(self.watch_conns) < count:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"Expected {count} /v1/watch connection(s), got {len(self.watch_conns)}")
                self._cond.wait(min(rem, _POLL_STEP_MAX_S))
            return self.watch_conns[count - 1]

    def push_watch(self, obj: dict[str, Any], index: int = -1) -> None:
        with self._cond:
            conn = self.watch_conns[index]
        conn.sendall((json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8"))

    def close_watch(self, index: int = -1) -> None:
        with self._cond:
            conn = self.watch_conns[index]
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            conn.close()
        except OSError:
            pass

    def close(self) -> None:
        self._closed = True
        try:
            self._srv.close()
        except OSError:
            pass
        with self._cond:
            conns = list(self.watch_conns)
        for c in conns:
            try:
                c.close()
            except OSError:
                pass

    def __enter__(self) -> StubAttachServer:
        return self

    def __exit__(self, exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()
        if exc_type is None and self.strict_routes:
            unexpected = self.snapshot_unexpected()
            assert unexpected == [], f"Unexpected attach server requests: {unexpected}"


class StubRegistryServer:
    """Loopback HTTP server mocking mesh registry endpoints with thread-safe call tracking."""

    def __init__(self, *, strict_routes: bool = True):
        self.strict_routes = strict_routes
        self._routes: list[tuple[str, str, Callable[[StubHttpCall], tuple[Any, ...]]]] = []
        self._calls: list[StubHttpCall] = []
        self._unexpected: list[StubHttpCall] = []
        self._cond = threading.Condition()
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                pass

            def _dispatch(self) -> None:
                n = int(self.headers.get("content-length") or 0)
                raw = self.rfile.read(n) if n else b""
                body = json.loads(raw.decode("utf-8")) if raw else None
                headers = {k.lower(): v for k, v in self.headers.items()}
                req = StubHttpCall(
                    method=self.command,
                    path=self.path,
                    headers=headers,
                    auth=headers.get("authorization"),
                    body=body,
                )
                with stub._cond:
                    stub._calls.append(req)
                    routes_snapshot = list(stub._routes)
                    stub._cond.notify_all()
                matched = False
                st, out, extra = 404, {"error": {"code": "not_found", "message": "No such route"}}, {}
                for method, rx, fn in routes_snapshot:
                    if method == self.command and re.fullmatch(rx, self.path):
                        res = fn(req)
                        st, out = res[0], res[1]
                        extra = res[2] if len(res) > 2 else {}
                        matched = True
                        break
                if not matched:
                    with stub._cond:
                        stub._unexpected.append(req)
                        stub._cond.notify_all()
                data = b"" if st == 204 else json.dumps(out).encode("utf-8")
                self.send_response(st, _reason_phrase(st))
                for k, v in extra.items():
                    self.send_header(k, v)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_DELETE = do_PATCH = do_PUT = _dispatch

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port: int = int(self._srv.server_address[1])
        self.base: str = f"127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._srv.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        self._thread.start()

    def on(self, method: str, path_regex: str, responder: Any) -> None:
        fn = responder if callable(responder) else (lambda _req, val=responder: val)
        with self._cond:
            self._routes.insert(0, (method, path_regex, fn))

    def snapshot_calls(self) -> list[StubHttpCall]:
        with self._cond:
            return list(self._calls)

    def snapshot_unexpected(self) -> list[StubHttpCall]:
        with self._cond:
            return list(self._unexpected)

    def paths(self, method: str | None = None) -> list[str]:
        with self._cond:
            return [c.path for c in self._calls if method is None or c.method == method]

    def wait_for_call(self, predicate: Callable[[StubHttpCall], bool], timeout: float = 5.0) -> StubHttpCall:
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                for c in self._calls:
                    if predicate(c):
                        return c
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("Timed out waiting for expected registry HTTP call")
                self._cond.wait(min(rem, _POLL_STEP_MAX_S))

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()

    def __enter__(self) -> StubRegistryServer:
        return self

    def __exit__(self, exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()
        if exc_type is None and self.strict_routes:
            unexpected = self.snapshot_unexpected()
            assert unexpected == [], f"Unexpected registry server requests: {unexpected}"
