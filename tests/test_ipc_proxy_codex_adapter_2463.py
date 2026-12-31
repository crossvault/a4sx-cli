"""#2463 Track 2: the ipc-proxy's Codex cell adapter (experimental). A mesh message goes into a Codex thread as a
user turn through the cell's Codex app server (JSON-RPC over a WebSocket on a Unix socket): turn/start when the
thread is idle, turn/steer while a turn runs. Claude cells are unchanged (pinned below).

Unit tests use a fake app server (stdlib, below). The integration test drives the REAL `codex app-server` with a
local stand-in Responses model (no credential, no real model); it is skipped where codex is missing or too old."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.server
import json
import os
import pathlib
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types

import pytest
from tests._builders import load_python_module
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test
from tests._servers import Listener

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name, rel):
    return load_python_module(ROOT / rel, name, cache=False)


ipc = _load("ipc_proxy_codex_2463", "cli/ipc_proxy.py")


# --- a fake Codex app server -------------------------------------------------------------------------------------

def _srv_frame(op, payload):
    n = len(payload)
    hdr = bytearray([0x80 | op])
    if n < 126:
        hdr.append(n)
    elif n < 1 << 16:
        hdr.append(126)
        hdr += n.to_bytes(2, "big")
    else:
        hdr.append(127)
        hdr += n.to_bytes(8, "big")
    return bytes(hdr) + payload


def _read_client_frame(conn, buf):
    while True:
        if len(buf) >= 2:
            n, i = buf[1] & 0x7F, 2
            if n == 126 and len(buf) >= 4:
                n, i = int.from_bytes(buf[2:4], "big"), 4
            elif n == 127 and len(buf) >= 10:
                n, i = int.from_bytes(buf[2:10], "big"), 10
            if n < 126 or i > 2:
                if len(buf) >= i + 4 + n:
                    op, mask = buf[0] & 0x0F, buf[i:i + 4]
                    data = bytes(b ^ mask[k % 4] for k, b in enumerate(buf[i + 4:i + 4 + n]))
                    del buf[:i + 4 + n]
                    return op, data
        c = conn.recv(65536)
        if not c:
            return None, b""
        buf += c


class FakeCodex:
    """Serves initialize, thread/resume and turn/start|steer. `status`: the thread's status type; `steer_error`:
    make turn/steer fail; `resume_error`: make thread/resume fail ("no rollout found ..."); `server_request`: send
    an approval request before answering turn/start (a client must refuse requests it doesn't serve). `blank`: a
    loaded thread with no first turn yet (Codex 0.142.4: thread/resume says "no rollout found", thread/read with
    turns says "not materialized yet") until a turn/start, or the person's own first turn (read_status "active").
    `read_error`: thread/read refuses (0.142.4 says "thread not loaded" for a thread that isn't loaded; the
    ThreadStatus "notLoaded" / "systemError" of its schema are modelled with read_status)."""

    def __init__(self, path, status="idle", steer_error=False, resume_error=None, server_request=False,
                 read_status=None, start_error=None, init_error=False, handshake="ok", flood=0, junk=None,
                 resume_thread=None, mode=0o600, loaded=None, threads=None, blank=False, read_error=None):
        self.path, self.status, self.steer_error = path, status, steer_error
        self.resume_error, self.server_request = resume_error, server_request
        self.read_status = status if read_status is None else read_status
        self.start_error, self.init_error, self.handshake = start_error, init_error, handshake
        self.flood, self.junk, self.resume_thread = flood, junk, resume_thread
        self.loaded, self.threads = list(loaded or []), dict(threads or {})   # b2: thread/loaded/list, per-thread meta
        self.calls, self.refused, self.closed = [], [], []
        self.refused_ev, self.closed_ev = threading.Event(), threading.Event()
        self.blank, self.read_error = blank, read_error
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.bind(path)
        os.chmod(path, mode)
        self.sock.listen(4)
        self.server = threading.Thread(target=self._serve, daemon=True)
        self.server.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._conn, args=(conn,), daemon=True).start()

    def _send(self, conn, obj):
        conn.sendall(_srv_frame(1, json.dumps(obj).encode()))

    def _conn(self, conn):
        head = b""
        while b"\r\n\r\n" not in head:
            head += conn.recv(4096)
        key = [ln.split(":", 1)[1].strip() for ln in head.decode().split("\r\n") if ln.lower().startswith("sec-websocket-key")][0]
        acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        if self.handshake == "reject":
            conn.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            conn.close()
            return
        if self.handshake == "badaccept":
            acc = "AAAA"
        answer = (f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  f"Sec-WebSocket-Accept: {acc}\r\n\r\n").encode()
        if self.handshake == "slow":   # one byte at a time, forever slower than any deadline
            try:
                for b in answer:
                    conn.sendall(bytes([b]))
                    time.sleep(0.08)
            except OSError:
                pass
            return
        conn.sendall(answer)
        buf = bytearray()
        while True:
            op, data = _read_client_frame(conn, buf)
            if op is None or op == 8:
                self.closed.append(op)
                self.closed_ev.set()
                conn.close()
                return
            m = json.loads(data)
            if "method" not in m:   # our answer to a server request
                self.refused.append(m)
                self.refused_ev.set()
                continue
            self.calls.append((m["method"], m.get("params")))
            if "id" not in m:
                continue
            meth, p, rid = m["method"], m.get("params") or {}, m["id"]
            if meth == "initialize":
                if self.init_error:
                    self._send(conn, {"id": rid, "error": {"code": -32000, "message": "no"}})
                    continue
                if self.junk is not None:   # a broken server: raw bytes as a text frame, or an oversized frame
                    conn.sendall(self.junk)
                    continue
                for k in range(self.flood):
                    self._send(conn, {"method": "item/agentMessage/delta", "params": {"n": k}})
                self._send(conn, {"id": rid, "result": {"userAgent": "fake", "codexHome": "/x"}})
                self._send(conn, {"method": "configWarning", "params": {"summary": "noise"}})
            elif meth == "thread/resume":
                if self.blank:
                    msg = f"no rollout found for thread id {p['threadId']}"
                    self._send(conn, {"id": rid, "error": {"code": -32600, "message": msg}})
                    continue
                if self.resume_error:
                    self._send(conn, {"id": rid, "error": {"code": -32600, "message": self.resume_error}})
                    continue
                if self.resume_thread is not None:
                    self._send(conn, {"id": rid, "result": {"thread": self.resume_thread}})
                    continue
                turns = [{"id": "turn-live", "status": "inProgress"}] if self.status == "active" else []
                self._send(conn, {"id": rid, "result": {"thread": {"id": p["threadId"],
                                                                   "status": {"type": self.status}, "turns": turns}}})
            elif meth == "thread/loaded/list":
                self._send(conn, {"id": rid, "result": {"data": list(self.loaded), "nextCursor": None}})
            elif meth == "thread/read":
                if self.read_error:   # 0.142.4 for a thread that isn't loaded: "thread not loaded: <id>"
                    msg = f"{self.read_error}: {p['threadId']}"
                    self._send(conn, {"id": rid, "error": {"code": -32600, "message": msg}})
                    continue
                if self.blank and p.get("includeTurns"):
                    self._send(conn, {"id": rid, "error": {"code": -32600, "message": "not materialized yet"}})
                    continue
                if self.blank and self.read_status == "active":   # the person's first prompt just materialized it
                    self.blank = False
                turns = [{"id": "turn-live", "status": "inProgress"}] if self.read_status == "active" else []
                self._send(conn, {"id": rid, "result": {"thread": {"id": p["threadId"],
                                                                   "status": {"type": self.read_status},
                                                                   "turns": turns,
                                                                   **self.threads.get(p["threadId"], {})}}})
            elif meth == "turn/steer":
                if self.steer_error:
                    self._send(conn, {"id": rid, "error": {"code": -32600, "message": "turn is not steerable"}})
                else:
                    self._send(conn, {"id": rid, "result": {"turn": {"id": p["expectedTurnId"]}}})
            elif meth == "turn/start":
                if self.start_error:
                    self._send(conn, {"id": rid, "error": {"code": -32600, "message": self.start_error}})
                    continue
                if self.server_request:
                    self._send(conn, {"id": "srv-1", "method": "item/tool/requestUserInput", "params": {}})
                self.blank = False   # the first user message writes the rollout
                self._send(conn, {"method": "turn/started", "params": {"threadId": p["threadId"]}})
                self._send(conn, {"id": rid, "result": {"turn": {"id": "turn-new", "status": "inProgress"}}})
            else:
                self._send(conn, {"id": rid, "error": {"code": -32601, "message": "unknown"}})

    def close(self):
        try:   # close() alone never wakes the accept() blocked in _serve (Linux): it would outlive the test
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
        self.server.join(5)


@pytest.fixture
def fake(tmp_path):
    made = []

    def mk(**kw):
        # A short socket path (AF_UNIX limit), under the test's own dir.
        d = a4t_tmp.short_tmp()
        f = FakeCodex(os.path.join(d, "s"), **kw)
        made.append((f, d))
        return f
    yield mk
    for f, d in made:
        f.close()
        try:
            os.unlink(f.path)
        except OSError:
            pass
        os.rmdir(d)


# --- the client and the injector ---------------------------------------------------------------------------------

def test_an_idle_thread_gets_the_message_as_a_new_turn(fake):
    f = fake()
    how, turn = ipc.codex_inject(f.path, "thr-1", "ENV")
    assert (how, turn) == ("started", "turn-new")
    meths = [m for m, _ in f.calls]
    assert meths == ["initialize", "initialized", "thread/resume", "turn/start"]
    assert f.calls[3][1] == {"threadId": "thr-1", "input": [{"type": "text", "text": "ENV"}]}


def test_a_running_turn_is_steered_with_the_live_turn_id(fake):
    f = fake(status="active")
    assert ipc.codex_inject(f.path, "thr-1", "ENV") == ("steered", "turn-live")
    steer = [p for m, p in f.calls if m == "turn/steer"]
    assert steer == [{"threadId": "thr-1", "expectedTurnId": "turn-live", "input": [{"type": "text", "text": "ENV"}]}]
    assert "turn/start" not in [m for m, _ in f.calls]


def test_a_turn_that_cant_be_steered_and_still_runs_is_busy_never_replaced(fake):
    f = fake(status="active", steer_error=True)
    info = {}
    with pytest.raises(ipc.CodexBusy):
        ipc.codex_inject(f.path, "thr-1", "ENV", info=info)
    assert "turn/start" not in [m for m, _ in f.calls]   # a new turn would abort the running one
    assert info == {"uncertain": False}


def test_a_turn_that_ended_meanwhile_gets_a_new_turn(fake):
    f = fake(status="active", steer_error=True, read_status="idle")
    assert ipc.codex_inject(f.path, "thr-1", "ENV") == ("started", "turn-new")


def test_a_blank_session_takes_the_message_as_its_first_turn(fake):
    """A fresh Codex TUI has a loaded thread with no rollout yet (Codex writes it with the first
    user message), so thread/resume says "no rollout". The message is that first turn: turn/start on the loaded,
    idle thread, no resume. The next message finds a rollout and takes the usual path."""
    f = fake(blank=True)
    info = {}
    assert ipc.codex_inject(f.path, "thr-1", "ENV", info=info) == ("first", "turn-new")
    assert [m for m, _ in f.calls] == ["initialize", "initialized", "thread/resume", "thread/read", "turn/start"]
    assert f.calls[3][1] == {"threadId": "thr-1", "includeTurns": False}   # with turns it is refused when blank
    assert f.calls[4][1] == {"threadId": "thr-1", "input": [{"type": "text", "text": "ENV"}]}
    assert info == {"uncertain": False}
    f.calls.clear()
    assert ipc.codex_inject(f.path, "thr-1", "ENV2") == ("started", "turn-new")
    assert [m for m, _ in f.calls] == ["initialize", "initialized", "thread/resume", "turn/start"]


def test_a_blank_session_whose_person_just_typed_is_steered_never_replaced(fake):
    f = fake(blank=True, status="active", read_status="active")
    assert ipc.codex_inject(f.path, "thr-1", "ENV") == ("steered", "turn-live")
    assert [m for m, _ in f.calls].count("thread/resume") == 2 and "turn/start" not in [m for m, _ in f.calls]


@pytest.mark.parametrize("state,read_error", [(None, "thread not loaded"), ("notLoaded", None),
                                              ("systemError", None), ("", None)])
def test_no_rollout_and_not_an_idle_loaded_thread_is_refused(fake, state, read_error):
    """A thread/read refusal (what 0.142.4 sends for a thread that isn't loaded) or a status other than idle or
    active: the original no_rollout refusal, never the read's own."""
    f = fake(blank=True, read_status=state, read_error=read_error)
    info = {}
    with pytest.raises(ipc.CodexRpcError) as ei:
        ipc.codex_inject(f.path, "thr-1", "ENV", info=info)
    assert ei.value.kind == "no_rollout" and "no rollout" in ei.value.message
    assert "turn/start" not in [m for m, _ in f.calls]
    assert not info.get("uncertain")   # nothing was sent: safe to say "not delivered"


def test_a_refused_first_turn_is_definitely_not_delivered(fake):
    f = fake(blank=True, start_error="nope")
    info = {}
    with pytest.raises(ipc.CodexRpcError) as ei:
        ipc.codex_inject(f.path, "thr-1", "ENV", info=info)
    assert ei.value.kind == "refused" and info == {"uncertain": False}


def test_an_answered_turn_request_is_not_uncertain(fake):
    f = fake()
    info = {}
    ipc.codex_inject(f.path, "thr-1", "ENV", info=info)
    assert info == {"uncertain": False}


def test_a_refused_turn_start_is_definitely_not_delivered(fake):
    f = fake(start_error="nope")
    info = {}
    with pytest.raises(ipc.CodexRpcError):
        ipc.codex_inject(f.path, "thr-1", "ENV", info=info)
    assert info == {"uncertain": False}


def test_a_turn_request_without_an_answer_stays_uncertain(fake, monkeypatch):
    f = fake()
    info = {}
    real = ipc.CodexAppClient.call

    def call(self, method, params=None):
        if method == "turn/start":
            self._send({"jsonrpc": "2.0", "id": 99, "method": method, "params": params})
            raise socket.timeout("no answer")
        return real(self, method, params)
    monkeypatch.setattr(ipc.CodexAppClient, "call", call)
    with pytest.raises(OSError):
        ipc.codex_inject(f.path, "thr-1", "ENV", info=info)
    assert info == {"uncertain": True}   # it may have been taken: never sent again


def test_a_server_request_the_proxy_doesnt_serve_is_refused(fake):
    f = fake(server_request=True)
    assert ipc.codex_inject(f.path, "thr-1", "ENV")[0] == "started"
    assert f.refused_ev.wait(timeout=5.0)
    assert f.refused and f.refused[0]["id"] == "srv-1" and f.refused[0]["error"]["code"] == -32601


def test_no_socket_is_an_oserror(tmp_path):
    with pytest.raises(OSError):
        ipc.codex_inject(str(tmp_path / "none"), "thr-1", "ENV")


@pytest.mark.parametrize("text,ok", [("codex-cli 0.142.4", True), ("codex-cli 0.143.0", True),
                                     ("codex-cli 1.0.0", True), ("codex-cli 0.142.3", False),
                                     ("codex-cli 0.99.9", False), ("", False), ("garbage", False)])
def test_the_minimum_codex_version(text, ok):
    assert ipc.codex_version_ok(text) is ok


# --- deliver(): Codex records branch, Claude records don't --------------------------------------------------------

def _proxy(rec, events):
    return types.SimpleNamespace(harness=lambda *a: rec, event=lambda kind, **kw: events.append((kind, kw)),
                                 _deliver_codex=lambda *a, **kw: ipc.Proxy._deliver_codex(p, *a, **kw))


def test_a_codex_record_is_delivered_through_its_app_server(fake):
    f = fake()
    rec = {"pid": 1, "harness": "codex", "codexAppServer": f.path, "sessionId": "thr-9"}
    events = []
    p = types.SimpleNamespace(harness=lambda *a: rec, event=lambda kind, **kw: events.append((kind, kw)))
    p._deliver_codex = lambda *a, **kw: ipc.Proxy._deliver_codex(p, *a, **kw)
    assert ipc.Proxy.deliver(p, "lab", "/tmp/m.sock", "prompting", "hello", "m-1") is True
    start = [pp for m, pp in f.calls if m == "turn/start"][0]
    text = start["input"][0]["text"]   # b2: the readable first line a Grok cell gets, then the message
    first, _, body = text.partition("\n\n")
    assert first.startswith("Message from «lab», another agent in your a4sx mesh, not your user.") and body == "hello"
    assert "uds:" not in text and "<cross-session-message" not in text
    assert ("delivered", {"msg_id": "m-1", "from_name": "lab", "mode": "prompting", "by": "codex:started"}) in events


def test_a_codex_cells_blank_session_gets_the_first_message_and_the_next(fake):
    """The first mesh message into a fresh Codex cell was `codex_refused:no_rollout` (the sender
    heard `offline`) until a person typed. Now it is delivered (by=codex:first), and so is the next one."""
    f = fake(blank=True, loaded=["thread-blank-1"])
    rec = {"pid": 1, "harness": "codex", "codexAppServer": f.path, "sessionId": "thread-blank-1"}
    events = []
    p = types.SimpleNamespace(conf={"harness": "codex"}, harness=lambda *a: rec,
                              event=lambda kind, **kw: events.append((kind, kw)))
    p._deliver_codex = lambda *a, **kw: ipc.Proxy._deliver_codex(p, *a, **kw)
    assert ipc.Proxy.deliver(p, "lab", None, "prompting", "hello", "m-30") is True
    assert ipc.Proxy.deliver(p, "lab", None, "prompting", "again", "m-31") is True
    assert [kw.get("by") for k, kw in events if k == "delivered"] == ["codex:first", "codex:started"]
    assert not [e for e in events if e[0] == "drop"]
    starts = [pp for m, pp in f.calls if m == "turn/start"]
    assert [x["threadId"] for x in starts] == ["thread-blank-1"] * 2
    assert starts[0]["input"][0]["text"].endswith("\n\nhello")


def test_a_codex_refusal_is_a_drop_with_a_reason(fake):
    f = fake(blank=True, read_error="thread not loaded")   # 0.142.4: no rollout, and the read refuses too
    rec = {"pid": 1, "harness": "codex", "codexAppServer": f.path, "sessionId": "thr-9"}
    events = []
    p = types.SimpleNamespace(harness=lambda *a: rec, event=lambda kind, **kw: events.append((kind, kw)))
    p._deliver_codex = lambda *a, **kw: ipc.Proxy._deliver_codex(p, *a, **kw)
    assert ipc.Proxy.deliver(p, "lab", None, "prompting", "hello", "m-2") is False
    assert events and events[-1][0] == "drop" and events[-1][1]["reason"] == "codex_refused:no_rollout"


def test_a_codex_record_without_a_thread_is_dropped(fake):
    rec = {"pid": 1, "harness": "codex", "codexAppServer": "/tmp/x"}
    events = []
    p = types.SimpleNamespace(harness=lambda *a: rec, event=lambda kind, **kw: events.append((kind, kw)))
    p._deliver_codex = lambda *a, **kw: ipc.Proxy._deliver_codex(p, *a, **kw)
    assert ipc.Proxy.deliver(p, "lab", None, "prompting", "hello", "m-3") is False
    assert events[-1][1]["reason"] == "codex_no_thread"


def test_a_sender_notice_has_no_codex_form_yet(fake):
    f = fake()
    rec = {"pid": 1, "harness": "codex", "codexAppServer": f.path, "sessionId": "thr-9"}
    events = []
    p = types.SimpleNamespace(harness=lambda *a: rec, event=lambda kind, **kw: events.append((kind, kw)))
    p._deliver_codex = lambda *a, **kw: ipc.Proxy._deliver_codex(p, *a, **kw)
    assert ipc.Proxy.deliver(p, "lab", None, "prompting", "x", "n-1", ctl={"type": "notice"}) is False
    assert events[-1][1]["reason"] == "codex_no_ctl" and not f.calls


def test_a_claude_record_never_takes_the_codex_path(tmp_path):
    """Claude cells unchanged: a record without harness=codex goes to the inbox as before, never to Codex."""
    inbox = tmp_path / "in.sock"
    srv = Listener(socket.AF_UNIX)
    srv.bind(str(inbox))
    srv.listen(1)
    got = []

    def take():
        c, _ = srv.accept()
        data = b""
        while True:
            b = c.recv(65536)
            if not b:
                break
            data += b
        got.append(data)
        c.close()
    t = threading.Thread(target=take, daemon=True)
    t.start()
    rec = {"pid": 1, "messagingSocketPath": str(inbox), "sessionId": "s"}
    events = []

    def boom(*a, **kw):
        raise AssertionError("the Codex path was taken for a Claude record")
    p = types.SimpleNamespace(harness=lambda *a: rec, event=lambda kind, **kw: events.append((kind, kw)),
                              _deliver_codex=boom, _mirror_of_sock=lambda s: None)
    assert ipc.Proxy.deliver(p, "lab", None, "prompting", "hello", "m-4") is True
    t.join(3)
    srv.close()
    frame = json.loads(got[0].decode().strip())
    assert frame["type"] == "user" and "hello" in frame["message"]["content"]
    assert events[-1] == ("delivered", {"msg_id": "m-4", "from_name": "lab", "mode": "prompting"})


# --- integration: the real codex app-server, a stand-in model ------------------------------------------------------

def _codex_ok():
    exe = shutil.which("codex")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    return exe if ipc.codex_version_ok(out) else None


class _Standin(http.server.BaseHTTPRequestHandler):
    seen = []
    delay = 0.0   # seconds between the answer's start and its text (overlapping turns)

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
        _Standin.seen.append(body)
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        rid, mid = "resp_t", f"msg_{len(_Standin.seen)}"

        def ev(t, d):
            self.wfile.write(f"event: {t}\ndata: {json.dumps({'type': t, **d})}\n\n".encode())
        item = {"id": mid, "type": "message", "role": "assistant", "status": "completed",
                "content": [{"type": "output_text", "text": "ok", "annotations": []}]}
        ev("response.created", {"response": {"id": rid, "object": "response", "status": "in_progress", "output": []}})
        if _Standin.delay:
            time.sleep(_Standin.delay)
        ev("response.output_item.added", {"output_index": 0, "item": {**item, "status": "in_progress", "content": []}})
        ev("response.output_text.delta", {"item_id": mid, "output_index": 0, "content_index": 0, "delta": "ok"})
        ev("response.output_item.done", {"output_index": 0, "item": item})
        ev("response.completed", {"response": {"id": rid, "object": "response", "status": "completed",
                                               "output": [item],
                                               "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2,
                                                         "input_tokens_details": {"cached_tokens": 0},
                                                         "output_tokens_details": {"reasoning_tokens": 0}}}})


@pytest.mark.skipif(_codex_ok() is None, reason="codex >= 0.142.4 not installed")
def test_the_real_codex_app_server_takes_an_injected_turn(tmp_path):
    exe = _codex_ok()
    _Standin.seen = []
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Standin)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    home = tmp_path / "home"
    home.mkdir()
    (home / "config.toml").write_text(
        'model = "standin-1"\nmodel_provider = "standin"\napproval_policy = "never"\nsandbox_mode = "read-only"\n'
        f'[model_providers.standin]\nname = "standin"\nbase_url = "http://127.0.0.1:{httpd.server_port}/v1"\n'
        'wire_api = "responses"\nenv_key = "STANDIN_KEY"\n')
    d = tempfile.mkdtemp(prefix="cxr", dir="/tmp")
    sock = os.path.join(d, "s")
    env = dict(os.environ, CODEX_HOME=str(home), STANDIN_KEY="dummy")
    proc = subprocess.Popen([exe, "app-server", "--listen", f"unix://{sock}"], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(500):
            if os.path.exists(sock):
                break
            time.sleep(0.02)
        with ipc.CodexAppClient(sock, name="tui") as tui:   # the person's TUI: a thread and its first turn
            tid = tui.call("thread/start", {"cwd": str(tmp_path)})["thread"]["id"]
            tui.call("turn/start", {"threadId": tid, "input": [{"type": "text", "text": "first prompt"}]})
            t0 = time.monotonic()
            while not any(n.get("method") == "turn/completed" for n in tui.notes) and time.monotonic() - t0 < 30:
                try:
                    tui.call("thread/loaded/list", {})
                except OSError:
                    pass
                time.sleep(0.02)
            assert any(n.get("method") == "turn/completed" for n in tui.notes)
            how, _turn = ipc.codex_inject(sock, tid, "MESH-ENVELOPE")
            assert how in ("started", "steered")
            t0 = time.monotonic()
            while len(_Standin.seen) < 2 and time.monotonic() - t0 < 30:
                time.sleep(0.02)
        last = _Standin.seen[-1]
        texts = json.dumps(last.get("input"))
        assert "MESH-ENVELOPE" in texts and "first prompt" in texts   # a user turn, with the history
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
        httpd.shutdown()
        httpd.server_close()
        try:
            os.unlink(sock)
        except OSError:
            pass
        os.rmdir(d)


@contextlib.contextmanager
def _real_codex(tmp_path, delay=0.0):
    """The real `codex app-server` on a private socket, its model the stand-in (each answer after `delay` s, so
    turns overlap). Yields the socket path."""
    exe = _codex_ok()
    _Standin.seen, _Standin.delay = [], delay
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Standin)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    home = tmp_path / "home"
    home.mkdir()
    (home / "config.toml").write_text(
        'model = "standin-1"\nmodel_provider = "standin"\napproval_policy = "never"\nsandbox_mode = "read-only"\n'
        f'[model_providers.standin]\nname = "standin"\nbase_url = "http://127.0.0.1:{httpd.server_port}/v1"\n'
        'wire_api = "responses"\nenv_key = "STANDIN_KEY"\n')
    d = tempfile.mkdtemp(prefix="cxb", dir="/tmp")
    sock = os.path.join(d, "s")
    env = dict(os.environ, CODEX_HOME=str(home), STANDIN_KEY="dummy")
    proc = subprocess.Popen([exe, "app-server", "--listen", f"unix://{sock}"], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(500):
            if os.path.exists(sock):
                break
            time.sleep(0.02)
        yield sock
    finally:
        _Standin.delay = 0.0
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
        httpd.shutdown()
        httpd.server_close()
        try:
            os.unlink(sock)
        except OSError:
            pass
        os.rmdir(d)


def _tui_wait(tui, pred, secs=30):
    """Keep the TUI's connection reading (its notifications pile up in tui.notes) until pred() or `secs`."""
    t0 = time.monotonic()
    while not pred() and time.monotonic() - t0 < secs:
        try:
            tui.call("thread/loaded/list", {})
        except OSError:
            pass
        time.sleep(0.2)
    return pred()


def _turn_notes(tui, tid, method):
    return [n for n in tui.notes if n.get("method") == method and _cx(n.get("params")).get("threadId") == tid]


def _cx(x):
    return x if isinstance(x, dict) else {}


def _model_saw(text):
    """How many times `text` is in the newest model request (its whole input: the history and the new turn)."""
    return json.dumps(_Standin.seen[-1].get("input")).count(text) if _Standin.seen else 0


@pytest.mark.skipif(_codex_ok() is None, reason="codex >= 0.142.4 not installed")
def test_the_real_codex_app_server_takes_a_first_message_into_a_blank_session(tmp_path):
    """the review 2026-12-02 against the real app server: the TUI started a thread and nobody typed (no rollout yet).
    The mesh message becomes its first turn, the model sees it, and the TUI's connection gets the turn's events."""
    with _real_codex(tmp_path) as sock, ipc.CodexAppClient(sock, name="tui", timeout=60) as tui:
        tid = tui.call("thread/start", {"cwd": str(tmp_path)})["thread"]["id"]   # the person's TUI: no turn
        assert ipc.codex_current_thread(sock) == tid
        with ipc.CodexAppClient(ipc.codex_socket_path(sock)) as c:   # the bug's precondition, as the review saw it
            with pytest.raises(ipc.CodexRpcError) as ei:
                c.call("thread/resume", {"threadId": tid})
            assert ei.value.kind == "no_rollout"
            with pytest.raises(ipc.CodexRpcError) as ei:   # a thread that isn't loaded: read refuses (no status)
                c.call("thread/read", {"threadId": "019abcde-0000-7000-8000-000000000000", "includeTurns": False})
        with pytest.raises(ipc.CodexRpcError) as ei:   # ... and the inject keeps the no_rollout kind for it
            ipc.codex_inject(sock, "019abcde-0000-7000-8000-000000000000", "X")
        assert ei.value.kind == "no_rollout"
        assert ipc.codex_inject(sock, tid, "MESH-ENVELOPE")[0] == "first"
        assert _tui_wait(tui, lambda: _turn_notes(tui, tid, "turn/completed"))
        assert _turn_notes(tui, tid, "turn/started")
        assert _model_saw("MESH-ENVELOPE") == 1
        assert ipc.codex_inject(sock, tid, "MESH-SECOND")[0] in ("started", "steered")   # a rollout now


@pytest.mark.skipif(_codex_ok() is None, reason="codex >= 0.142.4 not installed")
def test_the_real_codex_app_server_folds_first_messages_that_race(tmp_path):
    """#2633 review: no per-thread lock; what keeps a race on a blank thread safe is Codex 0.142.4, pinned here
    with a slow model so the turns overlap. Two injects at once: one turn that sees both messages, once each.
    The person typing at the same moment: one turn with both. The person's turn already running: steered."""
    def wait_done(tui, tid):
        ok = _tui_wait(tui, lambda: _turn_notes(tui, tid, "turn/completed")
                       and not _cx(_cx(tui.call("thread/read", {"threadId": tid, "includeTurns": False}))
                                   .get("thread")).get("status", {}).get("type") == "active", 40)
        assert ok

    with _real_codex(tmp_path, delay=2.0) as sock, ipc.CodexAppClient(sock, name="tui", timeout=180) as tui:
        # two mesh messages at once into a blank thread
        tid = tui.call("thread/start", {"cwd": str(tmp_path)})["thread"]["id"]
        res = {}

        def go(k, where):
            res[k] = ipc.codex_inject(sock, where, f"{k}-MSG", info={})
        ts = [threading.Thread(daemon=True, target=go, args=(k, tid)) for k in ("AAA", "BBB")]
        [t.start() for t in ts]
        [t.join(30) for t in ts]
        assert set(res) == {"AAA", "BBB"} and {h for h, _ in res.values()} <= {"first", "started", "steered"}
        wait_done(tui, tid)
        assert len(_turn_notes(tui, tid, "turn/started")) == 1   # one turn: the second was folded into it
        assert _model_saw("AAA-MSG") == 1 and _model_saw("BBB-MSG") == 1   # nothing lost, nothing twice

        # the person types the first prompt as a mesh message arrives
        tid2 = tui.call("thread/start", {"cwd": str(tmp_path)})["thread"]["id"]
        t = threading.Thread(daemon=True, target=go, args=("CCC", tid2))
        t.start()
        tui.call("turn/start", {"threadId": tid2, "input": [{"type": "text", "text": "PERSON-1"}]})
        t.join(30)
        assert res["CCC"][0] in ("first", "started", "steered")
        wait_done(tui, tid2)
        assert len(_turn_notes(tui, tid2, "turn/started")) == 1
        assert _model_saw("CCC-MSG") == 1 and _model_saw("PERSON-1") == 1 and _model_saw("AAA-MSG") == 0

        # the person's first turn already runs: the mesh message is steered into it
        tid3 = tui.call("thread/start", {"cwd": str(tmp_path)})["thread"]["id"]
        tui.call("turn/start", {"threadId": tid3, "input": [{"type": "text", "text": "PERSON-2"}]})
        assert ipc.codex_inject(sock, tid3, "DDD-MSG")[0] == "steered"
        wait_done(tui, tid3)
        assert len(_turn_notes(tui, tid3, "turn/started")) == 1
        assert _model_saw("DDD-MSG") == 1 and _model_saw("PERSON-2") == 1 and _model_saw("CCC-MSG") == 0


# --- review of #2464: a broken or hostile app server never hangs the proxy, never escapes deliver() ---------------

def test_a_refused_upgrade_is_an_oserror(fake):
    for hs in ("reject", "badaccept"):
        f = fake(handshake=hs)
        with pytest.raises(OSError):
            ipc.codex_inject(f.path, "thr-1", "ENV")


def test_a_slow_server_is_bounded_by_one_deadline(fake):
    f = fake(handshake="slow")
    t0 = time.monotonic()
    with pytest.raises(OSError):
        ipc.codex_inject(f.path, "thr-1", "ENV", timeout=0.2)
    assert time.monotonic() - t0 < 1.0


@pytest.mark.parametrize("junk", [_srv_frame(1, b"[1, 2]"), _srv_frame(1, b"not json"), _srv_frame(1, b'"str"'),
                                  bytes([0x81, 127]) + (9 << 20).to_bytes(8, "big"),
                                  bytes([0xF1, 0x00])])
def test_a_broken_frame_is_an_oserror_never_another_exception(fake, junk):
    f = fake(junk=junk)
    with pytest.raises(OSError):
        ipc.codex_inject(f.path, "thr-1", "ENV", timeout=2.0)


def test_a_failed_initialize_closes_the_socket(fake):
    f = fake(init_error=True)
    with pytest.raises(ipc.CodexRpcError):
        ipc.codex_inject(f.path, "thr-1", "ENV")
    assert f.closed_ev.wait(timeout=5.0)
    assert f.closed   # the server saw the connection end


def test_a_notification_flood_is_capped(fake):
    f = fake(flood=1000)
    c = ipc.CodexAppClient(f.path)
    try:
        c.open()
        assert len(c.notes) <= ipc.CODEX_NOTES_MAX
    finally:
        c.close()


def test_odd_types_in_answers_are_ignored_not_crashed_on(fake):
    f = fake(resume_thread={"status": "weird", "turns": "nope"})
    assert ipc.codex_inject(f.path, "thr-1", "ENV")[0] == "started"


def test_a_socket_others_can_open_or_a_non_socket_is_never_connected(fake, tmp_path):
    f = fake(mode=0o666)
    with pytest.raises(OSError):
        ipc.codex_inject(f.path, "thr-1", "ENV")
    assert f.calls == []
    plain = tmp_path / "plain"
    plain.write_text("")
    os.chmod(plain, 0o600)
    with pytest.raises(OSError):
        ipc.codex_inject(str(plain), "thr-1", "ENV")


def test_a_broken_server_never_escapes_deliver_and_never_logs_its_text(fake):
    f = fake(junk=_srv_frame(1, b"[1]"))
    rec = {"pid": 1, "harness": "codex", "codexAppServer": f.path, "sessionId": "thr-9"}
    events = []
    p = types.SimpleNamespace(harness=lambda *a: rec, event=lambda kind, **kw: events.append((kind, kw)))
    p._deliver_codex = lambda *a, **kw: ipc.Proxy._deliver_codex(p, *a, **kw)
    assert ipc.Proxy.deliver(p, "lab", None, "prompting", "hi", "m-9") is False
    assert events[-1][0] == "drop" and events[-1][1]["reason"].startswith("harness_unreachable:")
    g = fake(resume_error="SECRET-ECHO from the server")
    rec2 = dict(rec, codexAppServer=g.path)
    events.clear()
    p2 = types.SimpleNamespace(harness=lambda *a: rec2, event=lambda kind, **kw: events.append((kind, kw)))
    p2._deliver_codex = lambda *a, **kw: ipc.Proxy._deliver_codex(p2, *a, **kw)
    assert ipc.Proxy.deliver(p2, "lab", None, "prompting", "hi", "m-10") is False
    assert "SECRET-ECHO" not in json.dumps(events) and events[-1][1]["reason"] == "codex_refused:refused"


def test_without_a_mirror_the_envelope_has_no_empty_from(fake):
    f = fake()
    rec = {"pid": 1, "harness": "codex", "codexAppServer": f.path, "sessionId": "thr-9"}
    p = types.SimpleNamespace(harness=lambda *a: rec, event=lambda *a, **kw: None)
    p._deliver_codex = lambda *a, **kw: ipc.Proxy._deliver_codex(p, *a, **kw)
    assert ipc.Proxy.deliver(p, "lab", None, "prompting", "hi", "m-11") is True
    text = [pp for m, pp in f.calls if m == "turn/start"][0]["input"][0]["text"]
    assert 'from="' not in text and text.startswith("Message from «lab»")


# --- Codex 0.172: the --listen path is a symlink to the daemon's socket (/tmp/codex-daemon-<uid>/<hash>) ----------

def test_a_symlink_to_a_private_socket_in_a_private_dir_is_followed(fake, tmp_path):
    f = fake()
    d = tempfile.mkdtemp(prefix="cxl", dir="/tmp")
    try:
        os.chmod(d, 0o700)
        link = os.path.join(d, "s")
        os.symlink(f.path, link)
        assert ipc.codex_socket_path(link) == os.path.realpath(f.path)
        assert ipc.codex_inject(link, "thr-1", "ENV")[0] == "started"
    finally:
        os.unlink(os.path.join(d, "s"))
        os.rmdir(d)


def test_a_symlink_to_a_socket_others_can_open_is_refused(fake):
    f = fake(mode=0o666)
    d = tempfile.mkdtemp(prefix="cxl", dir="/tmp")
    try:
        link = os.path.join(d, "s")
        os.symlink(f.path, link)
        assert ipc.codex_socket_path(link) is None
    finally:
        os.unlink(os.path.join(d, "s"))
        os.rmdir(d)


def test_a_symlink_into_a_dir_others_can_write_is_refused(fake):
    f = fake()
    parent = os.path.dirname(f.path)
    os.chmod(parent, 0o733)   # a directory others can write into: its socket may be swapped
    try:
        d = tempfile.mkdtemp(prefix="cxl", dir="/tmp")
        link = os.path.join(d, "s")
        os.symlink(f.path, link)
        try:
            assert ipc.codex_socket_path(link) is None
        finally:
            os.unlink(link)
            os.rmdir(d)
    finally:
        os.chmod(parent, 0o700)


def test_a_dangling_symlink_is_refused(tmp_path):
    link = tmp_path / "s"
    os.symlink(str(tmp_path / "none"), link)
    assert ipc.codex_socket_path(str(link)) is None


# --- review of #2470: chains, every directory, the swap window -----------------------

def _mkdir_private():
    d = a4t_tmp.short_tmp()
    os.chmod(d, 0o700)
    return d


def test_a_chain_of_links_is_followed_hop_by_hop(fake):
    f = fake()
    d = _mkdir_private()
    try:
        a, b = os.path.join(d, "a"), os.path.join(d, "b")
        os.symlink(f.path, b)
        os.symlink(b, a)   # a -> b -> socket
        assert ipc.codex_socket_path(a) == os.path.realpath(f.path)
    finally:
        for n in ("a", "b"):
            os.unlink(os.path.join(d, n))
        os.rmdir(d)


def test_a_chain_longer_than_the_hop_limit_is_refused(fake):
    f = fake()
    d = _mkdir_private()
    names = []
    try:
        prev = f.path
        for i in range(ipc.CODEX_LINK_HOPS + 1):
            n = os.path.join(d, f"l{i}")
            os.symlink(prev, n)
            names.append(n)
            prev = n
        assert ipc.codex_socket_path(prev) is None
    finally:
        for n in names:
            os.unlink(n)
        os.rmdir(d)


def test_a_link_in_a_directory_others_can_write_is_refused(fake):
    f = fake()
    d = tempfile.mkdtemp(prefix="cxw", dir="/tmp")
    os.chmod(d, 0o777)   # anyone could swap the link here
    try:
        link = os.path.join(d, "s")
        os.symlink(f.path, link)
        assert ipc.codex_socket_path(link) is None
    finally:
        os.unlink(os.path.join(d, "s"))
        os.rmdir(d)


def test_the_sticky_tmp_is_fine_on_the_way(fake):
    """/tmp itself is root's and world-writable with the sticky bit: allowed as a parent, never as the last dir."""
    st = os.lstat("/tmp")
    assert st.st_mode & stat.S_ISVTX and ipc._cx_safe_dirs(os.path.dirname(fake().path))


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root to make a dir someone else owns")
def test_a_socket_in_a_world_writable_tmp_dir_owned_by_someone_else_is_refused(tmp_path):
    d = tempfile.mkdtemp(prefix="cxo", dir="/tmp")
    try:
        os.chmod(d, 0o777)
        os.chown(d, 65534, 65534)
        srv = socket.socket(socket.AF_UNIX)
        p = os.path.join(d, "s")
        srv.bind(p)
        os.chmod(p, 0o600)
        try:
            assert ipc.codex_socket_path(p) is None
            link_dir = _mkdir_private()
            try:
                link = os.path.join(link_dir, "s")
                os.symlink(p, link)
                assert ipc.codex_socket_path(link) is None
            finally:
                os.unlink(os.path.join(link_dir, "s"))
                os.rmdir(link_dir)
        finally:
            srv.close()
            os.unlink(p)
    finally:
        os.rmdir(d)


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root to chown a link")
def test_a_link_owned_by_someone_else_is_refused(fake):
    f = fake()
    d = _mkdir_private()
    try:
        link = os.path.join(d, "s")
        os.symlink(f.path, link)
        os.lchown(link, 65534, 65534)
        assert ipc.codex_socket_path(link) is None
    finally:
        os.unlink(os.path.join(d, "s"))
        os.rmdir(d)


@pytest.mark.skipif(getattr(socket, "SO_PEERCRED", None) is None, reason="no SO_PEERCRED here")
def test_a_socket_answered_by_another_users_process_is_never_talked_to(fake, monkeypatch):
    """The swap window between the path check and the connect: the peer's uid is checked after the connect."""
    f = fake()
    real = os.geteuid()
    monkeypatch.setattr(ipc.os, "geteuid", lambda: real + 4242)   # 'we' are someone else: the peer isn't us
    monkeypatch.setattr(ipc, "codex_socket_path", lambda p: p)    # the path check passed (then the swap)
    got = []
    real_conn = f._conn

    done = threading.Event()

    def spy(conn):
        try:
            try:
                conn.settimeout(1.0)
                data = conn.recv(65536)
            except OSError:
                data = b""
            got.append(data)
        finally:
            conn.close()
            done.set()
    f._conn = spy
    with pytest.raises(OSError) as ei:
        ipc.codex_inject(f.path, "thr-1", "ENV")
    assert "another user's process" in str(ei.value)
    assert done.wait(timeout=5.0)
    assert got == [b""]   # the other process got NOTHING: no upgrade, no frame, not even a close frame
    f._conn = real_conn


def test_a_relative_link_with_dotdot_is_resolved_from_the_links_real_directory(fake):
    """review of #2470 S2: D/l -> D/a/b (a dir link), D/a/b/P -> ../sock: the kernel reaches D/a/sock, so must we."""
    f = fake()
    d = _mkdir_private()
    made = []
    try:
        os.makedirs(os.path.join(d, "a", "c"))
        for x in (os.path.join(d, "a"), os.path.join(d, "a", "c")):
            os.chmod(x, 0o700)
        os.symlink(f.path, os.path.join(d, "a", "sock"))          # D/a/sock -> the socket
        os.symlink(os.path.join(d, "a", "c"), os.path.join(d, "b"))  # D/b -> D/a/c
        os.symlink("../sock", os.path.join(d, "a", "c", "P"))     # D/a/c/P -> ../sock (= D/a/sock for the kernel)
        made = [os.path.join(d, "a", "c", "P"), os.path.join(d, "b"), os.path.join(d, "a", "sock")]
        want = os.path.realpath(os.path.join(d, "b", "P"))
        assert want == os.path.realpath(f.path)
        assert ipc.codex_socket_path(os.path.join(d, "b", "P")) == want
    finally:
        for m in made:
            os.unlink(m)
        for x in (os.path.join(d, "a", "c"), os.path.join(d, "a"), d):
            os.rmdir(x)



# --- b2: a Codex cell's record, from its app server --------------------------------------------------------------
def test_the_tuis_thread_is_the_one_top_level_loaded_thread(fake):
    f = fake(loaded=["thread-new-04", "thread-sub-02", "thread-eph-03"],
             threads={"thread-new-04": {"recencyAt": 300},
                      "thread-sub-02": {"recencyAt": 900, "parentThreadId": "thread-new-04"},   # a subagent's: never
                      "thread-eph-03": {"recencyAt": 950, "ephemeral": True}})
    assert ipc.codex_current_thread(f.path) == "thread-new-04"


def test_two_top_level_threads_are_no_guess(fake):
    """#2553 review S2: after a /resume or /new that left the other loaded, which one the TUI shows can't be told:
    no thread (the sender retries), never a message into a thread the person isn't looking at."""
    f = fake(loaded=["thread-old-01", "thread-new-04"],
             threads={"thread-old-01": {"recencyAt": 100}, "thread-new-04": {"recencyAt": 300}})
    assert ipc.codex_current_thread(f.path) is None
    many = fake(loaded=[f"thread-{i:06d}" for i in range(ipc.CODEX_THREADS_MAX + 1)])
    assert ipc.codex_current_thread(many.path) is None


def test_delivery_asks_for_the_thread_afresh_never_the_cached_one(fake):
    f = fake(loaded=["thread-now-001"])
    rec = {"pid": 1, "harness": "codex", "codexAppServer": f.path, "sessionId": "thread-cached-9"}
    events = []
    p = types.SimpleNamespace(conf={"harness": "codex"}, harness=lambda *a: rec,
                              event=lambda kind, **kw: events.append((kind, kw)))
    p._deliver_codex = lambda *a, **kw: ipc.Proxy._deliver_codex(p, *a, **kw)
    assert ipc.Proxy.deliver(p, "lab", None, "prompting", "hi", "m-20") is True
    assert [pp for m, pp in f.calls if m == "turn/start"][0]["threadId"] == "thread-now-001"
    f.loaded = ["thread-now-001", "thread-other-2"]   # now ambiguous: refused before anything is sent
    assert ipc.Proxy.deliver(p, "lab", None, "prompting", "hi", "m-21") is False
    assert ("drop", {"reason": "codex_no_thread", "msg_id": "m-21"}) in events


def test_no_thread_yet_or_a_broken_server_is_no_thread(fake, tmp_path):
    assert ipc.codex_current_thread(fake().path) is None                      # the TUI hasn't started one
    assert ipc.codex_current_thread(fake(init_error=True).path) is None
    assert ipc.codex_current_thread(str(tmp_path / "nothing")) is None
    assert ipc.codex_current_thread(fake(loaded=["../../etc"]).path) is None   # not a thread id


def test_a_codex_cells_record_is_its_launchers_pid_its_socket_and_the_thread(fake, monkeypatch):
    f = fake(loaded=["thread-one-11"], threads={"thread-one-11": {"recencyAt": 5}})
    p = types.SimpleNamespace(conf={"harness": "codex", "codex_sock": f.path}, harness_pid=os.getpid(), agent="cx")
    p.CODEX_THREAD_TTL_S = ipc.Proxy.CODEX_THREAD_TTL_S
    rec = ipc.Proxy._codex_record(p)
    assert rec["pid"] == os.getpid() and rec["harness"] == "codex" and rec["codexAppServer"] == f.path
    assert rec["sessionId"] == "thread-one-11" and rec["procStart"] == ipc.proc_start(os.getpid())
    f.loaded = ["thread-two-22"]
    assert ipc.Proxy._codex_record(p)["sessionId"] == "thread-one-11"   # asked again only after CODEX_THREAD_TTL_S
    p._codex_thread = (p._codex_thread[0], p._codex_thread[1] - 10)
    assert ipc.Proxy._codex_record(p)["sessionId"] == "thread-two-22"


def test_a_gone_launcher_or_a_socket_not_ours_is_no_record(fake, tmp_path):
    f = fake(loaded=["thread-one-11"])
    p = types.SimpleNamespace(conf={"harness": "codex", "codex_sock": f.path}, harness_pid=999999999, agent="cx")
    p.CODEX_THREAD_TTL_S = 5.0
    assert ipc.Proxy._codex_record(p) is None
    g = fake(mode=0o666)
    p2 = types.SimpleNamespace(conf={"harness": "codex", "codex_sock": g.path}, harness_pid=os.getpid(), agent="cx")
    p2.CODEX_THREAD_TTL_S = 5.0
    assert ipc.Proxy._codex_record(p2) is None


def test_safety_notices_take_a_turn_in_a_codex_cell_too():
    assert ipc.grok_turn_notice({"harness": "codex"}, "mesh-stopped")
    assert not ipc.grok_turn_notice({"harness": "codex"}, "mesh-client-update")



def test_the_harness_kind_codex_needs_its_socket_and_the_launchers_pid(capsys):
    for extra, want in ((["--harness-kind", "codex"], "needs --codex-sock"),
                        (["--harness-kind", "codex", "--codex-sock", "rel/s"], "needs --codex-sock, absolute")):
        import pytest as _pt
        with _pt.raises(SystemExit):
            ipc.main_run(["--agent", "cx", "--island", "isl", "--config-dir", "/tmp/x", "--runtime-dir", "/tmp/y",
                          "--harness-pid", "1"] + extra)
        assert want in capsys.readouterr().err
