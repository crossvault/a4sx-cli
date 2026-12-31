"""A mesh handshake that runs out in silence is a lost connection, not a fault of the other session.

The dialler waits for the listener's hello at most `handshake_s`. The listener counts the link as up from the moment it
wrote that hello, so a hello that got lost used to end there as `protocol_error` and the person read "The other session
sent something invalid. Disconnected." Now the dialler says `keepalive_timeout`, and a listener takes a late
`protocol_error` from an older dialler the same way. Real sockets, as in test_ipc_proxy_mesh.
"""
from __future__ import annotations

import os
import pathlib
import socket
import sys
import threading
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import (  # noqa: E402,F401  (fixtures and the real-socket nodes)
    MESH, _client_hello, _tls_to, clean_store, ipc, link_between, nodes, rec_of, reg, short_tmp, wait_for)

BAD_JSON = b"\x00\x00\x00\x03{{{"
WRONG_HELLO = ipc.mesh_frame_bytes({"t": "hello", "role": "nobody", "v": ipc.MESH_PROTO})
HALF_A_FRAME = b"\x00\x00\x01\x00{"
ANSWERS = [(b"", "keepalive_timeout"), (HALF_A_FRAME, "keepalive_timeout"), (BAD_JSON, "protocol_error"),
           (WRONG_HELLO, "protocol_error")]
ANSWER_IDS = ["silence", "half-a-frame", "bad-json", "wrong-hello"]


class Listener:
    """Takes each dialler's hello, answers `answer` and then nothing; `closes`: the close code each dialler sent."""

    def __init__(self, sock, answer, ctx=None):
        self.sock, self.answer, self.ctx, self.closes = sock, answer, ctx, []
        self.sock.listen(4)
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            try:
                c.settimeout(20)
                if self.ctx is not None:
                    c = self.ctx.wrap_socket(c, server_side=True)
                assert self._frame(c)["t"] == "hello"
                if self.answer:
                    c.sendall(self.answer)
                fr = self._frame(c)
                self.closes.append((fr["t"], fr.get("code")))
            except (OSError, EOFError) as e:
                self.closes.append(("nothing", repr(e)))
            finally:
                c.close()

    @staticmethod
    def _frame(c):
        buf = b""
        while len(buf) < 4 or len(buf) < 4 + int.from_bytes(buf[:4], "big"):
            d = c.recv(65536)
            if not d:
                raise EOFError
            buf += d
        return ipc.json.loads(buf[4:])


@pytest.fixture
def listener():
    made = []

    def make(sock, answer, ctx=None):
        made.append(Listener(sock, answer, ctx))
        return made[-1]
    yield make
    for x in made:
        x.sock.close()


def _tls_listener(listener, b, answer):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    return listener(s, answer, b.server_ctx), s.getsockname()[1]


# ---- the dialler ------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("answer,code", ANSWERS, ids=ANSWER_IDS)
def test_what_a_tls_dialler_says_when_no_hello_comes(nodes, reg, listener, answer, code):
    a = nodes("alice", wants=False, timing={"handshake_s": 1.5})
    b = nodes("bob", wants=False)
    far, port = _tls_listener(listener, b, answer)
    assert a.dial_tls(rec_of(reg, b), "127.0.0.1", port) is None
    assert wait_for(lambda: far.closes) == [("close", code)]
    assert [e["code"] for e in a.host.ev("dial_failed")] == [code]


@pytest.mark.parametrize("answer,code", ANSWERS, ids=ANSWER_IDS)
def test_what_an_island_dialler_says_when_no_hello_comes(nodes, reg, listener, short_tmp, answer, code):
    a = nodes("alice", listen=False, wants=False, island="isl-x", island_dir=os.path.join(str(short_tmp), "m"),
              timing={"handshake_s": 1.0})
    b = nodes("bob", wants=False)
    s = socket.socket(socket.AF_UNIX)
    s.bind(a.island_sock_path(MESH, b.iid))
    far = listener(s, answer)
    assert a.dial_island(rec_of(reg, b)) is None
    assert wait_for(lambda: far.closes) == [("close", code)]


@pytest.mark.parametrize("answer", [b"", BAD_JSON], ids=["silence", "bad-json"])
def test_the_next_try_comes_after_the_same_delay(nodes, reg, listener, monkeypatch, answer):
    a = nodes("alice", wants=False, timing={"handshake_s": 1.0, "backoff_start_s": 50.0, "backoff_max_s": 150.0})
    b = nodes("bob", wants=False)
    far, port = _tls_listener(listener, b, answer)
    assert wait_for(lambda: b.iid in a.peers)
    a.dial_record = lambda rec: a.dial_tls(rec, "127.0.0.1", port)
    monkeypatch.setattr(ipc.random, "uniform", lambda lo, hi: hi)      # the full jitter's upper end
    for n, delay in ((1, 50.0), (2, 100.0), (3, 150.0)):
        t0 = time.monotonic()
        a._dial_seq(b.iid)
        tries, until = a.backoff[b.iid]
        assert tries == n and t0 + delay <= until <= time.monotonic() + delay
    assert wait_for(lambda: len(far.closes) == 3)


# ---- the listener, with an older dialler ------------------------------------------------------------------------------
def _accepted(nodes, first=()):
    """alice's accepted link from a hand-driven bob, who then sends `first` and a `protocol_error`."""
    a = nodes("alice", wants=False, timing={"ping_s": 60.0})
    b = nodes("bob", wants=False)
    t = _tls_to(a)
    t.sendall(ipc.mesh_frame_bytes(_client_hello(a, b.ident, b.token, MESH, b.iid)))
    assert wait_for(lambda: a.direct.get(b.iid)), a.host.events[-5:]
    for fr in (*first, {"t": "close", "code": "protocol_error"}):
        t.sendall(ipc.mesh_frame_bytes(fr))
    down = wait_for(lambda: a.host.ev("mesh_link_down"))
    t.close()
    # the event keeps what came, whatever the person is told
    assert [(e["code"], e["remote"]) for e in down] == [("protocol_error", "protocol_error")]
    return [k.split(":")[1] for k, _t in a.host.local if k.startswith(b.iid)]


def test_a_late_first_protocol_error_is_a_lost_connection(nodes, monkeypatch):
    monkeypatch.setattr(ipc, "MESH_LATE_REFUSAL_S", 0.0, raising=False)
    assert _accepted(nodes) == ["keepalive_timeout"]
    assert "keepalive_timeout" in ipc.MESH_PRESENCE_CODES      # muted unless opted in (test_ipc_proxy_presence_notices)


def test_an_early_protocol_error_is_told(nodes, monkeypatch):
    monkeypatch.setattr(ipc, "MESH_LATE_REFUSAL_S", 600.0, raising=False)
    assert _accepted(nodes) == ["protocol_error"]


def test_a_late_protocol_error_after_another_frame_is_told(nodes, monkeypatch):
    monkeypatch.setattr(ipc, "MESH_LATE_REFUSAL_S", 0.0, raising=False)
    assert _accepted(nodes, first=[{"t": "ping"}]) == ["protocol_error"]


def test_a_late_protocol_error_on_a_link_we_dialled_is_told(nodes, reg, monkeypatch):
    monkeypatch.setattr(ipc, "MESH_LATE_REFUSAL_S", 0.0, raising=False)
    a = nodes("alice", wants=False, timing={"ping_s": 60.0})
    b = nodes("bob", wants=False, timing={"ping_s": 60.0})
    assert a.dial_tls(rec_of(reg, b), "127.0.0.1", b.listen_sock.getsockname()[1]) is not None
    assert link_between(a, b)
    b.direct[a.iid].close("protocol_error")
    assert wait_for(lambda: a.host.ev("mesh_link_down"))
    assert [k for k, _t in a.host.local if k.startswith(b.iid)] == [f"{b.iid}:protocol_error"]


def test_late_means_after_half_the_handshake_limit():
    assert ipc.MESH_LATE_REFUSAL_S == 5.0 == ipc.MESH_TIMING["handshake_s"] / 2
