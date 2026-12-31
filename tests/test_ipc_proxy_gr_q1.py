"""Tests for cli/ipc_proxy.py, repairs of 1.1.1: first quarter."""
from __future__ import annotations

import collections
import json
import pathlib
import threading
import time
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_gr_q1", cache=False)


class _ChunkConn:
    """Fake stream socket yielding scripted recv chunks."""

    def __init__(self, chunks):
        self._chunks = list(chunks)
        self.timeout = None

    def settimeout(self, t):
        self.timeout = t

    def recv(self, n):
        if not self._chunks:
            return b""
        chunk = self._chunks[0]
        if len(chunk) <= n:
            return self._chunks.pop(0)
        self._chunks[0] = chunk[n:]
        return chunk[:n]


def test_is_auth_line_handles_deep_nesting_without_recursion_error():
    deep = b"[" * 20000 + b"]" * 20000
    assert ipc._is_auth_line(deep) is False


def test_win_authed_line_handles_surrogate_token_and_deep_nesting():
    surrogate = b'{"type":"auth","token":"\\ud800"}\n{"type":"user","text":"hi"}\n'
    assert ipc._win_authed_line(_ChunkConn([surrogate]), "a" * 32) is ipc.REFUSED_TOKEN

    deep = b"[" * 20000 + b"]" * 20000 + b"\n"
    assert ipc._win_authed_line(_ChunkConn([deep]), "a" * 32) is ipc.REFUSED_TOKEN

    valid_then_surrogate = (
        b'{"type":"auth","token":"' + b"a" * 32 + b'"}\n'
        b'{"type":"auth","token":"\\ud800"}\n'
        b'{"type":"user","text":"hi"}\n'
    )
    assert ipc._win_authed_line(_ChunkConn([valid_then_surrogate]), "a" * 32) is ipc.REFUSED_TOKEN


def test_read_line_accepts_exact_max_line_and_pipelined_valid_line():
    exact = b"a" * ipc.MAX_LINE
    assert ipc.read_line(_ChunkConn([exact + b"\n"])) == exact

    first = b"a" * (ipc.MAX_LINE - 10)
    assert ipc.read_line(_ChunkConn([first + b"\n" + b"b" * 32])) == first

    too_long = b"a" * (ipc.MAX_LINE + 1)
    assert ipc.read_line(_ChunkConn([too_long + b"\n"])) is None


@pytest.mark.parametrize(
    "rx,good,bad",
    [
        (ipc.NAME_RE, "alice", "alice\n"),
        (ipc.PROXY_ID_RE, "p-0123456789", "p-0123456789\n"),
        (ipc.AID_RE, "I" + "A" * 43, "I" + "A" * 43 + "\n"),
        (ipc.NATIVE_ID_RE, "12345678", "12345678\n"),
        (ipc.HOST_HOLD_ID_RE, "h_" + "a" * 16, "h_" + "a" * 16 + "\n"),
    ],
)
def test_id_and_name_regexes_reject_trailing_newline(rx, good, bad):
    assert rx.match(good) is not None
    assert rx.match(bad) is None


def test_host_hold_dispatch_rejects_trailing_newline_id():
    hh = object.__new__(ipc.HostHold)
    hh.p = types.SimpleNamespace(event=lambda *_a, **_kw: None)
    hh.held = collections.OrderedDict()
    hh.lock = threading.Lock()
    res = hh._dispatch({"op": "decline", "id": "h_" + "a" * 16 + "\n"}, {"op": "decline"})
    assert res == {"op": "decline", "ok": False, "err": "bad_request"}


def test_host_hold_deliver_does_not_requeue_on_unexpected_exception():
    events = []
    sent = []
    said = []
    aid = "I" + "A" * 43
    link = types.SimpleNamespace(peer="p-0123456789", alive=True, entry={"aid": aid})

    def boom(*_a, **_kw):
        raise RuntimeError("boom after write")

    proxy = types.SimpleNamespace(
        agent="bob",
        aid="I" + "B" * 43,
        lock=threading.Lock(),
        routes={aid: {"name": "alice", "origin": link.peer}},
        by_name={"alice": aid},
        native_in={},
        harness=lambda to=None: {"pid": 123},
        ensure_mirror=lambda name: {"sock": "/tmp/m.sock", "aid": aid},
        want_mirror=lambda name: True,
        drop_mirror=lambda name: None,
        deliver=boom,
        event=lambda k, **kw: events.append((k, kw)),
        outcome=lambda *_a, **_kw: None,
        send_rcpt=lambda *a, **kw: said.append((a, kw)),
        open_window=lambda *_a: None,
    )
    hh = object.__new__(ipc.HostHold)
    hh.p = proxy
    hh.held = collections.OrderedDict()
    hh.lock = threading.Lock()
    hh.wlock = threading.Lock()
    hh.closed = False
    hh.stopped = False
    hh.send = lambda obj: sent.append(obj) or True
    hh._not_allowed_now = lambda _h: None

    hid = "h_" + "1" * 16
    h = {
        "id": hid,
        "mid": "m1",
        "name": "alice",
        "link": link,
        "fr": {"from": {"aid": aid}},
        "mode": "prompting",
        "text": "once only",
        "where": "",
        "label": "alice (mesh)",
        "t": time.monotonic(),
        "until": time.monotonic() + 60.0,
        "at": int(time.time()),
        "ent": {"mid": "m1", "link": link, "name": "alice", "t": time.monotonic(), "said": set()},
        "sender_class": "other",
        "sender_definer": None,
        "worker_task_giver": False,
        "nid": "nid-12345678",
    }
    hh.held[hid] = h

    err = hh.deliver(hid)
    assert err == "uncertain"
    assert hid not in hh.held
    assert "nid-12345678" in proxy.native_in
    assert {"ev": "gone", "id": hid, "why": "uncertain"} in sent
    assert any(k == "host_deliver_error" for k, _ in events)
    assert any(k == "host_uncertain" for k, _ in events)


def test_update_hook_swapped_does_not_match_missing_copy_and_run_id(tmp_path):
    logged = []
    cleared = []
    hook = object.__new__(ipc.UpdateHook)
    hook.state = str(tmp_path)
    hook.t0 = time.monotonic() - ipc.SU_SWAPPED_GRACE_S - 1.0
    hook._log = lambda rec: logged.append(rec)
    hook._clear = lambda: cleared.append(True)

    pin_path = tmp_path / ipc.SU_PIN_FILE
    pin_path.write_text(json.dumps({"run": {"version": "1.2.3"}}), encoding="utf-8")
    ipc.pf_make_private(str(pin_path), is_dir=False)

    pend = {
        "req_id": "u-0123456789abcdef",
        "source": "cli",
        "target": "latest",
        "from_version": "1.0.0",
        "state": "swapped",
    }
    assert hook._swapped(pend) is None
    assert len(logged) == 1
    assert logged[0]["state"] == "done"
    assert logged[0]["code"] == "failed"
    assert cleared == [True]


def test_bucket_wait_returns_inf_when_request_exceeds_burst():
    b = ipc.Bucket(burst=10, per_min=60)
    assert b.wait(11) == float("inf")
    assert b.wait(10) == 0.0


def test_dedup_contains_respects_expiry(tmp_path, monkeypatch):
    now = 1_000_000.0
    monkeypatch.setattr(ipc.time, "time", lambda: now)
    d = ipc.Dedup(str(tmp_path))
    assert d.add("m-old") is True
    assert "m-old" in d

    now += ipc.DEDUP_WINDOW_S
    assert "m-old" not in d
