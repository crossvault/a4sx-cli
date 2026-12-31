"""Regression tests for #3859: remint_gap resets only for current token sent after the last refusal."""
from __future__ import annotations

import importlib.util
import pathlib
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROXY = ROOT / "cli" / "ipc_proxy.py"
spec = importlib.util.spec_from_file_location("ipc_proxy_remint_3859", PROXY)
ipc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipc)


class _FakeReg:
    def __init__(self, handler):
        self.handler = handler
        self.clock_offset_s = 0

    def request(self, method, path, body=None, bearer=None, pop=None, timeout=30.0, **kw):
        return self.handler(bearer)


def _mode(handler, token="tok-1"):
    m = object.__new__(ipc.MeshMode)
    m.lock = threading.Lock()
    m.token = token
    m.token_at = time.monotonic()
    m.ident = None
    m.iid = "ins_" + "a" * 32
    m.resumes = 0
    m.remint_asked = float("-inf")
    m.remint_gap = 10.0
    m.remint_refused_at = float("-inf")
    m.server_ahead_s = None
    m.reg = _FakeReg(handler)
    m.events = []
    m.event = lambda name, **kw: m.events.append((name, kw))
    m._clear_auth_error = lambda clock=True: None
    m._note_auth_error = lambda code, persistent=False: None
    return m


def test_held_poll_answering_during_refusals_does_not_reset_remint_gap():
    def handler(bearer):
        # Simulate three refusals arriving while this request was already in flight.
        m.remint_gap = 80.0
        m.remint_refused_at = time.monotonic() + 1.0
        return 200, {"ok": True}

    m = _mode(handler, token="tok-1")
    m._call("GET", "/peers", auth="mt")
    assert m.remint_gap == 80.0


def test_late_answer_for_replaced_token_does_not_reset_remint_gap():
    def handler(bearer):
        m.token = "tok-2"  # replaced while in flight
        return 200, {"ok": True}

    m = _mode(handler, token="tok-1")
    m.remint_gap = 80.0
    m._call("GET", "/peers", auth="mt")
    assert m.remint_gap == 80.0


def test_fresh_answer_for_current_token_after_refusal_resets_remint_gap():
    m = _mode(lambda bearer: (200, {"ok": True}), token="tok-2")
    m.remint_gap = 80.0
    m.remint_refused_at = time.monotonic() - 1.0
    m._call("GET", "/peers", auth="mt")
    assert m.remint_gap == 10.0
