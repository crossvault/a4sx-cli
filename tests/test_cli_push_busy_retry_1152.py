"""The CLI rides out a busy scrub pool (#1152): `429 scrub_busy` / `503 scrub_pool_busy` are retried
with the same idempotency key, after the server's `retry_after_s` (capped, jittered), a bounded number of
times; `413 scrub_timeout` is never retried."""
from __future__ import annotations

from tests._builders import load_python_module
from pathlib import Path

CLI_FILE = Path(__file__).resolve().parent.parent / "cli" / "amdx.py"
amdx = load_python_module(CLI_FILE, "amdx_cli_busy_retry_1152", cache=False)


def _busy(code="scrub_busy", st=429, after=30):
    return st, {"error": {"code": code, "message": "busy", "details": {"retry_after_s": after}}}


def _run(monkeypatch, answers):
    calls, sleeps = [], []

    def fake_http(method, base, path, **kw):
        calls.append(kw["headers"]["Idempotency-Key"])
        return answers[min(len(calls) - 1, len(answers) - 1)]
    monkeypatch.setattr(amdx, "_http", fake_http)
    monkeypatch.setattr(amdx.time, "sleep", sleeps.append)
    st, r = amdx._push_upload("h", "tok", "?label=x", b"data")
    return st, r, calls, sleeps


def test_busy_is_retried_after_the_servers_hint_with_jitter(monkeypatch):
    st, _r, calls, sleeps = _run(monkeypatch, [_busy(), _busy(st=503, code="scrub_pool_busy"), (201, {"ok": 1})])
    assert st == 201 and len(calls) == 3 and len(set(calls)) == 1         # one key on every attempt
    assert all(30 <= s <= 30 * 1.25 for s in sleeps) and len(sleeps) == 2


def test_busy_gives_up_after_the_bounded_attempts(monkeypatch):
    st, r, calls, sleeps = _run(monkeypatch, [_busy()])
    assert st == 429 and r["error"]["code"] == "scrub_busy"
    assert len(calls) == amdx.PUSH_BUSY_MAX_ATTEMPTS and len(sleeps) == amdx.PUSH_BUSY_MAX_ATTEMPTS - 1


def test_the_hint_is_capped_and_missing_hints_use_the_defaults(monkeypatch):
    _st, _r, _c, sleeps = _run(monkeypatch, [_busy(after=99999), (201, {})])
    assert amdx.PUSH_RETRY_WAIT_CAP_S <= sleeps[0] <= amdx.PUSH_RETRY_WAIT_CAP_S * 1.25
    _st, _r, calls, sleeps = _run(monkeypatch, [(502, {}), (502, {}), (502, {}), (201, {})])
    assert len(calls) == 3 and sleeps[0] >= amdx.PUSH_RETRY_WAITS_S[0] and sleeps[1] >= amdx.PUSH_RETRY_WAITS_S[1]


def test_a_scrub_timeout_and_other_errors_are_not_retried(monkeypatch):
    for answer in [(413, {"error": {"code": "scrub_timeout", "message": "too long"}}), (409, {}), (201, {})]:
        st, _r, calls, sleeps = _run(monkeypatch, [answer])
        assert st == answer[0] and len(calls) == 1 and sleeps == []


def test_a_plain_429_keeps_the_old_three_attempts(monkeypatch):
    _st, _r, calls, _s = _run(monkeypatch, [(429, {"error": {"code": "rate_limited", "message": "x"}})])
    assert len(calls) == len(amdx.PUSH_RETRY_WAITS_S) + 1
