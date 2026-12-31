"""An upload to the library follows the Retry-After header (a web server in front sends only that, no JSON), with an
upper limit; the save at the end of a cell never waits longer than PUSH_EXIT_WAIT_MAX_S."""
from __future__ import annotations

import email.utils
from pathlib import Path

import pytest

from tests._builders import load_python_module

amdx = load_python_module(Path(__file__).resolve().parent.parent / "cli" / "amdx.py", "amdx_cli_retry_after", cache=False)


def _run(monkeypatch, answers, **kw):
    """`answers`: [(status, body, headers)]; the last one repeats. -> (status, number of tries, pauses)."""
    calls, sleeps = [], []

    def fake_http(method, base, path, resp_headers=None, **_k):
        calls.append(path)
        st, body, hdrs = answers[min(len(calls), len(answers)) - 1]
        resp_headers.update(hdrs)
        return st, body
    monkeypatch.setattr(amdx, "_http", fake_http)
    monkeypatch.setattr(amdx.time, "sleep", sleeps.append)
    monkeypatch.setattr("random.uniform", lambda a, b: a)
    st, _r = amdx._push_upload("h", "tok", "", b"data", **kw)
    return st, len(calls), sleeps


@pytest.mark.parametrize("st", [429, 503])
def test_the_header_alone_sets_the_pause(monkeypatch, st):
    assert _run(monkeypatch, [(st, {}, {"retry-after": "40"}), (201, {}, {})]) == (201, 2, [40])


def test_a_date_in_the_header_works(monkeypatch):
    now = 1_800_000_000
    monkeypatch.setattr(amdx.time, "time", lambda: now)
    h = {"retry-after": email.utils.formatdate(now + 30, usegmt=True)}
    assert _run(monkeypatch, [(429, {}, h), (201, {}, {})])[2] == [30]


def test_the_longer_of_header_and_body_counts(monkeypatch):
    body = {"error": {"code": "x", "message": "m", "details": {"retry_after_s": 20}}}
    assert _run(monkeypatch, [(429, body, {"retry-after": "35"}), (201, {}, {})])[2] == [35]
    assert _run(monkeypatch, [(429, body, {"retry-after": "8"}), (201, {}, {})])[2] == [20]


def test_a_huge_value_is_capped(monkeypatch):
    assert _run(monkeypatch, [(429, {}, {"retry-after": "9999999999"}), (201, {}, {})])[2] == [amdx.PUSH_RETRY_WAIT_CAP_S]


@pytest.mark.parametrize("bad", ["-5", "0", "soon", "1e9", "", "9" * 80, "nan"])
def test_an_unusable_value_is_as_if_not_sent(monkeypatch, bad):
    assert _run(monkeypatch, [(429, {}, {"retry-after": bad}), (201, {}, {})])[2] == [amdx.PUSH_RETRY_WAITS_S[0]]


def test_an_old_header_does_not_count_for_the_next_answer(monkeypatch):
    out = _run(monkeypatch, [(429, {}, {"retry-after": "40"}), (502, {}, {}), (201, {}, {})])
    assert out == (201, 3, [40, amdx.PUSH_RETRY_WAITS_S[1]])


def test_the_end_of_a_cell_never_waits_longer_than_before(monkeypatch):
    assert _run(monkeypatch, [(429, {}, {"retry-after": "2"}), (201, {}, {})], attempts=2) == (201, 2, [2])
    assert _run(monkeypatch, [(429, {}, {}), (201, {}, {})], attempts=2) == (201, 2, [3.0])
    # asked for more than that: no second try now, and no wait at all
    assert _run(monkeypatch, [(429, {}, {"retry-after": "4"}), (201, {}, {})], attempts=2) == (429, 1, [])


def test_polling_a_job_follows_it_too(monkeypatch):
    job = {"job": "pj_1", "status": "queued", "poll_after_s": 1}
    done = {**job, "status": "done", "result": {"http_status": 201, "body": {}}}
    out = _run(monkeypatch, [(202, job, {}), (429, {}, {"retry-after": "50"}), (200, done, {})])
    assert out == (201, 3, [1, 50])
    assert _run(monkeypatch, [(202, job, {}), (429, {}, {"retry-after": "7200"}), (200, done, {})])[2] == [1, 60]
