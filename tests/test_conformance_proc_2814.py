"""Regression tests for #2814: FakeCC.lines() half-written final line & wait_for timeout scale."""
from __future__ import annotations

import types

import pytest

from tests.conformance import _proc


def _fake(log):
    obj = object.__new__(_proc.FakeCC)
    obj.log = log
    return obj


def test_lines_skips_incomplete_final_line_without_newline(tmp_path):
    log = tmp_path / "cc.log"
    log.write_text('{"a": 1}\n{"b": 2}\n{"c": ', encoding="utf-8")
    assert _fake(log).lines() == [{"a": 1}, {"b": 2}]


def test_lines_raises_on_malformed_middle_line(tmp_path):
    log = tmp_path / "cc.log"
    log.write_text('{"a": 1}\n{not json\n{"b": 2}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="malformed JSONL line 2/3"):
        _fake(log).lines()


def test_lines_raises_on_terminated_malformed_final_line(tmp_path):
    log = tmp_path / "cc.log"
    log.write_text('{"a": 1}\n{broken\n', encoding="utf-8")
    with pytest.raises(ValueError, match="malformed JSONL line 2/2"):
        _fake(log).lines()


def test_timeout_scale_env(monkeypatch):
    monkeypatch.delenv("A4SX_CONFORMANCE_TIMEOUT_SCALE", raising=False)
    assert _proc._timeout_scale() == 1.0
    monkeypatch.setenv("A4SX_CONFORMANCE_TIMEOUT_SCALE", "2.5")
    assert _proc._timeout_scale() == 2.5
    monkeypatch.setenv("A4SX_CONFORMANCE_TIMEOUT_SCALE", "0.5")
    assert _proc._timeout_scale() == 1.0
    monkeypatch.setenv("A4SX_CONFORMANCE_TIMEOUT_SCALE", "nope")
    assert _proc._timeout_scale() == 1.0
