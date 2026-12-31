"""Damaged or odd input files and arguments end in our own answer: no crash, no wait, no wrong reading."""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import threading
import time

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_damaged_inputs", cache=False)
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_damaged_inputs", cache=False)
AID = "I" + "A" * 43


def _dedup(tmp_path, old=None, log=None):
    if old is not None:
        (tmp_path / "dedup.json").write_text(old, encoding="utf-8")
    if log is not None:
        (tmp_path / "dedup.log").write_text(log, encoding="utf-8")
    return ipc.Dedup(str(tmp_path)).seen


@pytest.mark.parametrize("old", ['{"":"","a":0}', '{"a": Infinity}', '{"a": true}', '{"a": null, "b": 1}'])
def test_old_dedup_file_with_odd_values(tmp_path, old):
    assert "a" not in _dedup(tmp_path, old=old)


def test_dedup_log_skips_odd_lines_and_keeps_the_rest(tmp_path):
    now = time.time()
    rows = [{"m": 0, "t": ""}, {"m": "bad", "t": ""}, {"m": "ok", "t": now}, {"m": "gone", "t": now}, {"m": "gone", "d": 1}]
    assert list(_dedup(tmp_path, log="".join(json.dumps(r) + "\n" for r in rows) + "[]\n{half")) == ["ok"]


def test_true_is_not_version_1():
    with pytest.raises(ValueError):
        ipc.validate_flows_doc({"version": True, "flows": []})
    assert len(ipc.validate_flows_doc({"version": 1, "flows": [{"from_aid": AID, "to_aid": "*"}]})) == 1
    assert amdx._mesh_validate_flows({"version": True, "rev": 0, "flows": []}) == "not a version 1 flows document"
    assert amdx._mesh_validate_flows({"version": 1, "rev": 0, "flows": []}) is None
    for items in (ipc.su_undo_items, amdx._su_undo_items):
        assert items({"v": True, "undo": {"copy": "x"}}) == []
        assert items({"v": 1, "req_id": "r", "undo": {"copy": "x"}}) == [{"req_id": "r", "undo": {"copy": "x"}}]


def test_window_takes_the_number_as_typed():
    for raw, n in (("4.1m", 4_100_000), ("200k", 200_000), ("200_000", 200_000), ("1.9", 1), ("1e3", 1000),
                   ("9007199254740993", 9007199254740993)):
        assert amdx._window_arg(raw) == n
    for raw in ("inf", "nan", "k", "0", "1e309", "1e999999999"):   # the last would take minutes to build
        with pytest.raises(argparse.ArgumentTypeError):
            amdx._window_arg(raw)


def test_identity_nested_too_deep_is_a_config_error(tmp_path, capsys):
    f = tmp_path / "identity.json"
    f.write_text("[" * 200000 + "]" * 200000, encoding="utf-8")
    with pytest.raises(SystemExit) as e:
        ipc.read_identity(str(f), "agent", "isle")
    assert e.value.code == ipc.EXIT_CONFIG and "unreadable" in capsys.readouterr().err


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a named pipe")
def test_identity_that_is_a_named_pipe_never_waits(tmp_path):
    f, code = tmp_path / "identity.json", []
    os.mkfifo(f)

    def read():
        try:
            ipc.read_identity(str(f), "agent", "isle")
        except SystemExit as e:
            code.append(e.code)
    t = threading.Thread(target=read, daemon=True)
    t.start()
    t.join(5)
    assert code == [ipc.EXIT_CONFIG]


def test_padding_refuses_text_without_a_utf8_form():
    with pytest.raises(ipc.HcRefused):
        ipc.hc_pad_step({"text": "\ud800"}, "a4sx-hc-c1")
