"""Go ipc-proxy M0 (conformance plan §2.4): `run --config` takes a `test_timing` object that shortens the delivery and
receipt clocks, so the black-box conformance suite can run TTL and hold cases against a real proxy process without
waiting the real 30 s minimum plus 60 s of clock allowance. Tests only: the launcher never passes --config, every
value can only shorten, and anything else is a config error (exit 2), never a silent fallback to the real clocks."""
from __future__ import annotations

from tests._builders import load_python_module
import json
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROXY = ROOT / "cli" / "ipc_proxy.py"
ipc = load_python_module(PROXY, "ipc_proxy_test_timing", cache=False)


@pytest.fixture
def consts(monkeypatch):
    """Every constant the knob may touch, restored after the test."""
    for name in ipc.TEST_TIMING_KEYS.values():
        monkeypatch.setattr(ipc, name, getattr(ipc, name))


def test_no_object_changes_nothing(consts):
    before = {n: getattr(ipc, n) for n in ipc.TEST_TIMING_KEYS.values()}
    assert ipc.apply_test_timing(None) is None
    assert {n: getattr(ipc, n) for n in ipc.TEST_TIMING_KEYS.values()} == before


def test_each_key_shortens_its_constant(consts):
    tt = {"delivery_skew_s": 0, "delivery_ttl_min_s": 1, "host_hold_ttl_s": 0.5, "rcpt_wait_s": 1,
          "rcpt_settle_s": 0.2, "rcpt_keep_s": 3}
    assert ipc.apply_test_timing(dict(tt)) == tt
    assert (ipc.DELIVERY_SKEW_S, ipc.DELIVERY_TTL_MIN_S, ipc.HOST_HOLD_TTL_S, ipc.RCPT_WAIT_S, ipc.RCPT_SETTLE_S,
            ipc.RCPT_KEEP_S) == (0, 1, 0.5, 1.0, 0.2, 3.0)
    assert ipc.delivery_ttl_ok(1)              # a 1 s mesh limit is now valid (the real minimum is 30 s)


def test_the_keys_name_existing_constants():
    for k, name in ipc.TEST_TIMING_KEYS.items():
        assert k == name.lower() and isinstance(getattr(ipc, name), (int, float))


@pytest.mark.parametrize("tt, why", [
    ([1], "test_timing must be an object"),
    ({"delivery_skew": 0}, "test_timing.delivery_skew is not a known key"),
    ({"rcpt_wait_s": 121}, "test_timing.rcpt_wait_s takes a number from 0 to 120.0"),
    ({"delivery_skew_s": -1}, "test_timing.delivery_skew_s takes a number from 0 to 60"),
    ({"delivery_ttl_min_s": 0}, "test_timing.delivery_ttl_min_s takes a number from 1 to 30"),
    ({"host_hold_ttl_s": True}, "test_timing.host_hold_ttl_s takes a number"),
    ({"rcpt_keep_s": "1"}, "test_timing.rcpt_keep_s takes a number"),
])
def test_anything_else_is_a_config_error(consts, capsys, tt, why):
    with pytest.raises(SystemExit) as e:
        ipc.apply_test_timing(tt)
    assert e.value.code == ipc.EXIT_CONFIG
    assert why in capsys.readouterr().err


def test_run_refuses_a_bad_object_before_anything_starts(tmp_path):
    conf = tmp_path / "conf.json"
    conf.write_text(json.dumps({"agent": "zoe", "state_dir": str(tmp_path / "state"),
                                "test_timing": {"rcpt_wait_s": 999}}))
    r = subprocess.run([sys.executable, str(PROXY), "run", "--config", str(conf)], capture_output=True, text=True,
                       timeout=30)
    assert r.returncode == 2
    assert "test_timing.rcpt_wait_s takes a number from 0 to 120.0" in r.stderr
    assert not (tmp_path / "state").exists()                     # refused before the proxy made anything


def test_it_is_read_only_from_config_never_from_argv():
    r = subprocess.run([sys.executable, str(PROXY), "run", "--test-timing", "{}"], capture_output=True, text=True,
                       timeout=30)
    assert r.returncode == 2
