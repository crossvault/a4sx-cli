"""Regression tests for #2090: policy notices raised before attach wait for the harness (deduped per key)."""
from __future__ import annotations

import importlib.util
import pathlib
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROXY = ROOT / "cli" / "ipc_proxy.py"
spec = importlib.util.spec_from_file_location("ipc_proxy_policy_notice_2090", PROXY)
ipc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipc)


def _proxy(harness_present=False):
    p = object.__new__(ipc.Proxy)
    p.harness_present = harness_present
    p.stopped = False
    p.mesh_noticed = {}
    p.note_sock = "/tmp/fake-note.sock"
    p.conf = {}
    p.sent = []
    p.events = []
    p.quiet_notice = lambda key, text: (p.sent.append((key, text)), True)[1]
    p.event = lambda name, **kw: p.events.append((name, kw))
    return p


def test_policy_notice_waits_for_attach_and_dedups():
    p = _proxy(harness_present=False)
    p.mesh_local_notice("policy:rev1", "rules changed rev 1")
    p.mesh_local_notice("policy:rev1", "rules changed rev 1")  # duplicate while waiting
    assert p.sent == []
    p.harness_present = True
    end = time.monotonic() + 5.0
    while not p.sent and time.monotonic() < end:
        time.sleep(0.05)
    time.sleep(0.6)
    assert p.sent == [("policy:rev1", "rules changed rev 1")]


def test_non_policy_notice_still_drops_when_unattached():
    p = _proxy(harness_present=False)
    p.mesh_local_notice("other:k", "not queued")
    time.sleep(0.1)
    assert p.sent == []
    assert "_policy_notice_pending" not in p.__dict__
