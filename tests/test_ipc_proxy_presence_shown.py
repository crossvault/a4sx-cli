"""What a cell's peer record says of its session, "online" or "away": tests/fixtures/presence_cases.json, which the Go
half (internal/proxy/presence_shown_test.go) plays too."""
from __future__ import annotations

import json
import os
import pathlib
import types

import pytest

from tests.test_cc_attach_proxy import (SID, attach, binds, bound_here, ipc, open_watch, regs, start,  # noqa: F401
                                        wait)
from tests.test_ipc_proxy_pull_only import _make_proxy
from tests.test_ipc_proxy_pull_only import ipc as ipc_l

CASES = json.loads((pathlib.Path(__file__).parent / "fixtures" / "presence_cases.json").read_text(encoding="utf-8"))


def _shown(mod, p):
    return mod.MeshMode.presence(types.SimpleNamespace(host=p))


def _later(p, step):
    if step.startswith("wait ") and p.session_unseen is not None:
        p.session_unseen -= float(step[5:])


@pytest.mark.parametrize("name", CASES["launched"])
def test_a_launched_cell(name):
    p, _said = _make_proxy("cella")
    p.harness_present = False
    os.makedirs(p.sessions, exist_ok=True)

    def record(pid, there):
        path = pathlib.Path(p.sessions) / f"{pid}.json"
        if there:
            st = ipc_l.proc_start(pid)
            path.write_text(json.dumps({"pid": pid, "name": "cella", "cwd": "x", "procStart": st, "procStartFt": st}))
            path.chmod(0o600)
        else:
            path.unlink(missing_ok=True)
    for step, want in CASES["launched"][name]:
        if step in ("chat", "no chat", "two chats", "one closed"):
            record(os.getpid(), step != "no chat")
            record(os.getppid(), step == "two chats")
        _later(p, step)
        p.presence_tick(p.harness())
        assert _shown(ipc_l, p) == want, step


@pytest.mark.parametrize("name", CASES["attached"])
def test_an_attached_cell(attach, name):  # noqa: F811
    start(attach)
    p, watch = attach.p, None
    for step, want in CASES["attached"][name]:
        if step == "bound":
            bound_here(attach.d)
        elif step == "listens":
            _code, watch, _buf = open_watch(p.attach_ep)
            assert wait(lambda: p.harness() is not None)
        elif step == "stops listening":
            watch.close()
            assert wait(lambda: p.harness() is None, 15)
        elif step == "other cell":
            binds(attach.d, {SID: {"instance_id": "ins_" + "0" * 32, "seq": 3}})
        elif step == "ended":   # the process a4sx saw has another start: it is gone
            p.session_last = (p.session_last[0], "1")
            regs(attach.d)
        _later(p, step)
        p.presence_tick(p.harness())
        assert _shown(ipc, p) == want, step
    if watch is not None:
        watch.close()
