"""C19 (0.59.188, the review item a; a user's Windows run): an approved, stored attached cell whose
ipc-proxy dies at its first start is never lost. The person's `a4sx cell attach --as <cell> --json` (from their own
terminal: no Claude Code above it, the binding unchanged) starts it again into the SAME instance, which the registry
then moves from reserved to registered, with the proxy's PoP key.

Real pieces: a4sx's own restart path (_cell_attach_run -> _cell_attach_restart -> _cell_attach_start_proxy: the start
lock, the detached spawn, the start wait, the `attached` answer), a real Python ipc-proxy process, the fake registry
with a reserved cell key (§19.5: reserved -> 201 with the first PoP key). Stubbed: the proxy's argv (the conformance
cell's --config run instead of the launch parts and the private verified copy) and the first start, which is a
process that dies at once, as the Windows dedup crash did. Python only (claude-attach)."""
from __future__ import annotations

import io
import json
import os
import pathlib
import types

import pytest

from tests._builders import load_python_module

from . import _impl
from ._proc import MESH_KEY, proxy_env, wait_for

ROOT = pathlib.Path(__file__).resolve().parents[2]
IID = "ins_" + "e" * 32
SID = "c19-session"


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="the start check reads /proc")
def test_a_proxy_that_died_at_its_start_retries_into_the_same_instance(net, impls, monkeypatch, capsys):
    if impls != ("py", "py"):
        pytest.skip("claude-attach is Python-proxy only")
    amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_c19", cache=False)
    state = net.root / "a4sx-state"
    state.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    monkeypatch.setenv("HOME", str(net.root))
    # the reserved cell: its key is the claim's, the instance has no PoP key yet (RESERVED, never registered)
    net.reg.cell_keys[MESH_KEY] = {"mesh_id": net.mesh_id, "instance_id": IID, "name": "bob"}
    entry = {"name": "bob", "instance_id": IID, "mesh_id": net.mesh_id, "mesh_name": "lab", "base": net.reg.origin}
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"default": IID, "cells": [dict(entry)]})
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda config=None: [])
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)          # the person's own terminal
    amdx._cca_bind(SID, entry, "/w")                               # the poller bound the session, then the start died
    attach_dir = amdx._cca_dir()
    b = net.cell("bob", "py", start=False, mesh_extra={"cell": IID},
                 extra_conf={"harness": "claude-attach", "attach_dir": attach_dir, "attach_cell": IID})
    (b.d / "conf.json").write_text(json.dumps(b.conf()))
    real = _impl.proxy_cmd("py") + ["run", "--config", str(b.d / "conf.json")]
    starts = []

    def argv(e):
        starts.append(e["instance_id"])
        first = len(starts) == 1   # the first start dies at once, before it could register
        return (["python3", "-c", "import sys; sys.stderr.write('PermissionError: [WinError 5]\\n'); sys.exit(1)"]
                if first else real), ()
    monkeypatch.setattr(amdx, "_cell_attach_proxy_argv", argv)
    spawn = amdx._cca_spawn_detached
    env = proxy_env(b.d / "userrun", mesh=True)
    monkeypatch.setattr(amdx, "_cca_spawn_detached", lambda a, stdin_bytes=None, log_path=None, handles=(), env=None:
                        spawn(a, stdin_bytes=stdin_bytes, log_path=log_path, handles=handles, env=dict(env)))
    a = types.SimpleNamespace(mesh=None, agent_as="bob", join=None, json=True, cca_poll=False, config=None)
    retry = amdx.CELL_ATTACH_TEXT_RETRY.format(cell="bob", prog=amdx.PROG)
    pid = None
    try:
        # 1. the start dies: the cell is kept, the answer says how to retry; the instance stays reserved
        rc = amdx.cmd_cell_attach(a)
        doc = json.loads(capsys.readouterr().out)
        assert rc == 0 and doc["state"] == "attached" and doc["say"][-1] == retry, doc
        assert IID not in net.reg.instances
        before = (pathlib.Path(attach_dir) / "bindings.json").read_bytes()
        # 2. the retry: the SAME instance, registered with the proxy's PoP key
        rc = amdx.cmd_cell_attach(a)
        doc = json.loads(capsys.readouterr().out)
        assert rc == 0 and doc["state"] == "attached" and doc["cell"] == "bob" and retry not in doc["say"], doc
        assert starts == [IID, IID]
        assert wait_for(lambda: IID in net.reg.instances, timeout=30), b.stderr()[-2000:]
        ins = net.reg.instances[IID]
        assert ins["spki"] and ins["name"] == "bob" and ins["mesh_id"] == net.mesh_id
        regs = [r for r in net.reg.registrations if r.get("instance_id", IID) == IID]
        assert regs and all(r["pop_spki"] for r in regs)
        st = amdx._cca_proxy_state(IID)
        assert st and st["cell"] == "bob"
        pid = st["pid"]
        # 3. once registered, "running"; the binding was never changed
        assert wait_for(lambda: (amdx._cca_status(amdx._cca_proxy_state(IID), None, 2.0) or {}).get("mesh") == "up",
                        timeout=30)
        rc = amdx.cmd_cell_attach(a)
        doc = json.loads(capsys.readouterr().out)
        assert rc == 0 and doc["proxy"] == "running" and len(starts) == 2
        assert (pathlib.Path(attach_dir) / "bindings.json").read_bytes() == before
    finally:
        st = amdx._cca_proxy_state(IID)
        pid = pid or (st or {}).get("pid")
        if pid:
            try:
                os.kill(pid, 15)   # exactly the proxy this test started
            except OSError:
                pass
            wait_for(lambda: amdx._cca_proxy_state(IID) is None, timeout=15)
    assert io is not None
