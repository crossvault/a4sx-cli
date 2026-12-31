"""The SendMessage hook waits as long as Grok's mesh tool for the proxy's notice of a send (one constant, 3 s): the
proxy writes it after the sender's connection ends, which took over 1 s on a loaded host (11-28). A refusal written
1.5 s late still reaches the send's own tool result (blocked), not a cross-session notice 4 s later."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time

from tests.test_cli_mesh_registry import amdx


def test_one_wait_for_both_harnesses_below_the_proxys_fallback():
    import importlib.util
    spec = importlib.util.spec_from_file_location("ipc_hookwait", os.path.join(os.path.dirname(amdx.__file__),
                                                                               "ipc_proxy.py"))
    ipc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ipc)
    assert amdx.GROK_MESH_NOTICE_WAIT_S == amdx.SENDER_NOTICE_WAIT_S
    assert 1.0 < amdx.SENDER_NOTICE_WAIT_S < ipc.SENDER_HOOK_WAIT_S
    assert f"end=time.time()+{amdx.SENDER_NOTICE_WAIT_S!r};" in amdx._IPC_SENDER_HOOK_PY


def test_a_refusal_written_late_still_blocks_the_send(tmp_path):
    d = tmp_path / "sn"
    d.mkdir(mode=0o700)
    mid = "msgid0late1"

    def proxy():   # the proxy handles the frame 1.5 s after the send's connection ended
        time.sleep(1.5)
        (d / f"{mid}.json").write_text(json.dumps({"v": 1, "failed": True, "text": "[a4sx ipc-proxy notice] your "
                                                   "message to bob was NOT delivered: x. Nothing reached bob."}))
    threading.Thread(target=proxy, daemon=True).start()
    r = subprocess.run([sys.executable, "-I", "-c", amdx._IPC_SENDER_HOOK_PY, str(d)],
                       input=json.dumps({"hook_event_name": "PostToolUse", "tool_name": "SendMessage",
                                         "tool_response": {"success": True, "message": "sent", "msg_id": mid}}),
                       capture_output=True, text=True, timeout=30)
    out = json.loads(r.stdout)
    assert out.get("decision") == "block" and "NOT delivered" in out["reason"]
