"""A cell from `a4sx cell deploy` hears that its own message wasn't sent.

A refusal that only the sender may hear (not_this_session, session_check_failed) never becomes a message to the cell: it
may not have come from there. It comes back through the sender-notices folder. A deployed cell's proxy and mesh tool had
none, so its agent was told "a4sx has your message. Don't send it again", and nothing was sent."""
from __future__ import annotations

import json
import os
import pathlib
import socket
import threading

import pytest

from tests import _short_tmp as a4t_tmp
from tests.test_cli_cell_deploy_windows import amdx, deployed, reg, win  # noqa: F401  (fixtures)
from tests.test_ipc_proxy_delivery_2130 import ipc
from tests.test_ipc_proxy_sender_notices import _stub_native


@pytest.fixture
def cell(deployed, monkeypatch, tmp_path):  # noqa: F811
    """(the folder its start gives the proxy, its mesh server's environment, a proxy that uses that folder)."""
    monkeypatch.setattr(amdx, "_deploy_proxy_file", lambda: "/p/ipc_proxy.py")
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: False)                # Windows' tier: reduced
    caps = {"mesh": [amdx.MESH_PROTO], "cell": True, "launch_mode": True, "sender_notices": True}
    monkeypatch.setattr(amdx, "_mesh_proxy_supports", lambda p: amdx._MESH_PROXY_CAPS.__setitem__(p, caps) or True)
    stored = json.loads((deployed / "cell.json").read_text())
    argv, fds = amdx._deploy_proxy_argv(str(deployed), stored, "/e", "/k")
    for fd in fds:
        os.close(fd)
    folder = argv[argv.index("--sender-notices-dir") + 1] if "--sender-notices-dir" in argv else None
    env = amdx.cstream_mcp_config(amdx._deploy_mcp(str(deployed), stored))["mcpServers"][amdx.GROK_MESH_MCP_NAME]["env"]
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    p, said, _frames = _stub_native(tmp_path)
    p.conf["harness"] = "claude-stream"
    p.sender_dir = ipc.sender_notices_dir(folder) if folder else None    # as the proxy's start makes it
    return folder, p, said


def _send(p, monkeypatch, text="hi"):
    """The mesh tool's send_message to bob; what it writes to bob's mirror reaches this proxy."""
    path = os.path.join(a4t_tmp.short_tmp(), "bob.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)

    def mirror():
        c, _ = srv.accept()
        data = b""
        while part := c.recv(65536):
            data += part
        c.close()
        p.from_harness("bob", {}, os.getpid(), data.decode())
    t = threading.Thread(target=mirror)
    t.start()
    monkeypatch.setattr(amdx, "_grok_mesh_peers", lambda cfg, run: {"bob": path})
    try:
        return amdx._grok_mesh_send("/cfg", "/run", "reviewer", "bob", text, "/own.sock", notices=amdx._grok_mesh_notices_dir())
    finally:
        t.join(10)
        srv.close()


@pytest.mark.parametrize("breaks", [False, True], ids=["not_this_session", "session_check_failed"])
def test_a_refusal_only_for_the_sender_is_the_answer_of_its_send(cell, monkeypatch, breaks):
    folder, p, said = cell

    def session():
        if breaks:
            raise RuntimeError("the look breaks")
        return {"pid": 2 ** 22 + 12345, "messagingSocketPath": "/nowhere"}      # not our ancestor
    p.harness = session
    got = _send(p, monkeypatch)
    assert got.startswith("not sent") and "Don't send it again" not in got, got
    assert not isinstance(got, amdx.MeshTook)                            # the tool's result says it failed
    assert ("couldn't find out" if breaks else "couldn't confirm") in got and said == []


def test_every_other_word_of_a4sx_still_comes_at_once(cell, monkeypatch):
    """The other side of having the folder: elsewhere a quiet word waits there for the next prompt or tool result. In a deployed
    cell nobody types, so that can be days later, when it isn't true any more."""
    folder, p, _said = cell
    p.harness_present, p.note_sock, turns = True, "/note.sock", []
    monkeypatch.setattr(p, "deliver", lambda label, sock, mode, text, *a, **k: turns.append(text) or True)
    p.mesh_local_notice("mesh-client-update", "A newer a4sx is there.")
    assert len(turns) == 1 and "A newer a4sx is there." in turns.pop()
    p.mesh_local_notice("mesh-stopped", "This cell left the mesh.")
    p._grok_notice_q.join()
    assert len(turns) == 1 and "This cell left the mesh." in turns[0]
    assert amdx._grok_mesh_take_info(amdx._grok_mesh_notices_dir()) == []


def test_the_folder_is_the_cells_own_and_an_older_proxy_gets_none(cell, monkeypatch):
    folder, _p, _said = cell
    assert folder == os.environ[amdx.GROK_MESH_ENV_NOTICES] == os.path.join(amdx._ipc_state_dir("reviewer"), "sender-notices")
    assert pathlib.Path(folder).stat().st_mode & 0o077 == 0
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, "/p/ipc_proxy.py", {})
    assert amdx._ipc_sender_dir({"mesh": {"tier": "reduced"}, "proxy_path": "/p/ipc_proxy.py", "name": "reviewer"}) is None
