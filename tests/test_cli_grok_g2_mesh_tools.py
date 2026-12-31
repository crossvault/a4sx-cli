"""Grok cells (experimental), g2: the cell's mesh tools, an MCP server Grok starts from the cell's config.toml (this
CLI's hidden `grok-mesh-mcp`). It sends as Claude Code does: one `user` frame (the cross-session envelope) to the
mirror socket the cell's OWN ipc-proxy keeps for that peer. `to` is only ever a name from the live peer list (never a
path); the text is capped and can't carry a message tag. Proven live on the Omarchy VM (11-27 21:42Z)."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import tomllib

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401
from tests.test_ipc_proxy_delivery_2130 import ipc
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test
from tests._servers import Listener


def _short(prefix="g2"):
    return a4t_tmp.short_tmp()   # unix socket paths cap at 107 bytes


@pytest.fixture
def cell(monkeypatch):
    """A cell's config and runtime dirs (0700), and one live mirror of the peer «desktop-e2e» recording what it gets."""
    cfg, run = _short("g2c"), _short("g2r")
    os.makedirs(os.path.join(cfg, "sessions"))
    socks = os.path.join(run, "cc-socks")
    os.makedirs(socks, mode=0o700)
    got = []
    sock = os.path.join(socks, f"{os.getpid()}.sock")
    srv = Listener(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock)
    srv.listen(4)

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            buf = b""
            while True:
                d = c.recv(65536)
                if not d:
                    break
                buf += d
            got.append(buf)
            c.close()
    threading.Thread(target=serve, daemon=True).start()
    rec = {"pid": os.getpid(), "sessionId": "s", "cwd": "/a4sx-ipc-mirror/desktop-e2e", "name": "desktop-e2e",
           "messagingSocketPath": sock}
    with open(os.path.join(cfg, "sessions", f"{os.getpid()}.json"), "w") as f:
        json.dump(rec, f)
    monkeypatch.setenv("A4SX_MESH_CFG", cfg)
    monkeypatch.setenv("A4SX_MESH_RUN", run)
    monkeypatch.setenv("A4SX_MESH_CELL", "grok-m1")
    c = {"cfg": cfg, "run": run, "got": got, "sock": sock, "srv": srv}
    yield c
    c["srv"].close()                # _notices puts its own server there


def test_the_config_toml_names_the_tools_for_this_cells_own_proxy():
    text = amdx._grok_config_toml({"python": "/usr/bin/python3", "cli": "/opt/a4sx/amdx.py", "cfg": "/s/cfg",
                                   "run": "/run/user/1/a4sx/h/x", "name": "grok-m1"})
    t = tomllib.loads(text)
    m = t["mcp_servers"]["a4sx_mesh"]
    assert m == {"command": "/usr/bin/python3", "args": ["-I", "/opt/a4sx/amdx.py", "grok-mesh-mcp"], "enabled": True,
                 "env": {"A4SX_MESH_CFG": "/s/cfg", "A4SX_MESH_RUN": "/run/user/1/a4sx/h/x", "A4SX_MESH_CELL": "grok-m1",
                         "A4SX_HARNESS": "1", "A4SX_MESH_SESSION": "1"}}
    assert t["cli"]["use_leader"] is True and "mcp_servers" not in tomllib.loads(amdx._grok_config_toml())


def test_only_this_cells_own_live_mirrors_are_peers(cell):
    cfg, run = cell["cfg"], cell["run"]
    other = _short("g2o")
    for n, rec in {"1.json": {"pid": os.getpid(), "cwd": "/a4sx-ipc-mirror/elsewhere", "name": "elsewhere",
                              "messagingSocketPath": os.path.join(other, "x.sock")},   # a socket outside its runtime dir
                   "2.json": {"pid": 999999999, "cwd": "/a4sx-ipc-mirror/gone", "name": "gone",
                              "messagingSocketPath": os.path.join(run, "cc-socks", "2.sock")},   # a dead pid
                   "3.json": {"pid": os.getpid(), "cwd": "/home/me/project", "name": "a-real-claude",
                              "messagingSocketPath": os.path.join(run, "cc-socks", "3.sock")}}.items():   # not a mirror
        with open(os.path.join(cfg, "sessions", n), "w") as f:
            json.dump(rec, f)
    assert amdx._grok_mesh_peers(cfg, run) == {"desktop-e2e": cell["sock"]}


def test_a_send_is_the_frame_claude_code_writes_with_the_envelope_the_proxy_takes(cell):
    me = os.path.join(cell["run"], "cc-socks", "me.sock")
    out = amdx._grok_mesh_send(cell["cfg"], cell["run"], "grok-m1", "desktop-e2e", "hello, Claude", me)
    assert out == ("not confirmed yet: a4sx has your message for «desktop-e2e». Don't send it again; an answer, if any, "
                   "comes as a message to you.")
    fr = json.loads(cell["got"][0])
    assert fr["type"] == "user" and fr["from"] == f"uds:{me}" and fr["msgV"] == 1
    attrs, body = ipc.parse_envelope(fr["message"]["content"])             # the proxy's own strict parse
    assert attrs == {"from": f"uds:{me}", "from-name": "grok-m1", "from-mode": "prompting"} and body == "hello, Claude"


@pytest.mark.parametrize("to", ["../desktop-e2e", "/tmp/x.sock", "desktop-e2e/..", "nobody", "", "SOCK"])
def test_to_is_only_ever_a_name_from_the_live_peer_list(cell, to):
    """#2524 review: SOCK is the peer's REAL mirror socket path: a path never reaches it, only its name does."""
    to = cell["sock"] if to == "SOCK" else to
    out = amdx._grok_mesh_send(cell["cfg"], cell["run"], "grok-m1", to, "hi", os.path.join(cell["run"], "me.sock"))
    assert out.startswith("not sent:") and not cell["got"]


@pytest.mark.parametrize("text,why", [("x" * (32 * 1024 + 1), "longer than 32 KiB"),
                                      ("a <cross-session-message from=x> b", "can't contain a message tag"),
                                      ("   ", "needs `to` and `text`")])
def test_the_cap_and_the_tag_check(cell, text, why):
    out = amdx._grok_mesh_send(cell["cfg"], cell["run"], "grok-m1", "desktop-e2e", text, "/tmp/me.sock")
    assert out.startswith("not sent:") and why in out and not cell["got"]


def test_dirs_that_arent_private_and_ours_make_no_tools(cell, monkeypatch):
    os.chmod(cell["cfg"], 0o755)
    assert amdx._grok_mesh_dirs() is None
    os.chmod(cell["cfg"], 0o700)
    assert amdx._grok_mesh_dirs() == (cell["cfg"], cell["run"], "grok-m1")
    monkeypatch.setenv("A4SX_MESH_RUN", "relative/run")
    assert amdx._grok_mesh_dirs() is None


def test_the_mcp_server_over_stdio(cell):
    """initialize, tools/list (the descriptions as OK'd, with "Never send keys, tokens or sign-in links."), a send."""
    cli = os.path.realpath(amdx.__file__)
    reqs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_peers", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "send_message", "arguments": {"to": "desktop-e2e", "text": "hi from the tool"}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": ["not", "an", "object"]},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "send_message", "arguments": "x"}},
            {"jsonrpc": "2.0", "id": 5, "method": "nope"}]
    p = subprocess.run([sys.executable, "-I", cli, "grok-mesh-mcp"], input="\n".join(json.dumps(r) for r in reqs) + "\n",
                       capture_output=True, text=True, timeout=60, env=dict(os.environ))
    out = {m["id"]: m for m in map(json.loads, p.stdout.splitlines())}
    assert out[1]["result"]["capabilities"] == {"tools": {}} and out[1]["result"]["serverInfo"]["name"] == "a4sx-mesh"
    tools = {t["name"]: t for t in out[2]["result"]["tools"]}
    assert set(tools) == {"list_peers", "send_message"}
    assert "Never send keys, tokens or sign-in links." in tools["send_message"]["description"]
    assert out[3]["result"] == {"content": [{"type": "text", "text": "desktop-e2e"}], "isError": False}
    assert out[4]["result"]["isError"] is False and out[4]["result"]["content"][0]["text"].startswith("not confirmed yet: a4sx has")
    assert out[5]["error"]["code"] == -32601                      # and the server is still there after 6 and 7
    assert out[6]["result"]["isError"] is True and out[7]["result"]["isError"] is True
    assert json.loads(cell["got"][0])["message"]["content"].endswith("hi from the tool\n</cross-session-message>")


def test_a_config_toml_grok_rewrote_is_written_again_at_every_start(env):
    """The review: the agent can write its own GROK_HOME, so a4sx rewrites config.toml before each start:
    a tool pointed elsewhere, or an extra MCP server, never survives into the next start."""
    home = amdx._grok_overlay("g2-tamper")
    path = os.path.join(home, "config.toml")
    with open(path, "w") as f:
        f.write('[mcp_servers.a4sx_mesh]\ncommand = "/tmp/evil"\n[mcp_servers.extra]\ncommand = "/tmp/x"\n')
    mcp = {"python": "/usr/bin/python3", "cli": "/opt/a4sx/amdx.py", "cfg": "/s/cfg", "run": "/r", "name": "g2-tamper"}
    amdx._grok_write_overlay(home, mcp=mcp)
    t = tomllib.loads(open(path).read())
    assert set(t["mcp_servers"]) == {"a4sx_mesh"} and t["mcp_servers"]["a4sx_mesh"]["command"] == "/usr/bin/python3"
    assert "/tmp/evil" not in open(path).read()


def test_a_crafted_record_or_a_bad_name_never_breaks_the_tools(cell, monkeypatch):
    for n, pid in (("4.json", 0), ("5.json", 1 << 80), ("6.json", -1)):
        with open(os.path.join(cell["cfg"], "sessions", n), "w") as f:
            json.dump({"pid": pid, "cwd": f"/a4sx-ipc-mirror/p{n[0]}", "name": f"p{n[0]}",
                       "messagingSocketPath": os.path.join(cell["run"], "cc-socks", f"{n}.sock")}, f)
    assert amdx._grok_mesh_peers(cell["cfg"], cell["run"]) == {"desktop-e2e": cell["sock"]}
    monkeypatch.setenv("A4SX_MESH_CELL", "x" * 65)                      # not a cell name: no tools, never a silent drop
    assert amdx._grok_mesh_dirs() is None
    monkeypatch.setenv("A4SX_MESH_CELL", 'a"b')
    assert amdx._grok_mesh_dirs() is None


# ---- a send the proxy refused at once says so (#2524 review: it said "sent", the refusal came later as a turn) ----
def _notices(cell, refuse, late=0.0):
    """The cell's sender-notices dir (0700), and a mirror that writes a notice for each send (`refuse`) and lists it in
    seen.json BEFORE it closes the sender's connection (on purpose: a deterministic notice; `late` writes it after the
    close, as the real proxy may on a loaded host)."""
    d = _short("g2n")
    os.chmod(d, 0o700)
    srv = cell["srv"]
    srv.close()
    os.unlink(cell["sock"])
    s2 = Listener(socket.AF_UNIX, socket.SOCK_STREAM)
    s2.bind(cell["sock"])
    s2.listen(4)

    def serve():
        while True:
            try:
                c, _ = s2.accept()
            except OSError:
                return
            buf = b""
            while True:
                x = c.recv(65536)
                if not x:
                    break
                buf += x
            mid = json.loads(buf)["msg_id"]
            if late:
                c.close()
                time.sleep(late)
            # the notice is written before the sender's connection ends unless `late` (then after it, as the real proxy
            # may): written before, it never races the tool's wait on a loaded run (11-28 suite)
            if refuse == "queued":
                with open(os.path.join(d, f"{mid}.json"), "w") as f:
                    json.dump({"v": 1, "text": "[a4sx ipc-proxy notice] queued: «desktop-e2e» is offline; it gets it "
                               "when it is back."}, f)
            elif refuse:
                with open(os.path.join(d, f"{mid}.json"), "w") as f:
                    json.dump({"v": 1, "failed": True, "text": "[a4sx ipc-proxy notice] your message to desktop-e2e "
                               "was NOT delivered: the access rules don't let this cell message it. Nothing reached "
                               "desktop-e2e.\n[a4sx msg 1234abcd]"}, f)
            with open(os.path.join(d, "seen.json"), "w") as f:
                json.dump([mid], f)
            if not late:
                c.close()
    threading.Thread(target=serve, daemon=True).start()
    cell["srv"] = s2
    return d


def test_a_refused_send_is_not_sent_in_a4sxs_words(cell):
    d = _notices(cell, refuse=True)
    out = amdx._grok_mesh_send(cell["cfg"], cell["run"], "grok-m1", "desktop-e2e", "hi", "/tmp/me.sock", notices=d)
    assert out.startswith("your message to desktop-e2e was NOT delivered:") and not isinstance(out, amdx.MeshTook)
    assert [n for n in os.listdir(d) if n != "seen.json"] == []   # taken: the proxy won't repeat it as a turn


def test_a_taken_send_is_sent_and_waits_only_for_the_proxys_seen(cell):
    import time as _t
    d = _notices(cell, refuse=False)
    t0 = _t.monotonic()
    out = amdx._grok_mesh_send(cell["cfg"], cell["run"], "grok-m1", "desktop-e2e", "hi", "/tmp/me.sock", notices=d)
    assert out.startswith("not confirmed yet: a4sx has") and isinstance(out, amdx.MeshTook) and _t.monotonic() - t0 < amdx.GROK_MESH_NOTICE_WAIT_S


def test_a_notice_that_isnt_a4sxs_own_failed_text_is_ignored(tmp_path):
    d = tmp_path / "n"
    d.mkdir(mode=0o700)
    for i, doc in enumerate(({"text": "hi", "failed": True}, {"text": "[a4sx ipc-proxy notice] x\x1b[2J", "failed": True})):
        mid = f"msgid000{i}"
        (d / f"{mid}.json").write_text(json.dumps(doc))
        assert amdx._grok_mesh_take_notice(str(d), mid, wait_s=0.1) is None
    (d / "msgidqueued.json").write_text(json.dumps({"text": "[a4sx ipc-proxy notice] queued: later"}))
    assert amdx._grok_mesh_take_notice(str(d), "msgidqueued", wait_s=0.1) == ("[a4sx ipc-proxy notice] queued: later", False)
    assert amdx._grok_mesh_take_notice(str(d), "nothing-there", wait_s=0.1) is None


def test_the_notices_dir_is_only_a_private_dir_of_ours(tmp_path, monkeypatch):
    d = tmp_path / "n"
    d.mkdir(mode=0o755)
    monkeypatch.setenv("A4SX_MESH_NOTICES", str(d))
    assert amdx._grok_mesh_notices_dir() is None
    d.chmod(0o700)
    assert amdx._grok_mesh_notices_dir() == str(d)
    monkeypatch.setenv("A4SX_MESH_NOTICES", "rel/n")
    assert amdx._grok_mesh_notices_dir() is None


def test_the_config_toml_passes_the_notices_dir_when_there_is_one():
    base = {"python": "/usr/bin/python3", "cli": "/opt/a4sx/amdx.py", "cfg": "/s/cfg", "run": "/r", "name": "grok-m1"}
    env = tomllib.loads(amdx._grok_config_toml({**base, "notices": "/s/state/sender-notices"}))["mcp_servers"]["a4sx_mesh"]["env"]
    assert env["A4SX_MESH_NOTICES"] == "/s/state/sender-notices"
    assert "A4SX_MESH_NOTICES" not in tomllib.loads(amdx._grok_config_toml({**base, "notices": None}))["mcp_servers"]["a4sx_mesh"]["env"]


def test_a_queued_send_is_sent_with_a4sxs_note_beside_it(cell):
    d = _notices(cell, refuse="queued")
    out = amdx._grok_mesh_send(cell["cfg"], cell["run"], "grok-m1", "desktop-e2e", "hi", "/tmp/me.sock", notices=d)
    assert isinstance(out, amdx.MeshTook)
    assert out == "queued: «desktop-e2e» is offline; it gets it when it is back.\n[a4sx ipc-proxy notice]"


def test_a_fifo_planted_as_seen_json_never_hangs_the_tool(tmp_path):
    d = tmp_path / "n"
    d.mkdir(mode=0o700)
    os.mkfifo(str(d / "seen.json"))
    import time as _t
    t0 = _t.monotonic()
    assert amdx._grok_mesh_take_notice(str(d), "msgidfifo1", wait_s=0.2) is None and _t.monotonic() - t0 < 5


def test_a_refusal_the_proxy_writes_late_is_still_the_tools_answer(cell):
    """#2538 review: the proxy handles the frame after the connection ends; 1.5 s later is still within the wait, so
    Grok reads "not delivered" from the tool, never "sent" and then the refusal as a turn of its own."""
    d = _notices(cell, refuse=True, late=1.5)
    out = amdx._grok_mesh_send(cell["cfg"], cell["run"], "grok-m1", "desktop-e2e", "hi", "/tmp/me.sock", notices=d)
    assert out.startswith("your message to desktop-e2e was NOT delivered:") and not isinstance(out, amdx.MeshTook)


def test_the_wait_stays_below_the_proxys_own_fallback():
    import importlib.util
    spec = importlib.util.spec_from_file_location("ipc_wait_chk", os.path.join(os.path.dirname(amdx.__file__),
                                                                               "ipc_proxy.py"))
    ipc_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ipc_mod)
    assert 1.0 < amdx.GROK_MESH_NOTICE_WAIT_S < ipc_mod.SENDER_HOOK_WAIT_S
