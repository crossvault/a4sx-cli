"""The a4sx_mesh tools of the Claude Code plugin in a cell `a4sx launch` started, black box, for the CLI under test
(`A4SX_CLI_BIN` + `A4SX_CLI_IMPL`: the Python or the Go program).

Such a cell has no `cell attach` binding. The tools answer as the cell only when its launch is above the session's own
Claude Code; a session that is or may be a cell is never told to attach. The launch here is this test process (the
parent of the fake Claude Code), its peers are records with a socket of the test's.
"""
from __future__ import annotations

import json
import os
import re
import socket
import sys
import threading

import pytest

from tests.cli_contract import (ClaudeHost, OutsideHost, StubAttachServer, cli_argv, expected_prog, load_golden_texts,
                                mkdir_private)
from tests.cli_contract.env import write_private_text

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the peers here are unix sockets")

TEXTS = load_golden_texts()
SID, MID, IID = "sess-launched-1", "msh_" + "a" * 32, "ins_" + "1" * 32
SENT = ("not confirmed yet: a4sx has your message for «{to}». Don't send it again; an answer, if any, comes as a message to "
        "you.")
PEER = "bob"
VERSION = re.compile(r"run a4sx \d+\.\d+\.\d+[\w.+-]* from ")


class Launched:
    """What a launch leaves for the cell `erin`: overlay, runtime dir, snapshot, launch record and one live peer."""

    def __init__(self, env, run, snapshot="python", launch_pid=None, proxy_exit=None):
        self.overlay = mkdir_private(env.state_a4sx / "harness" / "erin" / "claude")
        write_private_text(self.overlay / ".a4sx-overlay", "aid\n")
        self.run = str(run)   # short: a unix socket's path has a limit
        socks = os.path.join(self.run, "cc-socks")
        os.makedirs(socks, 0o700)
        with open(os.path.join(self.run, ".a4sx-hrun"), "w") as f:
            f.write("aid\n")
        pid, _start = env.spawn_fake_proxy_sleeper()
        sock = os.path.join(socks, "p.sock")
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(sock)
        self.srv.listen(4)
        self.got: list[bytes] = []
        threading.Thread(target=self._serve, daemon=True).start()
        write_private_text(self.overlay / "sessions" / f"{pid}.json", json.dumps(
            {"pid": pid, "name": PEER, "messagingSocketPath": sock, "cwd": f"/a4sx-ipc-mirror/{PEER}"}))
        doc = {"python": {"v": 1, "agent": "erin", "launch": {"cell": "erin", "mesh_id": MID, "mesh_name": "team"},
                          "meshes": [{"mesh_id": MID, "registered": True}]},
               "go": {"cell": "erin", "mesh_id": MID, "mesh_name": "team", "updated": "x"}}[snapshot]
        if proxy_exit is not None:
            (doc if snapshot == "go" else doc["launch"])["proxy_exit"] = proxy_exit
        write_private_text(self.overlay / "a4sx-diagnose.json", json.dumps(doc))
        write_private_text(env.state_a4sx / "agents" / "erin" / "state" / "launch-default.json",
                           json.dumps({"v": 1, "pid": launch_pid or os.getpid()}))
        self.env = {"CLAUDE_CONFIG_DIR": str(self.overlay), "XDG_RUNTIME_DIR": self.run, "A4SX_HARNESS": "1",
                    "A4SX_MESH_SESSION": "1"}

    def _serve(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            with c:
                data = b""
                while chunk := c.recv(65536):
                    data += chunk
                self.got.append(data)

    def close(self):
        self.srv.close()


@pytest.fixture
def launched(cli_env, short_tmp_dir):
    made = []

    def make(**kw):
        made.append(Launched(cli_env, short_tmp_dir / str(len(made)), **kw))
        return made[-1]
    yield make
    for x in made:
        x.close()


def _requests():
    calls = [("status", {}), ("list_peers", {}), ("send_message", {"to": PEER, "text": "hi"}),
             ("read_message", {"msg_id": "m1"})]
    return "".join(json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                               "params": {"name": n, "arguments": a}}) + "\n" for i, (n, a) in enumerate(calls))


def _answers(r):
    assert r.returncode == 0, r.stderr
    r.stdout = VERSION.sub("run a4sx X from ", r.stdout)
    res = [json.loads(x)["result"] for x in r.stdout.splitlines()]
    return [(x["content"][0]["text"], x["isError"]) for x in res]


def _ask(host, env=None):
    return _answers(host.run(["cc-plugin", "mcp"], stdin=_requests(), env=env))


def _hook(host, env=None, sid=SID, source="startup"):
    r = host.run(["cc-plugin", "hook", "session-start"], env=env,
                 stdin=json.dumps({"session_id": sid, "cwd": str(host.cli_env.workdir), "source": source}))
    assert r.returncode == 0


def _unsure():
    prog = expected_prog(early_dispatch=True)
    path = os.path.realpath(cli_argv()[-1])   # the program that answers: the tools may be an old copy's
    status, send, read = (TEXTS[k].format(prog=prog, ver="X", path=path)
                    for k in ("CCA_TEXT_M_STATUS_UNSURE", "CCA_TEXT_M_UNSURE", "CCA_TEXT_M_READ_UNSURE"))
    assert send == "not sent: " + read
    assert "cell attach" not in status + send
    return [(status, False), (status, True), (send, True), (read, True)]


@pytest.mark.parametrize("snapshot", ["python", "go"])
def test_the_tools_answer_as_the_launched_cell(cli_env, launched, snapshot):
    cell = launched(snapshot=snapshot)
    with ClaudeHost(cli_env, "launched") as host:
        _hook(host, cell.env)
        want = [(TEXTS["CCA_TEXT_M_STATUS_BOUND"].format(cell="erin", mesh="team", n=1), False), (PEER, False),
                (SENT.format(to=PEER), False), (TEXTS["CCA_TEXT_READ_GONE"], True)]
        assert _ask(host, cell.env) == want
        frame = json.loads(cell.got[0])
        assert 'from-name="erin"' in frame["message"]["content"] and "\nhi\n" in frame["message"]["content"]
        _hook(host, cell.env, sid="sess-launched-2", source="clear")   # /clear: a new session id, the same cell
        assert _ask(host, cell.env) == want
    assert os.listdir(os.path.join(cell.run, "cc-socks")) == ["p.sock"]   # the tools' own socket is gone


@pytest.mark.parametrize("code", [0, 3])
@pytest.mark.parametrize("snapshot", ["python", "go"])
def test_the_tools_say_that_the_cells_proxy_stopped(cli_env, launched, snapshot, code):
    cell = launched(snapshot=snapshot, proxy_exit=code)
    down = TEXTS["CCA_TEXT_M_STATUS_DOWN"].format(cell="erin", mesh="team")
    with ClaudeHost(cli_env, "launched") as host:
        _hook(host, cell.env)
        assert _ask(host, cell.env)[:3] == [(down, False), (down, True), (down, True)]
    assert cell.got == []   # nothing was sent


def test_the_cells_environment_without_its_launch_above_is_not_the_cell(cli_env, launched):
    """Something the cell started (a terminal server, an editor) keeps its environment: a session there isn't it."""
    other, _ = cli_env.spawn_fake_proxy_sleeper()
    cell = launched(launch_pid=other)
    with ClaudeHost(cli_env, "leaked") as host:
        _hook(host, cell.env)
        assert _ask(host, cell.env) == _unsure()
        os.unlink(cli_env.state_a4sx / "agents" / "erin" / "state" / "launch-default.json")   # the launch ended
        assert _ask(host, cell.env) == _unsure()
    assert cell.got == []


def test_a_claude_code_inside_the_cells_claude_code_is_not_the_cell(cli_env, launched, monkeypatch):
    cell = launched()
    inner = mkdir_private(cli_env.tmp_path / "in" / "@anthropic-ai" / "claude-code") / "cli.py"
    inner.write_text("import subprocess, sys\nsys.exit(subprocess.run(sys.argv[1:]).returncode)\n", encoding="utf-8")
    with ClaudeHost(cli_env, "outer") as host:
        write_private_text(cell.overlay / "sessions" / f"{host.pid}.json", json.dumps(
            {"pid": host.pid, "procStart": host.proc_start, "sessionId": SID, "cwd": "/", "kind": "interactive",
             "entrypoint": "cli"}))
        assert _ask(host, cell.env)[1] == (PEER, False)   # the cell's own session
        real = cli_argv()
        monkeypatch.setattr("tests.cli_contract.host.cli_argv", lambda: [sys.executable, "-I", str(inner), *real])
        assert _ask(host, cell.env) == _unsure()
    assert len(cell.got) == 1


def test_a_plain_session_next_to_a_running_cell_is_no_cell(cli_env, launched):
    launched(launch_pid=cli_env.spawn_fake_proxy_sleeper()[0])
    prog = expected_prog(early_dispatch=True)
    with ClaudeHost(cli_env, "plain") as host:
        _hook(host)
        got = _ask(host)
    assert got[0] == (TEXTS["CCA_TEXT_M_STATUS_UNBOUND"].format(prog=prog), False)
    assert got[2] == (TEXTS["CCA_TEXT_M_UNBOUND"].format(prog=prog), True)


@pytest.mark.parametrize("why", ["harness", "session", "cell", "marker", "sessions.json", "bindings.json"])
def test_a_session_that_may_be_a_cell_is_never_told_to_attach(cli_env, why):
    env = {"harness": {"A4SX_HARNESS": "1"}, "session": {"A4SX_MESH_SESSION": "1"},
           "cell": {"A4SX_CELL": "erin"}}.get(why)
    with ClaudeHost(cli_env, "maybe") as host:
        _hook(host)
        if why == "marker":   # a deployed cell's config folder
            write_private_text(cli_env.claude_cfg / ".a4sx-overlay", "aid\n")
        elif why.endswith(".json"):
            write_private_text(cli_env.attach_dir / why, "{broken")
        assert _ask(host, env) == _unsure()


def test_with_no_claude_code_found_above_it_is_never_told_to_attach(cli_env):
    with OutsideHost(cli_env, "none") as host:
        assert _ask(host) == _unsure()


def test_an_attached_session_the_proxy_refuses_is_never_told_to_attach(cli_env):
    with StubAttachServer(token="b" * 64) as srv, ClaudeHost(cli_env, "refused") as host:
        _hook(host)
        cli_env.write_binding(session_id=SID, cell="mia", instance_id=IID, mesh_id=MID, mesh_name="team")
        cli_env.write_proxy_state(instance_id=IID, port=srv.port, token="b" * 64, cell="mia", mesh_id=MID)
        srv.send_handler = lambda _req: (409, {"error": "unbound"})
        srv.read_message_handler = srv.send_handler
        assert _ask(host)[2:] == _unsure()[2:]
