"""A session `a4sx launch` started as a cell stays that cell, black box, for the CLI under test (`A4SX_CLI_BIN` +
`A4SX_CLI_IMPL`: the Python or the Go program): its start hook takes over no attached cell, not by folder, not by
session id; an ordinary session still gets its attached cell back.

`erin` is the launched cell, `mia` the attached one; mia's proxy is a stand-in.
"""
from __future__ import annotations

import json
import os
import sys
import time

import pytest

from tests.cli_contract import ClaudeHost, StubAttachServer, cli_argv, mkdir_private
from tests.cli_contract.env import write_private_text
from tests.test_cli_contract_launched_cell import MID, PEER, SID, TEXTS, _ask, _unsure, launched  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the peers here are unix sockets")

MIA, TOKEN = "ins_" + "7" * 32, "b" * 64
KEPT = TEXTS["CCA_TEXT_H_KEPT_OUT"].format(cell="erin", other="mia")
UNSURE = TEXTS["CCA_TEXT_H_KEPT_OUT_UNSURE"].format(other="mia")
TAKEN = "This chat is now the a4sx cell «mia» in «team» and receives its messages."


@pytest.fixture
def mia(cli_env):
    """The stored attached cell mia, its proxy (a stand-in) and a binding to an ended session."""
    with StubAttachServer(token=TOKEN) as srv:
        srv.read_message_handler = srv.send_handler   # status looks whether the proxy has read_message
        cli_env.store_cell(name="mia", mesh_id=MID, instance_id=MIA, key="k" * 20, mesh_name="team", make_default=True)
        path = cli_env.state_a4sx / "cells.json"
        doc = json.loads(path.read_text())
        doc["cells"][0]["key"] = f"cells/{MID}/mia.key"   # as a4sx writes it
        write_private_text(path, json.dumps(doc))
        cli_env.write_proxy_state(instance_id=MIA, port=srv.port, token=TOKEN, cell="mia", mesh_id=MID)
        yield srv


def _bind(env, sid="sess-gone", **kw):
    env.write_binding(session_id=sid, cell="mia", instance_id=MIA, mesh_id=MID, mesh_name="team", **kw)


def _bound(env):
    d = json.loads((env.attach_dir / "bindings.json").read_text())["sessions"]
    return {sid: b["cell"] for sid, b in d.items()}


def _hook(host, env=None, sid=SID, source="startup"):
    out = host.cli_env.tmp_path / "env-file"
    out.write_text("")
    r = host.run(["cc-plugin", "hook", "session-start"], env=dict(env or {}, CLAUDE_ENV_FILE=str(out)),
                 stdin=json.dumps({"session_id": sid, "cwd": str(host.cli_env.workdir), "source": source}))
    assert r.returncode == 0
    return r.stdout, out.read_text()



def _same(out, text):
    return bool(out) and json.loads(out) == {"systemMessage": text}


def _hold_lock(env, monkeypatch):
    """The running launch's lock, held by this test process until the test ends."""
    import fcntl
    f = open(env.state_a4sx / "agents" / "erin" / "state" / "launch-default.lock", "w")
    fcntl.flock(f, fcntl.LOCK_EX)
    monkeypatch.setattr(env, "held_lock", f, raising=False)


def _is_erin(host, env):
    status, peers, sent, _read = _ask(host, env)
    return "«erin»" in status[0] and peers == (PEER, False) and not sent[1]


def _is_mia(host, env=None):
    return "«mia»" in _ask(host, env)[0][0]


@pytest.mark.parametrize("snapshot", ["python", "go"])
@pytest.mark.parametrize("way", ["folder", "resume"])
def test_a_launched_cell_never_takes_over_an_attached_cell(cli_env, launched, mia, way, snapshot):   # noqa: F811
    """Not at its start, nor later (a compaction, /clear, a restart, a resumed conversation); mia's attachment stays as
    it is and works in its own session."""
    old = "sess-gone" if way == "folder" else SID
    _bind(cli_env, old, cwd=str(cli_env.workdir) if way == "folder" else "/somewhere/else")
    stored = (cli_env.attach_dir / "bindings.json").read_bytes()
    cell = launched(snapshot=snapshot)
    first = "startup" if way == "folder" else "resume"
    with ClaudeHost(cli_env, "launched") as host:
        out, env_file = _hook(host, cell.env, source=first)
        assert _same(out, KEPT) and env_file == ""
        assert _is_erin(host, cell.env)
        for sid, source in ((SID, "compact"), ("sess-c", "compact"), ("sess-2", "clear"), (SID, "resume")):
            assert _hook(host, cell.env, sid=sid, source=source) == ("", ""), source   # said once in a session
            assert _is_erin(host, cell.env)
    with ClaudeHost(cli_env, "restarted") as host:
        assert _hook(host, cell.env, source="resume") == ("", "")
        assert _is_erin(host, cell.env)
        out, _ = _hook(host, cell.env, sid="sess-new")   # a new session: said again, where it applies
        assert _same(out, KEPT) if way == "folder" else out == ""
        assert _is_erin(host, cell.env)
    assert mia.snapshot_requests() == []   # nothing asked of mia's proxy
    assert (cli_env.attach_dir / "bindings.json").read_bytes() == stored
    os.unlink(cli_env.state_a4sx / "agents" / "erin" / "state" / "launch-default.json")
    with ClaudeHost(cli_env, "mia's own") as host:
        assert "«mia»" in _hook(host, sid=old, source="resume")[0]
        assert _is_mia(host)


@pytest.mark.parametrize("what", ["sessions.json", "bindings.json", "cells.json", "the launch's record", "the agents"])
@pytest.mark.parametrize("way", ["folder", "resume"])
def test_a_file_that_cant_be_read_counts_as_doubt(cli_env, launched, mia, way, what, monkeypatch):   # noqa: F811
    if what == "cells.json" and way == "resume":
        pytest.skip("the session's own binding needs no list of cells")
    if what == "the agents" and os.geteuid() == 0:
        pytest.skip("root reads a folder without permissions too: nothing is unreadable there")
    _bind(cli_env, "sess-gone" if way == "folder" else SID)
    launched()
    state = cli_env.state_a4sx / "agents" / "erin" / "state"
    if what == "the agents":
        os.chmod(cli_env.state_a4sx / "agents", 0)
    elif what == "the launch's record":
        _hold_lock(cli_env, monkeypatch)
        write_private_text(state / "launch-default.json", "{broken")
    else:
        os.unlink(state / "launch-default.json")
        write_private_text((cli_env.state_a4sx if what == "cells.json" else cli_env.attach_dir) / what, "{broken")
    try:
        with ClaudeHost(cli_env, "doubt") as host:
            out, env_file = _hook(host, source="startup" if way == "folder" else "resume")
            assert env_file == "" and TAKEN not in out
            assert _same(out, UNSURE) or what in ("bindings.json", "cells.json")   # which other cell is unknown there
            assert not _is_mia(host)
    finally:
        os.chmod(cli_env.state_a4sx / "agents", 0o700)
    assert mia.snapshot_requests() == []


def test_the_cell_itself_attached_before_says_nothing(cli_env, launched, mia):   # noqa: F811
    cli_env.write_binding(session_id=SID, cell="erin", instance_id=MIA, mesh_id=MID, mesh_name="team")
    cell = launched()
    with ClaudeHost(cli_env, "launched") as host:
        assert _hook(host, cell.env, source="resume") == ("", "")
        assert _is_erin(host, cell.env)


def test_a_conversation_whose_attached_cell_was_forgotten_is_the_launched_cell(cli_env, launched):   # noqa: F811
    """`mesh cell forget mia` left its mark on the conversation (the Go program's file): not said in erin's session, where
    the mesh tools work, and kept for mia's own."""
    forgotten = cli_env.attach_dir / "forgotten.json"
    write_private_text(forgotten, json.dumps({"v": 1, "sessions": {SID: {
        "cell_name": "mia", "instance_id": MIA, "noticed": False,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}}}))
    before = forgotten.read_bytes()
    cell = launched()
    with ClaudeHost(cli_env, "launched") as host:
        assert _hook(host, cell.env, source="resume") == ("", "")
        assert _is_erin(host, cell.env)
        assert _ask(host, cell.env)[3] == (TEXTS["CCA_TEXT_READ_GONE"], True)
    assert forgotten.read_bytes() == before


@pytest.mark.parametrize("way", ["folder", "resume"])
@pytest.mark.parametrize("why", ["no environment", "left-over environment", "its launch ended", "marker"])
def test_in_doubt_nothing_is_taken_over(cli_env, launched, mia, way, why, monkeypatch):   # noqa: F811
    _bind(cli_env, "sess-gone" if way == "folder" else SID)
    env = None
    if why == "no environment":
        launched()
        _hold_lock(cli_env, monkeypatch)
    elif why == "marker":
        write_private_text(cli_env.claude_cfg / ".a4sx-overlay", "aid\n")
    else:
        # a tmux server or an editor once started from inside the cell: it keeps the cell's environment for good
        env = launched(launch_pid=cli_env.spawn_fake_proxy_sleeper()[0]).env
        if why == "its launch ended":
            os.unlink(cli_env.state_a4sx / "agents" / "erin" / "state" / "launch-default.json")
    with ClaudeHost(cli_env, "doubt") as host:
        out, env_file = _hook(host, env, source="startup" if way == "folder" else "resume")
        assert _same(out, UNSURE) and env_file == ""
        assert _ask(host, env) == _unsure()
    assert list(_bound(cli_env).values()) == ["mia"]


def _doubt(env):
    write_private_text(env.claude_cfg / ".a4sx-overlay", "aid\n")


def test_in_doubt_a_session_keeps_the_cell_it_was_attached_to(cli_env, mia):   # noqa: F811
    """Attached on purpose, then compacted twice, then /clear: it stays mia. The same conversation in another process,
    or another conversation once attached, does not become a cell by that."""
    _doubt(cli_env)
    with ClaudeHost(cli_env, "attached") as host:
        assert _hook(host) == ("", "")
        _bind(cli_env, SID)   # `cell attach`: newer than the note of its start
        for _ in range(2):
            out, env_file = _hook(host, source="compact")
            assert "«mia»" in out and "A4SX_CELL=mia" in env_file
            assert _is_mia(host)
        with ClaudeHost(cli_env, "the same conversation again") as other:
            assert _same(_hook(other, source="resume")[0], UNSURE)
            assert _hook(other, source="compact") == ("", "")   # its first note took nothing over: nor does this one
            assert _ask(other) == _unsure()
        assert _is_mia(host)
        assert "«mia»" in _hook(host, sid="sess-2", source="clear")[0]
        assert _is_mia(host)
        path = cli_env.attach_dir / "bindings.json"   # another conversation, once attached to another cell
        doc = json.loads(path.read_text())
        doc["sessions"]["sess-old"] = dict(doc["sessions"]["sess-2"], cell="eve", instance_id="ins_" + "8" * 32, seq=1)
        write_private_text(path, json.dumps(doc))
        out, env_file = _hook(host, sid="sess-old", source="resume")
        assert _same(out, TEXTS["CCA_TEXT_H_KEPT_OUT_UNSURE"].format(other="eve")) and env_file == ""
        assert _ask(host) == _unsure()


@pytest.mark.parametrize("way", ["folder", "resume"])
def test_an_ordinary_session_still_gets_its_cell_back(cli_env, launched, mia, way):   # noqa: F811
    _bind(cli_env, "sess-gone" if way == "folder" else SID, cwd=None if way == "folder" else "/somewhere/else")
    launched(launch_pid=cli_env.spawn_fake_proxy_sleeper()[0])   # a launched cell runs next to it
    with ClaudeHost(cli_env, "plain") as host:
        out, env_file = _hook(host, source="startup" if way == "folder" else "resume")
        assert (TAKEN in out) is (way == "folder") and "«mia»" in out
        assert "A4SX_CELL=mia" in env_file
        assert _is_mia(host)
        assert "«mia»" in _hook(host, sid="sess-2", source="clear")[0]
        assert _is_mia(host)


@pytest.mark.parametrize("where", ["a cell runs as a service", "a crashed launch's pid is reused",
                                   "same terminal server"])
def test_other_terminals_of_a_computer_with_a_launched_cell(cli_env, launched, mia, where, monkeypatch):   # noqa: F811
    """No launch runs above them and nothing of the cell is in their environment: they keep their attached cell."""
    _bind(cli_env)
    if where == "a crashed launch's pid is reused":
        launched()   # its record names this process, which is above the session; nobody holds its lock
        (cli_env.state_a4sx / "agents" / "erin" / "state" / "launch-default.lock").touch()
    else:   # "same terminal server": the launch is a sibling below this process, as in another tmux window
        launched(launch_pid=cli_env.spawn_fake_proxy_sleeper()[0])
        _hold_lock(cli_env, monkeypatch)
    with ClaudeHost(cli_env, "plain") as host:
        assert TAKEN in _hook(host, {"TMUX": "/tmp/tmux-1000/cell,1,0"} if where == "same terminal server" else None)[0]
        assert _is_mia(host)


def _older_note(env, host, cell):
    """The note an older a4sx's hook wrote for a launched session, and mia's binding, which counts for it."""
    _bind(env, SID)
    write_private_text(env.attach_dir / "sessions.json", json.dumps({"v": 1, "seq": 11, "regs": [
        {"host_pid": host.pid, "proc_start": host.proc_start, "session_id": SID, "source": "startup", "fork": False,
         "seq": 9, "cwd": str(env.workdir), "at": "x", "cc_config": str(cell.overlay)}]}))


def test_a_session_known_to_be_launched_keeps_no_other_cell(cli_env, launched, mia):   # noqa: F811
    cell = launched()
    with ClaudeHost(cli_env, "launched") as host:
        _older_note(cli_env, host, cell)
        for _ in range(2):
            assert _hook(host, cell.env, source="compact") == ("", "")
            assert _is_erin(host, cell.env)


@pytest.mark.parametrize("in_doubt", [[(SID, "compact")], [(SID, "compact"), (SID, "compact")],
                                      [(SID, "compact"), ("sess-2", "clear")]], ids=["once", "twice", "and /clear"])
def test_a_launched_session_that_could_not_be_told_for_a_moment(cli_env, launched, mia, in_doubt):   # noqa: F811
    """Known to be erin again, it takes no cell along at /clear: the attachment stays where it is."""
    cell = launched()
    record = cli_env.state_a4sx / "agents" / "erin" / "state" / "launch-default.json"
    was = record.read_text()
    with ClaudeHost(cli_env, "launched") as host:
        _older_note(cli_env, host, cell)
        record.unlink()
        for sid, source in in_doubt:
            _hook(host, cell.env, sid=sid, source=source)
        write_private_text(record, was)
        assert _is_erin(host, cell.env)
        before = _bound(cli_env)
        out, env_file = _hook(host, cell.env, sid="sess-3", source="clear")
        assert _same(out, KEPT) and env_file == ""
        assert _bound(cli_env) == before
        assert _is_erin(host, cell.env)
        assert _hook(host, cell.env, sid="sess-4", source="clear") == ("", "")
        assert _bound(cli_env) == before


def _watch(host, env=None):
    return host.spawn_stream(["cc-plugin", "watch"], env=dict(env or {}, CLAUDE_PLUGIN_ROOT=str(host.cli_env.plugin_dir)))


def _message(proxy, stream, body):
    proxy.push_watch({"type": "a4sx.peer_message", "from": "alice", "body": body, "note": "n"})
    line = stream.read_json_line(timeout=5.0)
    assert line["type"] == "a4sx.peer_message" and body in line["body"]


def _left(conn):
    """The watch closed its sending side: it takes no new messages."""
    conn.settimeout(12)
    return conn.recv(1) == b""


def test_a_watch_that_runs_since_the_doubt_serves_no_other_cell_once_it_is_known(cli_env, launched, mia):   # noqa: F811
    cell = launched()
    record = cli_env.state_a4sx / "agents" / "erin" / "state" / "launch-default.json"
    was = record.read_text()
    with ClaudeHost(cli_env, "launched") as host:
        _older_note(cli_env, host, cell)
        record.unlink()
        stream = _watch(host, cell.env)
        assert stream.read_json_line(timeout=8.0)["text"] == TEXTS["CCA_TEXT_W_CONNECTED"].format(cell="mia")
        time.sleep(6)   # in doubt at a look: it runs on
        _message(mia, stream, "in doubt")
        write_private_text(record, was)
        assert _left(mia.wait_for_watch(1))
        _message(mia, stream, "sent before the proxy knew")   # already handed over: not lost
        mia.close_watch()
        assert stream.read_json_line(timeout=5.0) == {"type": "a4sx.status", "authority": "a4sx",
                                                      "text": TEXTS["CCA_TEXT_W_KEPT_OUT"].format(own="erin", other="mia")}
        assert _is_erin(host, cell.env)
        time.sleep(5)
        assert mia.watch_count() == 1   # it waits
        record.unlink()   # in doubt once more: as before, and nothing is said twice
        mia.wait_for_watch(2)
        _message(mia, stream, "in doubt again")
        write_private_text(record, was)
        assert _left(mia.wait_for_watch(2))
        mia.close_watch()
        time.sleep(3)
        assert len(stream.stdout_so_far().splitlines()) == 0 and mia.watch_count() == 2


def test_a_watch_of_the_launched_cell_itself_runs_on(cli_env, launched, mia):   # noqa: F811
    cell = launched()
    record = cli_env.state_a4sx / "agents" / "erin" / "state" / "launch-default.json"
    was = record.read_text()
    with ClaudeHost(cli_env, "launched") as host:
        _older_note(cli_env, host, cell)
        cli_env.write_binding(session_id=SID, cell="erin", instance_id=MIA, mesh_id=MID, mesh_name="team")
        record.unlink()
        stream = _watch(host, cell.env)
        assert stream.read_json_line(timeout=8.0)["text"] == TEXTS["CCA_TEXT_W_CONNECTED"].format(cell="erin")
        write_private_text(record, was)
        conn = mia.wait_for_watch(1)
        conn.settimeout(7)
        with pytest.raises(TimeoutError):   # past a look: the watch didn't close its sending side
            conn.recv(1)
        conn.settimeout(None)
        _message(mia, stream, "for erin")
        assert mia.watch_count() == 1


def test_the_watch_of_an_attached_session_runs_on(cli_env, launched, mia):   # noqa: F811
    launched()   # a launched cell elsewhere changes nothing
    with ClaudeHost(cli_env, "attached") as host:
        _bind(cli_env, SID)
        assert "«mia»" in _hook(host, source="resume")[0]
        stream = _watch(host)
        assert stream.read_json_line(timeout=8.0)["text"] == TEXTS["CCA_TEXT_W_CONNECTED"].format(cell="mia")
        for n in range(2):
            time.sleep(6)
            _message(mia, stream, f"message {n}")
        assert mia.watch_count() == 1


def test_a_launched_session_an_older_a4sx_made_another_cell(cli_env, launched, mia):   # noqa: F811
    cell = launched()
    with ClaudeHost(cli_env, "launched") as host:
        _older_note(cli_env, host, cell)
        assert _is_erin(host, cell.env)   # before any hook of this version
        out, env_file = _hook(host, cell.env, sid="sess-2", source="clear")
        assert _same(out, KEPT) and env_file == ""
        assert _is_erin(host, cell.env)
    with ClaudeHost(cli_env, "launched again") as host:
        assert _same(_hook(host, cell.env, source="resume")[0], KEPT)
        assert _is_erin(host, cell.env)
    os.unlink(cli_env.state_a4sx / "agents" / "erin" / "state" / "launch-default.json")   # erin's launch ended
    with ClaudeHost(cli_env, "plain") as host:
        assert "«mia»" in _hook(host, source="resume")[0]
        assert _is_mia(host)


def test_a_cell_launched_from_an_attached_session(cli_env, launched, mia, monkeypatch):   # noqa: F811
    cell = launched(launch_pid=1 << 22)
    d = mkdir_private(cli_env.tmp_path / "in" / "@anthropic-ai" / "claude-code")
    inner, launch = d / "cli.py", cli_env.tmp_path / "launch.py"
    inner.write_text("import subprocess, sys\nsys.exit(subprocess.run(sys.argv[1:]).returncode)\n", encoding="utf-8")
    record = cli_env.state_a4sx / "agents" / "erin" / "state" / "launch-default.json"
    launch.write_text("import json, os, subprocess, sys\n"
                      f"open({str(record)!r}, 'w').write(json.dumps({{'v': 1, 'pid': os.getpid()}}))\n"
                      "sys.exit(subprocess.run(sys.argv[1:]).returncode)\n", encoding="utf-8")
    _bind(cli_env, SID)
    real = cli_argv()
    with ClaudeHost(cli_env, "attached") as host:
        assert "«mia»" in _hook(host, source="resume")[0]
        before = _bound(cli_env)
        asked = len(mia.snapshot_requests())
        for sid, source, said in (("sess-a", "startup", False), (SID, "resume", True)):   # its own, and mia's own chat
            with monkeypatch.context() as m:
                m.setattr("tests.cli_contract.host.cli_argv",
                          lambda: [sys.executable, "-I", str(launch), sys.executable, "-I", str(inner), *real])
                out, env_file = _hook(host, cell.env, sid=sid, source=source)
                assert (_same(out, KEPT) if said else out == "") and env_file == ""
                # each run is a new inner Claude Code: the tools there have no hook before them
                assert _is_erin(host, cell.env)
        assert len(mia.snapshot_requests()) == asked   # erin's session asked nothing of mia's proxy
        assert _bound(cli_env) == before
        assert _is_mia(host)
        mia.send_handler = lambda _req: (200, {"ok": True, "status": "sent"})
        assert _ask(host)[2][1] is False   # mia still sends
