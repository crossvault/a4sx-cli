"""A mesh message lost although its sender was told "sent" (2026-12-22, CLI 1.0.1).

The sending cell's session ran on, but its record wasn't found for a while. The proxy signed the cell off at every peer
after one look; the session's own mesh tool then sent over the still open link, the peer had no route any more and
refused the message (`unknown_sender`), and the notice about that was dropped (`no_harness`). The tool said "sent".

What set it off: Claude Code compacted the session in the middle of a turn. The plugin's SessionStart hook (source
`compact`) deletes the session's permission-mode file (the person may change the mode without a prompt). Without it the
proxy doesn't write into the session's inbox, and it took that for "the session is gone". Two questions: is the session
there (its process and its record), and may a message be handed over now (its mode).

Two real proxies on a real mesh link for the whole way (the session's record is moved away and back), and the real
claude-attach endpoint for the tool's answer and the notices."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import threading
import time

import pytest

from tests._builders import load_python_module
from tests._netguard import guarded_env
from tests.test_cc_attach_pipe_delivery import bound, win  # noqa: F401  (fixture)
from tests.test_cc_attach_proxy import IID, SID, attach, binds, bound_here, me, regs, req, start  # noqa: F401
from tests.test_cc_attach_proxy import ipc as cca_ipc
from tests.test_ipc_proxy_delivery_2130 import (Cell, FakeLink, clean_store, reg, short_tmp, wait_for)  # noqa: F401
from tests import test_ipc_proxy_delivery_2130 as d2130
from tests.test_ipc_proxy_delivery_2130 import MESH
from tests.test_ipc_proxy_delivery_2130 import ipc as mesh_ipc
from tests.test_ipc_proxy_delivery_queue import _qstub

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the start check reads /proc")

ROOT = pathlib.Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _fast_attach_http_shutdown(monkeypatch):
    """Shorten ThreadingHTTPServer.serve_forever's 0.5 s poll_interval to 0.01 s so teardown is instant."""
    import http.server
    orig = http.server.ThreadingHTTPServer.serve_forever

    def _fast_serve(self, poll_interval=0.5):
        return orig(self, poll_interval=min(poll_interval, 0.01))

    monkeypatch.setattr(http.server.ThreadingHTTPServer, "serve_forever", _fast_serve)


_AMDX_MOD = None


def _amdx():
    global _AMDX_MOD
    if _AMDX_MOD is None:
        _AMDX_MOD = load_python_module(ROOT / "cli" / "amdx.py", "amdx_lost_message_shared", cache=False)
    return _AMDX_MOD


class _FastTime:
    """Proxy for `time` inside `mesh_ipc`: shortens watch_harness's 0.3 s tick sleep to 0.01 s."""

    def __getattr__(self, name):
        return getattr(time, name)

    def sleep(self, s):
        time.sleep(0.01 if s == 0.3 else s)


def _attach_tick_counter(cell):
    cond = threading.Condition()
    state = {"n": 0}
    orig = cell.p.presence_tick

    def wrapped(h):
        try:
            return orig(h)
        finally:
            with cond:
                state["n"] += 1
                cond.notify_all()

    cell.p.presence_tick = wrapped
    cell._tick_cond, cell._tick_state = cond, state


def _wait_ticks(cell, n=2, timeout=5.0):
    with cell._tick_cond:
        target = cell._tick_state["n"] + n
        end = time.monotonic() + timeout
        while cell._tick_state["n"] < target:
            rem = end - time.monotonic()
            if rem <= 0:
                return False
            cell._tick_cond.wait(rem)
    return True


@pytest.fixture
def pair(short_tmp, reg, monkeypatch):  # noqa: F811
    """alice and bob, linked, each with a route to the other."""
    monkeypatch.setattr(mesh_ipc, "time", _FastTime())
    monkeypatch.setattr(mesh_ipc, "DELIVERY_RETRY_MAX_S", 0.02)
    monkeypatch.setitem(d2130.FAST, "poll_floor_s", 0.02)
    monkeypatch.setitem(d2130.FAST, "backoff_start_s", 0.01)
    monkeypatch.setitem(d2130.FAST, "backoff_max_s", 0.1)
    keys = str(short_tmp / "keys")
    ids = {n: mesh_ipc.MeshIdentity(mesh_ipc.mesh_key_dir(keys, n, MESH)) for n in ("alice", "bob")}
    cells = {}
    errs = []

    def _start(name, peer_aid):
        try:
            c = Cell(short_tmp, name, peer_aid)
            _attach_tick_counter(c)
            c.boot(reg, keys)
            cells[name] = c
        except BaseException as exc:
            errs.append(exc)

    threads = [
        threading.Thread(target=_start, args=("alice", ids["bob"].aid)),
        threading.Thread(target=_start, args=("bob", ids["alice"].aid)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if errs:
        for c in cells.values():
            c.stop()
        raise errs[0]
    a, b = cells["alice"], cells["bob"]
    try:
        assert wait_for(lambda: a.p.by_name.get("bob") and b.p.by_name.get("alice") and a.p.harness_present, 20)
        yield a, b
    finally:
        for c in (a, b):
            c.stop()


class _Record:
    """The session record of a cell's running session, moved away and back."""

    def __init__(self, cell):
        self.path = pathlib.Path(cell.p.sessions) / f"{cell.cc_pid}.json"
        self.away = self.path.with_suffix(".away")

    def hide(self):
        os.rename(self.path, self.away)

    def back(self):
        os.rename(self.away, self.path)


def _tool_send(cell, to, body):
    """What the session's mesh tool reaches: the endpoint's send, on this cell's proxy."""
    return mesh_ipc.AttachEndpoint(cell.p, str(cell.p.state), IID).send(to, body)


def _bodies(cell, body):
    return [e for e in cell.got(body) if "relayed via a4sx ipc-proxy" in e["line"]]


# ---- a compaction in the middle of a turn ------------------------------------------------------------------------------
class _Plugin:
    """The plugin's real hooks for alice's session, which her proxy reaches through its inbox pipe (as on Windows; a
    regular file stands in for the pipe)."""

    def __init__(self, amdx, cell, pipe, monkeypatch):
        self.amdx, self.cell, self.pipe = amdx, cell, pipe
        f = pathlib.Path(cell.p.sessions) / f"{cell.cc_pid}.json"
        rec = dict(json.loads(f.read_text()), messagingSocketPath=str(pipe))
        f.write_text(json.dumps(rec))
        f.with_name(f"{cell.cc_pid}.{mesh_ipc.cc_socket_key_hash(str(pipe))}.key").write_text(
            json.dumps({"peerToken": "c" * 32, "procStart": rec["procStart"]}))
        self.sid, host = rec["sessionId"], (cell.cc_pid, rec["procStart"])
        monkeypatch.setattr(amdx, "_cca_host", lambda: host)
        monkeypatch.setattr(amdx, "_cca_start_proxy", lambda iid: None)
        self.start("startup")
        amdx._cca_bind(self.sid, {"name": "alice", "instance_id": IID, "mesh_id": MESH, "mesh_name": "lab"}, "/w")
        self.hook("UserPromptSubmit")
        self.file = pathlib.Path(amdx._cca_dir()) / "modes" / f"{self.sid}.json"

    def start(self, source):
        self.amdx._cca_hook_start({"session_id": self.sid, "cwd": "/w", "source": source})

    def hook(self, event, mode="default", **kw):
        self.amdx._cca_hook_mode({"session_id": self.sid, "permission_mode": mode, "hook_event_name": event, **kw})

    def arrived(self, body):
        return [x for x in self.pipe.read_text().splitlines() if body in x]


@pytest.fixture
def attached_pair(pair, short_tmp, monkeypatch):  # noqa: F811
    """`pair` with alice as a claude-attach cell: her session by its hooks and its record. The proxy waits 1 s, not
    15, before a session it can't find counts as gone, so a few seconds here stand for many minutes."""
    monkeypatch.setattr(mesh_ipc, "PRESENCE_GRACE_S", 0.04, raising=False)
    a, b = pair
    amdx = _amdx()
    (short_tmp / "st").mkdir(mode=0o700)
    pipe = short_tmp / "inbox-pipe"
    pipe.write_text("")
    monkeypatch.setenv("XDG_STATE_HOME", str(short_tmp / "st"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(pathlib.Path(a.p.sessions).parent))
    monkeypatch.setattr(mesh_ipc, "ATTACH_PIPE_CACHE_S", 0.0)
    monkeypatch.setattr(mesh_ipc, "attach_pipe_on", lambda: True)
    monkeypatch.setattr(mesh_ipc, "pf_is_pipe_path", lambda p: p == str(pipe))
    monkeypatch.setattr(mesh_ipc, "pf_win_pipe_server", lambda f: (a.cc_pid, mesh_ipc.pf_uid()))
    monkeypatch.setattr(mesh_ipc, "pf_start_matches", lambda x, y: str(x) == str(y))
    monkeypatch.setattr(mesh_ipc, "attach_cc_managed_settings", lambda: [])
    real = open   # "r+b" on a regular file writes at its start: append, as a pipe would
    monkeypatch.setattr(mesh_ipc, "open", lambda f, *x, **k: real(f, "ab", **k) if f == str(pipe) else real(f, *x, **k),
                        raising=False)
    plugin = _Plugin(amdx, a, pipe, monkeypatch)
    a.p.attach_ep = mesh_ipc.AttachEndpoint(a.p, amdx._cca_dir(), IID)
    a.p.conf["harness"] = "claude-attach"
    assert a.p.harness() is not None and a.p.harness()["harness"] == "claude-attach"
    assert _wait_ticks(a, 2)   # the main loop has seen it
    assert a.p.harness_present
    yield a, b, plugin
    a.p.harness = lambda: None
    a.p.attach_ep = None   # nothing was served: only its lookups were used


def _send_arrives_once(a, b, body):
    assert a.p.attach_ep.send("bob", body)[0] == 200
    assert wait_for(lambda: _bodies(b, body), 20), (a.events("nack_rx"), a.events("notice_skipped"))
    assert _wait_ticks(a, 2) and _wait_ticks(b, 2)
    assert len(_bodies(b, body)) == 1


def test_a_compaction_then_a_long_turn_without_a_prompt(attached_pair):
    """The cell stays signed on and sends; an incoming message waits and arrives once after the next prompt. Here
    the mode was lost on the way."""
    a, b, plugin = attached_pair
    plugin.start("compact")
    plugin.file.unlink()
    time.sleep(0.06)
    assert _wait_ticks(a, 2)
    _send_arrives_once(a, b, "sent-after-a-compaction")
    b.send("alice", "came-in-the-meantime")
    assert wait_for(lambda: b.events("nack_rx"), 10)
    assert [(e["reason"], e.get("detail")) for e in b.events("nack_rx")][0] == ("offline", "not_ready")
    assert _wait_ticks(b, 3) and _wait_ticks(a, 2)
    assert plugin.arrived("came-in-the-meantime") == []
    plugin.hook("UserPromptSubmit")
    assert wait_for(lambda: plugin.arrived("came-in-the-meantime"), 40)
    assert _wait_ticks(b, 3) and _wait_ticks(a, 2)
    assert len(plugin.arrived("came-in-the-meantime")) == 1
    assert b.events("withdrawn") == [] and a.events("harness") == [e for e in a.events("harness") if e["present"]]


def test_a_compaction_keeps_the_mode_of_its_own_session(attached_pair):
    """The same process goes on with the same session: messages arrive without a new prompt. A start forgets the mode."""
    a, b, plugin = attached_pair
    plugin.start("startup")
    assert not plugin.file.exists()
    plugin.hook("UserPromptSubmit")
    plugin.start("compact")
    assert json.loads(plugin.file.read_text())["perm_mode"] == "default"
    b.send("alice", "right-after-the-compaction")
    assert wait_for(lambda: plugin.arrived("right-after-the-compaction"), 40)
    assert _wait_ticks(b, 3) and _wait_ticks(a, 2)
    assert len(plugin.arrived("right-after-the-compaction")) == 1 and b.events("nack_rx") == []
    for source in ("resume", "clear"):
        plugin.hook("UserPromptSubmit")
        plugin.start(source)
        assert not plugin.file.exists(), source


def test_a_mode_changed_after_the_compaction_is_respected(attached_pair):
    """The person switches to "never ask" right after the compaction. The next tool call reports that, so nothing
    goes into the inbox (Claude Code would hold it there); back in the old mode, the message arrives, once."""
    a, b, plugin = attached_pair
    plugin.start("compact")
    plugin.hook("PostToolUse", "bypassPermissions")
    b.send("alice", "for-the-asking-mode")
    assert wait_for(lambda: b.events("nack_rx"), 10)
    assert _wait_ticks(b, 3) and _wait_ticks(a, 2)
    assert plugin.arrived("for-the-asking-mode") == [] and b.events("withdrawn") == []
    plugin.hook("PostToolUse", "default")
    assert wait_for(lambda: plugin.arrived("for-the-asking-mode"), 40)
    assert _wait_ticks(b, 3) and _wait_ticks(a, 2)
    assert len(plugin.arrived("for-the-asking-mode")) == 1


@pytest.mark.parametrize("what", ["deleted", "empty", "broken", "a folder", "another session", "plan", "bypass by a subagent"])
def test_whatever_happens_to_the_mode_file_the_cell_stays(attached_pair, what):
    """Another program deletes or replaces the file in the middle of a turn: never a withdraw while the session's
    process runs, its sends work, and nothing is handed over on a mode the session's own hooks didn't record."""
    a, b, plugin = attached_pair
    f = plugin.file
    if what == "bypass by a subagent":
        plugin.hook("PostToolUse", "bypassPermissions", agent_id="agent-1", agent_type="Explore")
        assert json.loads(f.read_text())["perm_mode"] == "default"
    else:
        f.unlink()
    if what == "a folder":
        f.mkdir()
    elif what in ("empty", "broken"):
        f.write_text("" if what == "empty" else '{"v": 1, "perm_mo')
    elif what == "another session":
        f.write_text(json.dumps({"v": 1, "perm_mode": "default", "session_id": "some-other-session"}))
    elif what == "plan":
        plugin.hook("PostToolUse", "plan")
    if what != "bypass by a subagent":
        assert a.p.harness() is None
    time.sleep(0.06)
    assert _wait_ticks(a, 2)
    _send_arrives_once(a, b, "sent-all-the-same")
    assert b.events("withdrawn") == []


def test_a_session_that_ended_signs_off_although_its_mode_was_unknown(attached_pair):
    a, b, plugin = attached_pair
    plugin.start("compact")
    assert _wait_ticks(a, 2)
    a.cc.kill()
    a.cc.wait()
    assert wait_for(lambda: "alice" not in b.p.by_name, 5)


# ---- the deciding case -------------------------------------------------------------------------------------------------
def test_the_record_is_gone_for_5_s_while_the_tool_sends_and_the_message_arrives_once(pair):
    a, b = pair
    rec = _Record(a)
    rec.hide()
    assert _wait_ticks(a, 3)
    body = "sent-while-the-record-was-gone"
    assert _tool_send(a, "bob", body)[0] == 200
    assert _wait_ticks(a, 3)
    rec.back()
    assert wait_for(lambda: _bodies(b, body), 30), (a.events("nack_rx"), a.events("notice_skipped"))
    assert _wait_ticks(a, 3) and _wait_ticks(b, 2)   # a second copy would come from the queue
    assert len(_bodies(b, body)) == 1


def test_a_send_after_the_cell_signed_off_signs_it_on_first(pair, monkeypatch):
    """The record stays away longer than the proxy waits: the cell is signed off at bob. The tool call shows that the
    session runs, so bob gets the announcement before the message, and the message once."""
    monkeypatch.setattr(mesh_ipc, "PRESENCE_GRACE_S", 0.04, raising=False)
    a, b = pair
    rec = _Record(a)
    assert wait_for(lambda: a.p.mirrors.get("bob") and b.p.mirrors.get("alice"), 10)   # both started: signing off mid-start holds up bob's reader
    rec.hide()
    assert wait_for(lambda: "alice" not in b.p.by_name, 20)
    monkeypatch.setattr(mesh_ipc, "PRESENCE_GRACE_S", 15.0)
    body = "sent-while-signed-off"
    assert _tool_send(a, "bob", body)[0] == 200
    assert wait_for(lambda: _bodies(b, body), 20), (a.events("nack_rx"), a.events("notice_skipped"))
    rec.back()
    assert _wait_ticks(a, 3) and _wait_ticks(b, 2)
    assert len(_bodies(b, body)) == 1
    assert not [e for e in b.events("drop") if e.get("reason") == "unknown_sender"]


# ---- signing off takes more than one look --------------------------------------------------------------------------------
def test_a_record_missing_for_a_moment_does_not_sign_the_cell_off(pair):
    a, b = pair
    rec = _Record(a)
    rec.hide()
    assert _wait_ticks(a, 3)
    rec.back()
    assert _wait_ticks(a, 2)
    assert b.events("withdrawn") == [] and "alice" in b.p.by_name


def test_a_session_that_really_ended_signs_off_at_once(pair):
    a, b = pair
    a.cc.kill()
    a.cc.wait()
    assert wait_for(lambda: "alice" not in b.p.by_name, 5)


def test_a_session_that_ended_but_was_never_reaped_signs_off(pair):
    """A container without an init: the process stays in the process table (state Z), with its pid and its start."""
    a, b = pair
    a.cc.kill()   # no wait(): nobody reaps it
    assert wait_for(lambda: mesh_ipc.proc_stat(a.cc_pid)[0] == "Z", 5)
    assert wait_for(lambda: "alice" not in b.p.by_name, 5)
    assert a.p.harness() is None and a.p._session_ended()
    assert mesh_ipc.proc_stat(a.cc_pid)[0] == "Z"


def test_a_full_link_hears_the_sign_off_later(pair, monkeypatch):
    """The link refuses the announcement (no error): the peer would go on seeing the cell for as long as the link lasts."""
    a, b = pair
    link = a.p.links[a.p.routes[a.p.by_name["bob"]]["origin"]]
    with monkeypatch.context() as mp:
        mp.setattr(link, "send_t", lambda *_a, **_k: False)   # as with a full buffer
        a.cc.kill()
        a.cc.wait()
        assert wait_for(lambda: not a.p.harness_present, 5)
        assert _wait_ticks(a, 2)
        assert "alice" in b.p.by_name
    assert wait_for(lambda: "alice" not in b.p.by_name, 5)
    assert link.alive and len(a.events("announce_error")) == 1


def test_one_failed_read_of_the_record_is_not_remembered(win):  # noqa: F811
    """The record can't be opened once (a virus scanner, Claude Code writing it). The file itself doesn't change after
    that, so a remembered failure would last until Claude Code writes the record again: minutes."""
    if os.getuid() == 0:
        pytest.skip("root reads every file")
    start(win)
    bound(win)
    f = win.cc / f"{me()[0]}.json"
    f.chmod(0)
    assert win.p.harness() is None
    f.chmod(0o600)   # the same inode, time and size
    assert win.p.harness() is not None


# ---- the tool's answer -----------------------------------------------------------------------------------------
def test_the_mesh_tool_says_not_sent_when_the_proxy_refused_at_once(attach, monkeypatch):  # noqa: F811
    """No mesh and no route: the proxy refuses in the same call. The tool said "sent to" all the same."""
    amdx = _amdx()
    p = attach.p
    ep = start(attach)
    bound_here(attach.d)
    p.harness_present = True
    p.want_mirror = lambda name: True
    monkeypatch.setattr(amdx, "_cca_host", lambda: me())
    monkeypatch.setattr(amdx, "_cca_binding", lambda host: {"instance_id": IID, "cell": "erin"})
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: {"port": ep.port, "token": ep.token})
    text, is_error = amdx._cca_tool("send_message", {"to": "bob", "text": "hello"})
    assert is_error and text.startswith("not sent to «bob»: ") and text.count("sent") == 1, text


def test_the_proxy_ends_in_the_middle_of_a_send_and_the_tool_does_not_say_sent(attach, monkeypatch):  # noqa: F811
    """Announced, then the proxy is gone before the message went out: the connection ends without an answer."""
    amdx = _amdx()
    p, ep = attach.p, start(attach)
    bound_here(attach.d)
    p.harness_present = False
    p.want_mirror = lambda name: True

    def ends(*_a, **_k):
        assert p.harness_present   # announced first
        raise SystemExit

    monkeypatch.setattr(p, "_send_out", ends)
    monkeypatch.setattr(amdx, "_cca_host", lambda: me())
    monkeypatch.setattr(amdx, "_cca_binding", lambda host: {"instance_id": IID, "cell": "erin"})
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: {"port": ep.port, "token": ep.token})
    text, is_error = amdx._cca_tool("send_message", {"to": "bob", "text": "hello"})
    assert is_error and text.startswith("maybe sent: "), text


def test_two_sends_at_once_while_signed_off(pair, monkeypatch):
    monkeypatch.setattr(mesh_ipc, "PRESENCE_GRACE_S", 0.04, raising=False)
    a, b = pair
    rec = _Record(a)
    assert wait_for(lambda: a.p.mirrors.get("bob") and b.p.mirrors.get("alice"), 10)   # both started: signing off mid-start holds up bob's reader
    rec.hide()
    assert wait_for(lambda: "alice" not in b.p.by_name, 20)
    monkeypatch.setattr(mesh_ipc, "PRESENCE_GRACE_S", 15.0)
    before = len([e for e in a.events("harness") if e["present"]])
    both = [threading.Thread(daemon=True, target=_tool_send, args=(a, "bob", f"at-once-{i}")) for i in (1, 2)]
    for t in both:
        t.start()
    for t in both:
        t.join(10)
    for i in (1, 2):
        assert wait_for(lambda i=i: _bodies(b, f"at-once-{i}"), 20), a.events("nack_rx")
    assert len([e for e in a.events("harness") if e["present"]]) == before + 1
    rec.back()
    assert _wait_ticks(a, 3) and _wait_ticks(b, 2)
    assert [len(_bodies(b, f"at-once-{i}")) for i in (1, 2)] == [1, 1]


@pytest.mark.parametrize("content", ["", '{"pid": 1'])
def test_an_empty_or_broken_record_does_not_sign_the_cell_off(pair, content):
    a, b = pair
    f = _Record(a).path
    good = f.read_text()
    f.write_text(content)
    assert _wait_ticks(a, 3)
    assert _tool_send(a, "bob", "with-a-damaged-record")[0] == 200
    f.write_text(good)
    assert wait_for(lambda: _bodies(b, "with-a-damaged-record"), 20)
    assert b.events("withdrawn") == []


# ---- the plugin's mode hook -------------------------------------------------------------------------------------------
@pytest.fixture
def hook(tmp_path):
    amdx = _amdx()
    script = tmp_path / "mode_hook.py"
    script.write_text(amdx.CC_PLUGIN_MODE_HOOK, encoding="utf-8")
    d = tmp_path / "a4sx" / "attach" / "modes"
    d.mkdir(parents=True)

    def run(event, mode="default", **kw):
        r = subprocess.run([sys.executable, str(script)], env=guarded_env({"PATH": "/usr/bin:/bin", "XDG_STATE_HOME": str(tmp_path)}),
                           input=json.dumps({"session_id": "s1", "hook_event_name": event, "permission_mode": mode, **kw}),
                           capture_output=True, text=True, timeout=20)
        assert r.returncode == 0 and r.stderr == ""
        return r.stdout
    run.file, run.dir, run.amdx = d / "s1.json", d, amdx
    return run


def test_the_hook_after_a_tool_call_records_the_mode_only_when_it_changed(hook):
    hook("PostToolUse", "bypassPermissions", agent_id="a1")
    assert not hook.file.exists()
    hook("PostToolUse")
    assert json.loads(hook.file.read_text()) == {"v": 1, "perm_mode": "default", "session_id": "s1"}
    os.utime(hook.file, (1, 1))
    hook("PostToolUse")
    assert hook.file.stat().st_mtime == 1
    hook("PostToolUse", "plan", agent_id="a1")
    assert hook.file.stat().st_mtime == 1
    hook("PostToolUse", "plan")
    assert json.loads(hook.file.read_text())["perm_mode"] == "plan"
    hook.file.write_text("{broken")
    hook("PostToolUse", "plan")
    assert json.loads(hook.file.read_text())["perm_mode"] == "plan"


def test_the_hook_after_a_tool_call_leaves_the_waiting_context_line_alone(hook):
    line = hook.dir / "s1.pending_ctx"
    line.write_text("x")
    assert hook("PostToolUse") == "" and line.exists()


def test_no_hook_after_tool_calls_where_it_would_start_the_whole_cli(hook, monkeypatch):
    cmds = hook.amdx._cca_commands()
    events = {}
    for frozen in (False, True):
        monkeypatch.setattr(hook.amdx, "_frozen", lambda frozen=frozen: frozen)
        events[frozen] = set(json.loads(hook.amdx._cc_plugin_render(cmds)["a4sx-mesh/hooks/hooks.json"])["hooks"])
    assert events[False] - events[True] == {"PostToolUse"}


# ---- the session's own SendMessage while its record can't be found ------------------------------------------------------
def test_the_sessions_own_send_while_its_record_is_gone(pair, monkeypatch):
    """Not only the mesh tool: what Claude Code itself writes, before and after the cell was signed off."""
    a, b = pair
    assert wait_for(lambda: a.p.mirrors.get("bob") and b.p.mirrors.get("alice"), 10)
    _Record(a).hide()
    assert _wait_ticks(a, 2)
    a.send("bob", "own-send-in-time")
    assert wait_for(lambda: _bodies(b, "own-send-in-time"), 20), a.events("drop")
    monkeypatch.setattr(mesh_ipc, "PRESENCE_GRACE_S", 0.04)
    assert wait_for(lambda: "alice" not in b.p.by_name, 20)
    monkeypatch.setattr(mesh_ipc, "PRESENCE_GRACE_S", 15.0)
    a.send("bob", "own-send-signed-off")
    assert wait_for(lambda: _bodies(b, "own-send-signed-off"), 20), a.events("drop")
    assert _wait_ticks(a, 3) and _wait_ticks(b, 2)
    assert [len(_bodies(b, x)) for x in ("own-send-in-time", "own-send-signed-off")] == [1, 1]


def _own(p, body="hello"):
    """What the session writes to a mirror, from this process: did it go out?"""
    out = []
    p._send_out = lambda to, text, _mid, **_k: out.append((to, text))
    p._from_harness("bob", None, os.getpid(), json.dumps(mesh_ipc.native_frame("/x", "n", "prompting", body)))
    return out == [("bob", body)]


@pytest.fixture
def seen_here(attach):  # noqa: F811
    """A claude-attach cell that saw its session (this process); its inbox and its watcher can't be used now."""
    p = attach.p
    start(attach)
    bound_here(attach.d)
    p.session_proven(*me())
    assert p.harness_present and p.harness() is None
    return attach


BINDING = {   # what happened to it: (does the session still send as this cell, is the cell still there at the next look)
    "bound": (True, True), "detached": (False, False), "moved to another cell": (False, False), "displaced": (False, False),
    "the binding can't be read": (False, True), "the process has no entry": (False, True)}


@pytest.mark.parametrize("what", BINDING)
@pytest.mark.parametrize("signed_off", (False, True))
def test_another_cells_session_never_sends_as_this_one(seen_here, what, signed_off):
    p, d, (pid, begun) = seen_here.p, seen_here.d, me()
    if what == "detached":
        binds(d, {}, seq=3)
    elif what == "moved to another cell":
        binds(d, {SID: {"instance_id": "ins_another", "seq": 3}})
    elif what == "displaced":
        regs(d, {"host_pid": pid, "proc_start": begun, "session_id": SID, "seq": 1},
             {"host_pid": os.getppid(), "proc_start": "1", "session_id": "other", "seq": 3})
        binds(d, {"other": {"instance_id": IID, "seq": 4}})
    elif what == "the binding can't be read":
        (pathlib.Path(d) / "bindings.json").write_text("{")
    elif what == "the process has no entry":
        regs(d, seq=3)
    sends, stays = BINDING[what]
    p.presence_tick(None)
    assert p.harness_present is stays
    if signed_off:
        p.session_unseen = float("-inf")
        p.presence_tick(None)
        assert p.harness_present is sends   # bound, and its process runs: it stays, however long nobody watches
        stays = False
    assert _own(p) is sends
    assert p.harness_present is (sends or stays)   # a refused send never signs it on


def test_a_reused_pid_is_not_the_session(seen_here):
    p = seen_here.p
    assert _own(p)
    p.session_last = (me()[0], "another start")
    assert not _own(p)
    p.presence_tick(None)
    assert not p.harness_present   # its process has ended: at once


def test_the_wait_starts_at_the_first_look_that_finds_nothing(seen_here):
    """However long ago the last good look was (a busy main loop, a computer that slept)."""
    p = seen_here.p
    regs(seen_here.d, seq=3)   # whose process this is can't be told now
    assert p.session_unseen is None
    t0 = time.monotonic()
    p.presence_tick(None)
    assert p.harness_present and t0 <= p.session_unseen <= time.monotonic()
    p.session_unseen -= cca_ipc.PRESENCE_GRACE_S - 5
    p.presence_tick(None)
    assert p.harness_present
    p.session_unseen -= 5
    p.presence_tick(None)
    assert not p.harness_present


# ---- signed off: nothing goes out, nothing is lost ------------------------------------------------------------------------
def test_nothing_goes_out_while_signed_off(tmp_path, monkeypatch):
    p, said = _qstub(tmp_path)
    p.sender_checks, p.harness_present = False, False
    p.mesh.fault = lambda: None
    p.grants_mesh, p.cell_aid = (lambda _a: None), (lambda _n: "I" + "b" * 43)
    link = FakeLink("ins_bob")
    p.links["ins_bob"], p.by_name["bob"] = link, "I" + "b" * 43
    p.routes["I" + "b" * 43] = {"name": "bob", "origin": "ins_bob", "slots": {"s1": {"launch": "L", "seq": 1, "epoch": 1}}}
    p._send_out("bob", "hello", "M1")
    assert link.sent == [] and [i["mid"] for i in p.queues["bob"]] == ["M1"]
    assert "a4sx can't find this cell's session" in said[-1][1]
    assert p._send_out("bob", "hello", "M2", from_queue=True) == "requeue" and link.sent == []
    drained = []
    monkeypatch.setattr(p, "drain_queue", drained.append)
    p.queue_tick()
    time.sleep(0.03)
    assert drained == []
    p.harness_present = True
    p.queue_tick()
    assert wait_for(lambda: drained == ["bob"], 5)


def test_a_refusal_whose_tool_has_gone_is_said_to_the_session(attach, monkeypatch):  # noqa: F811
    p, ep = attach.p, start(attach)
    bound_here(attach.d)
    p.want_mirror = lambda _n: True
    said = []
    monkeypatch.setattr(p, "_say_from", lambda to, text, _nid: said.append((to, text)) or True)
    monkeypatch.setattr(cca_ipc.AttachHandler, "_reply", lambda self, code, obj: False)   # not written
    c = threading.Thread(target=_post_send, args=(ep,), daemon=True)
    c.start()
    assert wait_for(lambda: said, 5)
    assert len(said) == 1 and said[0][0] == "bob" and "not sent to «bob»: " in said[0][1]


def _post_send(ep):
    try:
        req(ep, "POST", "/v1/send", body={"to": "bob", "text": "hello", "notices": True})
    except OSError:
        pass
    except Exception:   # noqa: BLE001 (the connection ends without an answer)
        pass


# ---- who may speak for the cell while its session's record can't be found ---------------------------------------------------
def _child():
    return subprocess.Popen(["sleep", "60"])


@pytest.mark.parametrize("bound", (True, False))
def test_only_the_session_and_what_it_started_speak_for_the_cell(seen_here, bound):
    p, out, news = seen_here.p, [], []
    p._send_out = lambda to, text, _mid, **_k: out.append(text)
    p.on_harness_control = lambda to, fr: news.append(fr["type"])
    kids = [_child(), _child()]
    msg = json.dumps(mesh_ipc.native_frame("/x", "n", "prompting", "hello"))
    receipt = json.dumps({"type": "control", "action": "peer_message_status", "status": "delivered"})

    def tries(pid):   # a message and a control frame: were they taken?
        out.clear(), news.clear()
        p._from_harness("bob", None, pid, msg)
        p._from_harness("bob", None, pid, receipt)
        assert len(out) == len(news)
        return bool(out)
    try:
        if not bound:
            binds(seen_here.d, {}, seq=3)
            p.presence_tick(None)
        assert tries(os.getpid()) is bound and tries(kids[0].pid) is bound   # the session, and its child
        assert p.harness_present is bound   # nobody else signs the cell on again
        assert not tries(os.getppid())
        kid = kids[0].pid
        begun = str(cca_ipc.proc_start(kid))
        regs(seen_here.d, {"host_pid": kid, "proc_start": begun, "session_id": SID, "seq": 5})
        if bound:
            binds(seen_here.d, {SID: {"instance_id": IID, "seq": 6}})
        p.session_last = (kid, begun)
        assert tries(kid) is bound
        assert not tries(os.getpid()) and not tries(kids[1].pid)   # its parent, its sibling
        kids[0].kill()
        kids[0].wait()
        assert not tries(kid)   # it has ended
        p.session_last = None
        assert not tries(os.getpid())   # no session yet
    finally:
        for k in kids:
            k.kill()
            k.wait()


# ---- the announcement ----------------------------------------------------------------------------------------------------
class _Slow(FakeLink):
    """A link that takes `wait` s (or blocks on `gate`) for each frame."""

    def __init__(self, peer, wait, gate=None):
        super().__init__(peer)
        self.wait = wait
        self.gate = gate

    def send(self, fr):
        if self.gate is not None:
            self.gate.wait(5.0)
        if self.wait:
            time.sleep(self.wait)
        return super().send(fr)


def test_a_slow_link_holds_up_only_itself(seen_here):
    p = seen_here.p
    p.session_unseen = float("-inf")
    binds(seen_here.d, {}, seq=3)
    p.presence_tick(None)
    assert not p.harness_present
    gate = threading.Event()
    slow, quick = _Slow("p-slow", 0.0, gate=gate), FakeLink("p-quick")
    p.links.update({"p-slow": slow, "p-quick": quick})
    bob = "I" + "b" * 43
    p.by_name["bob"], p.sender_checks = bob, False
    p.routes[bob] = {"name": "bob", "origin": "p-quick", "slots": {"s1": {"launch": "L", "seq": 1, "epoch": 1}}}
    try:
        t0 = time.monotonic()
        p.session_proven(*me())
        p._send_out("bob", "hello", "M1")
        assert time.monotonic() - t0 < 1.0
        assert [f["op"] for f in quick.sent] == ["announce", "msg"]
        assert slow.sent == []
    finally:
        gate.set()
    assert wait_for(lambda: [f["op"] for f in slow.sent] == ["announce"], 5)


def test_a_look_that_began_before_a_send_does_not_bring_the_old_session_back(seen_here, monkeypatch):
    p, old, new = seen_here.p, (4242, "1"), me()
    p.session_last = old

    def look(_h):   # it found the old session; before it is noted, the new one sends
        p.session_proven(*new)
        return old
    with monkeypatch.context() as mp:
        mp.setattr(p, "_session_now", look)
        p.presence_tick(None)
    assert p.session_last == new
    p.presence_tick(None)
    assert p.harness_present


def test_an_announcement_that_failed_is_made_again(seen_here, monkeypatch):
    p, link = seen_here.p, FakeLink("p-bob")
    p.links["p-bob"] = link
    bob = "I" + "b" * 43
    p.by_name["bob"], p.sender_checks = bob, False
    p.routes[bob] = {"name": "bob", "origin": "p-bob", "slots": {"s1": {"launch": "L", "seq": 1, "epoch": 1}}}
    log, said = [], []
    monkeypatch.setattr(p, "event", lambda ev, **kw: log.append(ev))
    monkeypatch.setattr(p, "notify_sender", lambda _to, why, mid, **_k: said.append((why, mid)))

    def full():
        raise OSError(28, "no space")
    with monkeypatch.context() as mp:
        mp.setattr(p, "_announce_now", lambda *_a: full())
        with p.presence_lock:
            p._set_present(False)
            p._set_present(True)
        for _ in range(3):
            assert p._tell_presence(link) is False
        p._send_out("bob", "hello", "M1")   # the peer doesn't know this cell yet: not sent, and its sender hears it
        assert p._send_out("bob", "hello", "Q1", from_queue=True) == "requeue"   # one from the queue stays there
        p.presence_tick(None)
        assert link.sent == [] and said == [("link_busy", "M1")] and log.count("announce_error") == 1
    p.presence_tick(None)
    p.presence_tick(None)
    assert [f["op"] for f in link.sent] == ["announce"]
    with p.presence_lock:
        p._set_present(False)
        p._set_present(True)
    p._send_out("bob", "hello", "M2")   # announced by the send itself, before its message
    assert [f["op"] for f in link.sent][1:] == ["announce", "msg"]


@pytest.mark.parametrize("present", (True, False))
def test_a_refused_announcement_is_made_again(seen_here, monkeypatch, present):
    """send() answers False (a full link, a signature that failed) and raises nothing."""
    p, link, log = seen_here.p, FakeLink("p-bob"), []
    p.links["p-bob"] = link
    monkeypatch.setattr(p, "event", lambda ev, **kw: log.append(ev))
    monkeypatch.setattr(p, "_session_now", lambda _h: me() if present else None)
    with monkeypatch.context() as mp:
        mp.setattr(link, "send", lambda _fr: False)
        p.announce(link)   # the first one on a new link, or the regular repeat
        if not present:
            p.session_last = (me()[0], "another start")   # it ended
        for _ in range(3):
            p.presence_tick(None)
        assert p.harness_present is present and log.count("announce_error") == 1
    for _ in range(3):
        p.presence_tick(None)
    assert [f["op"] for f in link.sent] == ["announce" if present else "withdraw"]


def test_quick_changes_reach_a_link_in_their_order(seen_here):
    """There, gone, there, gone ... while the link is still busy with the first: what it hears last is how it is."""
    p, link = seen_here.p, _Slow("p-slow", 0.01)
    p.links["p-slow"] = link
    for last in (True, False):
        for present in (False, True, False, True, last):
            with p.presence_lock:
                p._set_present(present)
            threading.Thread(target=p._tell_presence, args=(link,), daemon=True).start()
            time.sleep(0.005)
        assert wait_for(lambda: not link.__dict__.get("ann_due"), 5)
        p._tell_presence(link)
        time.sleep(0.04)
        assert link.sent[-1]["op"] == ("announce" if last else "withdraw")
    n = len(link.sent)
    p.announce(link)   # the regular repeat, which looked before the last change
    assert len(link.sent) == n


def test_two_proxies_for_one_cell(seen_here):
    """Both know the same session. Once it is bound elsewhere, neither lets it speak for the cell."""
    import shutil
    import tempfile
    d = pathlib.Path(tempfile.mkdtemp(prefix="a4-", dir="/tmp" if os.path.isdir("/tmp") else None))
    try:
        p = seen_here.p
        for sub in ("cfg2", "run2", "state2"):
            (d / sub).mkdir()
        aid = cca_ipc.ensure_identity(str(d / "state2" / "identity.json"), "erin", None)["aid"]
        (d / "cfg2" / cca_ipc.OVERLAY_MARKER).write_text(aid)
        (d / "run2" / cca_ipc.HRUN_MARKER).write_text("")
        q = cca_ipc.Proxy({"proxy_id": "p-erin2", "agent": "erin", "state_dir": str(d / "state2"),
                           "config_dir": str(d / "cfg2"), "runtime_dir": str(d / "run2"), "links": [],
                           "flows": [], "harness": "claude-attach", "attach_dir": str(seen_here.d), "attach_cell": IID})
        q.attach_ep = cca_ipc.AttachEndpoint(q, str(seen_here.d), IID)
        q.session_proven(*me())
        assert _own(p) and _own(q)
        binds(seen_here.d, {SID: {"instance_id": "ins_another", "seq": 3}})
        assert not _own(p) and not _own(q)
        for x in (p, q):
            x.presence_tick(None)
            assert not x.harness_present
    finally:
        shutil.rmtree(d, ignore_errors=True)
