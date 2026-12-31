"""H1 (human-cell note §3 (a)): the a4sx-owned hold for terminal Claude Code cells.

`run --hold-for-approval`: every peer message that passed the gate waits in the proxy (HostHold) and is decided by the
cell's person in `a4sx mesh held` over a unix socket in the proxy's runtime dir, never by the cell: every connection
is checked (same user, a controlling terminal, not the harness's tree, session or terminal, no cell markers) before
its request is read. Senders hear `held_person`; an undecided message expires with `expired_person`."""
from __future__ import annotations

import json
import os
import pathlib
import socket
import sys
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_ipc_proxy_delivery_2130 as d2130  # noqa: E402
from tests._ipc_proxy_threads import accept_polls_stopped  # noqa: E402

ipc, wait_for = d2130.ipc, d2130.wait_for
clean_store, short_tmp, reg, pair = d2130.clean_store, d2130.short_tmp, d2130.reg, d2130.pair   # fixtures

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the person hold is Linux only")


def _ask(path, op, **kw):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
        c.settimeout(10)
        c.connect(path)
        try:
            c.sendall((json.dumps({"op": op, **kw}) + "\n").encode())
        except BrokenPipeError:   # refused before we asked: the answer is there all the same
            pass
        buf = b""
        while b"\n" not in buf:
            d = c.recv(65536)
            if not d:
                break
            buf += d
    return json.loads(buf.split(b"\n", 1)[0])


@pytest.fixture
def held(pair, monkeypatch, tmp_path):
    """alice and bob; bob's proxy holds for its person; the peer check lets the test through (its own rules are
    tested below on their own)."""
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: None)
    a, b = pair()
    path = os.path.join(b.p.rt, "hold-t.sock")
    b.p.host_hold = accept_polls_stopped(ipc.PersonHold(b.p, path))   # a test below calls expire_all() itself
    b.p.host_hold.start()
    kd = tmp_path / "keys"
    kd.mkdir(mode=0o700)
    b.p.host_hold.publish(str(kd))
    return a, b, path, kd


def test_held_then_delivered_by_the_person(held):
    a, b, path, kd = held
    assert json.loads((kd / "hold.json").read_text()) == {"v": 1, "pid": os.getpid(), "sock": path}
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    a.send("bob", "person body one")
    items = wait_for(lambda: _ask(path, "list")["held"] or None)
    assert len(items) == 1 and "person body one" in items[0]["text"] and items[0]["from"] == "alice"
    told = wait_for(lambda: [n for n in a.notices() if "holds it for its person's approval in a4sx" in n])
    time.sleep(0.1)
    assert b.got("person body one") == []                        # Claude Code never saw it on its own
    assert "person body one" not in told[0].partition(" Your message began: ")[0]   # its own first words come last
    assert b.p.held_summary()[0] == 1                            # exact count for the dashboard
    assert _ask(path, "deliver", id=items[0]["id"]) == {"op": "deliver", "ok": True}
    assert wait_for(lambda: b.got("person body one"))
    assert wait_for(lambda: [n for n in a.notices() if "held message was approved" in n])
    assert _ask(path, "list")["held"] == [] and b.p.held_summary() is None


def test_declined_by_the_person(held):
    a, b, path, _kd = held
    a.send("bob", "person body two")
    items = wait_for(lambda: _ask(path, "list")["held"] or None)
    assert _ask(path, "decline", id=items[0]["id"])["ok"] is True
    assert wait_for(lambda: [n for n in a.notices() if "message was declined" in n])
    time.sleep(0.05)
    assert b.got("person body two") == []
    assert _ask(path, "deliver", id=items[0]["id"]) == {"op": "deliver", "ok": False, "err": "unknown"}


def test_expiry_says_the_person_text(held):
    a, b, path, _kd = held
    a.send("bob", "person body three")
    items = wait_for(lambda: _ask(path, "list")["held"] or None)
    with b.p.host_hold.lock:
        b.p.host_hold.held[items[0]["id"]]["until"] = time.monotonic() - 1
    b.p.host_hold.tick()
    assert wait_for(lambda: [n for n in a.notices() if "held for its person's approval and no one decided" in n])


@pytest.mark.parametrize("req", [{"op": "attach", "pid": 5}, {"op": "deliver", "id": "h_" + "0" * 16, "to": 1234},
                                 {"op": "nope"}])
def test_only_list_deliver_decline_ping(held, req):
    _a, _b, path, _kd = held
    op = req.pop("op")
    assert _ask(path, op, **req)["err"] == "bad_request"


def test_a_refused_caller_gets_nothing(pair, monkeypatch, tmp_path):
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: "from_cell")
    a, b = pair()
    path = os.path.join(b.p.rt, "hold-r.sock")
    b.p.host_hold = ipc.PersonHold(b.p, path)
    b.p.host_hold.start()
    a.send("bob", "secret body")
    wait_for(lambda: len(b.p.host_hold.held) == 1)
    got = _ask(path, "list")
    assert got == {"ok": False, "err": "from_cell"} and "secret body" not in json.dumps(got)
    hid = next(iter(b.p.host_hold.held))
    assert _ask(path, "deliver", id=hid)["err"] == "from_cell" and len(b.p.host_hold.held) == 1


def test_the_cell_is_told_without_the_content(held):
    a, b, path, _kd = held
    a.send("bob", "person body four")
    wait_for(lambda: _ask(path, "list")["held"] or None)
    ev = wait_for(lambda: [e for e in b.events("info_notice") + b.events("mesh_notice") if "held:" in e.get("key", "")])
    assert ev


def test_shutdown_expires_and_removes_the_socket(held):
    a, b, path, kd = held
    a.send("bob", "person body five")
    wait_for(lambda: _ask(path, "list")["held"] or None)
    b.p.host_hold.expire_all()
    assert not os.path.exists(path) and not (kd / "hold.json").exists()
    assert wait_for(lambda: [n for n in a.notices() if "stopped while your message was held for its person" in n])


# ---- the peer check ---------------------------------------------------------------------------------------------------
class _Procs:
    """A scripted /proc: pid -> (ppid, sid, tty, env bytes)."""

    def __init__(self, procs):
        self.procs = procs

    def stat(self, pid):
        if pid not in self.procs:
            raise FileNotFoundError(pid)
        ppid, sid, tty, _env = self.procs[pid]
        return ["S", str(ppid), str(sid), str(sid), str(tty)] + ["0"] * 20

    def env(self, pid, markers):
        e = self.procs[pid][3]
        return any(x.startswith(m) for x in e.split(b"\0") for m in markers)


@pytest.fixture
def procs(monkeypatch):
    def make(table):
        f = _Procs(table)
        monkeypatch.setattr(ipc, "proc_stat", f.stat)
        monkeypatch.setattr(ipc, "_proc_environ_has", f.env)
        return f
    return make


ME = os.getuid()
# 1 init; 100 the person's shell in terminal A (sid 100, tty 34816); 200 the launcher, 201 Claude Code (same session);
# 300 the person's other terminal (sid 300, tty 34817)
BASE = {1: (0, 1, 0, b""), 100: (1, 100, 34816, b"PATH=/bin"), 200: (100, 100, 34816, b""),
        201: (200, 100, 34816, b"PATH=/bin"), 300: (1, 300, 34817, b"PATH=/bin"), 301: (300, 300, 34817, b"PATH=/bin")}


def test_the_persons_other_terminal_may_decide(procs):
    procs(dict(BASE))
    assert ipc.hold_peer_refusal(301, ME, {201}) is None


@pytest.mark.parametrize("extra,pid,why", [
    ({}, 201, "from_cell"),                                                    # the harness itself
    ({500: (201, 500, 34900, b"")}, 500, "from_cell"),                         # its child with a new pty (script)
    ({501: (201, 100, 34816, b"")}, 501, "from_cell"),                         # its Bash tool child
    ({502: (1, 100, 34816, b"")}, 502, "from_cell"),                           # double-forked, same session
    ({503: (1, 503, 0, b"")}, 503, "no_terminal"),                             # setsid'd daemon
    ({504: (1, 504, 34999, b"A4SX_HARNESS=1")}, 504, "from_cell"),             # new pty, kept the env marker
    ({505: (1, 505, 34999, b"A4SX_MESH_SESSION=1")}, 505, "from_cell"),
])
def test_the_cell_can_not_decide(procs, extra, pid, why):
    procs({**BASE, **extra})
    assert ipc.hold_peer_refusal(pid, ME, {201}) == why


def test_another_user_or_an_unreadable_process_is_refused(procs):
    procs(dict(BASE))
    assert ipc.hold_peer_refusal(301, ME + 1, {201}) == "other_user"
    assert ipc.hold_peer_refusal(999, ME, {201}) == "unverified"


def test_only_a_walk_that_reaches_init_clears_a_caller(procs):
    """300 processes in a row and two that name each other as parent: the walk ends before init, so it can't tell."""
    row = {1000 + i: (999 + i if i else 201, 1000 + i, 34900, b"") for i in range(300)}
    procs({**BASE, **row, 800: (801, 800, 34901, b""), 801: (800, 800, 34901, b"")})
    assert ipc.hold_peer_refusal(1299, ME, {201}) == "unverified"
    assert ipc.hold_peer_refusal(800, ME, {201}) == "unverified"


def test_the_capability_and_the_flag():
    r = d2130.subprocess.run([sys.executable, d2130.PROXY, "mesh-capabilities"], capture_output=True, text=True, timeout=30)
    assert json.loads(r.stdout).get("person_hold") is True


# ---- S6 T2: Claude Code's own hold outlives RCPT_KEEP_S ----------------------------------------------------------------
def _aged_proxy(monkeypatch, tmp_path, harness):
    p, _said = d2130._stub(tmp_path)
    monkeypatch.setattr(p, "harness", lambda pid=None: harness[0])
    p.native_in["N1"] = {"mid": "M1", "name": "alice", "t": time.monotonic() - ipc.RCPT_KEEP_S - 5,
                         "at": 1764700200, "said": {"held"}}
    if harness[0]:   # that Claude Code was seen running before the message came
        p.harness_seen = {(harness[0]["pid"], harness[0]["procStart"]): time.monotonic() - ipc.RCPT_KEEP_S - 100}
    return p


def test_a_hold_past_the_keep_time_still_counts_while_that_claude_code_runs(monkeypatch, tmp_path):
    h = [{"pid": 4242, "procStart": "99"}]
    p = _aged_proxy(monkeypatch, tmp_path, h)
    p.sweep_deliveries()
    assert "N1" not in p.native_in and p.held_summary() == (1, 1764700200)
    h[0] = {"pid": 4243, "procStart": "100"}          # that Claude Code ended (another one runs): its holds ended
    assert p.held_summary() is None


def test_a_late_final_receipt_ends_the_count(monkeypatch, tmp_path):
    p = _aged_proxy(monkeypatch, tmp_path, [{"pid": 4242, "procStart": "99"}])
    p.sweep_deliveries()
    assert p.held_summary()[0] == 1
    p.on_harness_control("bob", {"action": "peer_message_status", "status": "delivered", "orig_msg_id": "N1"})
    assert p.held_summary()[0] == 1                  # only the mirror it came from answers for it
    p.on_harness_control("alice", {"action": "peer_message_status", "status": "delivered", "orig_msg_id": "N1"})
    assert p.held_summary() is None


def test_a_claude_code_first_seen_after_the_message_doesnt_count_its_hold(monkeypatch, tmp_path):
    """#2588 review 7: after a restart, the new Claude Code never inherits the old one's holds."""
    p, _said = d2130._stub(tmp_path)
    monkeypatch.setattr(p, "harness", lambda pid=None: {"pid": 5000, "procStart": "7"})
    p.native_in["N1"] = {"mid": "M1", "name": "alice", "t": time.monotonic() - ipc.RCPT_KEEP_S - 5,
                         "at": 1764700200, "said": {"held"}}
    p.sweep_deliveries()                                  # first seen now: after the message came
    assert p.held_summary() is None


def test_a_slow_caller_does_not_block_the_person(monkeypatch, tmp_path, pair):
    """#2588 review 1: a whole-request deadline and a bounded number of connections; refused callers aren't read."""
    monkeypatch.setattr(ipc, "PERSON_HOLD_READ_S", 0.15)
    monkeypatch.setattr(ipc, "hold_peer_refusal", lambda pid, uid, hs, own_uid=None: None)
    _a, b = pair()
    path = os.path.join(b.p.rt, "hold-s.sock")
    b.p.host_hold = ipc.PersonHold(b.p, path)
    b.p.host_hold.start()
    slow = []
    for _ in range(ipc.PERSON_HOLD_CONNS):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(path)
        c.sendall(b"{")                                   # never finishes its line
        slow.append(c)
    t0 = time.monotonic()
    assert _ask(path, "ping")["ok"] is True               # served once the slow ones hit their deadline
    assert time.monotonic() - t0 < 5
    for c in slow:
        c.close()


def test_the_launcher_is_an_anchor_too(procs):
    """#2588 review 2: no Claude Code running, but the launcher's tree, session and terminal are still the cell's."""
    import types as _types
    fake = _types.SimpleNamespace(harness_pid=None, harnesses=lambda: [], attached={})
    assert os.getppid() in ipc.PersonHold._harness_pids(_types.SimpleNamespace(p=fake))
    procs({**BASE, 600: (200, 600, 34900, b"PATH=/bin")})   # an orphan-to-be the agent left below the launcher
    assert ipc.hold_peer_refusal(600, ME, {200}) == "from_cell"
    assert ipc.hold_peer_refusal(301, ME, {200}) is None


def test_a_harness_child_without_a_terminal_is_logged_as_from_the_cell(procs):
    """The cell's own child says from_cell, not no_terminal."""
    procs({**BASE, 700: (201, 700, 0, b"PATH=/bin")})
    assert ipc.hold_peer_refusal(700, ME, {201}) == "from_cell"


def test_the_real_check_refuses_this_test_process(pair, tmp_path):
    """The real caller check, unstubbed: this test runs below the proxy's parent (its launcher here), so it is
    refused, and nothing is read or decided."""
    a, b = pair()
    path = os.path.join(b.p.rt, "hold-real.sock")
    b.p.host_hold = ipc.PersonHold(b.p, path)
    b.p.host_hold.start()
    a.send("bob", "real check body")
    wait_for(lambda: len(b.p.host_hold.held) == 1)
    got = _ask(path, "list")
    assert got == {"ok": False, "err": "from_cell"} and "real check body" not in json.dumps(got)
