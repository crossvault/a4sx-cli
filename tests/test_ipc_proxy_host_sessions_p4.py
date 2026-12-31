"""AHP phase 4, part 3 (C): several Claude Code sessions of one cell behind its one ipc-proxy.

Two real proxies on a real mesh link (the #2129 / #2130 harness), bob's under an agent host, and bob's cell with two
fake Claude Code inboxes (tests/ipc_fake_cc_2130.py) in its one overlay: the launch's own harness and one the host
attached (`attach`, over the host's control channel only). Checked:
- `attach` takes only a live child of the launcher, never the proxy or what it started, at most HOST_SESSIONS_MAX;
- a held message goes exactly to the session the host names (`deliver` `to`), and `to` must be one of the cell's;
- a send from the attached session goes out as the cell, and its receipt comes back to that session only;
- a notice of the cell goes to every session;
- without an attached session nothing changes (the launch's own harness, as before).
"""
from __future__ import annotations

import json
import os
import pathlib
import socket
import subprocess
import sys
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_ipc_proxy_delivery_2130 as d2130  # noqa: E402
import test_ipc_proxy_host_hold_2129 as h2129  # noqa: E402

ipc, wait_for = d2130.ipc, d2130.wait_for
clean_store, short_tmp, reg, pair = d2130.clean_store, d2130.short_tmp, d2130.reg, d2130.pair   # fixtures

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_UNIX") or sys.platform != "linux",
                                reason="several sessions per cell: Linux (the e2e covers the agent host)")


class Second:
    """bob's second Claude Code: another fake inbox in bob's overlay, a child of this test (the "launcher")."""

    def __init__(self, b, tmp):
        self.log = tmp / "cc2.log"
        self.log.write_text("")
        d = pathlib.Path(b.p.cfg).parent
        env = {k: v for k, v in os.environ.items() if k not in ("CLAUDE_CONFIG_DIR", "XDG_RUNTIME_DIR")}
        env.update(CLAUDE_CONFIG_DIR=str(d / "cfg"), XDG_RUNTIME_DIR=str(d / "run"), FAKE_HARNESS_LOG=str(self.log),
                   FAKE_CC_POLICY="accept")
        self.cc = subprocess.Popen([sys.executable, str(d2130.FAKE_CC), "bob"], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, text=True, env=env)
        self.pid = json.loads(self.cc.stdout.readline())["pid"]

    def lines(self):
        return [json.loads(x) for x in self.log.read_text().splitlines() if x.strip()]

    def got(self, needle):
        return [e for e in self.lines() if needle in (e.get("line") or "")]

    def notices(self):
        return [json.loads(e["line"])["message"]["content"] for e in self.lines()
                if d2130.NOTICE in (e.get("line") or "")]

    def send(self, b, to, body):
        sock = wait_for(lambda: (b.p.mirrors.get(to) or {}).get("sock"))
        self.cc.stdin.write(json.dumps({"to_sock": sock, "body": body, "mode": "prompting"}) + "\n")
        self.cc.stdin.flush()

    def stop(self):
        self.cc.kill()
        self.cc.wait()


@pytest.fixture
def two(pair, short_tmp, monkeypatch):
    a, b, host = h2129._hosted(pair)
    b.p.harness_pid = b.cc_pid                         # the launch pins its own harness, as a real launch does
    monkeypatch.setattr(b.p, "_launcher_pid", lambda: os.getpid())   # this test started both harnesses
    s = Second(b, short_tmp)
    yield a, b, host, s
    s.stop()


def _attach(host, pid):
    return host.ask("attach", pid=pid)


def test_attach_takes_only_a_child_of_the_launcher(two):
    a, b, host, s = two
    assert _attach(host, s.pid) == {"op": "attach", "rid": host.rid, "ok": True}
    assert _attach(host, s.pid)["ok"] is True                       # once is enough, twice is no harm
    assert b.events("harness_attached")[0]["pid"] == s.pid
    grandchild = subprocess.Popen([sys.executable, "-c", "import subprocess,sys,time;"
                                   "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']);"
                                   "print(p.pid,flush=True);time.sleep(30)"], stdout=subprocess.PIPE, text=True)
    try:
        gpid = int(grandchild.stdout.readline())
        assert _attach(host, gpid)["err"] == "refused"               # not the launcher's own child
    finally:
        grandchild.kill()
        grandchild.wait()
    mirror = wait_for(lambda: (b.p.mirrors.get("alice") or {}).get("pid"))
    assert _attach(host, mirror)["err"] == "refused"                 # what the proxy started never
    assert _attach(host, os.getpid())["err"] == "refused"            # nor the proxy itself
    for bad in (1, 0, -5, "12", True, None):
        assert _attach(host, bad)["err"] == "bad_request"
    assert _attach(host, 2 ** 22 + 12345)["err"] in ("unknown", "refused")   # no such process


def test_at_most_host_sessions_max(two, monkeypatch):
    a, b, host, s = two
    monkeypatch.setattr(ipc, "HOST_SESSIONS_MAX", 2)
    assert _attach(host, s.pid)["ok"] is True
    extra = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert _attach(host, extra.pid)["err"] == "rate_limited"
    finally:
        extra.kill()
        extra.wait()


def test_a_held_message_goes_to_exactly_the_session_named(two):
    a, b, host, s = two
    assert _attach(host, s.pid)["ok"]
    a.send("bob", "for the second session")
    item = wait_for(host.held)[0]
    assert host.ask("deliver", id=item["id"], to=s.pid)["ok"] is True
    assert wait_for(lambda: s.got("for the second session"))
    time.sleep(0.2)
    assert b.got("for the second session") == []                     # never the launch's own session too
    a.send("bob", "for the first session")
    item = wait_for(lambda: [e for e in host.held() if "for the first session" in e["text"]])[0]
    assert host.ask("deliver", id=item["id"], to=b.cc_pid)["ok"] is True
    assert wait_for(lambda: b.got("for the first session"))
    time.sleep(0.15)
    assert s.got("for the first session") == []


def test_deliver_to_must_be_one_of_the_cells_sessions(two):
    a, b, host, s = two
    a.send("bob", "only to my own")
    item = wait_for(host.held)[0]
    assert host.ask("deliver", id=item["id"], to=s.pid)["err"] == "bad_request"    # not attached (yet)
    assert host.ask("deliver", id=item["id"], to=os.getpid())["err"] == "bad_request"
    assert host.ask("deliver", id=item["id"], to="x")["err"] == "bad_request"
    assert host.ask("decline", id=item["id"], to=b.cc_pid)["err"] == "bad_request"  # `to` only goes with deliver
    assert [h["id"] for h in host.ask("list")["held"]] == [item["id"]]          # still held, never delivered
    assert b.got("only to my own") == [] and s.got("only to my own") == []


def test_a_gone_session_gets_nothing_and_the_message_stays_held(two):
    a, b, host, s = two
    assert _attach(host, s.pid)["ok"]
    s.stop()
    a.send("bob", "after the second ended")
    item = wait_for(host.held)[0]
    assert host.ask("deliver", id=item["id"], to=s.pid)["err"] == "offline"
    assert [h["id"] for h in host.ask("list")["held"]] == [item["id"]]
    assert host.ask("deliver", id=item["id"], to=b.cc_pid)["ok"] is True
    assert wait_for(lambda: b.got("after the second ended"))


def test_a_send_from_the_attached_session_goes_as_the_cell_and_its_receipt_comes_back_there(two, monkeypatch):
    a, b, host, s = two
    assert _attach(host, s.pid)["ok"]
    s.send(b, "alice", "from bob's second session")
    hit = wait_for(lambda: a.got("from bob's second session"))
    assert hit and "ipc-proxy from bob" in hit[0]["line"]               # the sender identity is the cell
    assert not [e for e in b.events("drop") if e.get("reason") == "foreign_pid"]
    monkeypatch.setattr(a.p, "may_send", lambda *x, **k: False)        # alice refuses the next one: a receipt
    s.send(b, "alice", "refused one")
    sid = wait_for(lambda: [e["sent_id"] for e in s.lines() if "sent_id" in e][1:] or None)[0]
    got = wait_for(lambda: [e for e in s.lines() if e.get("orig") == sid and "native_status" in e])
    assert got and got[0]["native_status"] == "expired"                 # Claude Code's own receipt, to that session
    note = wait_for(lambda: [n for n in s.notices() if "bob" not in n and "alice" in n] or s.notices())
    assert note                                                          # and a4sx's text, there too
    time.sleep(0.15)
    assert not [e for e in b.lines() if "native_status" in e] and b.notices() == []   # never the other session


def test_a_send_from_a_process_that_is_no_session_of_the_cell_is_refused(two):
    a, b, host, s = two                                               # s is not attached
    s.send(b, "alice", "not from a session of mine")
    assert wait_for(lambda: [e for e in b.events("drop") if e.get("reason") == "foreign_pid"])
    time.sleep(0.15)
    assert a.got("not from a session of mine") == []


def test_a_notice_of_the_cell_goes_to_every_session(two):
    a, b, host, s = two
    assert _attach(host, s.pid)["ok"]
    b.p.harness_present = True
    b.p.mesh_local_notice("p4-test", "a notice for the whole cell")
    assert wait_for(lambda: [n for n in b.notices() if "a notice for the whole cell" in n])
    assert wait_for(lambda: [n for n in s.notices() if "a notice for the whole cell" in n])


def test_without_an_attached_session_the_launchs_own_harness_is_used_as_before(two):
    a, b, host, s = two
    a.send("bob", "as before")
    item = wait_for(host.held)[0]
    assert host.ask("deliver", id=item["id"])["ok"] is True
    assert wait_for(lambda: b.got("as before"))
    assert s.got("as before") == [] and b.p.harness() is not None and b.p.harnesses() == [b.p.harness()]
    assert ipc.mesh_capabilities()["host_sessions"] is True


def test_a_gone_harness_is_checked_again_and_to_must_be_a_real_pid(two):
    a, b, host, s = two
    assert _attach(host, s.pid)["ok"]
    s.stop()
    time.sleep(0.05)
    assert _attach(host, s.pid)["err"] in ("unknown", "refused")      # never the stale entry's "ok"
    a.send("bob", "to nowhere")
    item = wait_for(host.held)[0]
    for bad in (0, 1, -3):
        assert host.ask("deliver", id=item["id"], to=bad)["err"] == "bad_request"
