"""AHP MVP phase 1 (#2129, #2128): the ipc-proxy holds each peer message for an agent host.

`ipc_proxy.py run --host-control-fd N` keeps every peer message that passed the gate in the proxy's own memory;
Claude Code gets one only when the host says `deliver` for exactly that id, and `decline` drops it with `rcpt denied`.
Nothing depends on Claude Code's crossSessionInbound switch, so no policy flip opens a window for other messages (the
prototype's F3). The control channel is one end of a socket pair inherited by the proxy only: it has no path.

End to end: two real proxies on a real mesh link in front of the fake Claude Code inbox of the #2130 tests
(tests/ipc_fake_cc_2130.py, policy `accept`, as a4sx's layer sets it under the host), the host's end of the pair
driven from the test. Plus the request protocol, expiry, the cap, and the capability.
"""
from __future__ import annotations

import json
import os
import pathlib
import socket
import subprocess
import sys
import time
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_ipc_proxy_delivery_2130 as d2130  # noqa: E402

ipc, wait_for, PROXY = d2130.ipc, d2130.wait_for, d2130.PROXY
clean_store, short_tmp, reg, pair = d2130.clean_store, d2130.short_tmp, d2130.reg, d2130.pair   # fixtures

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_UNIX") or sys.platform == "win32",
                                reason="the host hold is Linux/macOS only")


class Host:
    """The agent host's end of the control pair: line-delimited JSON, events and answers."""

    def __init__(self, sock):
        self.s, self.buf, self.events, self.answers, self.rid = sock, b"", [], [], 0
        self.s.setblocking(False)

    def pump(self):
        try:
            while True:
                chunk = self.s.recv(65536)
                if not chunk:
                    return
                self.buf += chunk
        except (socket.timeout, BlockingIOError):
            pass
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            obj = json.loads(line)
            (self.events if "ev" in obj else self.answers).append(obj)

    def held(self):
        self.pump()
        return [e for e in self.events if e["ev"] == "held"]

    def gone(self):
        self.pump()
        return [e for e in self.events if e["ev"] == "gone"]

    def ask(self, op, **kw):
        self.rid += 1
        rid = self.rid
        self.s.sendall((json.dumps({"op": op, "rid": rid, **kw}) + "\n").encode())

        def answer():
            self.pump()
            hit = [a for a in self.answers if a.get("rid") == rid]
            return hit[0] if hit else None
        got = wait_for(answer, timeout=20)
        assert got is not None, f"no answer to {op}"
        return got


@pytest.fixture(autouse=True)
def _fast_loops(monkeypatch):
    _real_time = time

    class _FastTime:
        def __getattr__(self, name):
            return getattr(_real_time, name)

        def sleep(self, s):
            _real_time.sleep(0.03 if s == 0.3 else s)

    def _sleep(self, s, wake=None):
        if wake is None and s == 1.0:
            s = 0.03
        end = _real_time.monotonic() + s
        while not self.stopped and _real_time.monotonic() < end and not (wake is not None and wake()):
            _real_time.sleep(min(0.015, max(0.0, end - _real_time.monotonic())))

    monkeypatch.setattr(ipc, "time", _FastTime())
    monkeypatch.setattr(ipc.MeshMode, "_sleep", _sleep)


def _hosted(pair):
    """alice and bob, bob's proxy under an agent host (its HostHold made before the mesh starts, as Proxy() does)."""
    host_end, proxy_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    fd = proxy_end.detach()

    a, b = pair()
    b.p.host_hold = ipc.HostHold(b.p, fd)
    b.p.host_hold.start()
    return a, b, Host(host_end)


def _cc_got(cell, needle):
    return [e for e in cell.got(needle) if '"type": "user"' in e["line"] or '"type":"user"' in e["line"]]


# ---- end to end -----------------------------------------------------------------------------------------------------
def test_a_peer_message_is_held_in_the_proxy_and_never_reaches_claude_code_on_its_own(pair):
    a, b, host = _hosted(pair)
    a.send("bob", "held body one")
    ev = wait_for(host.held)
    assert ev and len(ev) == 1
    item = ev[0]
    assert ipc.HOST_HOLD_ID_RE.match(item["id"]) and item["from"] == "alice"
    assert "held body one" in item["text"] and item["text"].startswith("[relayed via a4sx ipc-proxy from alice")
    assert set(item) == {"ev", "id", "from", "where", "mode", "at", "text"}
    time.sleep(0.10)
    assert b.got("held body one") == []                     # Claude Code never saw it
    assert host.ask("list")["held"] == [{k: v for k, v in item.items() if k != "ev"}]
    # the sender heard "held", with the agent host's text (its person decides there), never the content
    held = wait_for(lambda: [n for n in a.notices() if "for its person's decision in the a4sx agent host" in n])
    assert "--auto-allow-ipc-messages" not in held[0]   # refused under the agent host: never offered as the fix
    assert held and "held body one" not in held[0].partition(" Your message began: ")[0]   # its own first words come last
    # no content in the proxy's own log
    log = (pathlib.Path(b.p.state) / "proxy.log").read_text()
    assert "held body one" not in log and [e for e in b.events("host_held") if e["hid"] == item["id"]]


def test_deliver_injects_exactly_that_one_message_and_nothing_else(pair):
    a, b, host = _hosted(pair)
    a.send("bob", "first of two")
    a.send("bob", "second of two")
    ev = wait_for(lambda: len(host.held()) == 2 and host.held())
    one, two = ({e["text"].split("\n")[1]: e for e in ev}[k] for k in ("first of two", "second of two"))
    assert host.ask("deliver", id=one["id"]) == {"op": "deliver", "rid": host.rid, "ok": True}
    hit = wait_for(lambda: b.got("first of two"))
    assert hit and hit[0]["pp"] == b.p.mirrors["alice"]["pid"]   # from alice's mirror: receipts can come back
    time.sleep(0.10)
    assert b.got("second of two") == []                      # no window for the other held one
    assert [h["id"] for h in host.ask("list")["held"]] == [two["id"]]
    assert {"ev": "gone", "id": one["id"], "why": "delivered"} in host.gone()
    assert host.ask("deliver", id=one["id"])["err"] == "unknown"   # never twice
    assert wait_for(lambda: [n for n in a.notices() if "Your held message was approved on" in n])
    assert len([e for e in b.lines() if "first of two" in (e.get("line") or "")]) == 1


def test_decline_drops_it_and_the_sender_hears_denied(pair):
    a, b, host = _hosted(pair)
    a.send("bob", "please decline me")
    item = wait_for(host.held)[0]
    assert host.ask("decline", id=item["id"])["ok"] is True
    assert {"ev": "gone", "id": item["id"], "why": "declined"} in host.gone()
    denied = wait_for(lambda: [n for n in a.notices() if "your message was declined on" in n])
    assert denied and "bob" in denied[0] and "please decline me" not in denied[0].partition(" Your message began: ")[0]
    assert [e for e in a.events("outcome") if e["status"] == "denied" and e["peer"] == "bob"]
    time.sleep(0.08)
    assert b.got("please decline me") == [] and host.ask("list")["held"] == []
    assert host.ask("deliver", id=item["id"])["err"] == "unknown"


def test_the_host_going_away_never_falls_back_to_direct_delivery(pair):
    a, b, host = _hosted(pair)
    a.send("bob", "before the host left")
    assert wait_for(host.held)
    host.s.close()
    assert wait_for(lambda: b.events("host_control_closed"))
    a.send("bob", "after the host left")   # nobody could release it: refused at the gate, never delivered
    assert wait_for(lambda: b.events("host_hold_closed"))
    assert len(b.p.host_hold.items()) == 1   # what was held stays held (until it expires)
    time.sleep(0.08)
    assert b.got("before the host left") == [] and b.got("after the host left") == []


def test_a_message_the_policy_no_longer_allows_is_refused_at_deliver(pair, monkeypatch):
    a, b, host = _hosted(pair)
    a.send("bob", "allowed when it came")
    item = wait_for(host.held)[0]
    monkeypatch.setattr(b.p, "flow", lambda src, dst: None)   # the flow was removed while it was held
    assert host.ask("deliver", id=item["id"]) == {"op": "deliver", "rid": host.rid, "ok": False, "err": "refused"}
    assert {"ev": "gone", "id": item["id"], "why": "refused"} in host.gone()
    assert wait_for(lambda: [n for n in a.notices() if "doesn't take messages from other sessions" in n])
    time.sleep(0.06)
    assert b.got("allowed when it came") == []


def test_an_undecided_message_expires_and_the_sender_is_told(pair, monkeypatch):
    monkeypatch.setattr(ipc, "HOST_HOLD_TTL_S", 0.15)
    a, b, host = _hosted(pair)
    a.send("bob", "nobody decides")
    item = wait_for(host.held)[0]
    assert wait_for(lambda: {"ev": "gone", "id": item["id"], "why": "expired"} in host.gone(), timeout=20)
    assert wait_for(lambda: [n for n in a.notices() if "no one decided within the time limit" in n])
    assert b.got("nobody decides") == []


def test_a_full_hold_refuses_at_the_gate(pair, monkeypatch):
    monkeypatch.setattr(ipc, "HOST_HOLD_MAX", 1)
    a, b, host = _hosted(pair)
    a.send("bob", "fits")
    assert wait_for(host.held)
    a.send("bob", "does not fit")
    assert wait_for(lambda: b.events("host_hold_full"))
    assert wait_for(lambda: [e for e in a.events("nack_rx") if e.get("reason") == "rate_limited"])
    time.sleep(0.06)
    assert len(host.held()) == 1 and b.got("does not fit") == []


# ---- the request protocol (no mesh) ----------------------------------------------------------------------------------
@pytest.fixture
def lone(tmp_path):
    p, _said = d2130._stub(tmp_path)
    host_end, proxy_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    hh = ipc.HostHold(p, proxy_end.detach())
    hh.start()
    yield p, hh, Host(host_end)
    host_end.close()


def test_requests_are_answered_in_order_and_echo_rid_and_op(lone):
    _p, _hh, host = lone
    assert host.ask("ping") == {"op": "ping", "rid": 1, "ok": True}
    assert host.ask("list") == {"op": "list", "rid": 2, "ok": True, "held": []}
    assert host.ask("deliver", id="h_" + "0" * 16) == {"op": "deliver", "rid": 3, "ok": False, "err": "unknown"}
    for bad in ({"id": "../x"}, {"id": 5}, {}):
        assert host.ask("decline", **bad)["err"] == "bad_request"
    assert host.ask("rubbish")["err"] == "bad_request"


def test_a_bad_line_is_answered_and_an_overlong_one_ends_the_channel(lone):
    p, hh, host = lone
    host.s.sendall(b"not json\n[1,2]\n")
    assert wait_for(lambda: host.pump() or len(host.answers) == 2)
    assert [a["err"] for a in host.answers] == ["bad_request", "bad_request"]
    host.s.sendall(b"x" * (ipc.HOST_CTL_LINE_MAX + 10))
    assert wait_for(lambda: hh.closed)


def test_only_a_unix_stream_socket_is_taken(tmp_path):
    p, _ = d2130._stub(tmp_path)
    r, w = os.pipe()
    try:
        with pytest.raises(SystemExit):
            ipc.HostHold(p, r)
    finally:
        os.close(r)
        os.close(w)
    u = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    with pytest.raises(SystemExit):
        ipc.HostHold(p, u.detach())   # HostHold owns the fd from here on


def test_the_proxys_copy_of_the_fd_is_not_inherited_by_what_it_starts(tmp_path):
    p, _ = d2130._stub(tmp_path)
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    fd = b.detach()
    os.set_inheritable(fd, True)
    hh = ipc.HostHold(p, fd)
    assert os.get_inheritable(fd) is False
    hh.sock.close()
    a.close()


def test_capability_and_flag(tmp_path):
    caps = json.loads(subprocess.run([sys.executable, str(PROXY), "mesh-capabilities"], capture_output=True,
                                     text=True, timeout=60).stdout)
    assert caps["host_hold"] is True
    r = subprocess.run([sys.executable, str(PROXY), "run", "--agent", "x", "--island", "isl-x", "--config-dir",
                        str(tmp_path), "--runtime-dir", str(tmp_path), "--state", str(tmp_path),
                        "--harness-pid", str(os.getpid()), "--host-control-fd", "1"], capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and "--host-control-fd takes an inherited fd of 3 or more" in r.stderr


# ---- review fixes: no second copy, one native id, a reader that never dies ----------------------------------------------
def test_an_unconfirmed_hand_over_is_dropped_never_sent_twice(pair, monkeypatch):
    a, b, host = _hosted(pair)
    a.send("bob", "maybe written")
    item = wait_for(host.held)[0]

    def unconfirmed(*_a, info=None, **_k):   # handed to the mirror, no answer in time
        info["uncertain"] = True
        return False
    monkeypatch.setattr(b.p, "deliver", unconfirmed)
    assert host.ask("deliver", id=item["id"])["err"] == "uncertain"
    assert {"ev": "gone", "id": item["id"], "why": "uncertain"} in host.gone()
    assert host.ask("list")["held"] == [] and host.ask("deliver", id=item["id"])["err"] == "unknown"


def test_a_retry_after_a_failed_hand_over_keeps_one_native_id(pair, monkeypatch):
    a, b, host = _hosted(pair)
    a.send("bob", "try twice")
    item = wait_for(host.held)[0]
    seen, real = [], b.p.deliver

    def fails_once(*args, native_id=None, **kw):
        seen.append(native_id)
        if len(seen) == 1:
            return False   # not handed over: it stays held
        return real(*args, native_id=native_id, **kw)
    monkeypatch.setattr(b.p, "deliver", fails_once)
    assert host.ask("deliver", id=item["id"])["err"] == "harness_unreachable"
    assert [h["id"] for h in host.ask("list")["held"]] == [item["id"]]
    assert host.ask("deliver", id=item["id"])["ok"] is True
    assert len(seen) == 2 and seen[0] == seen[1]
    assert wait_for(lambda: b.got("try twice"))


def test_a_request_that_raises_is_answered_internal_and_the_channel_lives(lone, monkeypatch):
    _p, hh, host = lone
    monkeypatch.setattr(hh, "items", lambda: 1 / 0)
    assert host.ask("list") == {"op": "list", "rid": 1, "ok": False, "err": "internal"}
    assert host.ask("ping")["ok"] is True and not hh.closed


# ---- with the mesh's delivery time limit (#2130 Phase 2, #2141) -------------------------------------------------------
def test_a_held_message_expires_at_its_delivery_time_limit_never_delivered_late(pair, reg, monkeypatch):
    monkeypatch.setattr(ipc, "DELIVERY_TTL_MIN_S", 1)
    monkeypatch.setattr(ipc, "DELIVERY_SKEW_S", 0)
    reg.delivery[d2130.MESH] = {"v": 1, "ttl_s": 1, "offline": "drop"}
    a, b, host = _hosted(pair)
    assert wait_for(lambda: a.p.mesh.delivery()["ttl_s"] == 1 and b.p.mesh.delivery()["ttl_s"] == 1)
    a.send("bob", "short limit")
    item = wait_for(host.held)[0]
    h = b.p.host_hold.held[item["id"]]
    assert h["until"] - h["t"] <= 1.5   # the mesh's 1 s, not HOST_HOLD_TTL_S
    assert wait_for(lambda: {"ev": "gone", "id": item["id"], "why": "expired"} in host.gone(), timeout=20)
    assert wait_for(lambda: [n for n in a.notices() if "no one decided within the time limit" in n])
    assert b.got("short limit") == []


def test_a_deliver_after_the_limit_but_before_the_tick_is_refused_expired(pair, monkeypatch):
    a, b, host = _hosted(pair)
    a.send("bob", "late deliver")
    item = wait_for(host.held)[0]
    monkeypatch.setattr(b.p.host_hold, "tick", lambda: None)   # guarantee the tick hasn't run yet
    b.p.host_hold.held[item["id"]]["until"] = 0.0   # its time ran out; the tick hasn't run yet
    assert host.ask("deliver", id=item["id"])["err"] == "expired"
    assert {"ev": "gone", "id": item["id"], "why": "expired"} in host.gone()
    time.sleep(0.06)
    assert b.got("late deliver") == []


# ---- strict review: the sender's identity at delivery, no second copy, shutdown --------------------------
def test_a_name_taken_over_while_held_is_refused_never_shown_as_the_new_holder(pair):
    a, b, host = _hosted(pair)
    a.send("bob", "from the first alice")
    item = wait_for(host.held)[0]
    with b.p.lock:   # another cell now answers to "alice" (route_replaced / name_reused)
        b.p.by_name["alice"] = "I" + "x" * 43
    assert host.ask("deliver", id=item["id"])["err"] == "refused"
    assert {"ev": "gone", "id": item["id"], "why": "refused"} in host.gone()
    time.sleep(0.06)
    assert b.got("from the first alice") == []


def test_a_mirror_of_another_session_never_delivers_it(pair, monkeypatch):
    a, b, host = _hosted(pair)
    a.send("bob", "wrong mirror")
    item = wait_for(host.held)[0]
    real = b.p.ensure_mirror
    monkeypatch.setattr(b.p, "ensure_mirror", lambda n: {**real(n), "aid": "I" + "y" * 43})
    assert host.ask("deliver", id=item["id"])["err"] == "refused"
    time.sleep(0.06)
    assert b.got("wrong mirror") == []


def test_an_error_after_the_hand_over_never_puts_it_back(pair, monkeypatch):
    a, b, host = _hosted(pair)
    a.send("bob", "once only")
    item = wait_for(host.held)[0]
    monkeypatch.setattr(b.p, "open_window", lambda *_a: 1 / 0)   # raises after Claude Code got it
    assert host.ask("deliver", id=item["id"])["err"] == "internal"
    assert host.ask("list")["held"] == [] and host.ask("deliver", id=item["id"])["err"] == "unknown"
    assert wait_for(lambda: b.got("once only"))
    time.sleep(0.06)
    assert len(b.got("once only")) == 1


def test_after_shutdown_nothing_more_is_held_and_nothing_is_lost_silently(lone):
    p, hh, host = lone
    hh.expire_all()
    assert hh.refusal() == "offline"
    link = types.SimpleNamespace(peer="px", alive=True)
    assert hh.hold(link, {}, "alice", "m1", "prompting", "t", "") == "offline"
    h = {"id": "h_" + "1" * 16, "mid": "m2", "name": "alice", "link": link, "ent": None}
    hh._back(h)   # can't be put back any more: it expires, the host is told
    assert wait_for(lambda: {"ev": "gone", "id": h["id"], "why": "expired"} in host.gone())


def test_the_agent_host_receipt_texts():
    """e2e (11-18): the sender of a message the agent host holds hears where it waits, and a host stop isn't told as
    "runs unattended"; an older sender (unknown detail) keeps the plain text."""
    assert "a4sx agent host" in ipc.rcpt_text("bob", "held", "host")
    assert "no one decided within the time limit" in ipc.rcpt_text("bob", "expired", "host")
    stop = ipc.rcpt_text("bob", "expired", "host_stop")
    assert "stopped" in stop and "unattended" not in stop
    assert ipc.rcpt_text("bob", "expired") == ipc.RCPT_TEXTS["expired"].format(p="bob")
    assert ipc.rcpt_text("bob", "held", "mode_mismatch") == ipc.RCPT_TEXTS["held_mode_mismatch"].format(p="bob")
    assert ipc.rcpt_text("bob", "held", "nope") == ipc.RCPT_TEXTS["held"].format(p="bob")
    assert {"host", "host_stop"} <= set(ipc.RCPT_DETAILS)


def test_a_shutdown_tells_the_sender_the_host_stopped(lone, monkeypatch):
    p, hh, host = lone
    said = []
    monkeypatch.setattr(p, "outcome", lambda *a: said.append(a[-2:]))
    link = types.SimpleNamespace(peer="px", alive=True)
    hh.held["h_" + "2" * 16] = {"id": "h_" + "2" * 16, "mid": "m3", "name": "alice", "link": link, "ent": None}
    hh.expire_all()
    assert said == [("expired", "host_stop")]


# ---- AHP on Windows (CLI 0.40.0): `--host-control-handle H`, the SOCKET of the host's loopback TCP pair --------------
# On Linux the pair is the same loopback TCP pair (pf_socketpair(win=True)) and a socket's fd plays the handle:
# socket(fileno=) asks the kernel what it is, as Winsock does on Windows. What only Windows shows (that the SOCKET is
# inherited through the handle lists) has to be tried there.
def _tcp_hosted(pair):
    host_end, proxy_end = ipc.pf_socketpair(win=True)
    a, b = pair()
    b.p.host_hold = ipc.HostHold(b.p, proxy_end.detach(), win_handle=True)
    b.p.host_hold.start()
    return a, b, Host(host_end)


def test_windows_handle_end_to_end_hold_deliver_decline(pair):
    a, b, host = _tcp_hosted(pair)
    a.send("bob", "over the loopback pair")
    a.send("bob", "decline this one")
    ev = wait_for(lambda: len(host.held()) == 2 and host.held())
    one, two = ({e["text"].split("\n")[1]: e for e in ev}[k] for k in ("over the loopback pair", "decline this one"))
    time.sleep(0.08)
    assert b.got("over the loopback pair") == []   # held: Claude Code never saw it on its own
    assert host.ask("deliver", id=one["id"])["ok"] is True
    assert wait_for(lambda: b.got("over the loopback pair"))
    assert host.ask("decline", id=two["id"])["ok"] is True
    time.sleep(0.08)
    assert b.got("decline this one") == []


def test_windows_handle_must_be_a_connected_loopback_stream_pair(tmp_path):
    p, _ = d2130._stub(tmp_path)
    u1, u2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with pytest.raises(SystemExit):
        ipc.HostHold(p, u2.fileno(), win_handle=True)   # a unix pair: not what the Windows host makes
    u1.close()
    u2.close()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    with pytest.raises(SystemExit):
        ipc.HostHold(p, srv.fileno(), win_handle=True)  # a listener has no peer
    srv.close()
    r, w = os.pipe()
    try:
        with pytest.raises(SystemExit):
            ipc.HostHold(p, r, win_handle=True)         # not a socket at all
    finally:
        os.close(r)
        os.close(w)
    a, b = ipc.pf_socketpair(win=True)
    b.set_inheritable(True)
    hh = ipc.HostHold(p, b.detach(), win_handle=True)
    assert hh.sock.get_inheritable() is False          # nothing the proxy starts inherits it
    hh.sock.close()
    a.close()


def test_windows_flags_are_checked(tmp_path, monkeypatch, capsys):
    base = [sys.executable, str(PROXY), "run", "--agent", "x", "--island", "isl-x", "--config-dir", str(tmp_path),
            "--runtime-dir", str(tmp_path), "--state", str(tmp_path), "--harness-pid", str(os.getpid())]
    r = subprocess.run(base + ["--host-control-handle", "123"], capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and "--host-control-handle is for Windows" in r.stderr   # off Windows
    # on Windows (simulated in-process): the fd flag is refused with what to do, both together are refused
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    monkeypatch.setattr(ipc, "default_registry", lambda island: (str(tmp_path / "reg.json"), str(tmp_path)))
    monkeypatch.setattr(ipc, "default_flows", lambda island: str(tmp_path / "flows.json"))   # no Win32 ACL calls
    for extra, want in ((["--host-control-fd", "5"], "--host-control-fd isn't used on Windows"),
                        (["--host-control-handle", "5", "--host-control-fd", "5"], "can't go together"),
                        (["--host-control-handle", "0"], "takes an inherited socket handle")):
        with pytest.raises(SystemExit):
            ipc.main_run(base[3:] + extra)
        assert want in capsys.readouterr().err
