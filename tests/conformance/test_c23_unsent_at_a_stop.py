"""C23: what a cell couldn't send before it was stopped. `a4sx launch` ends the session first and only then its ipc-proxy, so
at that stop nobody is there to be told, and the messages are in memory only.

* What waits for a cell that is online still goes out within the stop's time, although the session has ended.
* What can't go out is told once at the next start. The note on the disk names cells, times and message ids, never a text;
  it is kept up to date while messages wait, so that a crash is told too.
* The same for a message that ended while nobody was there to be told: its time limit ran out, or it was refused.
* The note belongs to one cell, not to its name."""
from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import signal
import socket
import threading
import time

import pytest

from ._proc import NOTICE, FakeCC, wait_for
from .test_c20_local_deny import _flows, _mesh_aid

SECRET = "the-text-of-the-message"
HEAD = "Not sent, because this cell was stopped: "


def _pair(net, impls):
    net.open()
    a, b = net.cell("alice", impls[0]), net.cell("bob", impls[1])
    net.registered(a, b)
    net.linked(a, b)
    return a, b


def _off(net, cell):
    """The ipc-proxy ends in order; as the registry does, the stand-in then tells the others that its record is gone."""
    iid = cell.iid()
    cell.stop()
    assert cell.proc.returncode == 0
    net.reg.gone.setdefault((net.mesh_id, iid), None)


def _bob_off(net, a, b):
    _off(net, b)
    assert wait_for(lambda: a.events("mesh_notice_presence_muted")), "the link still stands"


def _queued(a, n):
    assert wait_for(lambda: len({e["msg_id"] for e in a.outcomes(dir="out", status="queued")}) >= n), a.events()[-10:]


def _note(a):
    d = a.key_file("unsent.json")
    return d["msgs"] if d else []


def _again(cell):
    """The cell is started again: a new session, a new ipc-proxy in the same folders."""
    cell.cc.stop()
    cell.stop()
    cell.cc = FakeCC(cell.d, cell.name, cell.policy)
    cell.start()
    assert wait_for(lambda: [e for e in cell.events("harness") if e.get("present")][cell.starts - 1:], timeout=20)


TOLD = re.compile(r"Not (sent|delivered|confirmed)(, because this cell was stopped)?: \d+ message")


def _unsent(cell):
    return [n for n in cell.cc.notices() if TOLD.search(n)]


def _told_once(a, text):
    """Told at this start, word for word, and at no later one."""
    assert wait_for(lambda: _unsent(a)), a.events()[-12:]
    got = _unsent(a)
    assert len(got) == 1 and re.fullmatch(re.escape(f"{NOTICE} ") + text + r"\n\[a4sx msg [0-9a-f]{8}\]", got[0]), got
    assert wait_for(lambda: a.key_file("unsent.json") is None and not (a.key_dir() / "unsent.json").exists())
    _again(a)
    time.sleep(2)
    assert _unsent(a) == []


def test_a_cell_that_ended_first_is_told_at_its_next_start(net, impls):
    a, b = _pair(net, impls)
    _bob_off(net, a, b)
    a.send("bob", f"{SECRET} 1")
    a.send("bob", f"{SECRET} 2")
    _queued(a, 2)
    assert wait_for(lambda: len(_note(a)) == 2, timeout=5), "not noted while they wait"
    a.cc.stop()                      # as `a4sx launch` does it: the session ends first
    t0 = time.monotonic()
    _off(net, a)
    assert time.monotonic() - t0 < 4, ("waited for a cell that is offline, with nobody there", a.events()[-14:])
    note = _note(a)
    ids = {e["msg_id"] for e in a.outcomes(dir="out", status="dropped", reason="proxy_stopping")}
    assert len(ids) == 2 and {e["id"] for e in note} == ids and {e["to"] for e in note} == {"bob"}
    assert all(abs(e["at"] - time.time()) < 120 and not e.get("maybe") for e in note)
    assert (a.key_dir() / "unsent.json").stat().st_mode & 0o777 == 0o600
    for f in [*a.key_dir().rglob("*"), *a.state.rglob("*")]:
        assert not f.is_file() or SECRET.encode() not in f.read_bytes(), f"{f} holds the message's text"
    _again(a)
    _told_once(a, re.escape(HEAD) + r"2 messages to bob \([0-9]{2}:[0-9]{2}(, [0-9]{2}:[0-9]{2})? UTC\)\. "
                  r"Send them again if they still matter\.")


def test_a_backlog_goes_on_after_the_session_ended(net, impls):
    a, b = _pair(net, impls)
    _bob_off(net, a, b)
    for i in range(12):
        a.send("bob", f"number-{i:02d}")
    _queued(a, 12)
    _again(b)

    def arrived():
        return [m.group(0) for f in b.cc.frames() for m in [re.search(r"number-\d\d", f[3] or "")] if m]
    assert wait_for(lambda: len(arrived()) >= 5, timeout=40), a.events()[-10:]
    before = len(arrived())
    a.cc.stop()
    assert wait_for(lambda: [e for e in a.events("harness") if e.get("present") is False]), "the end wasn't noticed"
    t0 = time.monotonic()
    stop = threading.Thread(target=_off, args=(net, a))
    stop.start()
    time.sleep(1)
    b.send("alice", "sent while she stops")   # she is still announced, but no session takes it
    stop.join()
    assert a.proc.returncode == 0 and time.monotonic() - t0 < 8
    time.sleep(1)
    got, note = arrived(), _note(a)
    assert len(got) >= before + 3, (before, len(got))   # the pace is one a second
    assert got == sorted(set(got)), "doubled, or out of order"
    assert len(got) + len(note) == 12 and note, (len(got), note)
    _again(a)
    assert wait_for(lambda: a.cc.got("sent while she stops"), timeout=40), b.outcomes(dir="out")
    n = len(note)
    _told_once(a, re.escape(HEAD) + (f"{n} messages" if n > 1 else "1 message") + r" to bob \([0-9:, ]+(to [0-9:]+)? UTC\)\. "
               + ("Send them again if they still matter" if n > 1 else "Send it again if it still matters") + r"\.")


def test_a_crash_is_told_too(net, impls):
    a, b = _pair(net, impls)
    _bob_off(net, a, b)
    a.send("bob", SECRET)
    _queued(a, 1)
    assert wait_for(lambda: len(_note(a)) == 1, timeout=5)
    a.proc.kill()
    a.proc.wait(5)
    _again(a)
    _told_once(a, re.escape(HEAD) + r"1 message to bob \([0-9]{2}:[0-9]{2} UTC\)\. Send it again if it still matters\.")


def _limit(net):
    """The mesh keeps a message for 3 s only. Returns what its cells need for that (--config's test_timing)."""
    net.reg.set_delivery(net.mesh_id, {"v": 1, "ttl_s": 3, "offline": "queue", "queue_max": 20, "overflow": "drop_newest"})
    return {"test_timing": {"delivery_ttl_min_s": 1, "delivery_skew_s": 0}}


ENDED = r"Not delivered: 1 message to bob \([0-9]{2}:[0-9]{2} UTC\)\. Send it again if it still matters\."


def test_what_ran_out_of_time_after_the_session_ended_is_told_too(net, impl):
    """The ipc-proxy runs on for a while without its session, and the message's time limit ends: the notice of that is kept
    in memory only."""
    net.open()
    knob = _limit(net)
    a, b = (net.cell(n, impl, extra_conf=knob) for n in ("alice", "bob"))
    net.registered(a, b)
    net.linked(a, b)
    _bob_off(net, a, b)
    a.send("bob", SECRET)
    _queued(a, 1)
    a.cc.stop()
    assert wait_for(lambda: a.outcomes(dir="out", status="expired"), timeout=20), a.events()[-10:]
    _off(net, a)
    assert len(_note(a)) == 1, "what nobody heard of went with the program"
    _again(a)
    _told_once(a, ENDED)


def test_a_hard_end_in_the_middle_of_the_stop_says_not_sent_of_none_that_arrived(net, impls):
    """The end of the session was noticed, and noted, before the stop came: the stop sends all the same."""
    a, b = _pair(net, impls)
    _bob_off(net, a, b)
    for i in range(9):
        a.send("bob", f"number-{i}")
    _queued(a, 9)
    ids = list(dict.fromkeys(e["msg_id"] for e in a.outcomes(dir="out", status="queued")))
    _again(b)

    def arrived():
        return {int(m.group(1)) for f in b.cc.frames() for m in [re.search(r"number-(\d)", f[3] or "")] if m}
    assert wait_for(lambda: len(arrived()) >= 5, timeout=40), a.events()[-10:]
    a.cc.stop()
    assert wait_for(lambda: [e for e in a.events("harness") if e.get("present") is False]), "the end wasn't noticed"
    time.sleep(1.3)
    before = len(arrived())
    a.proc.send_signal(signal.SIGTERM)
    assert wait_for(lambda: len(arrived()) > before, timeout=5, step=0.01), "nothing goes out in the stop"
    a.proc.kill()
    a.proc.wait(5)
    time.sleep(1)
    got, note = {ids[i] for i in arrived()}, {e["id"]: bool(e.get("maybe")) for e in _note(a)}
    assert not [m for m in got if note.get(m) is False], "arrived, and noted as not sent"
    assert got | set(note) == set(ids), "neither arrived nor noted"
    _again(a)
    assert wait_for(lambda: _unsent(a)) and "They may have arrived, so ask before you send them again." in _unsent(a)[0]


def _own_key(net, cell, iid):
    """The cell's own key, which names exactly this cell, and --mesh-cell, as `a4sx launch --cell` gives them."""
    key, kf = "a4sx_lib_" + secrets.token_hex(16), cell.d / f"cell-{iid[-6:]}.key"
    kf.write_text(key)
    os.chmod(kf, 0o600)
    net.reg.cell_keys[key] = {"mesh_id": net.mesh_id, "instance_id": iid, "name": cell.name}
    cell.mesh_conf["cell"], cell.mesh_conf["key_file"] = iid, str(kf)


@pytest.mark.parametrize("left", [True, False], ids=["the old one left something", "the new one leaves something"])
def test_a_new_cell_with_the_name_of_a_removed_one(net, impl, left):
    """alice is removed, and a new cell with her name starts on the same computer, in the same folder and with the same
    instance key: it hears nothing of what the old one left unsent, and of what it leaves itself at its next start."""
    net.open()
    b = net.cell("bob", impl)
    a = net.cell("alice", impl, start=False)
    old, new = "ins_" + secrets.token_hex(16), "ins_" + secrets.token_hex(16)
    _own_key(net, a, old)
    a.start()
    net.registered(a, b)
    net.linked(a, b)
    if left:
        _bob_off(net, a, b)
        a.send("bob", SECRET)
        _queued(a, 1)
    a.cc.stop()
    _off(net, a)
    assert len(_note(a)) == left
    net.reg.remove_instance(old, why="revoked")
    net.reg.instances.pop(old)
    _own_key(net, a, new)
    a.cc = FakeCC(a.d, a.name, a.policy)
    a.start()
    assert wait_for(lambda: a.iid() == new, timeout=20), a.stderr()[-1500:]
    if left:
        assert wait_for(lambda: not (a.key_dir() / "unsent.json").exists(), timeout=10), "the removed cell's note stays"
        time.sleep(1.5)
        assert _unsent(a) == [], "told of the removed cell's messages"
        return
    net.linked(a, b)
    _bob_off(net, a, b)
    a.send("bob", SECRET)
    _queued(a, 1)
    a.cc.stop()
    _off(net, a)
    assert len(_note(a)) == 1
    _again(a)
    _told_once(a, re.escape(HEAD) + r"1 message to bob \([0-9]{2}:[0-9]{2} UTC\)\. Send it again if it still matters\.")


def test_a_session_that_is_there_hears_it_at_the_stop_and_not_again(net, impls):
    a, b = _pair(net, impls)
    _bob_off(net, a, b)
    a.send("bob", SECRET)
    _queued(a, 1)
    assert wait_for(lambda: len(_note(a)) == 1, timeout=5)
    _off(net, a)                          # only the ipc-proxy: its session goes on
    assert [n for n in a.cc.notices() if "stopped before your queued message to «bob» could be sent" in n]
    assert not (a.key_dir() / "unsent.json").exists()
    _again(a)
    time.sleep(2)
    assert _unsent(a) == []


def test_the_note_goes_once_nothing_waits(net, impls):
    a, b = _pair(net, impls)
    _bob_off(net, a, b)
    a.send("bob", "hello")
    _queued(a, 1)
    assert wait_for(lambda: len(_note(a)) == 1, timeout=5)
    _again(b)
    assert wait_for(lambda: b.cc.got("hello"), timeout=40)
    assert wait_for(lambda: not (a.key_dir() / "unsent.json").exists(), timeout=5)


# ---- chats that a4sx didn't launch: a4sx's notices are in the memory of the ipc-proxy that ends --------------------------
IID = "ins_" + "c" * 32


def _attached(net, impl, kind, display=None, **extra):
    """alice as an attached chat of `kind`; this test process plays its program. Returns (cell, ask)."""
    d = net.root / "attach"
    d.mkdir(mode=0o700)
    me, start = os.getpid(), open("/proc/self/stat").read().rpartition(")")[2].split()[19]
    for name, doc in (("sessions.json", {"v": 1, "seq": 1, "regs": [
            {"host_pid": me, "proc_start": start, "session_id": "s-1", "source": "startup", "fork": False, "seq": 1,
             "cwd": "/w", "at": "x"}]}), ("bindings.json", {"v": 1, "seq": 2, "sessions": {"s-1": {
                 "cell": "alice", "mesh_id": net.mesh_id, "mesh_name": "lab", "instance_id": IID, "cwd": "/w", "seq": 2,
                 "bound_at": "x", "harness": kind}}})):
        (d / name).write_text(json.dumps(doc))
        os.chmod(d / name, 0o600)
    a = net.cell("alice", impl, extra_conf={"harness": kind, "attach_dir": str(d), "attach_cell": IID,
                                            **({"harness_display": display} if display else {}), **extra})

    def ask(path, body=None, **headers):
        st = wait_for(lambda: (d / "cells" / f"{IID}.json").exists() and
                      json.loads((d / "cells" / f"{IID}.json").read_text()), timeout=20)
        assert st, a.stderr()[-1500:]
        c = http.client.HTTPConnection("127.0.0.1", st["port"], timeout=15)
        c.request("POST" if body else "GET", path, body=json.dumps(body) if body else None,
                  headers={"Authorization": "Bearer " + st["token"], "X-A4sx-Host": f"{me}:{start}",
                           **({"Content-Type": "application/json"} if body else {}), **headers})
        r = c.getresponse()
        got = json.loads(r.read())
        c.close()
        assert r.status == 200, (path, r.status, got)
        return got
    return a, ask


ONE = re.escape(f"{NOTICE} {HEAD}") + r"1 message to bob \([0-9]{2}:[0-9]{2} UTC\)\. Send it again if it still matters\." \
    r"\n\[a4sx msg [0-9a-f]{8}\]"


def _watch(net, words):
    """The chat's message watch connects, as the plugin's does. a4sx's notices in it, up to the first one with `words`."""
    f = net.root / "attach" / "cells" / f"{IID}.json"
    st = wait_for(lambda: f.exists() and json.loads(f.read_text()), timeout=20)
    me, start = os.getpid(), open("/proc/self/stat").read().rpartition(")")[2].split()[19]
    s = socket.create_connection(("127.0.0.1", st["port"]), timeout=15)
    s.sendall((f"GET /v1/watch HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {st['token']}\r\nX-A4sx-Host: {me}:{start}\r\n"
               "\r\n").encode())
    buf = b""
    while words.encode() not in buf or not buf.endswith(b"\n"):
        d = s.recv(65536)
        assert d, buf
        buf += d
    s.close()
    got = [json.loads(x) for x in buf.split(b"\r\n\r\n", 1)[-1].splitlines() if x.startswith(b"{")]
    return [x for x in got if x["type"] == "a4sx.notice"]


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="the start check reads /proc")
@pytest.mark.parametrize("kind, display", [("agy-attach", None), ("mcp-attach", "cursor"), ("mcp-attach", "codex"),
                                           ("mcp-attach", "opencode")])
def test_an_attached_chat_is_told_with_its_next_call(net, impl, kind, display):
    if impl != "go":
        pytest.skip("Antigravity, Cursor, Codex and OpenCode are attached with the Go ipc-proxy only")
    net.open()
    b = net.cell("bob", impl)
    a, ask = _attached(net, impl, kind, display)
    net.registered(a, b)
    assert wait_for(lambda: "bob" in ask("/v1/peers")["peers"], timeout=20)
    _off(net, b)
    assert wait_for(lambda: a.events("mesh_notice_presence_muted"))
    assert "your message waits until" in ask("/v1/send", {"to": "bob", "text": SECRET, "notices": True})["notice"]["text"]
    assert wait_for(lambda: len(_note(a)) == 1, timeout=5)
    _off(net, a)
    assert len(_note(a)) == 1
    a.start()
    for _ in range(3):               # a4sx itself looks (`cell attach`, the watchdog), and the app: that isn't the chat
        assert "a4sx_send_refusals" not in ask("/v1/status", **{"X-A4sx-By": "a4sx"})
        assert "a4sx_send_refusals" not in ask("/v1/status?detail=links")
        time.sleep(0.5)
    assert wait_for(lambda: a.events("unsent_told"), timeout=10)
    assert not (a.key_dir() / "unsent.json").exists()
    got = ask("/v1/peers")["a4sx_send_refusals"]
    assert len(got) == 1 and re.fullmatch(ONE, got[0]["text"]), got
    assert got[0]["to"] == "bob" and got[0]["from"] == got[0]["authority"] == "a4sx" and got[0]["reason"] == "proxy_stopping"
    st = ask("/v1/status")
    assert "a4sx_send_refusals" not in st, "told twice"
    assert len([n for n in st["notices"] if re.fullmatch(ONE, n["text"])]) == 1   # with a4sx's other notices of this run
    a.stop()
    a.start()
    time.sleep(1.5)
    st = ask("/v1/status")
    assert "a4sx_send_refusals" not in st and "notices" not in st


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="the start check reads /proc")
def test_an_attached_claude_code_chat_that_nobody_watches_is_told_when_it_does(net, impl):
    net.open()
    b = net.cell("bob", impl)
    a, ask = _attached(net, impl, "claude-attach")
    net.registered(a, b)
    assert wait_for(lambda: "bob" in ask("/v1/peers")["peers"], timeout=20)
    _off(net, b)
    assert wait_for(lambda: a.events("mesh_notice_presence_muted"))
    assert "your message waits until" in ask("/v1/send", {"to": "bob", "text": SECRET, "notices": True})["notice"]["text"]
    _off(net, a)
    assert len(_note(a)) == 1
    a.start()
    time.sleep(1.5)
    assert len(_note(a)) == 1 and not a.events("unsent_told"), "told to nobody"
    line = _watch(net, "because this cell was stopped")[-1]
    assert re.fullmatch(ONE, line["text"]), line
    assert line["short"] == "Not sent when this cell stopped: 1 message. Which: run `a4sx cell diagnose` in a terminal"
    assert wait_for(lambda: not (a.key_dir() / "unsent.json").exists(), timeout=5)


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="the start check reads /proc")
@pytest.mark.parametrize("kind, asked", [("claude-attach", False), ("agy-attach", False), ("mcp-attach", False),
                                         ("mcp-attach", True)])
def test_what_ran_out_of_time_in_a_closed_chat_is_told_at_the_next_connection(net, impl, kind, asked):
    """The usual end of a message that waits when an attached chat is closed: its a4sx runs on, and the time limit ends.
    `asked`: the chat was still open, asked for its status, and saw it there."""
    if impl != "go" and kind != "claude-attach":
        pytest.skip("Antigravity, Cursor, Codex and OpenCode are attached with the Go ipc-proxy only")
    net.open()
    knob = _limit(net)
    b = net.cell("bob", impl, extra_conf=knob)
    a, ask = _attached(net, impl, kind, "cursor" if kind == "mcp-attach" else None, **knob)
    net.registered(a, b)
    assert wait_for(lambda: "bob" in ask("/v1/peers")["peers"], timeout=20)
    _bob_off(net, a, b)
    assert "your message waits until" in ask("/v1/send", {"to": "bob", "text": SECRET, "notices": True})["notice"]["text"]
    assert wait_for(lambda: a.outcomes(dir="out", status="expired"), timeout=20), a.events()[-10:]
    time.sleep(0.5)
    if asked:
        assert [n for n in ask("/v1/status")["notices"] if "delivery time limit (3 s)" in n["text"]]
    _off(net, a)
    assert len(_note(a)) == (not asked), "what nobody heard of went with the program"
    a.start()
    if kind == "claude-attach":
        got = _watch(net, "Not delivered")
        assert len(got) == 1 and re.fullmatch(re.escape(f"{NOTICE} ") + ENDED + r"\n\[a4sx msg [0-9a-f]{8}\]", got[0]["text"]), got
        assert got[0]["short"] == "Not delivered or not confirmed: 1 message. Which: run `a4sx cell diagnose` in a terminal"
    else:
        time.sleep(1.5)
        got = ask("/v1/peers").get("a4sx_send_refusals", [])
        assert len(got) == (not asked) and all(re.search(ENDED, n["text"]) for n in got), got
    assert wait_for(lambda: not (a.key_dir() / "unsent.json").exists(), timeout=5)


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="the start check reads /proc")
def test_a_refusal_that_nobody_heard_is_told_in_its_own_words(net, impl):
    """bob comes back as alice stops, and refuses what waited for him: not told as "send it again", and never lost. The tools
    of an attached Claude Code chat don't show the Go ipc-proxy's store of refusals."""
    net.open()
    flows = net.root / "bob-flows.json"
    _flows(flows)
    b = net.cell("bob", impl, extra_conf={"flows_file": str(flows)})
    a, ask = _attached(net, impl, "claude-attach")
    net.registered(a, b)
    assert wait_for(lambda: "bob" in ask("/v1/peers")["peers"], timeout=20)
    _bob_off(net, a, b)
    assert "your message waits until" in ask("/v1/send", {"to": "bob", "text": SECRET, "notices": True})["notice"]["text"]
    assert wait_for(lambda: len(_note(a)) == 1, timeout=5)
    _flows(flows, [{"id": "d-1", "from_aid": _mesh_aid(net, a), "to_aid": "*"}])
    n = len(a.events("route"))
    b.cc.stop()
    b.cc = FakeCC(b.d, b.name, b.policy)
    b.start()
    assert wait_for(lambda: len(a.events("route")) > n, timeout=40, step=0.01), a.events()[-10:]
    a.stop()
    assert a.outcomes(dir="out", status="refused"), a.events()[-10:]
    a.start()
    got = _watch(net, "NOT delivered")
    assert [n["text"].startswith(f"{NOTICE} your message to bob was NOT delivered: ") for n in got] == [True], got
    assert got[0]["short"] == "Not delivered to «bob». Why: run `a4sx cell diagnose` in a terminal"
    assert wait_for(lambda: not (a.key_dir() / "unsent.json").exists(), timeout=5)
