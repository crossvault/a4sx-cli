"""#2130 Phase 1: the sender always learns the outcome of a mesh message (spec mesh-registry v0.9 §28).

Two real proxies in this process on a real mesh link (as test_ipc_proxy_mesh's real-proxy test), each in front of
a fake Claude Code inbox (tests/ipc_fake_cc_2130.py) that holds messages and sends hold receipts exactly as Claude
Code 2.1.326 does (measured in the #2130 spike: the receipt goes to the message's `from`, and only when the process
listening there is the one that delivered it). Plus unit tests of the receipt rules, name re-resolution, the
named link notices, the launcher's inbound hint and `a4sx mesh deliveries`.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import subprocess
import sys
import threading
import time
import types

import pytest
from tests._builders import load_python_module
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _mesh_fake_registry import FakeRegistry  # noqa: E402
from tests._ipc_proxy_threads import stop_proxy_threads  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROXY = ROOT / "cli" / "ipc_proxy.py"
FAKE_CC = ROOT / "tests" / "ipc_fake_cc_2130.py"
ipc = load_python_module(PROXY, "ipc_proxy_delivery_2130", cache=False)

MESH = "msh_" + "d" * 32
FAST = {"ping_s": 0.5, "pong_misses": 3, "hello_s": 1.5, "revocations_wait_s": 2, "peers_wait_s": 1, "poll_floor_s": 0.1,
        "backoff_start_s": 0.05, "backoff_max_s": 0.4, "handshake_s": 5.0, "publish_s": 30.0}
NOTICE = "[a4sx ipc-proxy notice]"


def wait_for(fn, timeout=15.0, step=0.01):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


@pytest.fixture(autouse=True)
def clean_store(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))


@pytest.fixture
def short_tmp():
    import shutil
    import tempfile
    if sys.platform == "win32":
        pytest.skip("these proxies talk over unix sockets; for Windows see tests/test_ipc_proxy_win_pipes.py")
    d = tempfile.mkdtemp(prefix="d2130", dir="/tmp")
    yield pathlib.Path(d)
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def reg():
    r = FakeRegistry()
    yield r
    r.close()


class Cell:
    """One real proxy with its fake Claude Code."""

    def __init__(self, tmp, name, peer_aid, policy="accept", flows=True):
        d = tmp / f"px-{name}"
        for sub in ("cfg", "run", "state"):
            (d / sub).mkdir(parents=True, exist_ok=True)
        self.local = ipc.ensure_identity(str(d / "state" / "identity.json"), name, None)["aid"]
        (d / "cfg" / ipc.OVERLAY_MARKER).write_text(self.local)
        (d / "run" / ipc.HRUN_MARKER).write_text("")
        self.log = d / "cc.log"
        self.log.write_text("")
        conf = {"proxy_id": f"p-{name}", "agent": name, "state_dir": str(d / "state"), "config_dir": str(d / "cfg"),
                "runtime_dir": str(d / "run"), "links": [], "link_listen": str(d / "l.sock"),
                # flows=False: only the mesh decides (its preset, or its access rules), as on a cell of a real mesh
                "flows": [{"from_aid": self.local, "to_aid": peer_aid, "direction": "both"}] if flows else []}
        self.p = ipc.Proxy(conf)
        env = {k: v for k, v in os.environ.items() if k not in ("CLAUDE_CONFIG_DIR", "XDG_RUNTIME_DIR")}
        env.update(CLAUDE_CONFIG_DIR=str(d / "cfg"), XDG_RUNTIME_DIR=str(d / "run"), FAKE_HARNESS_LOG=str(self.log),
                   FAKE_CC_POLICY=policy)
        self.cc = subprocess.Popen([sys.executable, str(FAKE_CC), name], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   text=True, env=env)
        self.cc_pid = json.loads(self.cc.stdout.readline())["pid"]

    def boot(self, reg, key_root):
        p = self.p
        p.conf["mesh"] = {"mesh_id": MESH, "tier": "reduced", "registry": reg.origin, "key": "a4sx_lib_" + "t" * 32,
                          "key_root": key_root, "listen": ("127.0.0.1", 0), "allow_loopback": True, "timing": FAST}
        p.sup_thread = threading.Thread(target=p._supervisor, daemon=True)
        p.sup_thread.start()
        p._on_sup(p._start_zygote)
        threading.Thread(target=p._syncer, daemon=True).start()
        p._bind_note_sock()
        p.start_mesh()
        threading.Thread(target=p.watch_harness, daemon=True).start()

    def send(self, to, body, mode="prompting"):
        sock = wait_for(lambda: (self.p.mirrors.get(to) or {}).get("sock"))
        assert sock, f"no mirror of {to}"
        self.cc.stdin.write(json.dumps({"to_sock": sock, "body": body, "mode": mode}) + "\n")
        self.cc.stdin.flush()

    def settle(self, status):
        self.cc.stdin.write(json.dumps({"settle": status}) + "\n")
        self.cc.stdin.flush()

    def lines(self):
        try:
            text = self.log.read_text()
        except FileNotFoundError:
            return []
        raw_lines = text.splitlines(keepends=True)
        out = []
        last = len(raw_lines) - 1
        for i, raw in enumerate(raw_lines):
            if not raw.strip():
                continue
            if i == last and not raw.endswith("\n"):
                continue
            try:
                out.append(json.loads(raw))
            except ValueError:
                if i == last:
                    continue
                raise
        return out

    def got(self, needle):
        return [e for e in self.lines() if needle in (e.get("line") or "")]

    def notices(self):
        return [json.loads(e["line"])["message"]["content"] for e in self.lines()
                if NOTICE in (e.get("line") or "")]

    def events(self, kind):
        f = pathlib.Path(self.p.state) / "proxy.log"
        if not f.exists():
            return []
        out = []
        for raw in f.read_text().splitlines():
            if not raw.strip():
                continue
            try:
                ev = json.loads(raw)
            except ValueError:
                continue
            if ev.get("ev") == kind:
                out.append(ev)
        return out

    def stop(self):
        # #2166/#2165: the proxy's threads run until the end of this (the product has no stop): meanwhile it must
        # never find a harness or want a mirror again, or it would spawn mirrors into a sessions dir a later start of
        # the same cell may use
        self.p.harness = lambda: None
        self.p.want_mirror = lambda name: False
        # the proxy's supervisor thread lives on: it may see the zygote we kill below, set `zygote = None` itself, and
        # start a new one. Test-side hooks (instance attributes, no product change) stop it spawning anything new;
        # the barrier waits out a spawn already running on it; `z` is read ONCE, so a None can't land between our
        # check and our index (#2359 suite: a TypeError at teardown)
        self.p._ensure_mirror = lambda name: None
        self.p._start_zygote = lambda: None
        if self.p.sup_thread is not None and self.p.sup_thread.is_alive():
            self.p._on_sup(lambda: None)
        if self.p.mesh:
            self.p.mesh.stop()
        for n in list(self.p.mirrors):
            self.p._drop_mirror(n)
        z = self.p.zygote
        if z:
            z[0].kill()
            z[0].wait()                              # #2166: no zombie left per test
            try:
                z[1].close()                         # the zygote's control socket
            except OSError:
                pass
        self.p.zygote = None                         # nothing drains a closed control socket every tick
        self.cc.kill()
        self.cc.wait()
        # #2166: the files a long test worker would otherwise keep open; the proxy's threads still run here, so
        # each file is swapped for an in-memory sink under its lock before it is closed
        for owner, attr, lock in ((self.p, "log_fh", self.p.log_lock), (self.p.dedup, "fh", self.p.dedup.lock)):
            with lock:
                fh = getattr(owner, attr, None)
                setattr(owner, attr, io.StringIO())
            try:
                if fh is not None:
                    fh.close()
            except OSError:
                pass
        # the proxy's endless loops (supervisor, syncer, watch_harness, the notice socket's drain) end here, from
        # the test side, and are joined: left running they pile up on a long xdist worker (0.823.0 cut: ~25
        # proxies' loops on one worker timed out test_ipc_proxy_grok_slots_2990)
        left = stop_proxy_threads(self.p)
        assert not left, f"proxy loops still running after stop: {[t.name for t in left]}"


@pytest.fixture
def pair(short_tmp, reg):
    made = []

    def make(bob_policy="accept", bob_hint=None):
        keys = str(short_tmp / "keys")
        ids = {n: ipc.MeshIdentity(ipc.mesh_key_dir(keys, n, MESH)) for n in ("alice", "bob")}
        a = Cell(short_tmp, "alice", ids["bob"].aid)
        b = Cell(short_tmp, "bob", ids["alice"].aid, policy=bob_policy)
        made.extend([a, b])
        b.p.inbound_hint = bob_hint
        a.boot(reg, keys)
        b.boot(reg, keys)
        assert wait_for(lambda: a.p.by_name.get("bob") == ids["bob"].aid and b.p.by_name.get("alice") == ids["alice"].aid,
                        timeout=20), (a.events("ann_refused"), b.events("ann_refused"))
        return a, b

    yield make
    for c in made:
        c.stop()


# ---- end to end -----------------------------------------------------------------------------------------------------
def test_a_delivered_message_is_confirmed_silently_and_goes_in_from_the_mirror(pair):
    a, b = pair()
    a.send("bob", "hello one")
    hit = wait_for(lambda: b.got("hello one"))
    assert hit
    # the receiving proxy wrote it into bob's inbox from its mirror of alice: the pid Claude Code checks a receipt by
    assert hit[0]["pp"] == b.p.mirrors["alice"]["pid"] != os.getpid()
    rc = wait_for(lambda: [e for e in a.events("outcome") if e["status"] == "inbox"])
    assert rc and rc[0]["peer"] == "bob"
    time.sleep(0.08)
    assert a.notices() == []                     # delivered: silence (the confirmation is in `mesh deliveries`)
    sent = a.events("sent")
    assert sent and sent[-1]["rcpt"] is True     # bob's announcement listed the capability


def test_an_unattended_receiver_and_the_sender_sees_held(pair):
    """The receiver runs unattended (bypass); every relayed message is stamped `prompting`, so Claude Code holds it
    (mode mismatch) and, unattended, lets it expire. The sender now hears "held" at once, then "expired"."""
    a, b = pair(bob_policy="bypass", bob_hint="bypass")
    a.send("bob", "the message")
    assert wait_for(lambda: b.got("the message"))
    held = wait_for(lambda: [n for n in a.notices() if "received your message, but its agent has not seen it" in n])
    assert held is not None, f"timed out waiting for held notice; a.notices={a.notices()!r}; b.lines={b.lines()!r}"
    assert "different permission mode" in held[0] and "bob" in held[0]
    assert "the message" not in held[0].partition(" Your message began: ")[0]   # never the content, but the sender's own first words
    # herdr parity (2): bob's proxy logs the hold for its launcher (the sender's name and the id, never the text)
    hold = wait_for(lambda: b.events("harness_hold"))
    assert hold and hold[0]["cause"] == "mode_mismatch" and hold[0]["from_name"] == "alice"
    assert "the message" not in json.dumps(hold)
    # Claude Code's own hold receipt reached the mirror (same pid) and was relayed, but "held" is said once
    assert wait_for(lambda: [e for e in b.lines() if e.get("receipt_sent") == "held"])
    assert not [e for e in b.lines() if "receipt_refused" in e]
    time.sleep(0.15)
    assert len([n for n in a.notices() if "has not seen it" in n]) == 1
    b.settle("expired")
    exp = wait_for(lambda: [n for n in a.notices() if "was held and expired without approval" in n])
    assert exp and "--auto-allow-ipc-messages" in exp[0]
    assert wait_for(lambda: [e for e in a.events("outcome") if e["status"] == "expired"])


def test_a_hold_receipt_is_relayed_without_a_prediction_and_its_release_too(pair):
    a, b = pair(bob_policy="hold")                 # no hint: the receipt from Claude Code is what tells
    a.send("bob", "please hold")
    held = wait_for(lambda: [n for n in a.notices() if "holds it for its person's approval" in n])
    assert held
    b.settle("delivered")
    assert wait_for(lambda: [n for n in a.notices() if "held message was approved" in n])
    assert not [e for e in b.events("drop") if e.get("reason") == "bad_envelope"]   # the receipt was not dropped


def test_link_loss_sweeps_the_outbox_and_names_the_peer(pair, monkeypatch):
    monkeypatch.setenv("A4SX_RESEND_UNCONFIRMED", "0")
    a, b = pair()
    b.p.on_msg = lambda link, fr: None             # bob's proxy takes the frame and never answers
    a.send("bob", "into the void")
    assert wait_for(lambda: [e for e in a.events("sent") if e.get("to") == "bob"])
    link = b.p.links[a.p.mesh.iid]
    link.close("keepalive_timeout")
    lost = wait_for(lambda: [n for n in a.notices() if "the connection to bob dropped before bob confirmed" in n])
    assert lost and "a4sx mesh deliveries bob" in lost[0]
    assert [e for e in a.events("outcome") if e["status"] == "lost" and e["peer"] == "bob"]


def test_an_older_peer_is_never_reported_delivered(pair, monkeypatch):
    monkeypatch.setattr(ipc, "PROXY_CAPS", ())     # bob announces no `rcpt` (and alice reads none)
    a, b = pair()
    a.send("bob", "old one")
    assert wait_for(lambda: b.got("old one"))
    old = wait_for(lambda: [n for n in a.notices() if "Delivery not confirmed: the other cell (bob) runs an older" in n])
    assert old and "a4sx update" in old[0]
    a.send("bob", "old two")
    assert wait_for(lambda: b.got("old two"))
    time.sleep(0.08)
    olds = [n for n in a.notices() if "older a4sx" in n]
    assert len(olds) == 1, (olds, a.events("outcome"), a.events("delivered"))   # at most once per peer in 10 min
    assert all(e["rcpt"] is False for e in a.events("sent"))
    assert not [e for e in b.events("outcome") if e.get("status") == "inbox" and e.get("reason") == "rcpt_unsent"]


# The rcpt-only peer (CLI 0.31.9-0.32.1, the Phase 1 wait) is test_ipc_proxy_delivery_ttl_2130::
# test_a_peer_that_confirms_but_has_no_ttl_cap_keeps_the_phase_1_wait: same setup, a stricter notice check.


# ---- the receipt rules ----------------------------------------------------------------------------------------------
#: the longest socket name the proxy makes in its runtime folder: cc-socks/<pid>-<8 hex>.sock (ipc_proxy, the self-send)
LONGEST_SOCK = os.path.join("cc-socks", "4194304-deadbeef.sock")


def _stub(tmp):
    """A proxy that isn't started, with its folders in a short folder of its own under /tmp (`tmp` is not used for
    them). #2459, #2240: under pytest's tmp_path, with a 5-digit basetemp counter and an xdist worker gw10 or higher,
    the runtime folder's socket paths reached 108 bytes and ipc-proxy refused them (the cap is 107). The folder goes
    when the proxy does."""
    import shutil
    import tempfile
    import weakref
    d = pathlib.Path(a4t_tmp.short_tmp())
    assert len(os.path.join(str(d / "run"), LONGEST_SOCK)) < 100
    for sub in ("cfg", "run", "state"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    aid = ipc.ensure_identity(str(d / "state" / "identity.json"), "alice", None)["aid"]
    (d / "cfg" / ipc.OVERLAY_MARKER).write_text(aid)
    (d / "run" / ipc.HRUN_MARKER).write_text("")
    p = ipc.Proxy({"proxy_id": "p-alice", "agent": "alice", "state_dir": str(d / "state"), "config_dir": str(d / "cfg"),
                   "runtime_dir": str(d / "run"), "links": [], "flows": []})
    weakref.finalize(p, shutil.rmtree, str(d), True)
    said = []
    p._say_from = lambda target, text, nid: said.append((target, text)) or True
    return p, said


def test_the_stubs_folders_are_short_whatever_pytests_tmp_path_is(tmp_path):
    """#2459, #2240: the same proxy under a tmp_path as long as a high xdist worker's, with a 5-digit counter."""
    deep = tmp_path / ("w" * 60) / "test_a_race_requeue_is_never_q0" / "x"
    p, _said = _stub(deep)
    assert len(os.path.join(p.rt, LONGEST_SOCK)) < 100 and not str(p.rt).startswith(str(tmp_path))


class FakeLink:
    mesh_link = False

    def __init__(self, peer):
        self.peer, self.alive, self.sent, self.entry = peer, True, [], None

    def send(self, fr):
        self.sent.append(fr)
        return True


def test_a_receipt_counts_only_from_the_link_the_message_went_out_on(tmp_path):
    p, said = _stub(tmp_path)
    good, other = FakeLink("p-bob"), FakeLink("p-eve")
    p.track_sent("M1", "bob", good, True)
    p.on_frame(other, {"v": 1, "op": "rcpt", "msg_id": "M1", "status": "denied"})       # not its link: ignored
    p.on_frame(good, {"v": 1, "op": "rcpt", "msg_id": "M9", "status": "denied"})        # not ours: ignored
    p.on_frame(good, {"v": 1, "op": "rcpt", "msg_id": "M1", "status": "rubbish"})       # not an enum: ignored
    assert said == []
    p.on_frame(good, {"v": 1, "op": "rcpt", "msg_id": "M1", "status": "held", "detail": "<script>"})
    p.on_frame(good, {"v": 1, "op": "rcpt", "msg_id": "M1", "status": "held"})          # a repeat: once
    p.on_frame(good, {"v": 1, "op": "rcpt", "msg_id": "M1", "status": "inbox"})         # never after held
    assert len(said) == 1 and "holds it for its person's approval" in said[0][1]         # bad detail: generic text
    p.on_frame(good, {"v": 1, "op": "rcpt", "msg_id": "M1", "status": "denied"})
    p.on_frame(good, {"v": 1, "op": "rcpt", "msg_id": "M1", "status": "expired"})       # after a final one: nothing
    assert len(said) == 2 and "declined" in said[1][1]
    assert "M1" not in p.dstate


@pytest.mark.parametrize("status,detail,needle", [
    ("held", "mode_mismatch", "different permission mode"), ("held", "setting", "crossSessionInbound: hold"),
    ("held", None, "holds it for its person's approval"), ("released", None, "Your held message was approved on"),
    ("denied", None, "declined"), ("expired", None, "expired without approval"),
    ("refused", None, "doesn't take messages from other sessions"), ("dropped", "rate_limit", "its rate limit"),
    ("dropped", "bad_frame", "its proxy couldn't read it"), ("lost", None, "connection to bob dropped"),
    ("timeout", None, "within 2 minutes"), ("old_peer", None, "older a4sx"),
    ("held_lost", None, "No further news about your held message to bob")])
def test_each_outcome_has_its_named_text(status, detail, needle):
    t = ipc.rcpt_text("bob", status, detail)
    assert needle in t and "bob" in t
    assert ipc.rcpt_text("bob", "inbox") is None


def test_the_receiver_sends_each_receipt_once_and_predicts_holds(tmp_path):
    p, _ = _stub(tmp_path)
    link = FakeLink("p-bob")
    ent = {"mid": "M2", "link": link, "name": "bob", "t": time.monotonic(), "said": set()}
    assert p.send_rcpt(ent, "held", "mode_mismatch")
    assert not p.send_rcpt(ent, "held")            # Claude Code's own held after the prediction: once
    assert not p.send_rcpt(ent, "inbox")
    assert p.send_rcpt(ent, "expired") and not p.send_rcpt(ent, "released")
    assert [f["status"] for f in link.sent] == ["held", "expired"]
    assert link.sent[0] == {"v": 1, "op": "rcpt", "msg_id": "M2", "status": "held", "detail": "mode_mismatch"}
    for hint, mode, want in (("bypass", "prompting", ("held", "mode_mismatch")), ("bypass", "bypass", ("inbox", None)),
                             ("prompting", "bypass", ("held", "mode_mismatch")), ("hold", "prompting", ("held", "setting")),
                             ("accept", "prompting", ("inbox", None)), (None, "prompting", ("inbox", None))):
        p.inbound_hint = hint
        assert p.predict_hold(mode) == want


def test_a_harness_receipt_counts_only_for_a_message_from_that_mirror(tmp_path):
    p, _ = _stub(tmp_path)
    link = FakeLink("p-bob")
    p.native_in["n-1"] = {"mid": "M3", "link": link, "name": "bob", "t": time.monotonic(), "said": set()}
    p.on_harness_control("carol", {"type": "control", "action": "peer_message_status", "status": "held",
                                   "orig_msg_id": "n-1"})                      # another mirror: ignored
    assert link.sent == []
    p.on_harness_control("bob", {"type": "control", "action": "peer_message_status", "status": "expired",
                                 "status_detail": "refused", "orig_msg_id": "n-1"})
    assert [f["status"] for f in link.sent] == ["refused"]
    p.on_harness_control("bob", {"type": "control", "action": "peer_idle_notice"})   # named, not bad_envelope
    log = (pathlib.Path(p.state) / "proxy.log").read_text()
    assert '"reason": "harness_control", "action": "peer_idle_notice"' in log


def test_a_message_the_receiver_cannot_read_is_answered(tmp_path):
    p, _ = _stub(tmp_path)
    link = FakeLink("p-bob")
    p.on_msg = lambda lk, fr: (_ for _ in ()).throw(KeyError("boom"))
    with pytest.raises(KeyError):
        p.on_frame(link, {"v": 1, "op": "msg", "msg_id": "01J0000000000000000000000A.x", "from": {"name": "bob"}})
    with pytest.raises(KeyError):
        p.on_frame(link, {"v": 1, "op": "msg", "msg_id": "01J0000000000000000000000B.x", "rcpt": True,
                          "from": {"name": "bob"}})
    assert [(f["op"], f.get("reason") or f.get("detail")) for f in link.sent] == [("nack", "bad_frame"),
                                                                              ("rcpt", "bad_frame")]


def test_a_held_message_survives_a_reconnect_and_is_never_left_hanging(tmp_path, monkeypatch):
    p, said = _stub(tmp_path)
    l1, l2 = FakeLink("p-bob"), FakeLink("p-bob")
    p.track_sent("M5", "bob", l1, True)
    p.on_frame(l1, {"v": 1, "op": "rcpt", "msg_id": "M5", "status": "held", "detail": "mode_mismatch"})
    l1.alive = False
    p.sweep_link(l1)                                   # the link drops: a held message stays tracked, quietly
    assert "M5" in p.dstate and len(said) == 1
    p.on_frame(l2, {"v": 1, "op": "rcpt", "msg_id": "M5", "status": "expired"})   # its final comes on the new link
    assert "expired without approval" in said[-1][1] and "M5" not in p.dstate
    p.track_sent("M6", "bob", l2, True)
    p.on_frame(l2, {"v": 1, "op": "rcpt", "msg_id": "M6", "status": "held"})
    monkeypatch.setattr(ipc, "RCPT_KEEP_S", 0.0)
    p.sweep_deliveries()                               # no final within the keep time: said so, never silence
    assert "No further news about your held message to bob" in said[-1][1]
    # the receiver answers late over the current link to that peer
    p.links["p-bob"] = l2
    ent = {"mid": "M7", "link": l1, "name": "bob", "t": time.monotonic(), "said": {"held"}}
    assert p.send_rcpt(ent, "expired") and l2.sent[-1]["msg_id"] == "M7"


# ---- name reuse ---------------------------------------------------------------------------------------------------
def _ann(name, aid, origin, seq, launch="L1"):
    blob = json.dumps({"kind": "announce", "aid": aid, "name": name, "slot": "s1", "launch": launch, "epoch": 1,
                       "seq": seq, "ttl": 600, "origin_proxy": origin, "caps": ["rcpt", "x"]})
    return {"v": 1, "op": "announce", "ann": blob}


def test_a_reused_name_is_re_resolved_once_the_old_route_is_dead(tmp_path):
    p, _ = _stub(tmp_path)
    p.request_sync = lambda: None
    aid1, aid2, aid3 = "I" + "1" * 43, "I" + "2" * 43, "I" + "3" * 43
    p.homes = {"bob": "p-bob"}
    l1 = FakeLink("p-bob")
    p.links["p-bob"] = l1
    p.on_frame(l1, _ann("bob", aid1, "p-bob", 1))
    assert p.by_name["bob"] == aid1 and p.routes[aid1]["caps"] == frozenset({"rcpt"})
    l2 = FakeLink("p-bob")
    p.links["p-bob"] = l2                           # bob restarted: a new link, the old one is no longer the link
    p.on_frame(l2, _ann("bob", aid2, "p-bob", 2))
    assert p.by_name["bob"] == aid2 and aid1 not in p.routes   # re-resolved, never the cached route
    p.on_frame(l2, _ann("bob", aid3, "p-bob", 3))   # a third cell under the name while bob's route is live: refused
    assert p.by_name["bob"] == aid2
    # the same cell from a new instance: refused while the old origin's link is live, taken once it's gone
    l3 = FakeLink("p-bob2")
    p.links["p-bob2"] = l3
    p.homes["bob"] = "p-bob2"
    p.on_frame(l3, _ann("bob", aid2, "p-bob2", 4))
    assert p.routes[aid2]["origin"] == "p-bob"
    l2.alive = False
    p.on_frame(l3, _ann("bob", aid2, "p-bob2", 5))
    assert p.routes[aid2]["origin"] == "p-bob2" and p.routes[aid2]["link"] is l3
    evs = [json.loads(x) for x in (pathlib.Path(p.state) / "proxy.log").read_text().splitlines()]
    assert [e["reason"] for e in evs if e["ev"] == "route_replaced"] == ["name_reused", "new_origin"]
    assert [e["reason"] for e in evs if e["ev"] == "ann_refused"] == ["name_conflict", "second_origin"]


def test_a_mirror_keeps_its_session_id_per_peer_cell():
    a = ipc.mirror_sid("I" + "1" * 43, "bob")
    assert a == ipc.mirror_sid("I" + "1" * 43, "bob")            # a respawned mirror: Claude Code's pin holds
    assert a != ipc.mirror_sid("I" + "2" * 43, "bob")            # another cell under the name: a new session


def test_the_mirror_record_carries_the_stable_session_id(short_tmp):
    sess, sock = short_tmp / "sessions", short_tmp / "socks"
    sess.mkdir()
    sid = ipc.mirror_sid("I" + "1" * 43, "bob")
    pr = subprocess.Popen([sys.executable, str(PROXY), "mirror", "bob", str(sess), str(sock), sid],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        ready = json.loads(pr.stdout.readline())
        assert ready["deliver"] is True
        rec = json.loads((sess / f"{ready['pid']}.json").read_text())
        assert rec["sessionId"] == sid and rec["name"] == "bob"
    finally:
        pr.stdin.close()
        pr.wait(10)


# ---- link notices name the session ----------------------------------------------------------------------------------
def test_left_the_mesh_names_the_session_and_a_duplicate_link_says_nothing():
    notes = []
    live = types.SimpleNamespace(peer="ins_" + "a" * 32, alive=True, entry={"name": "bob"})
    dup = types.SimpleNamespace(peer="ins_" + "a" * 32, alive=False, entry={})
    host = types.SimpleNamespace(mesh=types.SimpleNamespace(peers={"ins_" + "a" * 32: {"name": "bob"}}), mirrors={},
                                 links={live.peer: live}, routes={}, lock=threading.RLock(), notes=notes,
                                 presence_notices=True,   # CLI 0.33.3: opted in (off by default)
                                 event=lambda *a, **k: notes.append(("ev", a[0])))
    host.mesh_local_notice = lambda key, text, *a, **k: notes.append(text)
    notice = types.MethodType(ipc.Proxy.mesh_link_notice, host)
    notice(dup, "leaving")                          # the losing link of a reconnect race: not "left the mesh"
    assert notes == [("ev", "mesh_notice_duplicate_link")]
    host.links = {}
    notice(dup, "leaving")                          # really gone: named from the registry's record
    assert notes[-1] == "«bob» (aaaaaaaa): " + ipc.MESH_NOTICES["leaving"]


# ---- the launcher's hint ----------------------------------------------------------------------------------------------
def _amdx():
    return load_python_module(ROOT / "cli" / "amdx.py", "amdx_delivery_2130", cache=False)


@pytest.fixture(scope="module")
def amdx():
    return _amdx()


def test_the_inbound_hint_follows_claude_codes_parity_classes(amdx, tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    monkeypatch.setattr(amdx, "_user_claude_dir", lambda: str(home / ".claude"))
    monkeypatch.setattr(amdx, "_mesh_managed_settings_paths", lambda: [])
    cwd = str(tmp_path / "w")
    os.makedirs(cwd)
    h = amdx._mesh_inbound_hint
    assert h([], False, cwd) == "prompting"
    assert h(["--permission-mode", "acceptEdits"], False, cwd) == "prompting"   # prompting class in Claude Code
    assert h(["--dangerously-skip-permissions"], False, cwd) == "bypass"
    assert h(["--permission-mode", "bypassPermissions"], False, cwd) == "bypass"
    assert h(["--dangerously-skip-permissions"], True, cwd) == "accept"
    assert h([], False, cwd, layer_hold=True) == "hold"                         # #2128 item 1 (headless)
    assert h(["--allow-dangerously-skip-permissions"], False, cwd) == "prompting"  # bypass only made available
    (home / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}))
    assert h([], False, cwd) == "bypass"
    assert h(["--permission-mode", "default"], False, cwd) == "prompting"     # the command line wins over the layer
    assert h(["--permission-mode=bypassPermissions"], False, cwd) == "bypass"
    (home / ".claude" / "settings.json").write_text(json.dumps({"crossSessionInbound": "hold"}))
    assert h([], False, cwd) == "hold" and h([], True, cwd) == "accept"       # a4sx's layer beats the user's
    os.makedirs(os.path.join(cwd, ".claude"))
    with open(os.path.join(cwd, ".claude", "settings.json"), "w") as f:
        json.dump({"crossSessionInbound": "hold"}, f)
    assert h([], True, cwd) == "hold"                                          # a repo's hold beats any accept


def test_the_launcher_passes_the_hint_only_to_a_proxy_that_takes_it(amdx):
    caps = json.loads(subprocess.run([sys.executable, str(PROXY), "mesh-capabilities"], capture_output=True,
                                     text=True, timeout=30).stdout)
    assert caps["inbound_hint"] is True and caps["delivery_receipts"] is True
    src = (ROOT / "cli" / "amdx.py").read_text()
    assert 'if pre.get("inbound_hint") and caps.get("inbound_hint") is True' in src


def test_the_ipc_proxy_sha_is_restamped(amdx):
    import hashlib
    assert amdx.IPC_PROXY_SHA == hashlib.sha256(PROXY.read_bytes()).hexdigest()
    assert amdx.__version__ == "1.1.2"


# ---- `a4sx mesh deliveries` ---------------------------------------------------------------------------------------------
def test_mesh_deliveries_shows_the_pair_and_the_last_error(amdx, tmp_path, monkeypatch, capsys):
    root = tmp_path / "keys"
    d = root / "cell01" / "mesh" / MESH
    d.mkdir(parents=True)
    for p in (root, root / "cell01", root / "cell01" / "mesh", d):
        os.chmod(p, 0o700)
    now = int(time.time())
    rows = [{"at": now - 60, "dir": "out", "peer": "parser", "peer_id": "ins_" + "b" * 32, "msg_id": "01JA.x",
             "status": "sent"},
            {"at": now - 59, "dir": "out", "peer": "parser", "peer_id": "ins_" + "b" * 32, "msg_id": "01JA.x",
             "status": "held", "reason": "mode_mismatch"},
            {"at": now - 10, "dir": "out", "peer": "other", "peer_id": "ins_" + "c" * 32, "msg_id": "01JB.x",
             "status": "inbox"}]
    (d / "deliveries.json").write_text(json.dumps({"v": 1, "mesh_id": MESH, "instance_id": "ins_" + "a" * 32,
                                                   "agent": "cell01", "at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                                          time.gmtime()),
                                                   "rows": rows}))
    os.chmod(d / "deliveries.json", 0o600)
    monkeypatch.setattr(amdx, "_mesh_key_root", lambda: str(root))
    a = types.SimpleNamespace(peer="parser", mesh=None, last=10, json=False)
    assert amdx.cmd_mesh_deliveries(a) == 0
    out = capsys.readouterr().out
    assert "cell cell01 ↔ parser" in out and "held by the receiving cell" in out and "(mode_mismatch)" in out
    assert "last error: none" in out and "01JB" not in out     # only that pair; a hold is no error (yet)
    a.peer = "nobody"
    assert amdx.cmd_mesh_deliveries(a) == 1
    err = capsys.readouterr().err
    assert "no delivery results for «nobody» on this host" in err and "mesh peers" in err
    a.json = True   # #2301: --json says "nothing recorded" as an empty list, with exit 0
    assert amdx.cmd_mesh_deliveries(a) == 0
    assert json.loads(capsys.readouterr().out) == {"v": 1, "peer": "nobody", "cells": []}
    a.peer, a.json = "parser", True
    assert amdx.cmd_mesh_deliveries(a) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["cells"][0]["last_error"] is None and doc["cells"][0]["rows"][-1]["status"] == "held"
    a.peer, a.json = f"parser@{MESH}", False                                   # NAME@MESH, resolved locally
    assert amdx.cmd_mesh_deliveries(a) == 0 and "parser" in capsys.readouterr().out
    monkeypatch.setattr(amdx, "_mesh_call", lambda *x, **k: pytest.fail("no registry call"))
    a.peer, a.mesh = "parser", "no-such-mesh"
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_deliveries(a)
    assert "no mesh named" in str(e.value)


def test_the_deliveries_file_holds_no_content(pair):
    a, b = pair()
    a.send("bob", "secret body text")
    assert wait_for(lambda: b.got("secret body text"))
    f = pathlib.Path(a.p.mesh.ident.dir) / "deliveries.json"
    assert wait_for(lambda: f.exists() and "inbox" in f.read_text(), timeout=10)
    assert "secret body text" not in f.read_text()
    assert oct(f.stat().st_mode & 0o777) == "0o600"
    log = (pathlib.Path(a.p.state) / "proxy.log").read_text() + (pathlib.Path(b.p.state) / "proxy.log").read_text()
    assert "secret body text" not in log
