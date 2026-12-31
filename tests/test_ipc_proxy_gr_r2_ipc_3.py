"""Tests for cli/ipc_proxy.py, more repairs of 1.1.1: third quarter."""
from __future__ import annotations

import collections
import io
import json
import pathlib
import signal
import socket
import sys
import threading
import time
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import ipc  # noqa: E402


# 1. Proxy.send_rcpt: concurrent send_rcpt calls must not regress ent["last"] from a final status to held.
def test_send_rcpt_concurrent_does_not_regress_last_status(monkeypatch):
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.lock = threading.RLock()
    p.links = {}
    p.outcome = lambda *a, **kw: None
    ent = {"mid": "m1", "link": types.SimpleNamespace(peer="p1", alive=True), "name": "alice", "t": time.monotonic(), "said": set()}

    held_entered = threading.Event()
    held_release = threading.Event()
    sent = []

    def fake_send_seq(link, fr):
        sent.append(fr["status"])
        if fr["status"] == "held":
            held_entered.set()
            held_release.wait(2.0)
        return True, len(sent)

    monkeypatch.setattr(ipc, "mesh_send_seq", fake_send_seq)

    t1 = threading.Thread(target=lambda: p.send_rcpt(ent, "held", "setting"))
    t1.start()
    assert held_entered.wait(2.0)
    assert p.send_rcpt(ent, "released") is True
    held_release.set()
    t1.join(2.0)

    assert ent["last"][0] == "released", f"ent['last'] regressed to {ent['last']!r}"


# 2. Proxy.replay_rcpts: failed send must not clear e["sent_on"] after a newer link replaced it.
def test_replay_rcpts_failure_does_not_clobber_newer_sent_on(monkeypatch):
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.lock = threading.RLock()
    p.event = lambda *a, **kw: None
    old_link = types.SimpleNamespace(peer="p1", alive=False, mesh_link=True)
    new_link = types.SimpleNamespace(peer="p1", alive=True, mesh_link=True)
    newest_link = types.SimpleNamespace(peer="p1", alive=True, mesh_link=True)
    ent = {
        "mid": "m1",
        "link": old_link,
        "name": "alice",
        "t": time.monotonic(),
        "said": {"inbox"},
        "last": ("inbox", None),
        "sent_on": old_link,
    }
    p.native_in = {"n1": ent}

    def fake_send_seq(link, fr):
        # Simulate concurrent send_rcpt succeeding on newest_link while replay fails on new_link.
        with p.lock:
            ent["sent_on"] = newest_link
            ent["sent_seq"] = 42
            ent["seq_on"] = newest_link
        return False, None

    monkeypatch.setattr(ipc, "mesh_send_seq", fake_send_seq)
    assert p.replay_rcpts(new_link) == 0
    assert ent["sent_on"] is newest_link


# 3. Proxy.queue_offline (race=True): must clear swept[mid] atomically when queueing the resend.
def test_queue_offline_race_clears_swept_atomically():
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.lock = threading.RLock()
    p.mesh = types.SimpleNamespace(delivery=lambda: {"offline": "queue", "ttl_s": 300, "queue_max": 10, "overflow": "drop_newest"})
    p.queues = {}
    p.queue_bytes = 0
    p.swept = collections.OrderedDict({"m1": {"to": "alice", "peer": "p1", "t": time.monotonic()}})
    p.outcome = lambda *a, **kw: None
    p.event = lambda *a, **kw: None
    p.by_name = {}
    p.away = (0.0, None)
    p.harness_present = True
    p.wake_outcome = {}

    assert p.queue_offline("alice", "a_1", "hi", "m1", exp_ms=int(time.time() * 1000) + 60_000, front=1, quiet=True, race=True) is True
    assert "m1" not in p.swept


# 4. Proxy._zygote_failed: must close control socket and reap killed process.
def test_zygote_failed_closes_socket_and_reaps_proc():
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.zygote_fails = 0
    p.zygote_next = 0.0
    p.retry_sync_at = lambda delay: None
    p.event = lambda *a, **kw: None

    called = []

    class FakeProc:
        def kill(self):
            called.append("kill")

        def wait(self, timeout=None):
            called.append(("wait", timeout))

    class FakeSock:
        def close(self):
            called.append("close")

    p.zygote = (FakeProc(), FakeSock())
    p._zygote_failed()

    assert p.zygote is None
    assert "kill" in called
    assert "close" in called
    assert any(isinstance(c, tuple) and c[0] == "wait" for c in called)


# 5. Proxy.held_summary: transient harness() is None must not wipe held_aged.
def test_held_summary_keeps_aged_when_harness_temporarily_none():
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.lock = threading.RLock()
    p.native_in = {}
    p.held_aged = collections.deque([(1000, (123, "start"), time.monotonic(), "m1", "alice", {})], maxlen=10)
    p.harness = lambda: None
    p._session_ended = lambda: False

    got = p.held_summary()
    assert got == (1, 1000)
    assert len(p.held_aged) == 1


# 6a. Proxy.on_msg: when had=True, fr["\0taken"] must not be set so _local_msg_error does not unsee dedup.
# 6b. Proxy.on_msg: expired resend of an already-kept message must still call kept.again().
def _make_kept_on_msg_proxy(had_result, raise_in_flows=False, again_calls=None):
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.lock = threading.RLock()
    p.agent = "bob"
    p.aid = "a_bob"
    p.sender_checks = False
    p.dedup = types.SimpleNamespace(
        removed=[],
        added=[],
        __contains__=lambda self, x: x == "m1",
        add=lambda mid: False,
        remove=lambda mid: p.dedup.removed.append(mid),
    )
    p.dedup.add = lambda mid: (p.dedup.added.append(mid) or True)
    p.event = lambda *a, **kw: None
    p.outcome = lambda *a, **kw: None
    p._me = lambda link: ("a_bob", "ins_bob")
    p.msg_expiry = lambda link, fr: int(time.time() * 1000) - 600_000  # long expired
    p.grants_mesh = lambda aid: None
    p.may_send = lambda src, dst, consume=False: True
    p.replay_rcpt_for = lambda link, mid: False
    p.send_rcpt = lambda *a, **kw: (again_calls.append(("send_rcpt", a, kw)) if again_calls is not None else None) or True

    def poll():
        if raise_in_flows:
            raise OSError("disk hiccup")

    p.flows = types.SimpleNamespace(poll=poll)
    p.routes = {"a_alice": {"name": "alice", "origin": "ins_alice", "slots": {}}}
    p.home_ok = lambda link, name, aid: True
    p.kept = types.SimpleNamespace(
        known=lambda link, mid: had_result,
        again=lambda link, name, mid, fr: (again_calls.append(("again", mid)) if again_calls is not None else None),
    )
    link = types.SimpleNamespace(
        peer="ins_alice",
        mesh_link=True,
        alive=True,
        entry={"aid": "a_alice", "name": "alice"},
        take=lambda: True,
        send=lambda fr: (again_calls.append(("send", fr)) if again_calls is not None else None) or True,
    )
    fr = {
        "v": ipc.V,
        "op": "msg",
        "msg_id": "m1",
        "origin_proxy": "ins_alice",
        "hop": {"ttl": 16, "count": 1, "path": ["ins_alice"]},
        "from": {"aid": "a_alice", "name": "alice"},
        "to": {"aid": "a_bob", "name": "bob"},
        "body": "hello",
        "rcpt": True,
        "exp": int(time.time() * 1000) - 600_000,
    }
    return p, link, fr


def test_on_msg_kept_had_true_does_not_mark_taken_or_unsee():
    calls = []
    p, link, fr = _make_kept_on_msg_proxy({"state": "waiting"}, raise_in_flows=True, again_calls=calls)
    p.msg_expiry = lambda link, fr: None
    with pytest.raises(OSError):
        p.on_msg(link, fr)
    assert not fr.get("\0taken")
    p._release_id(fr)
    assert p.dedup.removed == []


def test_on_msg_kept_had_true_calls_again_instead_of_expired():
    calls = []
    p, link, fr = _make_kept_on_msg_proxy({"state": "waiting"}, raise_in_flows=False, again_calls=calls)
    p.on_msg(link, fr)
    assert calls == [("again", "m1")], f"expected kept.again, got {calls!r}"


# 7. Proxy.run: SIGTERM handler must not run self.shutdown() synchronously in signal context.
def test_proxy_run_sigterm_handler_dispatches_shutdown_off_signal_thread(monkeypatch):
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.lock = threading.RLock()
    p.conf = {}
    p.aid = "a_me"
    p.launch = "l1"
    p.island = "default"
    p.local_mode = False
    p.mesh = None
    p.harness_pid = None
    p.reg = None
    p.note_sock = None
    p.listen_path = None
    p.listen_sock = None
    p.sup_thread = None
    p.sync_thread = None
    p._on_sup = lambda fn, *a, **kw: None
    p.event = lambda *a, **kw: None
    p.check_flows = lambda: None
    p._supervisor = lambda: None
    p._start_zygote = lambda: None
    p._syncer = lambda: None
    p._bind_note_sock = lambda: None
    p.listen = lambda srv: None
    p.start_attach = lambda: None
    p.start_update_hook = lambda: None
    p.start_mesh = lambda: None
    p.bind_listener = lambda: None
    p.reconcile_links = lambda: None
    p.registry_loop = lambda: None
    p.flows = types.SimpleNamespace(path=None)

    handlers = {}
    monkeypatch.setattr(signal, "signal", lambda sig, fn: handlers.__setitem__(sig, fn))
    monkeypatch.setattr(ipc.Proxy, "watch_harness", lambda self: (_ for _ in ()).throw(StopIteration))

    seen_threads = []
    done = threading.Event()

    def fake_shutdown():
        seen_threads.append(threading.current_thread())
        done.set()

    p.shutdown = fake_shutdown
    with pytest.raises(StopIteration):
        p.run()

    handler = handlers[signal.SIGTERM]
    handler(signal.SIGTERM, None)
    # 1.1.0 sets _stop_ev in the signal handler so watch_harness shuts down off-signal.
    assert p._stop_ev.is_set()
    assert not seen_threads


# 8. mesh_verify_peer: malformed lists entries and string/non-sequence kids_revoked must fail closed.
def _make_signed_member_token(now, *, kid="k1", aud="msh_OWN"):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key().public_numbers()
    jwk = {
        "kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
        "n": ipc.mesh_b64u(pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big")),
        "e": ipc.mesh_b64u(pub.e.to_bytes((pub.e.bit_length() + 7) // 8, "big")),
    }
    spki = ipc.MESH_ED25519_SPKI_PREFIX + b"\x02" * 32
    hdr = ipc.mesh_b64u(json.dumps({"alg": "RS256", "kid": kid, "typ": ipc.MESH_MEMBER_TYP}, separators=(",", ":")).encode())
    claims = {
        "iss": "https://reg.example", "aud": aud, "sub": "ins_1", "mbr": "mbr_1",
        "aid": ipc.mesh_aid_from_spki(spki), "role": "member",
        "cnf": {"spki_s256": ipc.mesh_spki_s256(spki)}, "iat": now - 10, "exp": now + 300,
    }
    pay = ipc.mesh_b64u(json.dumps(claims, separators=(",", ":")).encode())
    sig = priv.sign(f"{hdr}.{pay}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{hdr}.{pay}.{ipc.mesh_b64u(sig)}", spki, jwk


def test_mesh_verify_peer_handles_none_entry_in_lists():
    now = int(time.time())
    tok, spki, jwk = _make_signed_member_token(now)
    with pytest.raises(ipc.MeshVerifyError) as ei:
        ipc.mesh_verify_peer(
            tok,
            peer_spki_der=spki,
            own_mesh_id="msh_OWN",
            jwks={"keys": [jwk]},
            issuer="https://reg.example",
            lists={"msh_OWN": None},
            now=now,
        )
    assert ei.value.code == "revocation_stale"


def test_mesh_verify_peer_fails_closed_on_non_dict_sibling_list_and_string_kids_revoked():
    now = int(time.time())
    tok, spki, jwk = _make_signed_member_token(now, kid="kid1")
    valid_own = {
        "mesh_status": "active",
        "entries": [],
        "kids_revoked": [],
        "issued_at": now - 5,
        "valid_until": now + 300,
    }
    # Non-dict sibling entry in lists must NOT be silently skipped.
    for bad_sibling in (None, "corrupt", ["k1"], 42):
        with pytest.raises(ipc.MeshVerifyError) as ei:
            ipc.mesh_verify_peer(
                tok,
                peer_spki_der=spki,
                own_mesh_id="msh_OWN",
                jwks={"keys": [jwk]},
                issuer="https://reg.example",
                lists={"msh_OWN": valid_own, "msh_OTHER": bad_sibling},
                now=now,
            )
        assert ei.value.code == "revocation_stale"

    # kids_revoked as a plain string ("kid1") or containing non-strings must fail closed.
    for bad_kr in ("kid1", 123, {"kid1": True}, [123]):
        bad_own = dict(valid_own, kids_revoked=bad_kr)
        with pytest.raises(ipc.MeshVerifyError) as ei:
            ipc.mesh_verify_peer(
                tok,
                peer_spki_der=spki,
                own_mesh_id="msh_OWN",
                jwks={"keys": [jwk]},
                issuer="https://reg.example",
                lists={"msh_OWN": bad_own},
                now=now,
            )
        assert ei.value.code == "revocation_stale"


# 9. cert_spki: empty, truncated tbsCertificate, or trailing bytes after DER must raise ValueError.
def test_cert_spki_rejects_empty_and_truncated_tbs():
    with pytest.raises(ValueError):
        ipc.cert_spki(b"\x30\x02\x30\x00")
    crafted = ipc._der(0x30, ipc._der(0x30, b"\x02\x01\x01" * 5) + ipc._der(0x30, b"\xde\xad"))
    with pytest.raises(ValueError):
        ipc.cert_spki(crafted)


def test_cert_spki_rejects_trailing_bytes_after_der():
    spki_body = ipc._der(0x30, b"\x06\x03\x2b\x65\x70") + b"\x03\x02\x00\xab"
    spki = ipc._der(0x30, spki_body)
    tbs = ipc._der(0x30, (b"\x02\x01\x01" * 5) + spki)
    cert = ipc._der(0x30, tbs)
    assert ipc.cert_spki(cert) == spki
    with pytest.raises(ValueError):
        ipc.cert_spki(cert + b"\x00")
    with pytest.raises(ValueError):
        ipc.cert_spki(cert + b"\x30\x00")


# 10. mesh_win_site_prefixes: allowed adapter matching must be case-insensitive as in mesh_win_prefixes.
def test_mesh_win_site_prefixes_allows_case_insensitive_adapter_name():
    import ipaddress
    adapters = [
        {"name": "Tailscale", "up": True, "if_type": 53, "speed": 0, "desc": "Tailscale Tunnel", "hw": "",
         "addrs": [(ipaddress.ip_address("100.64.0.10"), 32, ipc._WIN_DAD_PREFERRED)]},
    ]
    got = ipc.mesh_win_site_prefixes(("tailscale",), adapters=adapters)
    assert got, f"expected Tailscale adapter allowed case-insensitively, got {got!r}"


# 11. MeshDialBudget.take: expired per-address entries must be pruned when len(self.by) > 4096.
def test_mesh_dial_budget_prunes_expired_entries(monkeypatch):
    t = [100.0]
    monkeypatch.setattr(ipc.time, "monotonic", lambda: t[0])
    b = ipc.MeshDialBudget(per_addr=5, total=10000, punch_total=100)
    for i in range(4100):
        assert b.take(f"198.51.100.{i % 250}", 1000 + i) is True
    assert len(b.by) == 4100
    t[0] = 200.0  # all 4100 deques are now > 60s old
    assert b.take("203.0.113.1", 9000) is True
    assert len(b.by) == 1, f"stale entries were not pruned: len={len(b.by)}"


# 12. mesh_http_date: 4-digit years 0000-0099 must not roll over to 1999-2050.
def test_mesh_http_date_does_not_roll_over_4_digit_low_years():
    for val in (
        "Mon, 01 Jan 0001 00:00:00 GMT",
        "Sat, 01 Jan 0000 00:00:00 GMT",
        "Thu, 01 Jan 0050 00:00:00 GMT",
        "Fri, 01 Jan 0099 00:00:00 GMT",
    ):
        assert ipc.mesh_http_date(val) is None, f"{val!r} rolled over to {ipc.mesh_http_date(val)!r}"


# 13. MeshWarmGate.note: lock split between _reached() and done() must not clear another thread's probe.
def test_mesh_warm_gate_note_preserves_concurrent_probe():
    now = [100.0]
    g = ipc.MeshWarmGate(clock=lambda: now[0], rand=lambda _a, _b: 1.0)
    g.usteps = 1
    g.fails = 0
    g.wuntil = 100.0
    g.until = 90.0
    g.probing = False

    orig_reached = g._reached
    b_probed = []

    def hooked_reached():
        orig_reached()
        # Simulate Thread B acquiring lock immediately after _reached() releases it and before done().
        def run_b():
            b_probed.append(g.admit())
        tb = threading.Thread(target=run_b)
        tb.start()
        # Cannot join inside lock; we run Thread B by wrapping Lock instead below.

    swapped = threading.Event()
    b_done = threading.Event()

    class SplitHookLock:
        def __init__(self, real):
            self._real = real
            self._exits = 0

        def __enter__(self):
            return self._real.__enter__()

        def __exit__(self, *args):
            res = self._real.__exit__(*args)
            if threading.current_thread().name == "note-a":
                self._exits += 1
                if self._exits == 1:
                    swapped.set()
                    b_done.wait(2.0)
            return res

    g.lock = SplitHookLock(g.lock)
    res_b = {}

    def run_note():
        g.note(403, None, envelope=False)

    def run_admit():
        assert swapped.wait(2.0)
        res_b["admitted"] = g.admit()
        b_done.set()

    ta = threading.Thread(target=run_note, name="note-a")
    tb = threading.Thread(target=run_admit, name="admit-b")
    ta.start()
    tb.start()
    ta.join(2.0)
    tb.join(2.0)

    assert res_b.get("admitted") is True
    assert g.admit() is False, "second concurrent probe was admitted because note() cleared probing after releasing lock"


# 14. Missing RecursionError guard in JSON parsing: _GrokBridge._read, MeshRegistry.request, CodexAppClient._drain.
def test_grok_bridge_read_handles_deeply_nested_json():
    nested = (b"[" * 10000 + b"]" * 10000 + b"\n")
    b = ipc._GrokBridge.__new__(ipc._GrokBridge)
    b.p = types.SimpleNamespace(stdout=io.BytesIO(nested))
    import queue
    b.lines = queue.Queue()
    b._read()
    assert b.lines.get(timeout=1.0) is None


def test_codex_app_client_drain_converts_recursion_error_to_oserror():
    nested = ("[" * 10000 + "]" * 10000).encode()
    c = ipc.CodexAppClient.__new__(ipc.CodexAppClient)
    c.reader = types.SimpleNamespace(messages=lambda: [(1, nested)])
    c._msgs = []
    with pytest.raises(OSError):
        c._drain()


def test_mesh_registry_request_handles_deeply_nested_json(monkeypatch):
    nested = ("[" * 10000 + "]" * 10000).encode()
    reg = ipc.MeshRegistry("https://reg.example")

    class FakeResp:
        status = 200

        def getheader(self, name):
            return "application/json" if name.lower() == "content-type" else None

        def read(self, _n):
            return nested

    class FakeConn:
        def __init__(self, *a, **kw):
            self.timeout = None
            self.sock = None

        def request(self, *a, **kw):
            pass

        def getresponse(self):
            return FakeResp()

        def close(self):
            pass

    import http.client
    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConn)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", lambda self: None)
    reg.ctx = types.SimpleNamespace(wrap_socket=lambda sock, server_hostname=None: sock)
    st, data = reg.request("GET", "/v1/test")
    assert st == 200 and data is None


# 15. grok_inject: RuntimeError starting post-write wait thread must raise GrokUncertain, never raw RuntimeError.
def test_grok_inject_raises_uncertain_if_wait_thread_cannot_start(monkeypatch):
    monkeypatch.setattr(ipc, "grok_leader_why", lambda home: None)
    closed = []

    class FakeBridge:
        deadline = time.monotonic() + 10.0

        def __init__(self, *a, **kw):
            self._n = 0

        def send(self, method, params):
            self._n += 1
            return (method, self._n)

        def wait(self, rid, deadline, **kw):
            method = rid[0]
            if method == "initialize":
                return {"result": {"protocolVersion": 1}}
            if method == "session/load":
                return {"result": {}}
            if method == "session/prompt":
                return {"seen": {"method": "_x.ai/queue/changed"}}
            return None

        def close(self):
            closed.append(True)

    monkeypatch.setattr(ipc, "_GrokBridge", FakeBridge)

    class BadThread:
        def __init__(self, *a, **kw):
            pass

        def start(self):
            raise RuntimeError("can't start new thread")

    monkeypatch.setattr(ipc.threading, "Thread", BadThread)
    with pytest.raises(ipc.GrokUncertain):
        ipc.grok_inject("grok", "/tmp/home", "sess-1", "/tmp", "hello")
    assert closed
