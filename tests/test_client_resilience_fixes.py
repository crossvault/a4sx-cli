"""Client resilience fixes:
1. Clock-skew detection & bounded server-Date PoP timestamp adjustment on 401 pop_invalid.
2. Surface local cell auth/mode failures (mesh_stopped, clock_skew, mesh_auth_failed) instead of
   blaming remote peers with generic "no link" / "offline".
3. Signed-out `a4sx mesh peers` cached fallback suggests `a4sx login` instead of `a4sx mesh allow`
   when access rules (`policy_mode == "grants"`) or unknown policy apply.
"""
from __future__ import annotations

import email.utils
import http.server
import importlib.util
import json
import pathlib
import threading
import time
import types

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, ns, out_of, reg  # noqa: F401
from tests.test_cli_mesh_0121 import CAROL_AID, CAROL_INS, owner  # noqa: F401
from tests.test_cli_stranger_1998_1999 import CAROL, _view, cell_host  # noqa: F401

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load_ipc():
    spec = importlib.util.spec_from_file_location("ipc_proxy_resilience", ROOT / "cli" / "ipc_proxy.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def ipc():
    return _load_ipc()


class _FakeIdent:
    def __init__(self, tmp_path=None):
        self.aid = "I" + "A" * 42
        self.s256 = "B" * 43
        self.dir = str(tmp_path) if tmp_path else None

    def sign(self, data: bytes) -> bytes:
        return b"sig:" + data[:16]


class _FakeHost:
    def __init__(self):
        self.events = []
        self.notices = []
        self.conf = {}

    def event(self, name, **kw):
        self.events.append((name, kw))

    def mesh_local_notice(self, key, text, *a, **kw):
        self.notices.append((key, text))


def _make_mode(ipc, reg_obj, tmp_path=None):
    m = object.__new__(ipc.MeshMode)
    m.mesh_id = MESH
    m.iid = "ins_" + "a" * 32
    m.ident = _FakeIdent(tmp_path)
    m.reg = reg_obj
    m.host = _FakeHost()
    m.token = "tok_1"
    m._key = "key_1"
    m.token_claims = None
    m.token_at = 0.0
    m.resumes = 0
    m._warm = None
    m.lock = threading.Lock()
    m.remint_gap = 10.0
    m.remint_asked = float("-inf")
    m.clock_offset_s = 0
    m.clock_skew_s = None
    m._last_clock_notice = None
    m.auth_error = None
    m.auth_error_count = 0
    m.stopped = False
    m.stopped_code = None
    m.paused = None
    m.asleep = False
    m.published = ("online", [])
    m.publish_error = None
    m.direct_refused = False
    m.public_refused = False
    m.site_refused = False
    m.refusals = {}
    m.listen_sock = None
    m.published_endpoints = None
    m.relay_refused = None
    m.peers = {}
    m.direct = {}
    m.vias = {}
    m.lists = {}
    m.timing = {"relay_dial_s": 5.0}
    m.said = []
    m.say = lambda msg: m.said.append(msg)
    m.write_peer_view = lambda: None
    return m


# =====================================================================================================================
# 1. Clock-skew detection & bounded Date-header PoP adjustment on 401 pop_invalid
# =====================================================================================================================
def test_mesh_http_date_and_pop_offset(ipc):
    t = 1797265400
    hdr = email.utils.formatdate(t, usegmt=True)
    assert abs(ipc.mesh_http_date(hdr) - t) < 1.0
    assert ipc.mesh_http_date("") is None
    assert ipc.mesh_http_date("not-a-date") is None

    ident = _FakeIdent()
    before = int(time.time())
    pop = ipc.mesh_pop_header(ident, "ins_1", "GET", "/meshes/m/peers", b"", clock_offset_s=360)
    parts = pop.split(".")
    assert parts[0] == "v1" and parts[1] == "ins_1"
    signed_ts = int(parts[2])
    assert before + 358 <= signed_ts <= before + 365


def test_registry_captures_http_date_and_applies_clock_offset(ipc):
    seen_pop_ts = []
    server_now = int(time.time()) + 420

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            pop = self.headers.get("A4sx-Mesh-PoP", "")
            parts = pop.split(".")
            ts = int(parts[2]) if len(parts) >= 3 else 0
            seen_pop_ts.append(ts)
            if abs(ts - server_now) > 120:
                body = json.dumps({"error": {"code": "pop_invalid", "message": "timestamp skew"}}).encode()
                self.send_response_only(401)
            else:
                body = json.dumps({"ok": True}).encode()
                self.send_response_only(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Date", email.utils.formatdate(server_now, usegmt=True))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        reg_client = ipc.MeshRegistry(f"http://127.0.0.1:{srv.server_port}")
        m = _make_mode(ipc, reg_client)
        st, body = m._call("GET", f"/meshes/{MESH}/peers")
        assert st == 200 and body == {"ok": True}
        assert len(seen_pop_ts) == 2
        assert abs(seen_pop_ts[1] - server_now) <= 5
        assert 415 <= m.clock_offset_s <= 425
        assert 415 <= m.clock_skew_s <= 425
        assert m.auth_error is None
        assert any(ev == "mesh_clock_skew" and kw.get("code") == "behind" for ev, kw in m.host.events)
        assert any(k == "mesh-clock-skew" and "NTP" in txt for k, txt in m.host.notices)
        ps = m.publish_status()
        assert 415 <= ps["clock_skew_s"] <= 425
        assert "auth_error" not in ps
    finally:
        srv.shutdown()
        srv.server_close()


def test_clock_skew_resets_when_ntp_catches_up(ipc):
    calls = []

    class _FakeReg:
        def __init__(self):
            self.clock_offset_s = 300
            self._date = None

        def request(self, method, path, **kw):
            calls.append(self.clock_offset_s)
            self._date = time.time()   # server clock now matches local clock
            if self.clock_offset_s != 0:
                return 401, {"error": {"code": "pop_invalid", "message": "skew"}}
            return 200, {"ok": True}

        def take_server_date(self):
            d, self._date = self._date, None
            return d

    freg = _FakeReg()
    m = _make_mode(ipc, freg)
    m.clock_offset_s = 300
    m.clock_skew_s = 300
    st, r = m._call("GET", f"/meshes/{MESH}/peers")
    assert st == 200 and r == {"ok": True}
    assert calls == [300, 0]
    assert m.clock_offset_s == 0 and m.clock_skew_s is None and freg.clock_offset_s == 0
    assert any(ev == "mesh_clock_skew" and kw.get("code") == "cleared" for ev, kw in m.host.events)


def test_unbounded_clock_skew_warns_without_blindly_applying_offset(ipc):
    class _FakeReg:
        clock_offset_s = 0

        def request(self, method, path, **kw):
            return 401, {"error": {"code": "pop_invalid", "message": "skew"}}

        def take_server_date(self):
            return time.time() + (10 * 86400)   # 10 days > 7 day bound

    freg = _FakeReg()
    m = _make_mode(ipc, freg)
    with pytest.raises(ipc.MeshError) as ei:
        m._call("GET", f"/meshes/{MESH}/peers")
    assert ei.value.code == "pop_invalid"
    assert abs(getattr(ei.value, "clock_skew_s", 0)) >= 9 * 86400
    assert m.clock_offset_s == 0
    assert m.auth_error == "clock_skew"
    assert m.local_fault() == "clock_skew"
    assert any(ev == "mesh_clock_skew" and kw.get("code") == "unbounded" for ev, kw in m.host.events)
    assert any(k == "mesh-clock-skew" for k, _ in m.host.notices)


def test_pop_invalid_without_skew_surfaces_auth_error(ipc):
    class _FakeReg:
        clock_offset_s = 0

        def request(self, method, path, **kw):
            return 401, {"error": {"code": "pop_invalid", "message": "bad sig"}}

        def take_server_date(self):
            return time.time()

    m = _make_mode(ipc, _FakeReg())
    with pytest.raises(ipc.MeshError) as ei:
        m._call("GET", f"/meshes/{MESH}/peers")
    assert ei.value.code == "pop_invalid"
    assert m.clock_offset_s == 0 and m.clock_skew_s is None
    assert m.auth_error == "pop_invalid"
    assert m.local_fault() == "mesh_auth_failed"
    assert any(k == "mesh-auth-failed" and "pop_invalid" in txt for k, txt in m.host.notices)


def test_relay_ws_retries_once_on_clock_skewed_pop_invalid(ipc, monkeypatch):
    m = _make_mode(ipc, types.SimpleNamespace(clock_offset_s=0))
    m.relay_claim = lambda: {"port": None}
    attempts = []

    def fake_ws_connect(reg, path, hdr, timeout, port=None):
        attempts.append(hdr["A4sx-Mesh-PoP"])
        if len(attempts) == 1:
            e = ipc.MeshError("pop_invalid", "skew")
            e.status = 401
            e.server_date = time.time() + 300
            raise e
        return object(), b""

    class _FakeRelayConn:
        def __init__(self, *a, **kw):
            pass

        def start(self):
            return "started"

    monkeypatch.setattr(ipc, "mesh_ws_connect", fake_ws_connect)
    monkeypatch.setattr(ipc, "MeshRelayConn", _FakeRelayConn)
    res = m._relay_ws("op=listen")
    assert res == "started"
    assert len(attempts) == 2
    assert 295 <= m.clock_offset_s <= 305
    assert m.auth_error is None


# =====================================================================================================================
# 2. Surface local cell auth/mode failure instead of generic "no link" / "offline"
# =====================================================================================================================
def test_persistent_member_token_invalid_sets_auth_error_after_second_failure_and_clears(ipc):
    responses = [
        (401, {"error": {"code": "member_token_invalid", "message": "old"}}),
        (401, {"error": {"code": "member_token_invalid", "message": "still invalid"}}),
        (200, {"ok": True}),
    ]

    class _FakeReg:
        clock_offset_s = 0

        def request(self, *a, **kw):
            return responses.pop(0)

    m = _make_mode(ipc, _FakeReg())
    with pytest.raises(ipc.MeshError):
        m._call("GET", f"/meshes/{MESH}/peers")
    assert m.auth_error is None   # single transient failure does not alarm
    with pytest.raises(ipc.MeshError):
        m._call("GET", f"/meshes/{MESH}/peers")
    assert m.auth_error == "member_token_invalid"
    assert m.local_fault() == "mesh_auth_failed"
    assert m.publish_status()["auth_error"] == "member_token_invalid"
    st, _ = m._call("GET", f"/meshes/{MESH}/peers")
    assert st == 200
    assert m.auth_error is None and m.local_fault() is None


@pytest.mark.parametrize("fault_setup,expected_reason", [
    ("stopped", "mesh_stopped"),
    ("clock_skew", "clock_skew"),
    ("auth_failed", "mesh_auth_failed"),
])
def test_send_out_surfaces_local_fault_instead_of_blaming_remote_offline(ipc, fault_setup, expected_reason):
    p = object.__new__(ipc.Proxy)
    p.aid, p.agent, p.lock = None, "alice", threading.Lock()
    p.flows = types.SimpleNamespace(poll=lambda: None, denied=lambda *a: False)
    p.cell_aid = lambda target: CAROL_AID
    p.grants_mesh = lambda aid: None
    p.sender_checks = False
    p.queues = {}
    p.draining = set()
    p.by_name = {}
    p.routes = {}
    p.links = {}
    p.queue_offline = lambda *a, **kw: False
    events, notices = [], []
    p.event = lambda ev, **kw: events.append((ev, kw))
    p.notify_sender = lambda target, reason, msg_id, **kw: notices.append((target, reason, msg_id))
    m = _make_mode(ipc, types.SimpleNamespace())
    if fault_setup == "stopped":
        m.stopped = True
        m.stopped_code = "credential_store"
    elif fault_setup == "clock_skew":
        m.auth_error = "clock_skew"
    else:
        m.auth_error = "pop_invalid"
    p.mesh = m

    p._send_out("acmeco-product-agy", "hello", "msg_1")
    assert events == [("nack_local", {"reason": expected_reason, "name": "acmeco-product-agy", "msg_id": "msg_1"})]
    assert notices == [("acmeco-product-agy", expected_reason, "msg_1")]
    assert expected_reason in ipc.NOTICE_REASONS


def test_diagnose_surfaces_clock_skew_and_auth_error_without_blaming_peer():
    assert amdx._cell_diag_publish({"clock_skew_s": -240, "auth_error": "clock_skew"}) == {
        "clock_skew_s": -240, "auth_error": "clock_skew",
    }
    doc = {
        "v": 1, "agent": "calm-river", "cli": amdx.__version__, "at": "2026-12-14T14:00:00Z",
        "launch": {"cell": "calm-river", "mesh_id": MESH, "tier": "reduced"}, "rules": None, "errors": [],
        "meshes": [{
            "mesh_id": MESH, "instance_id": "ins_" + "a" * 32, "policy_mode": "grants", "list_fresh": True,
            "publish": {"published": False, "error": "pop_invalid", "clock_skew_s": 300, "auth_error": "clock_skew"},
            "peers": [{"name": "acmeco-product-agy", "instance_id": CAROL_INS, "link": None, "lan": False}],
            "other_sessions": 0, "deliveries": [],
        }],
    }
    text = "\n".join(amdx._cell_diag_report(doc, "acmeco-product-agy", False))
    assert "clock: this host's clock is 300 s behind the registry's; set the system clock (NTP)" in text
    assert "Signing out and in again (`a4sx logout`, `a4sx login`) does not fix a clock problem." in text
    assert "no link (this cell's own registry sign-in is failing: clock_skew)" in text
    assert "Ask your person to check with" not in text   # must not blame remote peer
    assert amdx.CELL_TEXT_DIAG_FLOWING not in text


def test_diagnose_stopped_cell_annotates_unlinked_peer_without_blaming_peer():
    doc = {
        "v": 1, "agent": "calm-river", "cli": amdx.__version__, "at": "2026-12-14T14:00:00Z",
        "launch": {"cell": "calm-river", "mesh_id": MESH, "tier": "reduced"}, "rules": None, "errors": [],
        "meshes": [{
            "mesh_id": MESH, "instance_id": "ins_" + "a" * 32, "policy_mode": "grants", "list_fresh": True,
            "publish": {"published": True, "mesh_stopped": "credential_store"},
            "peers": [{"name": "acmeco-product-agy", "instance_id": CAROL_INS, "link": None, "lan": False}],
            "other_sessions": 0, "deliveries": [],
        }],
    }
    text = "\n".join(amdx._cell_diag_report(doc, "acmeco-product-agy", False))
    assert "no link (this cell is off the mesh: credential_store)" in text
    assert "Ask your person to check with" not in text
    assert "state: running, off the mesh: restart to accept the new sign-in" in text


def test_mesh_peers_prints_local_mesh_stopped_clock_skew_and_auth_error(cell_host, capsys):
    _view("calm-river", [CAROL], policy_mode="grants",
          publish={"published": True, "mesh_stopped": "credential_store", "clock_skew_s": 240})
    amdx.cmd_mesh_peers(ns(mesh="review-ring", island=None, registry=None))
    out = out_of(capsys)
    assert "running, off the mesh: restart to accept the new sign-in" in out
    assert "this host's clock is 240 s behind the registry's; set the system clock (NTP). Signing out and in again does not help" in out


# =====================================================================================================================
# 3. Signed-out `a4sx mesh peers` fallback hint
# =====================================================================================================================
def test_signed_out_mesh_peers_grants_mode_suggests_login_not_mesh_allow(cell_host, capsys):
    _view("calm-river", [CAROL], traffic="open", policy_mode="grants")
    amdx.cmd_mesh_peers(ns(mesh="review-ring", island=None, registry=None))
    out = out_of(capsys)
    line = next(ln for ln in out.splitlines() if ln.startswith("  (from "))
    assert "this mesh uses access rules; sign in with `a4sx login` to see who is online and what the mesh allows" in line
    assert "a4sx mesh allow" not in line


def test_signed_out_mesh_peers_unknown_policy_suggests_login_not_mesh_allow(cell_host, capsys):
    _view("calm-river", [CAROL])
    amdx.cmd_mesh_peers(ns(mesh="review-ring", island=None, registry=None))
    out = out_of(capsys)
    line = next(ln for ln in out.splitlines() if ln.startswith("  (from "))
    assert "sign in with `a4sx login` to see who is online and what the mesh allows" in line
    assert "a4sx mesh allow" not in line


def test_signed_out_mesh_peers_grants_inside_harness_notes_normal_terminal(cell_host, capsys, monkeypatch):
    monkeypatch.setenv("A4SX_HARNESS", "1")
    _view("calm-river", [CAROL], policy_mode="grants")
    amdx.cmd_mesh_peers(ns(mesh="review-ring", island=None, registry=None))
    out = out_of(capsys)
    line = next(ln for ln in out.splitlines() if ln.startswith("  (from "))
    assert "sign in with `a4sx login` to see who is online and what the mesh allows (in a normal terminal, outside any cell)" in line
# ---------------------------------------------------------------------------
# the review regression tests (B1, B2, B3, S1, N1)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("reason", ["mesh_stopped", "clock_skew", "mesh_auth_failed"])
def test_b1_peer_nack_with_own_side_fault_reason_is_unaccepted(ipc, reason):
    assert reason in ipc.OWN_SEND_REASONS
    assert ipc.peer_reason(reason, "unknown") == ipc.UNACCEPTED_REASON
    assert ipc.peer_reason(reason, "gate_refused") == ipc.UNACCEPTED_REASON
    # Own-side send path still renders the verbatim human explanation
    assert ipc.own_notice_why(reason, {"harness": "claude"}) == ipc.NOTICE_REASONS[reason]


def test_b2_too_large_skew_clears_stale_clock_skew_s_after_clock_fixed_and_2xx(ipc):
    reg = types.SimpleNamespace(clock_offset_s=0)
    m = _make_mode(ipc, reg)
    # 2 hours (> 1h cap) -> too-large skew: clock_skew_s set, clock_offset_s stays 0
    assert m._handle_pop_clock_skew(time.time() + 7200) is False
    assert m.clock_offset_s == 0
    assert m.auth_error == "clock_skew"
    assert m.clock_skew_s is not None and abs(m.clock_skew_s) >= 7195

    # Person fixes host clock; next 2xx calls _clear_auth_error()
    m._clear_auth_error()
    assert m.auth_error is None
    assert m.clock_skew_s is None
    assert m.local_fault() is None


def test_b3_automatic_pop_offset_capped_at_one_hour(ipc):
    assert ipc.MESH_CLOCK_SKEW_MAX_S == 3600
    reg = types.SimpleNamespace(clock_offset_s=0)
    m = _make_mode(ipc, reg)
    # 30 min (within 1h cap) -> bounded automatic PoP offset applied
    assert m._handle_pop_clock_skew(time.time() + 1800) is True
    assert 1790 <= m.clock_offset_s <= 1810
    assert reg.clock_offset_s == m.clock_offset_s
    assert m.auth_error is None

    # 2 hours (> 1h cap) -> refuses automatic offset, resets clock_offset_s to 0, enters clock_skew fault
    assert m._handle_pop_clock_skew(time.time() + 7200) is False
    assert m.clock_offset_s == 0
    assert reg.clock_offset_s == 0
    assert m.auth_error == "clock_skew"


def test_s1_transient_mesh_auth_failed_keeps_queueing_when_queue_accepts(ipc):
    p = object.__new__(ipc.Proxy)
    p.aid, p.agent, p.lock = None, "alice", threading.Lock()
    p.flows = types.SimpleNamespace(poll=lambda: None, denied=lambda *a: False)
    p.cell_aid = lambda target: CAROL_AID
    p.grants_mesh = lambda aid: None
    p.sender_checks = False
    p.queues = {}
    p.draining = set()
    p.by_name = {}
    p.routes = {}
    p.links = {}
    queued = []
    p.queue_offline = lambda target, aid, body, msg_id: queued.append((target, msg_id)) or True
    events, notices = [], []
    p.event = lambda ev, **kw: events.append((ev, kw))
    p.notify_sender = lambda target, reason, msg_id, **kw: notices.append((target, reason, msg_id))

    m = _make_mode(ipc, types.SimpleNamespace())
    m.auth_error = "member_token_invalid"
    p.mesh = m

    res = p._send_out("acmeco-product-agy", "hello", "msg_q")
    assert res is None
    assert queued == [("acmeco-product-agy", "msg_q")]
    assert events == [] and notices == []

    # Whereas hard local faults (clock_skew, mesh_stopped) refuse immediately even when queue would accept
    m.auth_error = "clock_skew"
    p._send_out("acmeco-product-agy", "hello", "msg_cs")
    assert queued == [("acmeco-product-agy", "msg_q")]
    assert notices == [("acmeco-product-agy", "clock_skew", "msg_cs")]


def test_n1_repeated_pop_invalid_with_same_offset_announces_clock_notice_once(ipc):
    reg = types.SimpleNamespace(clock_offset_s=0)
    m = _make_mode(ipc, reg)
    fixed_server_date = time.time() + 600
    m._handle_pop_clock_skew(fixed_server_date)
    first_count = len(m.host.notices)
    assert first_count == 1
    # Second call with same server_date (offset unchanged) must NOT re-announce
    m._handle_pop_clock_skew(fixed_server_date)
    assert len(m.host.notices) == 1
# ---------------------------------------------------------------------------
# the review code review regression tests (S1 real queue_offline, S2, N1, N2, N3)
# ---------------------------------------------------------------------------


def _make_real_queue_proxy(ipc, mesh_mode):
    p = object.__new__(ipc.Proxy)
    p.aid, p.agent, p.lock = None, "alice", threading.Lock()
    p.flows = types.SimpleNamespace(poll=lambda: None, denied=lambda *a, **kw: False)
    p.cell_aid = lambda target: CAROL_AID
    p.grants_mesh = lambda aid: None
    p.sender_checks = False
    p.queues = {}
    p.queue_bytes = 0
    p.draining = set()
    p.by_name = {}
    p.routes = {}
    p.links = {}
    p.mesh = mesh_mode
    mesh_mode.delivery = lambda: {"offline": "queue", "ttl_s": 600, "queue_max": 10, "overflow": "drop_newest"}
    mesh_mode.dormant = {}
    mesh_mode.label = lambda: "testmesh"
    mesh_mode.mesh_code = lambda: "testmesh"
    told, outcomes, events = [], [], []
    p._tell = lambda target, mid, text, **kw: told.append((target, mid, text, kw))
    p.outcome = lambda *a, **kw: outcomes.append((a, kw))
    p.event = lambda ev, **kw: events.append((ev, kw))
    p.notify_sender = lambda target, reason, msg_id, **kw: told.append((target, msg_id, reason, kw))
    return p, told, outcomes, events


def test_s1_real_queue_offline_uses_local_auth_text_and_expiry_follows_state_at_expiry(ipc):
    m = _make_mode(ipc, types.SimpleNamespace())
    m.auth_error = "member_token_invalid"
    p, told, _outcomes, _events = _make_real_queue_proxy(ipc, m)

    # 1. Queued during mesh_auth_failed -> local auth wording (not "isn't connected to this cell right now")
    assert p._send_out("acmeco-product-agy", "hello 1", "msg_s1_a") is None
    assert len(told) == 1
    assert "this cell's own sign-in to the registry is failing" in told[0][2]
    assert "isn't connected to this cell right now" not in told[0][2]

    # 2. Expires while STILL mesh_auth_failed -> queue_expired_auth_failed
    item_a = p.queues["acmeco-product-agy"].popleft()
    p._queue_expired("acmeco-product-agy", item_a)
    assert "this cell's own sign-in to the registry kept failing" in told[-1][2]
    assert "didn't come back" not in told[-1][2]

    # 3. Queued during mesh_auth_failed, sign-in RECOVERS before expiry -> normal queue_expired
    assert p._send_out("acmeco-product-agy", "hello 2", "msg_s1_b") is None
    item_b = p.queues["acmeco-product-agy"].popleft()
    m.auth_error = None
    p._queue_expired("acmeco-product-agy", item_b)
    assert "didn't come back within" in told[-1][2]

    # 4. Queued while healthy (peer offline), sign-in FAILS before expiry -> queue_expired_auth_failed
    assert p._send_out("acmeco-product-agy", "hello 3", "msg_s1_c") is None
    assert "isn't connected to this cell right now" in told[-1][2]
    item_c = p.queues["acmeco-product-agy"].popleft()
    m.auth_error = "member_token_invalid"
    p._queue_expired("acmeco-product-agy", item_c)
    assert "this cell's own sign-in to the registry kept failing" in told[-1][2]


def test_s2_local_signin_refusals_on_key_keypop_and_generic_401(ipc):
    responses = [
        (403, {"error": {"code": "instance_revoked", "message": "revoked"}}),
        (200, {"ok": True}),
        (401, {"error": {"code": "join_key_revoked", "message": "revoked key"}}),
        (200, {"ok": True}),
        (401, {"error": {"code": "unauthorized", "message": "bad auth"}}),
        (401, {"error": {"code": "unauthorized", "message": "still bad"}}),
    ]

    class FakeReg:
        clock_offset_s = 0
        def request(self, *a, **kw):
            return responses.pop(0)
        def take_retry_after(self): return None
        def take_cut(self): return False
        def take_date(self): return None

    m = _make_mode(ipc, FakeReg())

    # 1. mint() auth="key+pop" instance_revoked -> immediate local auth_error
    with pytest.raises(ipc.MeshError):
        m._call("POST", f"/meshes/{MESH}/credential", body={}, auth="key+pop")
    assert m.auth_error == "instance_revoked"
    assert m.local_fault() == "mesh_auth_failed"

    # 2. 200 on auth="key" clears auth_error
    st, _ = m._call("POST", f"/meshes/{MESH}/instances", body={}, auth="key")
    assert st == 200 and m.auth_error is None

    # 3. auth="key" registration 401 join_key_revoked -> immediate local auth_error
    with pytest.raises(ipc.MeshError):
        m._call("POST", f"/meshes/{MESH}/instances", body={}, auth="key")
    assert m.auth_error == "join_key_revoked"
    assert m.local_fault() == "mesh_auth_failed"

    # 4. 200 on auth="mt" clears auth_error
    st, _ = m._call("GET", f"/meshes/{MESH}/peers", auth="mt")
    assert st == 200 and m.auth_error is None

    # 5. Generic 401 on auth="mt": 1st transient stays None, 2nd surfaces mesh_auth_failed
    with pytest.raises(ipc.MeshError):
        m._call("GET", f"/meshes/{MESH}/peers", auth="mt")
    assert m.auth_error is None
    with pytest.raises(ipc.MeshError):
        m._call("GET", f"/meshes/{MESH}/peers", auth="mt")
    assert m.auth_error == "unauthorized"
    assert m.local_fault() == "mesh_auth_failed"


def test_n1_unrelated_pop_invalid_with_offset_already_applied_is_not_blamed_on_clock(ipc):
    now = time.time()

    class FakeReg:
        clock_offset_s = 300
        def request(self, *a, **kw):
            return 401, {"error": {"code": "pop_invalid", "message": "bad key"}}
        def take_retry_after(self): return None
        def take_cut(self): return False
        def take_date(self): return now + 300  # corrected clock (now + 300) already matches server

    m = _make_mode(ipc, FakeReg())
    m.clock_offset_s = 300
    m.clock_skew_s = 300

    with pytest.raises(ipc.MeshError) as ei:
        m._call("POST", f"/meshes/{MESH}/credential", body={}, auth="key+pop")
    assert ei.value.code == "pop_invalid"
    assert m.auth_error == "pop_invalid"
    assert m.local_fault() == "mesh_auth_failed"  # NOT "clock_skew"


def test_relay_ws_unrelated_pop_invalid_with_offset_already_applied_is_not_blamed_on_clock(ipc, monkeypatch):
    now = time.time()
    m = _make_mode(ipc, types.SimpleNamespace(clock_offset_s=300))
    m.relay_claim = lambda: {"port": None}
    m.clock_offset_s = 300
    m.clock_skew_s = 300

    def fake_ws_connect(reg, path, hdr, timeout, port=None):
        e = ipc.MeshError("pop_invalid", "bad key")
        e.status = 401
        e.server_date = now + 300  # corrected clock (now + 300) already aligns with server
        raise e

    monkeypatch.setattr(ipc, "mesh_ws_connect", fake_ws_connect)
    with pytest.raises(ipc.MeshError) as ei:
        m._relay_ws("op=listen")
    assert ei.value.code == "pop_invalid"
    assert m.auth_error == "pop_invalid"
    assert m.local_fault() == "mesh_auth_failed"  # NOT "clock_skew"
    assert any(k == "mesh-auth-failed" and "pop_invalid" in txt for k, txt in m.host.notices)


def test_n2_clock_notice_dedupe_tolerates_1s_jitter_within_30s_window(ipc):
    reg = types.SimpleNamespace(clock_offset_s=0)
    m = _make_mode(ipc, reg)
    base = time.time() + 600
    m._handle_pop_clock_skew(base)
    assert len(m.host.notices) == 1
    # +/- 1s jitter must NOT re-announce
    m._handle_pop_clock_skew(base + 1)
    m._handle_pop_clock_skew(base - 2)
    assert len(m.host.notices) == 1
    # Large shift (>30s) announces once more
    m._handle_pop_clock_skew(base + 120)
    assert len(m.host.notices) == 2


def test_n3_concurrent_write_peer_view_is_thread_safe(ipc, tmp_path):
    m = _make_mode(ipc, types.SimpleNamespace())
    m._peer_view_lock = threading.Lock()
    m.ident = types.SimpleNamespace(dir=str(tmp_path))
    m.peer_view = None
    m.peer_view_at = 0.0
    m.peer_view_status = None
    m.peer_view_traffic = None
    m.peer_view_grants = None
    m.peer_view_list = None
    m.list_at = None
    m.started = threading.Event()
    m.started.set()
    m._registry_view = lambda: {"registry": None, "registry_at": None}
    m.traffic_policy = lambda: "open"
    m.grants_on = lambda: False
    m.write_peer_view = ipc.MeshMode.write_peer_view.__get__(m, ipc.MeshMode)

    errs = []
    def _worker(i):
        try:
            for j in range(10):
                m.peer_view_at = 0.0
                m.auth_error = f"err_{i}_{j}"
                m.write_peer_view()
        except Exception as exc:
            errs.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert errs == []
    import json as _json
    data = _json.loads((tmp_path / "peers.json").read_text(encoding="utf-8"))
    assert data["mesh_id"] == MESH


def test_n3_write_peer_view_without_its_lock_still_writes(ipc, tmp_path):
    """A MeshMode built without _peer_view_lock (object.__new__, an older object) falls back to
    contextlib.nullcontext(); the module must import contextlib, else write_peer_view raises NameError."""
    m = _make_mode(ipc, types.SimpleNamespace())
    assert not hasattr(m, "_peer_view_lock")
    m.ident = types.SimpleNamespace(dir=str(tmp_path))
    m.peer_view = None
    m.peer_view_at = 0.0
    m.peer_view_status = None
    m.peer_view_traffic = None
    m.peer_view_grants = None
    m.peer_view_list = None
    m.list_at = None
    m.started = threading.Event()
    m.started.set()
    m._registry_view = lambda: {"registry": None, "registry_at": None}
    m.traffic_policy = lambda: "open"
    m.grants_on = lambda: False
    ipc.MeshMode.write_peer_view(m)
    data = json.loads((tmp_path / "peers.json").read_text(encoding="utf-8"))
    assert data["mesh_id"] == MESH


# =====================================================================================================================
# 6. Relay listen loop honours Retry-After / details.retry_after_s on 429/502/503/504
# =====================================================================================================================
@pytest.mark.parametrize("status,code,retry_after,details,want_min,want_max", [
    (429, "rate_limited", None, {"retry_after_s": 42}, 42.0, 42.0),
    (429, "rate_limited", None, {"retry_after_s": 99999}, 300.0, 300.0),
    (503, "limit_check_unavailable", 60.0, {"retry_after_s": 60}, 60.0, 60.0),
    (502, "http_502", 18.0, {}, 18.0, 18.0),
    (504, "http_504", None, {"retry_after_s": 22}, 22.0, 22.0),
])
def test_relay_loop_honours_retry_after_on_429_and_5xx(ipc, status, code, retry_after, details, want_min, want_max):
    m = _make_mode(ipc, types.SimpleNamespace(clock_offset_s=0))
    m.relay_claim = lambda: {"port": None}
    m.own_ok = lambda: None
    m.relay_settled = threading.Event()
    m._warm = ipc.MeshWarmGate()
    m.timing = dict(ipc.MESH_TIMING)
    m.timing["backoff_start_s"] = 0.05
    m.timing["backoff_max_s"] = 1.0
    m.stopped = False
    slept = []

    def fake_relay_ws(query, **kw):
        e = ipc.MeshError(code, "refused")
        e.status = status
        e.retry_after = retry_after
        e.details = dict(details)
        e.envelope = True
        raise e

    def fake_sleep(secs):
        slept.append(secs)
        m.stopped = True

    m._relay_ws = fake_relay_ws
    m._sleep = fake_sleep
    m._auth_missing = lambda e: False
    m._relay_loop()
    assert len(slept) == 1
    assert want_min <= slept[0] <= want_max


def test_mesh_ws_connect_429_parses_retry_after_header(ipc):
    import socket as _socket

    srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _serve():
        conn, _ = srv.accept()
        try:
            conn.recv(4096)
            body = b'{"error":{"code":"rate_limited","message":"slow down"}}'
            resp = (
                b"HTTP/1.1 429 Too Many Requests\r\n"
                b"Content-Type: application/json\r\n"
                b"Retry-After: 17\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
            conn.sendall(resp)
        finally:
            conn.close()
            srv.close()

    th = threading.Thread(target=_serve, daemon=True)
    th.start()
    reg = ipc.MeshRegistry(f"http://127.0.0.1:{port}")
    with pytest.raises(ipc.MeshError) as ei:
        ipc.mesh_ws_connect(reg, f"/meshes/{MESH}/relay?op=listen", {}, 5)
    th.join(timeout=5)
    assert ei.value.status == 429
    assert ei.value.code == "rate_limited"
    assert ei.value.details.get("retry_after_s") == 17


@pytest.mark.parametrize("val,want", [
    # Huge positive values -> 300 s
    (10**400, 300.0),
    ("9999999", 300.0),
    ("1" + "0" * 400, 300.0),
    ("1e309", 300.0),
    ("1e500", 300.0),
    ("Inf", 300.0),
    ("inf", 300.0),
    ("Infinity", 300.0),
    (float("inf"), 300.0),
    # Zero and -0 / -0.0 -> 1 s (ruling C)
    (0, 1.0),
    (0.0, 1.0),
    (-0.0, 1.0),
    ("0", 1.0),
    # Valid HTTP-date (GMT)
    ("Thu, 01 Jan 2026 00:00:30 GMT", 30.0),
    # Garbage / non-numbers / leading '+' / negatives / non-GMT numeric tz -> None
    ("abc", None),
    ("", None),
    ("NaN", None),
    (float("nan"), None),
    ("+5", None),
    ("+Inf", None),
    ("-1", None),
    (-1, None),
    (-10**400, None),
    (float("-inf"), None),
    ("-Inf", None),
    ("Thu, 01 Jan 2026 00:00:30 +0000", None),
    ("Thu, 01 Jan 2026 00:00:30 -0500", None),
    ("not a date at all", None),
])
def test_mesh_retry_after_ruling_a_and_c_table(ipc, val, want):
    now = 1767225600.0  # 2026-01-01T00:00:00Z
    assert ipc.mesh_retry_after(val, now=now) == want


def test_mesh_retry_after_huge_int_or_string_clamps_to_300_and_does_not_kill_relay_loop(ipc):
    assert ipc.mesh_retry_after(10**400) == 300.0
    assert ipc.mesh_retry_after("9999999") == 300.0
    assert ipc.mesh_retry_after("1" + "0" * 400) == 300.0
    assert ipc.mesh_retry_after(-10**400) is None

    m = _make_mode(ipc, types.SimpleNamespace(clock_offset_s=0))
    m.relay_claim = lambda: {"port": None}
    m.own_ok = lambda: None
    m.relay_settled = threading.Event()
    m._warm = ipc.MeshWarmGate()
    m.timing = dict(ipc.MESH_TIMING)
    m.timing["backoff_start_s"] = 0.05
    m.timing["backoff_max_s"] = 1.0
    m.stopped = False
    slept = []

    def fake_relay_ws(query, **kw):
        e = ipc.MeshError("rate_limited", "refused")
        e.status = 429
        e.retry_after = None
        e.details = {"retry_after_s": 10**400}
        e.envelope = True
        raise e

    def fake_sleep(secs):
        slept.append(secs)
        m.stopped = True

    m._relay_ws = fake_relay_ws
    m._sleep = fake_sleep
    m._auth_missing = lambda e: False
    m._relay_loop()
    assert len(slept) == 1
    assert slept[0] == 300.0

