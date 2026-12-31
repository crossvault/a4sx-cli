"""Tests for cli/ipc_proxy.py, repairs of 1.1.1: second quarter."""
from __future__ import annotations

import collections
import io
import json
import os
import pathlib
import sys
import threading
import time
import types

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_gr_ipc_2", cache=False)


# ---------------------------------------------------------------------------
# Fault 1: HcPinStore.set_mark allows non-monotonic / invalid counter marks
# ---------------------------------------------------------------------------
def test_pin_store_set_mark_is_monotonic_and_rejects_invalid_counts(tmp_path):
    store = ipc.HcPinStore(str(tmp_path / "human-pin.json"))
    mesh_id, mbr = "msh_test", "mbr_1"
    root = {
        "human_iid": "ins_" + "aa" * 16,
        "root_sign_pk": ipc.hc_b64u(b"\x01" * 32),
        "root_seal_pk": ipc.hc_b64u(b"\x02" * 32),
        "root_suite": ipc.HC_PQK1,
    }
    ch = {
        "human_iid": root["human_iid"],
        "root": {"sign_pk": root["root_sign_pk"], "seal_pk": root["root_seal_pk"]},
        "root_suite": ipc.HC_PQK1,
        "suite": ipc.HC_PQK1,
        "seq": 0,
        "head": ipc.hc_b64u(b"\x03" * 32),
        "judged": {},
    }
    pin = store.put(mesh_id, mbr, ch)
    pid = pin["pin_id"]

    store.set_mark(mesh_id, mbr, "cred1", 10, pid)
    assert store.mark(mesh_id, mbr, "cred1") == 10

    store.set_mark(mesh_id, mbr, "cred1", 5, pid)
    assert store.mark(mesh_id, mbr, "cred1") == 10, "set_mark must not lower signCount high-water mark"

    store.set_mark(mesh_id, mbr, "cred1", True, pid)
    assert store.mark(mesh_id, mbr, "cred1") == 10, "set_mark must reject bool counts"

    store.set_mark(mesh_id, mbr, "cred1", -1, pid)
    assert store.mark(mesh_id, mbr, "cred1") == 10, "set_mark must reject negative counts"


# ---------------------------------------------------------------------------
# Fault 2: on_device_msg + chat_recheck drop waited 20th reply as reply_closed
#          and consume reply quota on ENV_TAG / waiting_full drops
# ---------------------------------------------------------------------------
def _make_chat_session(monkeypatch):
    hiid = "ins_" + "ab" * 16
    mesh_id, mbr, dev = "msh_chat", "mbr_1", "dev_1"
    hx = hiid[4:]
    convs = ipc.MeshConvs(clock=lambda: 100.0)
    conv = convs.start((mesh_id, hiid))
    rules = {"v": 1, "peers": {hx: ipc.GRANT_IN | ipc.GRANT_REPLY_FROM}, "attended": True}

    mesh = types.SimpleNamespace(
        mesh_id=mesh_id,
        humans={hiid: {"instance_id": hiid, "kind": "human", "member_id": mbr, "name": "Pat"}},
        lists={mesh_id: {"exp": 9999999999, "entries": []}},
        launch_mode={"permission_bypass": False, "auto_allow_ipc": False},
        convs=convs,
        own_mbr=lambda: mbr,
        grants_on=lambda: True,
        rules_now=lambda: rules,
    )
    events = []
    delivered = []
    proxy = types.SimpleNamespace(
        aid="I" + "A" * 43,
        agent="cell-a",
        conf={},
        flows=None,
        event=lambda kind, **kw: events.append((kind, kw)),
    )
    hs = ipc.HcSession(proxy, {"human_chat": True})
    hs._mesh = mesh
    hs.clock = lambda: 100
    monkeypatch.setattr(hs, "queue_ack", lambda key, status, again=False: events.append(("ack", {"key": key, "status": status})))
    monkeypatch.setattr(hs, "fresh_or_fetch", lambda max_age_s=60: {"human_iid": hiid, "live": {dev: {"suite": ipc.HC_PQK1}}, "inert": set(), "auth": {dev: True}, "levels": {dev: 1}})
    monkeypatch.setattr(hs, "paused", lambda iid: False)
    monkeypatch.setattr(hs, "chat_pin_ok", lambda it: True) if hasattr(hs, "chat_pin_ok") else None
    monkeypatch.setattr(hs, "pins", lambda: types.SimpleNamespace(
        pin=lambda m, b: {"pin_id": "pin1", "confirmed": True},
        holds=lambda m, b, pid: True,
    ))
    hand_ready = {"ok": False}

    def fake_hand_over(it):
        if not hand_ready["ok"]:
            return False
        delivered.append(it)
        return True

    monkeypatch.setattr(hs, "hand_over", fake_hand_over)
    return hs, hiid, dev, conv, convs, hand_ready, events, delivered


def _chat_item(hiid, dev, conv, mid, text="hi", reply=True):
    return {
        "t": "msg",
        "frm": hiid,
        "dev": dev,
        "msg_id": mid,
        "exp": 500,
        "own": True,
        "authority": True,
        "label": "laptop",
        "pin_id": "pin1",
        "body": {"v": 1, "t": "msg", "conv": conv, "text": text, "ts": 100, **({"reply": True} if reply else {})},
    }


def test_waited_20th_reply_is_not_refused_as_reply_closed(monkeypatch):
    hs, hiid, dev, conv, convs, hand_ready, events, delivered = _make_chat_session(monkeypatch)
    # Use 19 of the 20 replies in this conversation.
    for i in range(19):
        assert convs.reply_ok((hs.mesh.mesh_id, hiid), conv, consume=True)

    # 20th reply arrives while harness is busy -> queued in waiting.
    hs.on_device_msg(_chat_item(hiid, dev, conv, "m20", text="final reply"))
    assert len(hs.waiting) == 1
    assert delivered == []

    # Harness comes back: the already-accepted 20th reply must be delivered, not refused reply_closed.
    hand_ready["ok"] = True
    hs.run_waiting()
    assert [d["msg_id"] for d in delivered] == ["m20"], f"events={events}"
    assert not any(k == "chat_refused" and kw.get("reason") == "reply_closed" for k, kw in events)


def test_env_tag_drop_does_not_consume_reply_quota(monkeypatch):
    hs, hiid, dev, conv, convs, hand_ready, events, delivered = _make_chat_session(monkeypatch)
    for i in range(19):
        assert convs.reply_ok((hs.mesh.mesh_id, hiid), conv, consume=True)

    # Dropped for ENV_TAG before waiting/hand-over: must NOT burn the 20th reply slot.
    hs.on_device_msg(_chat_item(hiid, dev, conv, "m_bad", text=f"bad {ipc.ENV_TAG} text"))
    assert any(k == "chat_refused" and kw.get("reason") == "envelope_tag" for k, kw in events)

    # Real 20th reply must still succeed immediately.
    hand_ready["ok"] = True
    hs.on_device_msg(_chat_item(hiid, dev, conv, "m_real", text="real 20th"))
    assert [d["msg_id"] for d in delivered] == ["m_real"], f"events={events}"


def test_waiting_full_drop_does_not_consume_reply_quota(monkeypatch):
    hs, hiid, dev, conv, convs, hand_ready, events, delivered = _make_chat_session(monkeypatch)
    for i in range(19):
        assert convs.reply_ok((hs.mesh.mesh_id, hiid), conv, consume=True)
    hs.waiting = [_chat_item(hiid, dev, conv, f"w{i}", text="w", reply=False) for i in range(ipc.HC_CHAT_WAITING_MAX)]

    hs.on_device_msg(_chat_item(hiid, dev, conv, "m_full", text="overflow reply"))
    assert any(k == "chat_refused" and kw.get("reason") == "waiting_full" for k, kw in events)

    hs.waiting.clear()
    hand_ready["ok"] = True
    hs.on_device_msg(_chat_item(hiid, dev, conv, "m_real", text="real 20th"))
    assert [d["msg_id"] for d in delivered] == ["m_real"], f"events={events}"


# ---------------------------------------------------------------------------
# Fault 3: HumanCellClient.send_round drops due withdrawn notices when paused/unconfirmed
# ---------------------------------------------------------------------------
def test_send_round_keeps_withdrawn_when_paused_or_unconfirmed(monkeypatch):
    events = []
    proxy = types.SimpleNamespace(event=lambda kind, **kw: events.append((kind, kw)), conf={}, agent="cell-a")
    hc = ipc.HumanCellClient(proxy, {})
    hc._mesh = types.SimpleNamespace(
        mesh_id="msh_1",
        own_mbr=lambda: "mbr_1",
        humans={"ins_" + "aa" * 16: {"instance_id": "ins_" + "aa" * 16, "member_id": "mbr_1", "name": "Pat"}},
        say=lambda text: None,
    )
    ch = {"human_iid": "ins_" + "aa" * 16, "live": {}, "inert": set(), "levels": {}, "auth": {}, "seq": 0, "head": "h"}
    monkeypatch.setattr(hc, "fetch", lambda: ch)
    monkeypatch.setattr(hc, "pins", lambda: types.SimpleNamespace(pin=lambda m, b: {"confirmed": True, "suite_floor": ipc.HC_PQK1}))
    monkeypatch.setattr(hc, "paused", lambda iid: None)  # stale revocation list

    wd = {"with": {"t": "withdrawn"}, "without": {"t": "withdrawn"}, "sent": set(), "due": 0.0}
    res = {"dev": "d1", "of": "m1", "body": {}, "tries": 0, "next": 0.0, "exp": 9999999999}
    hc.send_round([], [wd], [res])

    assert hc.outbox == [wd], "withdrawn notice must be kept when paused() is None/True"
    assert hc.results == [res]


# ---------------------------------------------------------------------------
# Fault 5: HumanCellClient.decide_body lets a second decision flip an accepted hold
# ---------------------------------------------------------------------------
def test_decide_body_refuses_second_decision_after_deferred_execute(monkeypatch):
    hiid = "ins_" + "dd" * 16
    dev_id = "dev_1"
    exec_calls = []

    class FakeHold(ipc.PersonHold):
        def __init__(self):
            self.lock = threading.Lock()
            self.held = {"1": {"hc_hold_id": "h_abc"}}

    hh = FakeHold()
    events = []
    proxy = types.SimpleNamespace(
        host_hold=hh,
        event=lambda kind, **kw: events.append((kind, kw)),
        conf={},
        agent="cell-a",
    )
    hc = ipc.HumanCellClient(proxy, {})
    hc._mesh = types.SimpleNamespace(mesh_id="msh_1", own_mbr=lambda: "mbr_1")
    hc.requests["1"] = {
        "hid": "1",
        "hold_id": "h_abc",
        "item": {"text": "hi"},
        "hold_exp": 9999999999,
        "msg_id": "req1",
        "sent": {dev_id},
        "decided": "sha_of_item",
        "approved": "deliver",
        "pin_id": "pin1",
    }
    monkeypatch.setattr(hc, "pins", lambda: types.SimpleNamespace(
        pin=lambda m, b: {"pin_id": "pin1", "confirmed": True},
        mark=lambda m, b, c: 1,
        set_mark=lambda m, b, c, n, pid=None: None,
    ))
    monkeypatch.setattr(hc, "pin_holds", lambda pid: True)
    monkeypatch.setattr(hc, "execute", lambda hid, decision, pid=None: exec_calls.append((hid, decision)))

    def fake_check_decision(body, fr, *, hold, **kw):
        if hold is None:
            raise ipc.HcRefused("hold_id")
        return 2

    hc.c = types.SimpleNamespace(check_decision=fake_check_decision)
    monkeypatch.setattr(ipc, "hc_load_mds", lambda p: (None, "unset"))

    fr = {"from_dev": dev_id, "msg_id": "dec2"}
    body = {"hold_id": "h_abc", "decision": "decline", "item_sha256": "sha_of_item"}
    ch = {"human_iid": hiid, "pin_id": "pin1", "live": {dev_id: {"presence": {"cred_id": "c1"}}}}
    with pytest.raises(ipc.HcRefused) as ei:
        hc.decide_body(fr, body, ch, ch["live"][dev_id], now=100)
    assert ei.value.step == "hold_id"
    assert exec_calls == [], "second decision must not flip an already-accepted hold"
    assert hc.requests["1"]["approved"] == "deliver"


# ---------------------------------------------------------------------------
# Fault 6: Proxy.__init__ crashes with AttributeError when identity.json is absent
# ---------------------------------------------------------------------------
def test_proxy_init_handles_missing_identity(tmp_path, monkeypatch):
    cfg = tmp_path / "cfg"
    rt = tmp_path / "rt"
    state = tmp_path / "state"
    cfg.mkdir()
    rt.mkdir()
    monkeypatch.setattr(ipc, "read_identity", lambda path, name, island: None)
    monkeypatch.setattr(ipc, "guard_isolation", lambda c, r, s, a, socks=(): (str(cfg), str(rt)))
    monkeypatch.setattr(ipc, "pf_win", lambda: False)
    conf = {
        "agent": "cell-a",
        "proxy_id": "p-0123456789",
        "state_dir": str(state),
        "config_dir": str(cfg),
        "runtime_dir": str(rt),
    }
    p = ipc.Proxy(conf)
    assert p.aid is None


# ---------------------------------------------------------------------------
# Fault 7: Proxy.deliver drops target harness when calling _deliver_pipe on Windows
# ---------------------------------------------------------------------------
def test_deliver_passes_target_harness_to_deliver_pipe(monkeypatch):
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.events = []
    p.event = lambda kind, **kw: p.events.append((kind, kw))
    p.conf = {}
    p.sessions = "/tmp/sessions"
    p.attached = {200: "2"}
    primary = {"pid": 100, "procStartFt": "1", "messagingSocketPath": r"\\.\pipe\LOCAL\cc-msg-" + "11" * 16}
    attached = {"pid": 200, "procStartFt": "2", "messagingSocketPath": r"\\.\pipe\LOCAL\cc-msg-" + "22" * 16}
    p.harness = lambda pid=None: attached if pid == 200 else primary
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    monkeypatch.setattr(ipc, "pf_is_pipe_path", lambda path: isinstance(path, str) and path.startswith("\\\\.\\pipe\\"))
    monkeypatch.setattr(ipc, "pf_uid", lambda: "S-1-5-21-1")
    monkeypatch.setattr(ipc, "pf_win_pipe_server", lambda f: (200, "S-1-5-21-1"))
    monkeypatch.setattr(ipc, "is_self_or_descendant", lambda pid, top: pid == top)
    monkeypatch.setattr(ipc, "open", lambda path, mode, buffering=0: io.BytesIO(), raising=False)
    monkeypatch.setattr(p, "_win_harness_token", lambda h: "a" * 32 if h["pid"] == 200 else None)

    ok = p.deliver("peer (receipt)", None, "prompting", "hi", "m1", to=200)
    assert ok is True, f"events={p.events}"


# ---------------------------------------------------------------------------
# Fault 8: Proxy._flush_notices_locked emits island wildcard notice for mesh peers
# ---------------------------------------------------------------------------
def test_flush_notices_excludes_mesh_peers_from_island_wildcard():
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.aid = "I" + "A" * 43
    mesh_peer = "I" + "M" * 43
    island_peer = "I" + "B" * 43
    p.lock = threading.RLock()
    p.flush_lock = threading.Lock()
    p.flush_again = False
    p._live_keys = {"k1"}
    p.pending_notices = [("*", "k1", "both", "widen-1")]
    p.wild_noticed = set()
    p.mesh_aids = {mesh_peer}
    p.routes = {mesh_peer: {"name": "mesh-cell"}, island_peer: {"name": "island-cell"}}
    noticed = []
    p._widen_notice = lambda aid, direction, nid: noticed.append(aid) or True
    p.event = lambda kind, **kw: None

    p.flush_notices()
    assert noticed == [island_peer], f"mesh peer must not receive island wildcard notice: {noticed}"
