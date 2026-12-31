"""#2130 Phase 2: the mesh's delivery time limit (spec mesh-registry v0.9 §28.8; decision on #2132: 15 min,
then drop). The signed `delivery` claim, a member's own shorter limit, `exp` on the wire, the receiver refusing a late
message (`rcpt expired`/`ttl`), the sender's "expired after …" and "dropped: … is offline" notices, and older peers.

The end-to-end tests reuse test_ipc_proxy_delivery_2130's two real proxies and fake Claude Code inboxes.
"""
from __future__ import annotations

import json
import pathlib
import sys
import time
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_ipc_proxy_delivery_2130 as base  # noqa: E402
from test_ipc_proxy_delivery_2130 import clean_store, pair, reg, short_tmp  # noqa: E402,F401  (fixtures)

ipc = base.ipc
MESH = base.MESH
wait_for = base.wait_for


# ---- end to end -----------------------------------------------------------------------------------------------------
def _fast_ttl(monkeypatch, reg, ttl=1):
    """A 1 s mesh limit with no clock allowance, so a test needn't wait 15 min."""
    monkeypatch.setattr(ipc, "DELIVERY_TTL_MIN_S", 1)
    monkeypatch.setattr(ipc, "DELIVERY_SKEW_S", 0)
    reg.delivery[MESH] = {"v": 1, "ttl_s": ttl, "offline": "drop"}
    reg.mesh_names[MESH] = "lab"


def _capture(cell, peer_cell, mutate=None):
    """Wrap the link from `cell` to `peer_cell`: record (and optionally change) every `msg` frame it sends."""
    link = cell.p.links[peer_cell.p.mesh.iid]
    seen, orig = [], link.send

    def send(fr):
        if fr.get("op") == "msg":
            if mutate:
                mutate(fr)
            seen.append(dict(fr))
        return orig(fr)
    link.send = send
    return seen


def test_a_message_carries_exp_and_is_delivered_within_the_limit(pair, reg):
    reg.delivery[MESH] = {"v": 1, "ttl_s": 600, "offline": "drop"}
    a, b = pair()
    seen = _capture(a, b)
    a.send("bob", "in time")
    assert wait_for(lambda: b.got("in time"))
    assert seen and seen[0]["exp"] == seen[0]["ts"] + 600 * 1000
    assert wait_for(lambda: [e for e in a.events("outcome") if e["status"] == "inbox"])
    time.sleep(0.3)
    assert a.notices() == []


def test_no_receipt_within_the_limit_is_expired_and_names_peer_and_mesh(pair, reg, monkeypatch):
    _fast_ttl(monkeypatch, reg)
    a, b = pair()
    assert wait_for(lambda: a.p.mesh.delivery()["ttl_s"] == 1)
    b.p.on_msg = lambda link, fr: None             # bob's proxy takes the frame and never answers
    a.send("bob", "secret words")
    exp = wait_for(lambda: [n for n in a.notices() if "expired after 1 s: «bob»" in n])
    assert exp, a.notices()
    assert "mesh «lab»'s delivery time limit" in exp[0] and "`a4sx mesh peers lab`" in exp[0]
    assert "secret words" not in exp[0].partition(" Your message began: ")[0]
    assert [e for e in a.events("outcome") if e["status"] == "expired" and e.get("reason") == "ttl"]
    assert not [n for n in a.notices() if "did not confirm your message within 2 minutes" in n]


def test_a_message_that_arrives_too_late_is_not_delivered_and_the_sender_is_told(pair, reg):
    a, b = pair()
    now = int(time.time() * 1000)

    def stale(fr):        # as if it had been on its way for 20 min (a delayed relay)
        fr["ts"], fr["exp"] = now - 20 * 60_000, now - 5 * 60_000
    _capture(a, b, stale)
    a.send("bob", "too late body")
    late = wait_for(lambda: [n for n in a.notices() if "only after" in n])
    assert late and "expired after 15 min: your message reached «bob» only after" in late[0]
    assert "too late body" not in late[0].partition(" Your message began: ")[0]
    assert not b.got("too late body")
    assert [e for e in b.events("drop") if e.get("reason") == "expired"]
    assert [e for e in b.events("outcome") if e["status"] == "expired" and e.get("reason") == "ttl"]


def test_a_sender_cannot_stretch_the_limit_past_the_receivers_mesh(pair, reg):
    a, b = pair()
    now = int(time.time() * 1000)

    def stretched(fr):    # exp far in the future, ts 20 min ago: the receiver's own 15 min limit wins
        fr["ts"], fr["exp"] = now - 20 * 60_000, now + 3_600_000
    _capture(a, b, stretched)
    a.send("bob", "stretched")
    assert wait_for(lambda: [n for n in a.notices() if "only after" in n])
    assert not b.got("stretched")


def test_an_older_sender_without_exp_is_still_delivered(pair, reg):
    a, b = pair()
    _capture(a, b, lambda fr: fr.pop("exp", None))
    a.send("bob", "from an old cell")
    assert wait_for(lambda: b.got("from an old cell"))


def test_a_peer_that_confirms_but_has_no_ttl_cap_keeps_the_phase_1_wait(pair, reg, monkeypatch):
    _fast_ttl(monkeypatch, reg)
    monkeypatch.setattr(ipc, "PROXY_CAPS", ("rcpt",))
    monkeypatch.setattr(ipc, "RCPT_WAIT_S", 0.5)
    a, b = pair()
    b.p.on_msg = lambda link, fr: None
    a.send("bob", "old receiver")
    assert wait_for(lambda: [n for n in a.notices() if "bob did not confirm your message within 2 minutes" in n])
    assert not [n for n in a.notices() if "expired after" in n]


# ---- units ----------------------------------------------------------------------------------------------------------
def _mode(tmp, own=None, local=None):
    m = object.__new__(ipc.MeshMode)
    m.mesh_id = MESH
    m.lists = {MESH: own} if own is not None else {}
    m.ident = types.SimpleNamespace(dir=str(tmp))
    m.event = lambda *a, **k: None
    if local is not None:
        (tmp / ipc.DELIVERY_LOCAL_FILE).write_text(local if isinstance(local, str) else json.dumps(local))
    return m


DQ = {"queue_max": 20, "overflow": "drop_newest"}   # #2130 Phase 3: the built-in buffer every mesh has


def _own(**kw):
    return {"exp": time.time() + 600, "mesh_status": "active", **kw}


def test_delivery_reads_only_a_fresh_active_own_list(tmp_path):
    assert _mode(tmp_path).delivery() == {"ttl_s": 900, "offline": "drop", **DQ}       # no list: the default
    assert _mode(tmp_path, _own(delivery={"v": 1, "ttl_s": 120, "offline": "drop"})).delivery()["ttl_s"] == 120
    assert _mode(tmp_path, _own(delivery={"v": 1, "ttl_s": 120, "offline": "queue"})).delivery() == \
        {"ttl_s": 120, "offline": "drop", **DQ}                       # queue without a valid size: the default
    for bad in ({"v": 2, "ttl_s": 120}, {"v": 1, "ttl_s": 29}, {"v": 1, "ttl_s": 86401}, {"v": 1, "ttl_s": True},
                {"v": 1, "ttl_s": "120"}, "120", None):
        assert _mode(tmp_path, _own(delivery=bad)).delivery()["ttl_s"] == 900, bad
    stale = {"exp": time.time() - 1, "mesh_status": "active", "delivery": {"v": 1, "ttl_s": 120}}
    assert _mode(tmp_path, stale).delivery()["ttl_s"] == 900
    gone = _own(delivery={"v": 1, "ttl_s": 120})
    gone["mesh_status"] = "archived"
    assert _mode(tmp_path, gone).delivery()["ttl_s"] == 900


def test_a_members_local_limit_only_shortens(tmp_path):
    own = _own(delivery={"v": 1, "ttl_s": 600})
    (tmp_path / "a").mkdir()
    assert _mode(tmp_path / "a", own, {"v": 1, "ttl_s": 60}).delivery()["ttl_s"] == 60
    (tmp_path / "b").mkdir()
    m = _mode(tmp_path / "b", own, {"v": 1, "ttl_s": 3600})
    assert m.delivery()["ttl_s"] == 600                       # longer than the mesh's: the mesh's
    assert m.delivery(local=False)["ttl_s"] == 600
    (tmp_path / "c").mkdir()
    for bad in ('{"v": 1, "ttl_s": 5}', "not json", '{"v": 9, "ttl_s": 60}', "x" * (ipc.DELIVERY_LOCAL_MAX + 1)):
        (tmp_path / "c" / ipc.DELIVERY_LOCAL_FILE).write_text(bad)
        assert _mode(tmp_path / "c", own).delivery()["ttl_s"] == 600, bad[:20]
    (tmp_path / "d").mkdir()
    m = _mode(tmp_path / "d", own, {"v": 1, "ttl_s": 60})
    assert m.delivery(local=False)["ttl_s"] == 600            # never for what the cell receives


def test_the_local_file_is_re_read_when_it_changes(tmp_path):
    own = _own(delivery={"v": 1, "ttl_s": 600})
    m = _mode(tmp_path, own, {"v": 1, "ttl_s": 60})
    assert m.delivery()["ttl_s"] == 60
    f = tmp_path / ipc.DELIVERY_LOCAL_FILE
    f.write_text(json.dumps({"v": 1, "ttl_s": 120}) + " ")    # another size: a new stat key
    assert m.delivery()["ttl_s"] == 120
    f.unlink()
    assert m.delivery()["ttl_s"] == 600


def test_mesh_label_only_a_plain_name():
    m = object.__new__(ipc.MeshMode)
    m.mesh_id = MESH
    for name, want in (("lab", "lab"), ("Lab!", None), ("a\u202eb", None), (None, None), ("x" * 65, None)):
        m.lists = {MESH: {"mesh_name": name}}
        assert m.mesh_label() == want, name


class _Link:
    mesh_link = True

    def __init__(self, aud):
        self.info = {"aud": aud}


def _proxy_with(own_ttl):
    p = object.__new__(ipc.Proxy)
    p.mesh = types.SimpleNamespace(mesh_id=MESH, delivery=lambda local=True: {"ttl_s": own_ttl, "offline": "drop"},
                                   mesh_label=lambda: "lab")
    return p


def test_msg_expiry_caps_by_the_own_mesh_and_trusts_a_partner_up_to_24h():
    p = _proxy_with(900)
    ts = 1_800_000_000_000
    own, partner = _Link(MESH), _Link("msh_" + "e" * 32)
    assert p.msg_expiry(own, {"ts": ts, "exp": ts + 60_000}) == ts + 60_000           # the sender's shorter one
    assert p.msg_expiry(own, {"ts": ts, "exp": ts + 3_600_000}) == ts + 900_000       # never past our own
    assert p.msg_expiry(partner, {"ts": ts, "exp": ts + 3_600_000}) == ts + 3_600_000
    assert p.msg_expiry(partner, {"ts": ts, "exp": ts + 10 ** 9}) == ts + 86_400_000
    assert p.msg_expiry(own, {"ts": ts}) is None                                       # an older sender
    assert p.msg_expiry(own, {"ts": ts, "exp": "soon"}) == ts + 900_000                # a bad exp: our own limit
    assert p.msg_expiry(own, {"ts": "x", "exp": True}) is None
    nolink = _Link(MESH)
    nolink.mesh_link = False
    assert p.msg_expiry(nolink, {"ts": ts, "exp": ts}) is None                         # not a mesh link


def test_the_offline_notice_names_peer_mesh_and_fix(tmp_path):
    p, said = base._stub(tmp_path)
    p.mesh = types.SimpleNamespace(mesh_id=MESH, delivery=lambda local=True: {"ttl_s": 900, "offline": "drop"},
                                   mesh_label=lambda: "lab")
    p.notify_sender("bob", "offline", "M1")
    assert said[-1][1].startswith(
        "[a4sx ipc-proxy notice] not delivered: «bob» is offline or can't be reached, and this cell's a4sx can't keep "
        "the message for it (it hasn't seen «bob» online since it started), so nothing reached «bob». Fix: send it "
        "again when «bob» is back (`a4sx mesh peers lab` shows who is online).")
    p.mesh.mesh_label = lambda: None
    p.notify_sender("bob", "offline", "M2")
    assert f"`a4sx mesh peers {MESH}`" in said[-1][1]
    p.mesh = None                                  # not a mesh cell: the old text
    p.notify_sender("bob", "offline", "M3")
    assert "was NOT delivered" in said[-1][1]


def test_expired_receipt_and_sweep_texts(tmp_path, monkeypatch):
    p, said = base._stub(tmp_path)
    p.mesh = types.SimpleNamespace(mesh_id=MESH, delivery=lambda local=True: {"ttl_s": 300, "offline": "drop"},
                                   mesh_label=lambda: "lab")
    link = base.FakeLink("p-bob")
    p.track_sent("M1", "bob", link, True, 300)
    p.on_frame(link, {"v": 1, "op": "rcpt", "msg_id": "M1", "status": "expired", "detail": "ttl"})
    assert said[-1][1].startswith("[a4sx ipc-proxy notice] expired after 5 min: your message reached «bob» only "
                                  "after mesh «lab»'s delivery time limit")
    monkeypatch.setattr(ipc, "DELIVERY_SKEW_S", 0)
    p.track_sent("M2", "bob", link, True, 300)
    p.dstate["M2"]["t"] -= 306
    p.sweep_deliveries()
    assert said[-1][1].startswith("[a4sx ipc-proxy notice] expired after 5 min: «bob» didn't confirm your message "
                                  "within mesh «lab»'s delivery time limit")
    # a peer without the `ttl` capability: the Phase 1 wait and text
    p.track_sent("M3", "bob", link, True, None)
    p.dstate["M3"]["t"] -= ipc.RCPT_WAIT_S + 1
    p.sweep_deliveries()
    assert "did not confirm your message within 2 minutes" in said[-1][1]


def test_the_announcement_lists_the_ttl_capability():
    assert "ttl" in ipc.PROXY_CAPS and "rcpt" in ipc.PROXY_CAPS
    assert "ttl" in ipc.RCPT_DETAILS and ipc.NOTICE_REASONS["expired"]


def test_the_local_file_must_be_a_regular_file_of_bounded_size(tmp_path):
    import os
    own = _own(delivery={"v": 1, "ttl_s": 600})
    (tmp_path / "real.json").write_text(json.dumps({"v": 1, "ttl_s": 60}))
    os.symlink(tmp_path / "real.json", tmp_path / ipc.DELIVERY_LOCAL_FILE)
    assert _mode(tmp_path, own).delivery()["ttl_s"] == 600                  # a symlink is ignored
    (tmp_path / "f").mkdir()
    os.mkfifo(tmp_path / "f" / ipc.DELIVERY_LOCAL_FILE)
    assert _mode(tmp_path / "f", own).delivery()["ttl_s"] == 600            # a FIFO never blocks the send path


def test_the_sender_waits_twice_the_clock_allowance(tmp_path):
    p, _said = base._stub(tmp_path)
    p.track_sent("M1", "bob", base.FakeLink("p-bob"), True, 300)
    assert p.dstate["M1"]["wait"] == 300 + 2 * ipc.DELIVERY_SKEW_S + 5
