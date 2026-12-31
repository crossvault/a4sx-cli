"""This computer's clock is set back while the proxy runs (spec mesh-registry §4.7). The Go proxy has the same cases:
ipcproxy-go/internal/mesh/clock_test.go. Only the module's own `time` is replaced, never the computer's clock."""
from __future__ import annotations

import json
import pathlib
import sys
import time as _t

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import MESH, FakeRegistry, clean_store, ipc  # noqa: E402,F401
from test_ipc_proxy_mesh import link_between, nodes, reg, wait_for  # noqa: E402,F401

RULE = json.loads((pathlib.Path(__file__).resolve().parent / "fixtures" / "mesh_clock_back.json").read_text())
SLOW = {"token_refresh_s": 9999, "poll_floor_s": 0.05, "backoff_start_s": 0.05, "backoff_max_s": 0.2,
        "publish_gap_s": 0.05}
CLOCK_TEXT = "This computer's clock was set back. The cell is paused until the time is right again."


class SetBack:
    """The `time` module with its wall clock `back` seconds behind."""

    def __init__(self, back=0.0):
        self.back = back

    def __getattr__(self, name):
        return getattr(_t, name)

    def time(self):
        return _t.time() - self.back


@pytest.fixture(autouse=True)
def _fast_control_sleep(monkeypatch):
    def _sleep(self, s, wake=None):
        if wake is None and s == 1.0:
            s = 0.03
        end = _t.monotonic() + s
        while not self.stopped and _t.monotonic() < end and not (wake is not None and wake()):
            _t.sleep(min(0.015, max(0.0, end - _t.monotonic())))
    monkeypatch.setattr(ipc.MeshMode, "_sleep", _sleep)


@pytest.fixture
def clock(monkeypatch):
    c = SetBack()
    monkeypatch.setattr(ipc, "time", c)
    monkeypatch.setattr(ipc, "_mv_time", c)
    return c


def said(m, text=CLOCK_TEXT):
    return [t for _k, t in m.host.local if t == text]


def polls(reg):
    return len(reg.revocation_queries)


# ---- a running pair ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize("back", [0, 10, 600, 86400])
def test_a_revocation_counts_after_a_step(nodes, reg, clock, back):
    a, b = nodes("alice", timing=SLOW), nodes("bob", timing=SLOW)
    la = link_between(a, b)
    assert la is not None and a.gate(la) is None
    clock.back = back
    reg.revoke(MESH, "instance", b.iid)
    assert wait_for(lambda: not la.alive, 12), a.host.events[-10:]
    assert a.gate(la) is not None and wait_for(lambda: a.step8(la.info) in ("revoked", "revocation_stale"), 5)
    if back > 30:
        assert wait_for(lambda: len(said(a)) == 1, 5), a.host.local
    else:
        assert len(said(a)) == 0


@pytest.mark.parametrize("back", [600, 86400])
def test_the_pause_is_said_once_asks_rarely_and_ends_by_itself(nodes, reg, clock, back):
    t = dict(SLOW, revocations_wait_s=1)
    a, b = nodes("alice", timing=t), nodes("bob", timing=t)
    la = link_between(a, b)
    assert la is not None
    seq = a.list_seq[MESH]
    clock.back = back
    assert a.own_ok() == "revocation_stale" and a.traffic_policy() == "closed"   # at the next check, before any tick
    assert wait_for(lambda: said(a), 10) and wait_for(lambda: not la.alive, 5)
    _t.sleep(1.05)  # the long-polls that were already open have ended
    n = polls(reg)
    _t.sleep(0.35)
    assert polls(reg) - n <= 2                      # revocations_every_s, not the 0.05 s of these tests' poll_floor_s
    assert len(said(a)) == 1 and a.list_seq[MESH] == seq
    assert not [t for k, t in a.host.local if k == "revocation_stale" and t != CLOCK_TEXT]
    assert not [t for k, t in a.host.local if k == "mesh-clock-skew" and "stays on the mesh" in t]
    clock.back = 0
    assert wait_for(lambda: a.own_ok() is None and b.own_ok() is None, 5)
    assert wait_for(lambda: link_between(a, b, 0.1), 20), a.host.events[-15:]
    assert wait_for(lambda: a.clock_back is None and not a.stale_noticed, 5)
    assert wait_for(lambda: polls(reg) > n + 2, 10)   # the usual polls again
    assert len(said(a)) == 1


def test_a_small_step_fetches_a_list_at_once_without_since(nodes, reg, clock):
    a, b = nodes("alice", timing=dict(SLOW, revocations_wait_s=20)), nodes("bob", timing=SLOW)
    la = link_between(a, b)
    assert la is not None
    old = a.lists[MESH]
    clock.back = 10
    assert wait_for(lambda: a.host.ev("mesh_clock_back"), 5)
    assert wait_for(lambda: a.lists[MESH] is not old, 5)
    assert any("since" not in q and str(q.get("wait", ["0"])[0] if isinstance(q.get("wait"), list) else q.get("wait")) == "0"
               for q in reg.revocation_queries[-6:])
    assert wait_for(lambda: a.own_ok() is None and a.clock_back is None, 5)
    _t.sleep(0.15)
    assert len(a.host.ev("mesh_clock_back")) == 1 and not said(a)


def test_a_handshake_needs_a_list_in_force(nodes, reg, clock):
    a, b = nodes("alice", timing=SLOW), nodes("bob", timing=SLOW)
    assert link_between(a, b)
    reg.mint_offset = -86400
    token = reg_token(reg, b)
    reg.mint_offset = 0
    with pytest.raises(ipc.MeshError) as e:
        a.verify_peer(token, b.ident.spki)
    assert e.value.code == "token_expired"
    clock.back = 86400
    with pytest.raises(ipc.MeshError) as e:
        a.verify_peer(token, b.ident.spki)
    assert e.value.code == "revocation_stale"
    held = dict(a.lists[MESH])
    held.pop("_clk")                                # the same without the stored clocks
    with pytest.raises(ipc.MeshVerifyError) as e:
        ipc.mesh_verify_peer(token, peer_spki_der=b.ident.spki, own_mesh_id=MESH, jwks=a.jwks.get(),
                             issuer=reg.origin, lists={MESH: held})
    assert e.value.code == "revocation_stale"


def reg_token(reg, m):
    """The member token of `m`, issued again with the registry's `mint_offset`."""
    now, c = int(_t.time()) + reg.mint_offset, dict(m.token_claims)
    c.update(iat=now, exp=now + 600)
    return reg.sign(c, "a4sx-mesh-member+jwt")


# ---- this clock and the registry's were both ahead --------------------------------------------------------------
@pytest.fixture
def reg_clock(monkeypatch):
    c = SetBack()
    monkeypatch.setattr(sys.modules[FakeRegistry.__module__], "time", c)
    return c


@pytest.mark.parametrize("ahead", [600, 7200])
def test_both_clocks_put_right_reopens_with_the_same_number(nodes, reg, clock, reg_clock, ahead):
    clock.back = reg_clock.back = -ahead
    m = nodes("alice", timing=SLOW)
    assert wait_for(lambda: m.own_ok() is None, 10)
    held, seq = m.lists[MESH], m.list_seq[MESH]
    clock.back = reg_clock.back = 0
    assert m.own_ok() == "revocation_stale"
    assert wait_for(lambda: m.own_ok() is None, 8), (m.host.local, m.host.events[-8:])
    assert m.list_seq[MESH] == seq and m.lists[MESH]["exp"] < held["exp"] - ahead + 60
    assert wait_for(lambda: m.clock_back is None, 5) and not m.stale_noticed


def held_node(nodes, reg):
    """A cell with a list, and no loop that would fetch another."""
    m = nodes("alice", start=False, listen=False, wants=False)
    m.host.request_sync = lambda: None
    m.register()
    m.mint()
    m.poll_revocations(wait=0)
    assert m.own_ok() is None
    return m


def signed(reg, m, **kw):
    return reg.sign({**{k: v for k, v in m.lists[MESH].items() if k != "_clk"}, **kw}, ipc.MESH_REVOCATIONS_TYP)


def test_an_older_list_never_replaces_the_one_in_force(nodes, reg, clock):
    m = held_node(nodes, reg)
    held = m.lists[MESH]
    older = signed(reg, m, iat=held["iat"] - 300, exp=held["exp"] - 300)
    lower = signed(reg, m, seq=held["seq"] - 1)
    for back in (0, 4):                              # in force, also after an ordinary correction
        clock.back = back
        m.apply_lists([older])
        m.apply_lists([lower])
        assert m.lists[MESH] is held
    clock.back = 10
    m.apply_lists([lower])                           # a lower number: refused whatever the clock did
    assert m.lists[MESH] is held and m.own_ok() == "revocation_stale"
    m.poll_revocations(wait=0)                       # the registry's: in force from here on
    new = m.lists[MESH]
    assert new is not held and m.own_ok() is None
    m.apply_lists([older])
    assert m.lists[MESH] is new


# ---- each reader of the held list --------------------------------------------------------------------------------
def test_the_access_rules_need_a_list_in_force(nodes, reg, clock):
    m = held_node(nodes, reg)
    m.lists[MESH] = dict(m.lists[MESH], policy_mode="grants")
    m.rules = {"policy_rev": 1, "peers": {}}
    assert m.rules_now() is m.rules
    clock.back = 10
    assert m.rules_now() is None


def test_the_relay_claim_needs_a_list_in_force(nodes, reg, clock):
    m = held_node(nodes, reg)
    m.lists[MESH] = dict(m.lists[MESH], relay={"v": 1, "port": 7443})
    assert m.relay_claim() == {"v": 1, "port": 7443}
    clock.back = 10
    assert m.relay_claim() is None


def test_the_next_fetch_after_a_step_is_without_since(nodes, reg, clock):
    m = held_node(nodes, reg)
    asked = []
    m._call = lambda method, path, **kw: asked.append(path) or (200, {"lists": []})
    m.poll_revocations(wait=25)
    assert "wait=25" in asked[0] and f"since={m.list_seq[MESH]}" in asked[0]
    clock.back = 10
    m.poll_revocations(wait=25)
    assert "wait=0" in asked[1] and "since" not in asked[1]


# ---- what counts as set back ------------------------------------------------------------------------------------
class Clocks:
    def __init__(self, monkeypatch):
        self.wall, self.boot = 1_900_000_000.0, 5000.0
        monkeypatch.setattr(ipc, "mesh_clocks", lambda: (self.wall, self.boot, self.boot))

    def list(self):
        return {"iat": int(self.wall), "exp": int(self.wall) + 900, "seq": 7, "_clk": (self.wall, self.boot)}

    def run(self, s, wall=None):
        self.boot += s
        self.wall += s if wall is None else wall


@pytest.fixture
def clocks(monkeypatch):
    return Clocks(monkeypatch)


def stale(lst):
    got = ipc.mesh_list_in_force(lst)
    assert got["seq"] == 7
    return got["exp"] == 0


@pytest.mark.parametrize("case", RULE["in_force"], ids=lambda c: c["name"])
def test_the_rule_by_the_shared_examples(clocks, case):
    clocks.wall, clocks.boot = case.get("start", RULE["start"])
    lst = clocks.list()
    lst["iat"] += case.get("iat", 0)
    if not case.get("clocks", True):
        del lst["_clk"]
    for i, (wall, boot, want) in enumerate(case["steps"]):
        clocks.run(boot, wall)
        assert stale(lst) == want, (i, ipc.mesh_list_clock_back(lst))
    assert lst["exp"] != 0                          # the held list itself is left as it is


@pytest.mark.parametrize("case", RULE["fresh"], ids=lambda c: c["name"])
def test_a_list_against_one_time_by_the_shared_examples(case):
    now = RULE["start"][0]
    assert ipc._mv_list_fresh({"iat": now + case["iat"], "exp": now + case["exp"]}, now) == case["fresh"]


def test_two_weeks_of_ordinary_correction(clocks):
    for _ in range(14 * 24 * 60):                   # the clocks 1 s a day apart, a new list each minute
        lst = clocks.list()
        clocks.run(60, 60 - 1 / 1440)
        assert not stale(lst)


def test_the_two_clocks_are_read_together(monkeypatch):
    """The computer sleeps between two readings: the pair is read again."""
    boots = iter([100.0, 3700.0, 3700.0, 3700.1])
    monkeypatch.setattr(ipc, "_mesh_boot_clock", lambda: next(boots))
    assert ipc.mesh_clocks()[1] == 3700.1


@pytest.mark.parametrize("platform,name", [("linux", "CLOCK_BOOTTIME"), ("darwin", "CLOCK_MONOTONIC_RAW")])
def test_the_comparison_clock_counts_a_sleep(monkeypatch, platform, name):
    class T(SetBack):
        CLOCK_BOOTTIME, CLOCK_MONOTONIC_RAW = "CLOCK_BOOTTIME", "CLOCK_MONOTONIC_RAW"

        def clock_gettime(self, which):
            return {name: 42.0}[which]
    monkeypatch.setattr(ipc, "time", T())
    monkeypatch.setattr(ipc.sys, "platform", platform)
    assert ipc._mesh_boot_clock() == 42.0


def test_the_comparison_clock_on_windows(monkeypatch):
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    monkeypatch.setattr(ipc, "_mesh_tick_count", lambda: lambda: 42_000)   # GetTickCount64: milliseconds
    assert ipc._mesh_boot_clock() == 42.0


@pytest.mark.parametrize("back", [600, 86400])
def test_a_start_with_the_clock_behind_waits_for_the_right_time(nodes, reg, clock, back):
    clock.back = back
    m = nodes("alice", timing=SLOW, start=False)
    m.start()
    assert wait_for(lambda: m.token is not None or m.host.ev("mint_failed") or m.host.events, 10)
    _t.sleep(0.2)
    assert MESH not in m.lists and m.own_ok() is not None
    clock.back = 0
    assert wait_for(lambda: m.own_ok() is None, 20), m.host.events[-10:]


def test_the_end_of_the_pause_says_nothing_about_the_registry(tmp_path):
    p = ipc.Proxy.__new__(ipc.Proxy)
    out = []
    p.event = lambda *a, **k: None
    p.mesh_local_notice = lambda key, text, **k: out.append(key)
    p.sender_dir = str(tmp_path)
    for back, want in ((False, []), (True, ["revocation_back"])):
        p.quiet_names, p.mesh_noticed = {}, {"revocation_stale": 1.0}   # said, and read by the harness
        p.mesh_reopened_notice("revocation_stale", back=back)
        assert out == want and not p.mesh_noticed
    (tmp_path / "info-1.json").write_text("{}")                         # still unread: taken back
    p.quiet_names, p.mesh_noticed = {"revocation_stale": "info-1"}, {"revocation_stale": 1.0}
    p.mesh_reopened_notice("revocation_stale", back=False)
    assert not (tmp_path / "info-1.json").exists() and out == ["revocation_back"]


def test_the_text_is_the_approved_one():
    assert ipc.MESH_TEXT_CLOCK_BACK == CLOCK_TEXT
