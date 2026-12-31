"""The proxy's local-rules report (specs/mesh-registry/v0.7 §26.12; #1861 P1): display only.

What it sends (only entries between this cell's own mesh aid and a session of its own mesh; aids and enums only,
never a name, a note, an island agent, a path or a key; `*` entries as wildcard counts), when (on a change, at most
every 30 s, and every 10 minutes), and that a registry without the route is asked again only after 10 minutes. And:
the report changes nothing the proxy enforces (§25.1) — `flow()` and `policy_covers()` answer exactly as before.
"""
from __future__ import annotations

from tests._builders import load_python_module
import json
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_local_t", cache=False)

OWN = "I" + "A" * 43
PEER = "I" + "B" * 43
OTHER_MESH = "I" + "C" * 43
ISLAND = "I" + "D" * 43


class Host:
    def __init__(self):
        self.events = []
        self.flows = None

    def event(self, kind, **kw):
        self.events.append((kind, kw))


class Ident:
    aid = OWN


def make(tmp_path, flows: dict):
    host = Host()
    path = tmp_path / "flows.json"
    path.write_text(json.dumps(flows))
    host.flows = P.FlowSource(host, path=str(path))
    m = object.__new__(P.MeshMode)
    m.host, m.ident, m.mesh_id, m.iid, m.token = host, Ident(), "msh_x", "ins_" + "1" * 32, "tok"
    m.peers = {"ins_" + "2" * 32: {"aid": PEER, "mesh_id": "msh_x"},
               "ins_" + "3" * 32: {"aid": OTHER_MESH, "mesh_id": "msh_other"}}
    m.local_sent, m.local_next, m.local_offered = None, 0.0, True
    m.calls = []

    def call(method, path, body=None, **kw):
        m.calls.append((method, path, body))
        if getattr(m, "fail", None):
            raise m.fail
        return 200, {"accepted": 1, "rejected": 0}
    m._call = call
    return m, path


FLOWS = {"version": 1, "flows": [
    {"from_aid": PEER, "to_aid": OWN, "direction": "both", "replies": "allowed", "from_name": "lab", "note": "secret"},
    {"from_aid": OWN, "to_aid": OTHER_MESH},                 # a session of another mesh: never reported
    {"from_aid": OWN, "to_aid": ISLAND},                     # a local island agent: never reported
    {"from_aid": PEER, "to_aid": ISLAND},                    # not this cell's: never reported
    {"from_aid": "*", "to_aid": OWN},                        # a wildcard: a count
    {"from_aid": OWN, "to_aid": "*", "direction": "both"},   # two-way: counts on both sides
    {"from_aid": OWN, "to_aid": PEER, "expires": "2099-01-01T00:00:00Z"},
], "denies": [{"from_aid": OWN, "to_aid": PEER, "note": "no"}, {"from_aid": ISLAND, "to_aid": OWN}]}


def test_the_report_holds_only_own_mesh_pairs_as_aids_and_enums(tmp_path):
    m, _ = make(tmp_path, FLOWS)
    body = m.local_report()
    assert body["allows"] == [
        {"from_aid": PEER, "to_aid": OWN, "direction": "both", "replies": "allowed", "expires": None},
        {"wildcard": "from"}, {"wildcard": "to"}, {"wildcard": "from"},
        {"from_aid": OWN, "to_aid": PEER, "direction": "one-way", "replies": "none",
         "expires": "2099-01-01T00:00:00Z"}]
    assert body["denies"] == [{"from_aid": OWN, "to_aid": PEER}]
    assert len(body["flows_sha256"]) == 64
    text = json.dumps(body)
    for word in ("lab", "secret", "note", "name", ISLAND, OTHER_MESH, str(tmp_path)):
        assert word not in text, word


def test_when_it_is_sent(tmp_path, monkeypatch):
    m, path = make(tmp_path, FLOWS)
    clock = [1000.0]
    monkeypatch.setattr(P.time, "monotonic", lambda: clock[0])
    m.report_local_if_due()
    assert len(m.calls) == 1 and m.calls[0][:2] == ("PUT", "/meshes/msh_x/policy/local")
    m.report_local_if_due()
    clock[0] += 31
    m.report_local_if_due()
    assert len(m.calls) == 1                                   # unchanged: not again before 10 minutes
    # a change: at once, but never sooner than 30 s after the last one
    path.write_text(json.dumps({**FLOWS, "denies": []}))
    m.host.flows.poll(force=True)
    m.report_local_if_due()
    assert len(m.calls) == 2 and m.calls[-1][2]["denies"] == []
    path.write_text(json.dumps(FLOWS))
    m.host.flows.poll(force=True)
    clock[0] += 5
    m.report_local_if_due()
    assert len(m.calls) == 2
    clock[0] += 30
    m.report_local_if_due()
    assert len(m.calls) == 3
    clock[0] += 601
    m.report_local_if_due()
    assert len(m.calls) == 4                                   # every 10 minutes
    # no token yet, or no instance: nothing
    m.token = None
    clock[0] += 700
    m.report_local_if_due()
    assert len(m.calls) == 4


def test_nothing_is_sent_unless_the_registry_offers_it(tmp_path, monkeypatch):
    """Review nit 1: while the registry's switch is off (or O6 = B) its mint answer names no report route, and the
    proxy sends nothing at all."""
    m, _ = make(tmp_path, FLOWS)
    m.local_offered = False
    clock = [1000.0]
    monkeypatch.setattr(P.time, "monotonic", lambda: clock[0])
    for _ in range(3):
        clock[0] += 700
        m.report_local_if_due()
    assert m.calls == []
    src = (ROOT / "cli" / "ipc_proxy.py").read_text()
    mint = src[src.index("    def mint(self):"):src.index("    def _credcheck")]
    assert 'local_rules_url' in mint and 'self.local_offered = lu == f"{self.reg.issuer}/meshes/{self.mesh_id}' in mint


def test_any_failure_waits_10_minutes_and_the_call_is_short(tmp_path, monkeypatch):
    m, _ = make(tmp_path, FLOWS)
    clock = [1000.0]
    monkeypatch.setattr(P.time, "monotonic", lambda: clock[0])
    seen = {}
    real = m._call

    def call(method, path, body=None, **kw):
        seen.update(kw)
        return real(method, path, body, **kw)
    m._call = call
    for code, status in (("not_found", 404), ("unreachable", 0), ("server_error", 500)):
        e = P.MeshError(code, "nope")
        e.status, e.details = status, {}
        m.fail = e
        n = len(m.calls)
        m.report_local_if_due()
        assert len(m.calls) == n + 1 and seen["timeout"] == 5.0
        clock[0] += 599
        m.report_local_if_due()
        assert len(m.calls) == n + 1, code                    # nothing for 10 minutes
        clock[0] += 2
    assert ("local_report_failed", {"code": "not_found"}) in m.host.events
    # a 429 with a longer Retry-After waits that long
    e = P.MeshError("rate_limited", "slow")
    e.status, e.details = 429, {"retry_after_s": 900}
    m.fail = e
    m.report_local_if_due()
    n = len(m.calls)
    clock[0] += 700
    m.fail = None
    m.report_local_if_due()
    assert len(m.calls) == n
    clock[0] += 201
    m.report_local_if_due()
    assert len(m.calls) == n + 1


def test_the_report_never_changes_what_the_proxy_enforces(tmp_path):
    """§25.1: the policy check reads only the signed own list and the peer records, before and after a report."""
    m, _ = make(tmp_path, FLOWS)
    m.lists = {"msh_x": {"exp": time.time() + 600, "mesh_status": "active", "traffic": "own"}}
    m.token_claims = {"mbr": "mbr_a"}
    m.peers["ins_" + "2" * 32]["own"] = False
    before = (m.traffic_policy(), m.policy_covers(PEER), m.policy_covers(OTHER_MESH))
    m.report_local_if_due()
    assert m.calls
    assert (m.traffic_policy(), m.policy_covers(PEER), m.policy_covers(OTHER_MESH)) == before == ("own", False, False)


def test_the_control_tick_sends_it_after_dialling():
    src = (ROOT / "cli" / "ipc_proxy.py").read_text()
    tick = src[src.index("    def control_tick(self):"):src.index("    # -- the local-rules report")]
    assert tick.index("self.dial_wanted()") < tick.index("self.report_local_if_due()")
