"""C08 presence notices: what a session is told when another cell leaves. Conformance plan §3 C08 (the mute branch);
spec.md B §7.2 (`MESH_NOTICES`), Part C.2 (#2152, CLI 0.33.3: muted unless the launcher passes
`--mesh-presence-notices`, i.e. `mesh.presence_notices` in --config; advertised as the `presence_notices` capability).

Muted is the default: a cell leaving is logged (`mesh_notice_presence_muted`), and the session hears it only when
asked. Every implementation must advertise the switch."""
from __future__ import annotations

import json
import subprocess

from . import _impl
from ._proc import proxy_env, wait_for

LEFT = "That session stopped or went offline."


def _caps(impl, tmp):
    r = subprocess.run(_impl.proxy_cmd(impl) + ["mesh-capabilities"], capture_output=True, text=True, timeout=30,
                       env=proxy_env(tmp / "caps-run"))
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def _leave(net, impls, presence=None):
    net.open()
    extra = {"presence_notices": presence} if presence is not None else None
    a = net.cell("alice", impls[0], mesh_extra=extra)
    b = net.cell("bob", impls[1])
    net.linked(a, b)
    b.stop()          # a clean leave (bob's mirror at alice may stay: stable addressing, #2171)
    return a


def test_mesh_capabilities_is_one_json_object_with_the_launcher_keys(impl, short_tmp):
    caps = _caps(impl, short_tmp)
    for k in ("mesh", "tiers", "cell", "launch_mode", "rules", "launcher_notices", "relay", "delivery_receipts",
              "inbound_hint", "host_hold"):
        assert k in caps, k
    assert isinstance(caps["mesh"], list) and all(isinstance(t, str) for t in caps["tiers"])
    assert all(isinstance(caps[k], bool) for k in ("cell", "launch_mode", "rules", "launcher_notices", "relay",
                                                    "delivery_receipts", "inbound_hint", "host_hold"))


def test_the_presence_switch_is_advertised(impl, short_tmp):
    assert _caps(impl, short_tmp).get("presence_notices") is True


def test_a_cell_leaving_is_muted_by_default(net, impls):
    a = _leave(net, impls)
    assert wait_for(lambda: [e for e in a.events("mesh_notice_presence_muted") if e.get("code") == "leaving"],
                    timeout=30), a.events()[-20:]
    assert not [n for n in a.cc.notices() if LEFT in n]


def test_a_cell_leaving_with_presence_notices_on(net, impls):
    a = _leave(net, impls, presence=True)
    assert wait_for(lambda: [n for n in a.cc.notices() if LEFT in n], timeout=30), a.cc.notices()
    assert not a.events("mesh_notice_presence_muted")
