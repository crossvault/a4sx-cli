"""#2035 conformance test: rapid same-name cell restart must converge to symmetric peer visibility
on every live cell (no partial or stale peer list)."""
from __future__ import annotations

from tests.test_ipc_proxy_mesh import nodes, reg, short_tmp, wait_for  # noqa: F401


def _peer_names(node) -> set[str]:
    return {p.get("name") for p in (node.peers or {}).values() if p.get("name")}


def test_2035_rapid_same_name_cell_restart_converges_to_symmetric_peers(nodes, reg):  # noqa: F811
    """Start 3 cells, rapidly restart 'lab' twice under the same name,
    and verify every live cell sees both of the other two cells symmetrically."""
    coord = nodes("coordinator")
    advisor = nodes("advisor")
    lab1 = nodes("lab")

    assert wait_for(lambda: {"advisor", "lab"} <= _peer_names(coord), timeout=12.0), _peer_names(coord)
    assert wait_for(lambda: {"coordinator", "lab"} <= _peer_names(advisor), timeout=12.0), _peer_names(advisor)
    assert wait_for(lambda: {"coordinator", "advisor"} <= _peer_names(lab1), timeout=12.0), _peer_names(lab1)

    lab1.stop()
    lab2 = nodes("lab")

    assert wait_for(lambda: {"coordinator", "advisor"} <= _peer_names(lab2), timeout=12.0), _peer_names(lab2)
    assert wait_for(lambda: {"advisor", "lab"} <= _peer_names(coord), timeout=12.0), _peer_names(coord)
    assert wait_for(lambda: {"coordinator", "lab"} <= _peer_names(advisor), timeout=12.0), _peer_names(advisor)

    lab2.stop()
    lab3 = nodes("lab")

    assert wait_for(lambda: {"coordinator", "advisor"} <= _peer_names(lab3), timeout=12.0), _peer_names(lab3)
    assert wait_for(lambda: {"advisor", "lab"} <= _peer_names(coord), timeout=12.0), _peer_names(coord)
    assert wait_for(lambda: {"coordinator", "lab"} <= _peer_names(advisor), timeout=12.0), _peer_names(advisor)
