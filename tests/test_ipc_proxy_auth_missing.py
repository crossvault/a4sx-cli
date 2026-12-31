"""ipc-proxy: `401 auth_missing` (#1701 item 2: the registry saw a request with no credential at all) ends mesh
mode with one line instead of retrying forever, at bootstrap, on a mint and on the member-token long-polls."""
from __future__ import annotations

import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import MESH, clean_store, ipc, nodes, reg, wait_for  # noqa: E402,F401


def _stops(m):
    return [kw for kw in m.host.ev("mesh_stopped") if kw.get("code") == "auth_missing"]


def test_a_registration_answered_auth_missing_stops_mesh_mode_at_once(nodes, reg, capsys):
    reg.auth_missing.add("instances")
    m = nodes("alice", start=False)
    m.start()
    assert wait_for(lambda: _stops(m), timeout=5), m.host.events
    assert m.stopped and not m.started.is_set()
    time.sleep(0.6)                                             # > backoff_start_s: no retry happened
    assert len([c for c in reg.calls if c == ("POST", f"/meshes/{MESH}/instances")]) == 1
    assert "auth_missing" in capsys.readouterr().err


def test_a_long_poll_answered_auth_missing_stops_mesh_mode(nodes, reg):
    m = nodes("alice")
    reg.auth_missing.add("revocations")
    assert wait_for(lambda: _stops(m), timeout=10), m.host.events
    assert m.stopped
    n = len([c for c in reg.calls if c[1].endswith("/revocations")])
    time.sleep(1.0)
    assert len([c for c in reg.calls if c[1].endswith("/revocations")]) == n        # not polled any more


def test_the_peers_poll_answered_auth_missing_stops_mesh_mode(nodes, reg):
    m = nodes("alice")
    reg.auth_missing.add("peers")
    assert wait_for(lambda: _stops(m), timeout=10), m.host.events
    assert m.stopped


def test_a_mint_answered_auth_missing_stops_mesh_mode(nodes, reg):
    m = nodes("alice")
    reg.auth_missing.add("credential")
    m.token_at = float("-inf")                                  # the next control tick re-mints
    m.control_tick()
    assert [kw for kw in m.host.ev("mint_failed") if kw.get("code") == "auth_missing"] and m.stopped


def test_the_code_is_in_both_stop_lists():
    src = pathlib.Path(ipc.__file__).read_text()
    assert src.count('"auth_missing"') >= 3
