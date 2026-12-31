"""The registry keeps the cells' records in memory only. After its restart a cell whose own calls all went well has nothing to
notice, and was missing from the list until its next heartbeat, up to 150 s. So a cell whose listen connection comes back sends
its record once more, soon. And one whose record failed meanwhile doesn't wait until the pauses that grew are over."""
from __future__ import annotations

import time
import types

import pytest

from tests.test_ipc_proxy_mesh import ipc as mesh_ipc
from tests.test_ipc_proxy_mesh import nodes, reg, short_tmp  # noqa: F401


@pytest.fixture
def m(nodes, reg, monkeypatch):  # noqa: F811
    m = nodes("alice", start=False, timing={"publish_s": 150.0, "publish_gap_s": 11.0, "poll_floor_s": 5.0})
    m.puts, m.during, m.answer = [], None, {"accepts": []}

    def call(method, path, **kw):
        if method == "PUT":
            m.puts.append(path)
        run, m.during = m.during, None
        if run:
            run()
        if isinstance(m.answer, Exception):
            raise m.answer
        return 200, m.answer
    monkeypatch.setattr(m, "_call", call)
    monkeypatch.setattr(mesh_ipc.random, "uniform", lambda a, b: a)
    m.publish_if_due()
    assert m.puts and m.published is not None
    m.published_at -= 60                                          # the registry's gap between two records is over
    m.puts.clear()
    return m


def ready(m):
    m._relay_text(types.SimpleNamespace(send_json=lambda *_a: None), {"t": "ready"})


def gone(m):
    m.relay_conn, m.relay_up, m.relay_was_down = None, False, True


def test_after_a_reconnect_the_record_goes_out_once(m):
    m.publish_if_due()
    assert not m.puts                                             # nothing changed and no heartbeat is due
    gone(m)
    m.publish_if_due()
    assert not m.puts                                             # nobody to tell while it is away
    m.published = None                                            # the relay's marker comes and goes with the connection
    m.publish()
    m.puts.clear()
    m.published_at -= 60
    ready(m)
    m.publish_if_due()
    m.published_at -= 60
    m.publish_if_due()
    assert len(m.puts) == 1


def test_the_first_connection_is_no_reconnect(m):
    ready(m)
    assert m.report_at is None


def test_not_all_cells_at_the_same_moment(m, monkeypatch):
    asked = []
    monkeypatch.setattr(mesh_ipc.random, "uniform", lambda a, b: asked.append((a, b)) or b)
    gone(m)
    now = time.monotonic()
    ready(m)
    assert asked == [(0, m.timing["report_spread_s"])] and 0 < m.timing["report_spread_s"] <= 5
    assert m.report_at >= now + m.timing["report_spread_s"]
    m.published = m._shape()
    m.publish_if_due()
    assert not m.puts


def test_the_registrys_gap_and_a_backoff_still_stand(m):
    gone(m)
    ready(m)
    m.published, m.published_at = m._shape(), time.monotonic()
    m.publish_if_due()
    assert not m.puts                                             # it would be refused: too soon after the last one
    m.published_at -= 60
    m.publish_error, m.next_publish = {"code": "rate_limited", "status": 429}, time.monotonic() + 30
    m.publish_if_due()
    assert not m.puts
    m.next_publish = 0.0
    m.publish_if_due()
    assert len(m.puts) == 1 and m.report_at is None


def failed(code, status):
    e = mesh_ipc.MeshError(code)
    e.status, e.details = status, {}
    return e


@pytest.mark.parametrize("code,status", [("unreachable", 0), ("warming", 503)])
def test_pauses_that_grew_while_it_was_away_end_with_the_first_list(m, code, status):
    m.answer = failed(code, status)
    for _ in range(5):
        m.next_publish, m.published = 0.0, None
        m.publish_if_due()
        with pytest.raises(mesh_ipc.MeshError):
            m.poll_peers(wait=0)
    assert m.next_publish > time.monotonic() + 60
    m.puts.clear()
    m.answer = {"peers": [], "cursor": "1", "accepts": []}
    m.poll_peers(wait=0)
    m.publish_if_due()
    assert len(m.puts) == 1 and m.publish_error is None


def test_a_list_ends_the_pauses_once_and_never_a_429s(m):
    def refused(code, status):
        m.answer = failed(code, status)
        with pytest.raises(mesh_ipc.MeshError):
            m.poll_peers(wait=0)
        m.next_publish = 0.0
        m.published = None
        m.publish_if_due()
        m.answer = {"peers": [], "cursor": "1", "accepts": []}
        return m.next_publish
    refused("unreachable", 0)
    m.poll_peers(wait=0)
    m.next_publish = later = time.monotonic() + 100
    m.poll_peers(wait=0)
    assert m.next_publish == later                                # lists that come all the time end no pause
    with_429 = refused("rate_limited", 429)
    m.peers_away = True
    m.poll_peers(wait=0)
    assert m.next_publish == with_429


def test_one_that_failed_is_not_taken_for_sent(m):
    gone(m)
    ready(m)
    m.published = m._shape()
    m.answer = failed("unreachable", 0)
    m.publish_if_due()
    assert len(m.puts) == 1 and m.report_at is not None


def test_a_reconnect_during_a_record_asks_for_another(m):
    def again():
        first = m.report_at
        while time.monotonic() == first:                          # Windows' clock moves only every 16 ms, and the
            time.sleep(0.001)                                     # random wait that tells the two apart is 0 here
        gone(m)
        ready(m)
    gone(m)
    ready(m)
    m.published, m.during = m._shape(), again
    m.publish_if_due()
    assert len(m.puts) == 1 and m.report_at is not None


def test_rapid_same_name_cell_restart_preserves_symmetric_peer_list(nodes, reg):  # noqa: F811
    """#2035: restarting a cell immediately under the same name keeps symmetric peer lists across all cells."""
    from tests.test_ipc_proxy_mesh import rec_of, wait_for

    coord = nodes("coordinator")
    lab = nodes("lab")
    advisor = nodes("advisor")
    cell_1 = nodes("arch-wsl-testt")
    for n in (coord, lab, advisor, cell_1):
        rec_of(reg, n)

    # Rapid restart under the exact same cell name (new instance replaces the old one).
    cell_1.stop()
    cell_2 = nodes("arch-wsl-testt")
    rec_of(reg, cell_2)

    expected = {"coordinator", "lab", "advisor", "arch-wsl-testt"}
    for label, n in (("coordinator", coord), ("lab", lab), ("advisor", advisor), ("arch-wsl-testt", cell_2)):
        assert wait_for(
            lambda m=n, lbl=label: (m.poll_peers(wait=0) or True) and {p["name"] for p in m.peers.values()} == expected - {lbl},
            timeout=10,
        ), (label, {p["name"] for p in n.peers.values()})
