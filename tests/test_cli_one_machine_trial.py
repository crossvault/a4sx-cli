"""The one-machine trial (#2188, #2190): one person, one machine, two cells of one mesh. Pairing the
second cell, or signing in, saves a key or a sign-in on the host: the first cell stays on its mesh, with this proxy and
with a Go proxy (decided 2026-12-23), and its next start lists what is saved."""
from __future__ import annotations

import os
import pathlib

import pytest

from tests.test_cli_mesh_registry import MESH, OTHER, SESSION, amdx, host, la, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _store_cell, ipc  # noqa: F401

IID2 = "ins_" + "2" * 32


class _P:
    terminated = False

    def poll(self):
        return None

    def terminate(self):
        self.terminated = True


def _first_cells_launch(host, tmp_path, monkeypatch, impl):
    """The first cell's launch, as `a4sx launch --cell reviewer` builds it: reduced, nothing else stored; its proxy is
    this one, or a Go proxy (known to the launcher by its capabilities)."""
    key = _store_cell()
    cell = amdx._mesh_find_cell("reviewer", None)
    sel = amdx._mesh_select_tier(la(mesh_cell=cell, agent_as="reviewer", mesh_reduced_isolation=True), None)
    path = str(pathlib.Path(ipc.__file__)) if impl == "py" else str(tmp_path / "a4sx-ipc-proxy")
    if impl == "py":
        assert amdx._mesh_proxy_supports(path)                            # the capabilities of this proxy
    else:
        monkeypatch.setitem(amdx._MESH_PROXY_CAPS, path, {**ipc.mesh_capabilities(), "impl": "go"})
    pre = {"mesh": {**sel, "registry": "https://r.example", "key": str(key)}, "cfg": None, "name": "reviewer",
           "proxy_path": path}
    holder = {"proxy": _P(), "notices": amdx._LaunchNotices(None)}
    monkeypatch.setattr(amdx, "MESH_RECHECK_S", 0)
    argv, fds, tick = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), holder)
    for fd in fds:
        os.close(fd)
    return holder, tick, argv


@pytest.mark.parametrize("impl", ["py", "go"])
@pytest.mark.parametrize("what", ["second cell", "sign-in", "the same name in another mesh"])
def test_what_is_saved_during_the_session_never_stops_the_first_cell(host, tmp_path, monkeypatch, impl, what):
    holder, tick, argv = _first_cells_launch(host, tmp_path, monkeypatch, impl)
    if what == "second cell":
        _store_cell(name="second-cell", iid=IID2, key="ge_read_" + "e" * 52)   # terminal 2: `a4sx launch --cell -`
    elif what == "sign-in":
        pathlib.Path(amdx.SESSION_FILE).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(amdx.SESSION_FILE).write_text(SESSION)
    else:
        _store_cell(mesh=OTHER, iid="ins_" + "3" * 32, key="ge_read_" + "f" * 52)
    assert amdx._mesh_stored_credentials(None, allow_key=amdx._mesh_cell_key_path(MESH, "reviewer"))   # it is found
    if tick is not None:
        tick()
    assert tick is None and "--mesh-keep-signins" in argv
    assert not holder["proxy"].terminated and holder["notices"].blocks == []


def test_a_cell_name_stored_for_two_meshes_gets_the_mesh_in_its_restart(host):
    _store_cell()
    _store_cell(mesh=OTHER, iid="ins_" + "3" * 32, key="ge_read_" + "f" * 52)   # «reviewer» of another mesh
    assert amdx._cell_restart_command({"name": "reviewer", "mesh_id": MESH}) == \
        f"a4sx launch --cell reviewer --mesh {MESH}"


def test_the_next_start_of_the_first_cell_lists_the_second_cells_key(host):
    _store_cell()
    _store_cell(name="second-cell", iid=IID2, key="ge_read_" + "e" * 52)
    found = amdx._mesh_stored_credentials(None, allow_key=amdx._mesh_cell_key_path(MESH, "reviewer"))
    assert any("«second-cell»" in f for f in found)


def test_a_rate_limited_peer_record_is_not_called_refused(monkeypatch, capsys):
    """#2190: right after a start, `a4sx mesh peers` said "is not listed in the mesh: the registry refuses its peer
    record (rate_limited, HTTP 429)"; a 429 is pacing and heals by itself."""
    monkeypatch.setattr(amdx, "_mesh_publish_problems", lambda mid: [
        {"agent": "second-cell", "kind": "refused", "error": "rate_limited", "http": 429},
        {"agent": "third", "kind": "refused", "error": "record_too_large", "http": 400}])
    amdx._mesh_print_publish_problems(MESH)
    out = capsys.readouterr().out
    assert ("  ! your session second-cell on this host: the registry asked it to wait before it publishes its peer "
            "record again (rate_limited, HTTP 429); it tries again on its own\n") in out
    assert "third on this host is not listed in the mesh: the registry refuses its peer record (record_too_large, " \
           "HTTP 400)" in out
