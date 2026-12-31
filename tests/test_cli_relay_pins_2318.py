"""#2318 part 2: `a4sx mesh cell pin|unpin <cell> <peer>` (cells.json, local), at most half the account's relay
link cap; pinned peers go to the proxy as --mesh-relay-pin; `mesh peers` says "relay on demand … not broken"."""
from __future__ import annotations

import json
import types

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _store_cell  # noqa: F401


def _ns(**kw):
    return types.SimpleNamespace(name="reviewer", mesh=None, **kw)


def test_pin_and_unpin_are_kept_per_cell_and_survive_a_rewrite(reg, capsys):
    _store_cell()
    assert amdx.cmd_mesh_cell_pin(_ns(peer="beta"), True) == 0
    assert "keeps a relayed link to «beta» from its next start" in capsys.readouterr().out
    assert amdx._cell_relay_pins(IID) == ["beta"]
    amdx._mesh_cells_list_set(lambda l: l.update(default=IID))          # another write keeps the pins
    assert amdx._cell_relay_pins(IID) == ["beta"]
    raw = json.loads(open(amdx._mesh_cells_list_path()).read())
    assert raw["relay_pins"] == {IID: ["beta"]}
    assert amdx.cmd_mesh_cell_pin(_ns(peer="beta"), False) == 0
    assert "opened on demand again" in capsys.readouterr().out and amdx._cell_relay_pins(IID) == []


def test_at_most_half_the_link_cap(reg, monkeypatch):
    _store_cell()
    monkeypatch.setattr(amdx, "_mesh_usage_fetch", lambda: {"links": {"open": 0, "limit": 4}})
    assert amdx.cmd_mesh_cell_pin(_ns(peer="a1"), True) == 0
    assert amdx.cmd_mesh_cell_pin(_ns(peer="a2"), True) == 0
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_cell_pin(_ns(peer="a3"), True)
    assert "already pins 2 peers, half of the 4 relay links your plan allows" in str(e.value.code)
    assert amdx._cell_relay_pins(IID) == ["a1", "a2"]


def test_on_demand_reads_as_not_broken_and_is_no_link():
    assert "not broken" in amdx.MESH_PATH_TEXT["relay_on_demand"]
    assert "relay_on_demand" in amdx.MESH_PATH_NO_LINK and "relay_refused" in amdx.MESH_PATH_NO_LINK
