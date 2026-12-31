"""Fixtures of the black-box ipc-proxy conformance suite (Go ipc-proxy M0; conformance plan §2.1).

* `impl`  — one proxy implementation per case: `A4SX_IPC_PROXY_IMPL` = py (default) | go | both.
* `impls` — an (a, b) pair of implementations for two-proxy scenarios: (py, py) today; under `both` also
  (py, go), (go, py) and (go, go). A `go` case without `A4SX_IPC_PROXY_BIN` is skipped with the reason.
* `net`   — a mesh on the wire-only fake registry, making mesh cells; `island` — a local-mode island.

Every scenario here carries the `ipc_contract` marker (added at collection).
"""
from __future__ import annotations

import pathlib
import shutil
import sys
import tempfile

import pytest

from . import _impl
from ._proc import Cell, new_mesh_id, wait_for

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from _mesh_fake_registry import FakeRegistry  # noqa: E402

ALL_BITS = 63   # out, in, in_named, reply_to, reply_from, reply_from_named (what prod compiles for an open pair)


def pytest_configure(config):
    config.addinivalue_line("markers", "ipc_contract: a black-box ipc-proxy conformance scenario (Go ipc-proxy M0)")


def pytest_collection_modifyitems(config, items):
    here = pathlib.Path(__file__).resolve().parent
    for it in items:
        if pathlib.Path(str(it.fspath)).resolve().parent == here:
            it.add_marker(pytest.mark.ipc_contract)
            why = _no_mesh_reason(it)
            if why:
                it.add_marker(pytest.mark.skip(reason=why))


def _no_mesh_reason(item):
    """A mesh scenario (the `net` fixture) for an implementation that speaks no mesh protocol yet: skipped with the
    reason. The Go proxy says so itself (`mesh-capabilities` -> "mesh": [] until M4), so this lifts on its own."""
    if "net" not in getattr(item, "fixturenames", ()):
        return None
    params = getattr(getattr(item, "callspec", None), "params", {})
    impls = params.get("impls") or ((params["impl"],) if "impl" in params else ())
    for i in impls:
        if not _impl.speaks_mesh(i):
            return f"the {i} ipc-proxy speaks no mesh protocol yet (mesh-capabilities: \"mesh\": []); Go mesh is M4"
    return None


def pytest_generate_tests(metafunc):
    impls = _impl.selected()
    if "impl" in metafunc.fixturenames:
        metafunc.parametrize("impl", [pytest.param(i, id=i, marks=_skip_marks(i)) for i in impls])
    if "impls" in metafunc.fixturenames:
        metafunc.parametrize("impls", [pytest.param(p, id=f"{p[0]}-{p[1]}", marks=_skip_marks(*p))
                                       for p in _impl.pairs(impls)])


def _skip_marks(*impls):
    why = [r for r in (_impl.unavailable(i) for i in impls) if r]
    return [pytest.mark.skip(reason=why[0])] if why else []


@pytest.fixture
def short_tmp():
    """A short dir under /tmp: unix socket paths must stay under 107 bytes."""
    d = tempfile.mkdtemp(prefix="cf-", dir="/tmp")
    yield pathlib.Path(d)
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def reg():
    r = FakeRegistry()
    yield r
    r.close()


class Net:
    """One mesh on the fake registry and the cells in it."""

    def __init__(self, root, reg):
        self.root, self.reg, self.mesh_id = root, reg, new_mesh_id()
        self.cells = []
        reg.mesh_names[self.mesh_id] = "lab"

    def cell(self, name, impl, start=True, host=False, mesh_extra=None, **kw):
        c = Cell(self.root, name, impl, mesh={"mesh_id": self.mesh_id, "registry": self.reg.origin,
                                               **(mesh_extra or {})}, **kw)
        self.cells.append(c)
        if start:
            c.start(host=host)
        return c

    def open(self):
        """Traffic policy `open` (v0.4 §23): every pair of the mesh may message, no flows needed."""
        self.reg.set_traffic(self.mesh_id, "open")

    def registered(self, *cells, timeout=30):
        ok = wait_for(lambda: all(c.iid() for c in cells), timeout=timeout)
        assert ok, [(c.name, c.stderr()[-2000:]) for c in cells]
        return [c.iid() for c in cells]

    def grants(self, rev, bits, attended=True):
        """Access-rules mode (v0.7 §26.5): `bits` = {(sender cell, peer cell): rule bits from the sender's view}."""
        cells = {}
        for (a, b), v in bits.items():
            ia, ib = self.registered(a, b)
            cells.setdefault(ia, {"attended": attended, "peers": {}})["peers"][ib[4:]] = v
        self.reg.set_grants(self.mesh_id, {"mode": "grants", "policy_rev": rev, "cells": cells})

    def grants_ids(self, rev, bits, attended=True):
        """The same by instance ids: {(sender iid, peer iid): bits} (for cells that re-registered under a new id)."""
        cells = {}
        for (ia, ib), v in bits.items():
            cells.setdefault(ia, {"attended": attended, "peers": {}})["peers"][ib[4:]] = v
        self.reg.set_grants(self.mesh_id, {"mode": "grants", "policy_rev": rev, "cells": cells})

    def linked(self, a, b, timeout=30):
        """Both sides see the other's mirror: registered, linked, announced and allowed."""
        ok = wait_for(lambda: a.mirror(b.name) and b.mirror(a.name), timeout=timeout)
        assert ok, (a.events("ann_refused"), b.events("ann_refused"), a.stderr()[-1500:], b.stderr()[-1500:])

    def close(self):
        for c in self.cells:
            c.close()


@pytest.fixture
def net(short_tmp, reg):
    n = Net(short_tmp, reg)
    yield n
    n.close()


@pytest.fixture
def island(short_tmp):
    """Local-mode agents of one island: a shared registry dir and flows file (no mesh)."""
    made = []
    regdir = short_tmp / "reg"

    def make(name, impl, **kw):
        c = Cell(short_tmp, name, impl, island_reg=regdir, **kw)
        made.append(c)
        return c
    make.flows = short_tmp / "flows.json"
    make.reg = regdir
    yield make
    for c in made:
        c.close()
