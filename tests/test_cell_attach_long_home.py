"""`cell attach` with a home folder whose path is too long for the cell's sockets: said before anything is asked for,
written or opened in the browser, with the limit the proxy's start checks (103 bytes on macOS, 107 elsewhere)."""
from __future__ import annotations

import json
import os
import pathlib
import sys
import types

import pytest

from tests import _short_tmp
from tests.cli_contract import ClaudeHost, StubRegistryServer, reap_claim_pollers
from tests.test_cc_attach_cli import (  # noqa: F401
    IID, MESH, SECRET, USER_CODE, CLM, _attach, _claim_posts, _claim_server, _empty_xdg, _host_name, _store_cell, amdx,
    cca, host, reg)
from tests.test_cli_go_m2b_attach import env, go_bin, py_bin  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the state folder isn't below HOME there")
LIMITS = [(103, 33), (107, 37)]   # the system's limit and the longest home folder that fits


def _home(n: int) -> pathlib.Path:
    """A new home folder whose path has exactly `n` bytes."""
    d = _short_tmp.short_tmp()
    if len(d) + 2 > n:
        pytest.skip(f"the temp folder's path is too long for a home of {n} bytes")
    p = pathlib.Path(d) / ("h" * (n - len(d) - 1))
    p.mkdir(mode=0o700)
    assert len(os.fsencode(str(p))) == n
    return p


def _use(monkeypatch, limit: int, n: int) -> pathlib.Path:
    h = _home(n)
    monkeypatch.setattr(amdx, "_deploy_sock_path_max", lambda: limit)
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    return h


@pytest.mark.parametrize("limit,fits", LIMITS)
def test_at_the_limit_a_claim_starts(cca, capsys, monkeypatch, limit, fits):  # noqa: F811
    _claim_server(cca.reg, (200, {"status": "pending"}))
    _use(monkeypatch, limit, fits)
    rc, doc, _out, _err = _attach(capsys, mesh=MESH)
    assert rc == 0 and doc["state"] == "approve_in_browser" and len(_claim_posts(cca.reg)) == 1


@pytest.mark.parametrize("kw", [{"mesh": MESH}, {}, {"join": "-"}, {"agent_as": "bob"}], ids=str)
@pytest.mark.parametrize("limit,fits", LIMITS)
def test_one_byte_over_is_said_before_anything(cca, capsys, monkeypatch, limit, fits, kw):  # noqa: F811
    _claim_server(cca.reg, (200, {"status": "pending"}))
    h = _use(monkeypatch, limit, fits + 1)

    def never(*_a):
        raise AssertionError("the invite was read")
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=types.SimpleNamespace(read=never, readline=never),
                                                            read=never, readline=never, isatty=lambda: False))
    rc, doc, _out, _err = _attach(capsys, **kw)
    assert rc == 1 and doc["state"] == "failed" and len(doc["say"]) == 1
    text = doc["say"][0]
    assert str(h / ".local" / "state") in text and "XDG_STATE_HOME" in text and "cell name" not in text
    assert f"({fits + 14} bytes, at most {fits + 13})" in text
    assert cca.reg.calls == [] and cca.spawned == [] and cca.started == [] and list(h.iterdir()) == []


@pytest.mark.parametrize("over", [0, 1])
@pytest.mark.parametrize("limit,fits", LIMITS)
def test_the_check_at_the_start_has_the_same_limit(host, monkeypatch, limit, fits, over):  # noqa: F811
    _use(monkeypatch, limit, fits + over)
    long = amdx._cell_attach_too_long()
    assert (long is not None) == bool(over)
    d = amdx._cell_attach_proxy_dir(IID)
    assert (amdx._proxy_dir_too_long(d) is not None) == bool(over)
    monkeypatch.setattr(amdx, "_cell_attach_proxy_pre", lambda e: {"name": "bob", "proxy_path": "/nowhere"})

    def prepared(*_a):
        raise amdx.ConfigError("prepared")
    monkeypatch.setattr(amdx, "_deploy_proxy_prepare", prepared)
    with pytest.raises(amdx.ConfigError) as e:
        amdx._cell_attach_proxy_argv({"instance_id": IID})
    assert str(e.value) == (long if over else "prepared")


def test_a_short_state_folder_is_the_way_out(cca, capsys, monkeypatch):  # noqa: F811
    _claim_server(cca.reg, (200, {"status": "pending"}))
    _use(monkeypatch, 107, 60)
    assert _attach(capsys, mesh=MESH)[0] == 1
    monkeypatch.setenv("XDG_STATE_HOME", _short_tmp.short_tmp())
    rc, doc, _out, _err = _attach(capsys, mesh=MESH)
    assert rc == 0 and doc["state"] == "approve_in_browser"


def test_a_short_link_to_a_long_folder_is_refused_and_a_long_link_to_a_short_one_is_not(host, monkeypatch):  # noqa: F811
    h = _use(monkeypatch, 107, 60)
    link = pathlib.Path(_short_tmp.short_tmp()) / "s"
    link.symlink_to(h)
    monkeypatch.setenv("XDG_STATE_HOME", str(link))   # the proxy resolves it and would refuse to start
    text = amdx._cell_attach_too_long()
    assert str(h) in text and "A link to this folder doesn't help." in text
    back = h / "s"
    back.symlink_to(_short_tmp.short_tmp())
    monkeypatch.setenv("XDG_STATE_HOME", str(back))
    assert amdx._cell_attach_too_long() is None


def test_from_a_terminal_a_bound_cells_restart_says_it_too(cca, capsys, monkeypatch):  # noqa: F811
    _store_cell("reviewer", iid=IID)
    assert _attach(capsys, agent_as="reviewer")[0] == 0
    cca.started.clear()
    monkeypatch.setattr(amdx, "_cca_host", lambda: None)
    monkeypatch.setattr(amdx, "_deploy_sock_path_max", lambda: 60)
    rc, doc, _out, _err = _attach(capsys, agent_as="reviewer")
    assert rc == 1 and doc["say"] == [amdx._cell_attach_too_long()] and cca.started == []


def test_python_and_go_say_the_same_at_this_systems_limit(env, monkeypatch, py_bin, go_bin):  # noqa: F811
    limit = 103 if sys.platform == "darwin" else 107
    fits = dict(LIMITS)[limit]
    said = {}
    for impl, binary in (("python", py_bin), ("go", go_bin)):
        monkeypatch.setenv("A4SX_CLI_IMPL", impl)
        monkeypatch.setenv("A4SX_CLI_BIN", binary)
        for over in (0, 1, "link"):
            h = _home(fits + (1 if over else 0))
            state = None
            if over == "link":
                (h / "st").mkdir()
                (h / "st" / ("x" * 20)).mkdir()
                state = str(pathlib.Path(_short_tmp.short_tmp()) / "s")
                os.symlink(h / "st" / ("x" * 20), state)
            with StubRegistryServer() as srv, ClaudeHost(env, f"{impl}{over}") as hst:
                srv.on("POST", "/meshes/cells/claim", lambda _r: (201, {
                    "claim_id": CLM, "user_code": USER_CODE, "poll_secret": SECRET, "expires_in": 600}))
                srv.on("GET", "/meshes/cells/claim/.*", lambda _r: (200, {"status": "pending"}))
                try:
                    r = hst.run(["cell", "attach", "--mesh", MESH, "--json"], env={
                        "A4SX_BASE": srv.base, "HOME": str(h), "XDG_STATE_HOME": state})
                    doc = json.loads(r.stdout)
                    asked = [c for c in srv.snapshot_calls() if c.method == "POST"]
                    if over:
                        assert r.returncode == 1 and asked == [] and not (h / ".local").exists(), r.stdout
                        said[impl, over] = doc["say"][0].replace(str(h), "HOME")
                    else:
                        assert doc["state"] == "approve_in_browser" and len(asked) == 1, r.stdout + r.stderr
                finally:
                    reap_claim_pollers(h / ".local" / "state" / "a4sx" / "attach")
    for over in (1, "link"):
        assert said["python", over] == said["go", over]
