"""#2803 C.3: a cell's attended capability comes from its harness, decided where the
`accept` inbound hint is (_ipc_launch_hint_detail / _ipc_launch_mode). Grok, Codex and agy have no inbound prompt: a
message they are given is a turn at once, so the launch mode they mint says `auto_allow_ipc` (the proxy counts them
unattended, mesh_launch_unattended) — unless the ipc-proxy holds every peer message for the person first
(--hold-for-approval), the gate that makes a Claude Code cell under the hold attended today.

Through the real launch (amdx._ipc_launch, the real _mesh_launch_parts and the real proxy's capabilities) for a
mesh cell: the `--mesh-launch-mode` the proxy is started with, and what the proxy makes of it."""
from __future__ import annotations

import os
import pathlib
import sys

import pytest

from tests.test_local_mode_p2_launch import amdx, env  # noqa: F401
from tests.test_cli_mesh_cell_first import ipc, host, reg, MESH, _store_cell  # noqa: F401,E402

ATTENDED = "permission_bypass=0,auto_allow_ipc=0"
UNATTENDED = "permission_bypass=0,auto_allow_ipc=1"


@pytest.fixture(autouse=True)
def _no_grok_launch_left():
    amdx._GROK_LAUNCH[0] = False
    yield
    amdx._GROK_LAUNCH[0] = False


def _mesh():
    key = _store_cell()
    return {"tier": "reduced", "key": str(key), "mesh_id": MESH, "registry": "https://r.example",
            "cell": amdx._mesh_find_cell("reviewer", None)}


def _pre(harness, tmp, hold=False):
    path = str(pathlib.Path(ipc.__file__))
    amdx._mesh_proxy_supports(path)                                   # the real proxy's capabilities
    pre = {"name": "reviewer", "island": "isl", "mesh": _mesh(), "proxy_path": path, "sandbox": False,
           "config_path": None, "cfg": None, "rate": {}, "auto_allow": None, "harness": harness,
           "person_hold": hold}
    if harness == "grok":
        home = amdx._grok_overlay("reviewer")
        amdx._grok_write_overlay(home)
        auth = tmp / "auth.json"
        auth.write_text("{}")
        pre.update(grok_bin="/opt/grok/grok", grok_home=home, grok_auth=str(auth))
    elif harness == "codex":
        pre.update(codex_bin="/opt/codex/codex", codex_model=None)
    return pre


def _launch(pre, argv, monkeypatch, port=None, secret=None):
    seen = {}

    def supervise(hargv, cenv, proxy_argv, proxy_env, **kw):
        seen["proxy_argv"] = list(proxy_argv)
        return 0
    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    monkeypatch.setattr(amdx, "_grok_leader_kill", lambda exe, home: None)
    monkeypatch.setattr(amdx, "_CODEX_PREFLIGHT_VER", {"/opt/codex/codex": (0, 172, 0)})
    assert amdx._ipc_launch(pre, argv, {"PATH": "/bin"}, port, secret, "upkey") == 0
    pa = seen["proxy_argv"]
    for fd in [int(pa[i + 1]) for i, a in enumerate(pa) if a == "--mesh-key-fd"]:
        try:
            os.close(fd)
        except OSError:
            pass
    return pa


def _minted(pa):
    assert "--mesh-launch-mode" in pa, "the launcher must say how the cell was started"
    return pa[pa.index("--mesh-launch-mode") + 1]


def _proxy_counts_unattended(value):
    """What the proxy makes of the flag: its parser, then §26.7's rule."""
    launch = dict(kv.split("=") for kv in value.split(","))
    return ipc.mesh_launch_unattended({k: bool(int(v)) for k, v in launch.items()})


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="mesh cell launch fixtures: Linux")
def test_a_grok_cell_mints_unattended(host, env, monkeypatch):
    pa = _launch(_pre("grok", env["tmp"]), ["/opt/grok/grok"], monkeypatch)
    assert pa[pa.index("--harness-kind") + 1] == "grok"
    assert _minted(pa) == UNATTENDED and _proxy_counts_unattended(_minted(pa))


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="mesh cell launch fixtures: Linux")
def test_a_codex_cell_mints_unattended(host, env, monkeypatch):
    runner = [sys.executable, "-I", os.path.realpath(amdx.__file__), amdx.CODEX_CELL_RUN_CMD]
    pa = _launch(_pre("codex", env["tmp"]), runner, monkeypatch, port=4242, secret="s3cret")
    assert pa[pa.index("--harness-kind") + 1] == "codex"
    assert _minted(pa) == UNATTENDED and _proxy_counts_unattended(_minted(pa))


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="mesh cell launch fixtures: Linux")
def test_a_grok_cell_with_the_person_hold_mints_attended(host, env, monkeypatch):
    """The person hold is a real gate: the proxy holds every peer message before Grok sees anything, and releases
    one only on the person's decision in `a4sx mesh held` (caller-checked against Grok's process tree), as for a
    Claude Code cell under the hold."""
    pa = _launch(_pre("grok", env["tmp"], hold=True), ["/opt/grok/grok"], monkeypatch)
    assert "--hold-for-approval" in pa
    assert _minted(pa) == ATTENDED and not _proxy_counts_unattended(_minted(pa))


@pytest.mark.parametrize("harness,held,want", [
    ("grok", False, True), ("codex", False, True), ("agy", False, True), ("browser", False, True),
    ("grok", True, False), ("claude-code", False, False), (None, False, False), ("claude-code", True, False)])
def test_the_rule_where_the_accept_hint_is_decided(harness, held, want, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(amdx, "_mesh_managed_settings_paths", lambda: [])
    monkeypatch.setattr(amdx, "_user_claude_dir", lambda: str(tmp_path / "no-claude"))
    mode = amdx._ipc_launch_mode([], None, held, harness)
    assert mode == {"permission_bypass": False, "auto_allow_ipc": want}
    if (harness or "claude-code") != "claude-code":                   # the hint the same place gives: accept
        assert amdx._ipc_launch_hint_detail([], None, held, harness=harness) == ("accept", "harness")
