"""CLI 0.16.0 for the mesh console (specs/mesh-registry/v0.3, plan #1730, Mesh W0 lane B1).

- `a4sx mesh pair --code <code>|- --mesh <mesh id>` (§17.12): redeems a one-time pairing code for exactly the
  key a device login stores; the code never reaches argv (after parsing), a file, the output or an error.
- `os` + `client_version` at instance registration (§17.7), with one retry without them on `400 bad_field`.
- the `--mesh` session-name rule: the intersection of the CLI's ipc names and the registry's instance names.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import stat
import sys

import pytest

from tests.test_cli_mesh_registry import (MESH, OTHER, PINNED_KEY, _run, _store_pinned, amdx, host, la,  # noqa: F401
                                          ns, out_of, reg)

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _mesh_fake_registry import FakeRegistry  # noqa: E402
from test_ipc_proxy_mesh import FAST, StubHost, ipc  # noqa: E402

CODE = "a4sx_mpc_" + "Zq3-_x" * 3 + "Abcd"          # 9 + 22 characters
assert len(CODE) == 31
REDEEM = "/meshes/precodes/redeem"
MASK = "<pairing code>"


@pytest.fixture(autouse=True)
def _no_argv_codes():
    amdx._ARGV_CODES.clear()
    yield
    amdx._ARGV_CODES.clear()


def _ok(meshes=(MESH,), **over):
    r = {"status": "ok", "token": PINNED_KEY, "token_type": "library", "token_id": "rtk_1", "scopes": ["mesh:join"],
         "meshes": list(meshes), "expires_at": "2027-01-01T00:00:00Z"}
    r.update(over)
    return 200, r


def _pair(code, mesh=MESH, **kw):
    base = dict(base=None, pinned=mesh, tier=None, rotate=False, code=code)
    base.update(kw)
    return amdx.cmd_mesh_pair(ns(**base))


def _key_path():
    return pathlib.Path(amdx._mesh_pairing_key_path("reduced", MESH))


def _everything_written(reg) -> str:
    """Every file under the test home, as one string (the key file itself excluded)."""
    out = []
    for p in reg.home.rglob("*"):
        if p.is_file() and p.name != f"{MESH}.key":
            try:
                out.append(p.read_text(errors="replace"))
            except OSError:
                pass
    return "\n".join(out)


# ---- pair --code ----------------------------------------------------------------------------------------------
def test_a_code_from_the_flag_is_redeemed_without_a_credential_and_stored_like_a_device_login(reg, capsys,
                                                                                              monkeypatch):
    reg.on("POST", REDEEM, _ok())
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "review-ring"}))
    monkeypatch.setattr(sys, "argv", ["a4sx", "mesh", "pair", "--code", CODE, "--mesh", MESH])
    sys.argv[1:] = amdx._scrub_argv_codes(sys.argv[1:])            # what main() does before argparse
    assert sys.argv == ["a4sx", "mesh", "pair", "--code", MASK, "--mesh", MESH]
    assert _pair(MASK) == 0
    red = [c for c in reg.calls if c.path == REDEEM]
    assert len(red) == 1 and red[0].auth is None                        # no credential, not even the session
    assert red[0].body["code"] == CODE and red[0].body["mesh_id"] == MESH and "label" in red[0].body
    assert not [c for c in reg.calls if c.path.startswith("/auth/cli")]  # no device login
    key = _key_path()
    assert key.read_text().strip() == PINNED_KEY and stat.S_IMODE(key.stat().st_mode) == 0o600
    meta = json.loads(key.with_suffix(".json").read_text())
    assert meta["meshes"] == [MESH] and meta["scopes"] == ["mesh:join"] and meta["tier"] == "reduced"
    assert meta["mesh_name"] == "review-ring" and "binding" not in meta
    assert amdx._mesh_reduced_key(MESH) == (str(key), "review-ring")
    out = out_of(capsys)
    assert "waits for approval" in out and "Pending" in out
    assert CODE not in out and PINNED_KEY not in out
    assert CODE not in _everything_written(reg)
    assert CODE not in " ".join(sys.argv)                              # scrubbed in this process
    assert "shell history" in out and "ps" in out                      # said once, on stderr


def test_the_sidecar_has_exactly_the_device_login_fields(reg):
    reg.on("POST", REDEEM, _ok())
    assert _pair(CODE) == 0
    by_code = set(json.loads(_key_path().with_suffix(".json").read_text()))
    assert by_code == {"v", "scopes", "token_id", "base", "created", "tier", "meshes"}


def test_code_dash_reads_one_line_from_stdin(reg, monkeypatch, capsys):
    reg.on("POST", REDEEM, _ok())
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    assert _pair("-") == 0
    assert [c.body["code"] for c in reg.calls if c.path == REDEEM] == [CODE]
    assert CODE not in out_of(capsys)


def test_code_dash_on_a_terminal_asks_with_a_hidden_prompt(reg, monkeypatch):
    reg.on("POST", REDEEM, _ok())

    class Tty(io.StringIO):
        def isatty(self):
            return True
    monkeypatch.setattr(sys, "stdin", Tty(""))
    asked = []
    monkeypatch.setattr(amdx.getpass, "getpass", lambda prompt: asked.append(prompt) or CODE)
    assert _pair("-") == 0
    assert asked and "not shown" in asked[0]


@pytest.mark.parametrize("argv,masked", [
    (["mesh", "pair", f"--code={CODE}"], ["mesh", "pair", f"--code={MASK}"]),
    (["mesh", "pair", f"--cod={CODE}"], ["mesh", "pair", f"--cod={MASK}"]),
    (["mesh", "pair", "--co", CODE], ["mesh", "pair", "--co", MASK]),
    (["mesh", "pair", "--c", "typo-not-a-code"], ["mesh", "pair", "--c", MASK]),     # any shape after --code
    (["mesh", "pair", "--mesh", MESH, "--bogus", CODE], ["mesh", "pair", "--mesh", MESH, "--bogus", MASK]),
    (["push", f"x{CODE}y"], ["push", f"x{MASK}"]),     # code-shaped anywhere; #1758: whatever follows the prefix
])
def test_every_spelling_of_a_code_is_taken_out_of_argv(argv, masked):
    assert amdx._scrub_argv_codes(argv) == masked
    assert amdx._ARGV_CODES and MASK not in amdx._ARGV_CODES


@pytest.mark.parametrize("argv", [["mesh", "pair", "--code", "-", "--mesh", MESH], ["mesh", "pair", "--code", "--mesh", MESH],
                                  ["mesh", "list", "--code", "x"], ["mesh", "pair", "--mesh", MESH, "--rotate"]])
def test_argv_without_a_code_is_left_alone(argv):
    assert amdx._scrub_argv_codes(argv) == argv and amdx._ARGV_CODES == []


def test_a_masked_value_needs_exactly_one_code(reg):
    with pytest.raises(SystemExit, match="exactly one pairing code"):
        _pair(MASK)
    assert reg.calls == []


@pytest.mark.parametrize("bad", ["a4sx_mpc_short", "a4sx_minv_" + "A" * 22, CODE + "x", "", "a4sx_mpc_" + "!" * 22])
def test_a_malformed_code_is_refused_before_any_request_and_never_echoed(reg, capsys, bad):
    with pytest.raises(SystemExit) as e:
        _pair(bad or "-") if bad else _pair_stdin_empty(reg)
    assert "isn't a pairing code" in str(e.value) and (not bad or bad not in str(e.value))
    assert not [c for c in reg.calls if c.path == REDEEM]
    assert not _key_path().exists()


def _pair_stdin_empty(reg):
    sys_stdin = sys.stdin
    sys.stdin = io.StringIO("\n")
    try:
        return _pair("-")
    finally:
        sys.stdin = sys_stdin


@pytest.mark.parametrize("mesh", [None, "review-ring", "msh_bad-id"])
def test_code_without_a_mesh_id_exits_before_any_request(reg, mesh):
    with pytest.raises(SystemExit, match="--code needs --mesh <mesh id>"):
        _pair(CODE, mesh=mesh)
    assert reg.calls == []


@pytest.mark.parametrize("answer,msg", [
    ((404, {"error": {"code": "precode_not_found", "message": "x"}}), "isn't valid: it is unknown, already used"),
    ((410, {"error": {"code": "precode_expired", "message": "x"}}), "has expired"),
    ((404, {"error": {"code": "not_found", "message": "No such route"}}), "doesn't offer pairing codes"),
    ((429, {"error": {"code": "rate_limited", "message": "slow down", "details": {"retry_after_s": 60}}}),
     "Nothing was stored"),
])
def test_refusals_store_nothing_and_are_not_retried(reg, capsys, answer, msg):
    reg.on("GET", "/meshes", (401, {"error": {"code": "auth_required", "message": "x"}}))   # meshes are on here
    reg.on("POST", REDEEM, answer)
    with pytest.raises(SystemExit) as e:
        _pair(CODE)
    assert msg in (str(e.value) + out_of(capsys))
    assert len([c for c in reg.calls if c.path == REDEEM]) == 1        # single use: never retried
    assert CODE not in str(e.value)
    assert not _key_path().exists() and not _key_path().with_suffix(".json").exists()


@pytest.mark.parametrize("reply", [
    _ok(meshes=(OTHER,))[1],                                         # a key for another mesh
    _ok(meshes=(), binding="pairing")[1],                            # a pairing-bound key
    _ok(scopes=["mesh:join", "library:read"])[1],                    # more than mesh:join
    _ok(token_type="session")[1],
])
def test_a_reply_that_is_not_a_key_pinned_to_this_mesh_is_revoked_and_not_stored(reg, reply):
    reg.on("POST", REDEEM, (200, reply))
    reg.on("POST", "/library/keys/self/revoke", (200, {"ok": True}))
    with pytest.raises(SystemExit, match="it was revoked and nothing was stored"):
        _pair(CODE)
    rv = [c for c in reg.calls if c.path == "/library/keys/self/revoke"]
    assert len(rv) == 1 and rv[0].auth == f"Bearer {PINNED_KEY}"
    assert not _key_path().exists()


def test_rotate_with_a_code_revokes_the_old_key(reg):
    _store_pinned()
    reg.on("POST", REDEEM, _ok(token="ge_read_" + "n" * 52))
    reg.on("POST", "/library/keys/self/revoke", (200, {"ok": True}))
    with pytest.raises(SystemExit, match="pass --rotate"):
        _pair(CODE)
    assert not [c for c in reg.calls if c.path == REDEEM]               # refused before the code is spent
    assert _pair(CODE, rotate=True) == 0
    rv = [c for c in reg.calls if c.path == "/library/keys/self/revoke"]
    assert [c.auth for c in rv] == [f"Bearer {PINNED_KEY}"]
    assert _key_path().read_text().strip() == "ge_read_" + "n" * 52


def test_the_parser_takes_code_and_mesh(tmp_path):
    home = tmp_path / "h"
    home.mkdir()
    helptext = " ".join(_run(home, "mesh", "pair", "--help").stdout.split())
    assert "--code" in helptext and "--mesh MESH_ID" in helptext and "stdin" in helptext
    assert "shell history" in helptext and "ps" in helptext
    for flag in ("--code", "--cod", "--co"):
        p = _run(home, "mesh", "pair", "--mesh", MESH, flag, "a4sx_mpc_tooshort")
        assert p.returncode != 0 and "isn't a pairing code" in p.stderr
        assert "a4sx_mpc_tooshort" not in p.stdout + p.stderr
    p = _run(home, "mesh", "pair", "--mesh", MESH, "--bogus", CODE)           # an argparse error never echoes it
    assert p.returncode != 0 and CODE not in p.stdout + p.stderr and MASK in p.stderr
    p = _run(home, "mesh", "pair", "--mesh", MESH, "--pinned", MESH)    # one or the other
    assert p.returncode != 0 and "not allowed with" in p.stderr


@pytest.mark.parametrize("answer,msg", [
    ((429, {"error": {"code": "too_many_tokens", "message": "x"}}), "revoke one in your browser"),
    ((429, {"error": {"code": "rate_limited", "message": "x", "details": {"retry_after_s": 60}}}), "wait a few minutes"),
])
def test_429s_get_a_friendly_line(reg, answer, msg):
    reg.on("POST", REDEEM, answer)
    with pytest.raises(SystemExit, match=msg):
        _pair(CODE)


def test_the_code_never_reaches_the_environment_of_anything(reg, monkeypatch):
    reg.on("POST", REDEEM, _ok())
    assert _pair(CODE) == 0
    assert all(CODE not in v for v in os.environ.values())


# ---- the --mesh session-name rule ---------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["alice.dev", "alice_dev", "alice-", "-alice", "Alice", "a" * 49, "a.b"])
def test_mesh_launches_refuse_names_the_registry_would_refuse(host, name):
    with pytest.raises(amdx.ConfigError, match="a mesh session's name uses only a-z, 0-9 and '-'"):
        amdx._mesh_preflight(la(agent_as=name, mesh_reduced_isolation=True), None)


def test_the_name_rule_applies_to_ipc_name_from_the_config_too(host):
    with pytest.raises(amdx.ConfigError, match=r"ipc\.name 'bob\.x'"):
        amdx._mesh_preflight(la(agent_as=None, mesh_reduced_isolation=True), {"ipc": {"name": "bob.x"}})


@pytest.mark.parametrize("name", ["alice", "a", "alice-2", "a" * 48, "0x"])
def test_valid_mesh_names_pass_the_name_rule(host, name):
    _store_pinned()
    sel = amdx._mesh_preflight(la(agent_as=name, mesh_reduced_isolation=True), None)
    assert sel["tier"] == "reduced"


def test_the_cell_rule_is_the_intersection_of_both_rules():
    import re
    server = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
    for n in ["a", "ab", "a-b", "a.b", "a_b", "a" * 48, "a" * 49, "a" * 64, "-a", "a-", "A"]:
        both = bool(amdx.IPC_NAME_RE.fullmatch(n)) and bool(server.fullmatch(n))
        assert bool(amdx.MESH_CELL_NAME_RE.fullmatch(n)) == both, n


def test_local_ipc_names_keep_dots_and_underscores():
    for n in ("alice.dev", "alice_dev", "a.b-c"):
        assert amdx._ipc_name(la(agent_as=n), None) == n


# ---- os + client_version (§17.7) ------------------------------------------------------------------------------
def test_version_is_at_least_0_16_0_and_a_semver():
    assert tuple(int(x) for x in amdx.__version__.split(".")) >= (0, 16, 0)
    assert ipc.mesh_client_version_ok(amdx.__version__)


@pytest.mark.parametrize("v,ok", [("0.16.0", True), ("1.2.3-rc.1+b5", True), ("01.2.3", False), ("1.2", False),
                                  ("1.2.3." + "x" * 30, False), ("10.0.0.1", False), (None, False), (3, False)])
def test_client_version_must_be_a_short_semver(v, ok):
    assert ipc.mesh_client_version_ok(v) is ok


def test_host_os_detects_wsl_from_the_kernel_release(tmp_path, monkeypatch):
    monkeypatch.setattr(ipc, "pf_win", lambda: False)
    monkeypatch.setattr(ipc.sys, "platform", "linux")
    f = tmp_path / "osrelease"
    f.write_text("5.15.153.1-microsoft-standard-WSL2\n")
    assert ipc.mesh_host_os(str(f)) == "wsl"
    f.write_text("4.4.0-19041-Microsoft\n")                           # WSL 1
    assert ipc.mesh_host_os(str(f)) == "wsl"
    f.write_text("6.8.0-45-generic\n")
    assert ipc.mesh_host_os(str(f)) == "linux"
    assert ipc.mesh_host_os(str(tmp_path / "missing")) == "linux"
    monkeypatch.setattr(ipc, "pf_win", lambda: True)
    assert ipc.mesh_host_os(str(f)) == "windows"
    monkeypatch.setattr(ipc, "pf_win", lambda: False)
    monkeypatch.setattr(ipc.sys, "platform", "darwin")
    assert ipc.mesh_host_os(str(f)) is None


@pytest.fixture
def freg():
    r = FakeRegistry()
    yield r
    r.close()


@pytest.fixture(autouse=True)
def _empty_xdg(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))


def _mode(freg, tmp_path, **kw):
    host = StubHost("alice")
    mc = {"mesh_id": "msh_" + "a" * 32, "tier": "reduced", "registry": freg.origin, "key": "a4sx_lib_" + "t" * 32,
          "key_root": str(tmp_path / "keys"), "agent": "alice", "listen": None, "allow_loopback": True,
          "timing": dict(FAST), "client_version": "0.16.0", "os": "wsl", **kw}
    m = ipc.MeshMode(host, mc)
    host.mesh = m
    return m


def test_registration_carries_os_and_client_version(freg, tmp_path):
    m = _mode(freg, tmp_path)
    m.register()
    assert len(freg.registrations) == 1
    body = freg.registrations[0]
    assert body["os"] == "wsl" and body["client_version"] == "0.16.0"
    assert m.iid in freg.instances                                       # the proof covered both fields


def test_a_registry_without_the_fields_gets_one_retry_without_them_then_never_again(freg, tmp_path):
    freg.client_info = False
    m = _mode(freg, tmp_path)
    m.register()
    assert [("os" in b, "client_version" in b) for b in freg.registrations] == [(True, True), (False, False)]
    assert m.client_info_refused and m.host.ev("client_info_refused") == [{"field": "client_version"}]
    assert m.iid in freg.instances
    m.register()                                                         # the downgrade holds for the session
    assert "os" not in freg.registrations[-1] and len(freg.registrations) == 3
    assert m.host.ev("client_info_refused") == [{"field": "client_version"}]


def test_only_the_os_field_is_sent_without_a_version_and_its_refusal_downgrades_too(freg, tmp_path):
    freg.client_info = False
    m = _mode(freg, tmp_path, client_version=None)
    m.register()
    assert [sorted(set(b) & {"os", "client_version"}) for b in freg.registrations] == [["os"], []]


def test_another_bad_field_is_not_retried(freg, tmp_path, monkeypatch):
    m = _mode(freg, tmp_path)
    calls = []

    def call(method, path, body=None, auth="mt", timeout=30.0):
        if path.endswith("/registration-challenge"):   # §4.3a: each registration fetches its challenge first
            return 200, {"challenge": "A" * 43}
        calls.append(body)
        e = ipc.MeshError("bad_field", "x")
        e.status, e.details = 400, {"field": "isolation"}
        raise e
    monkeypatch.setattr(m, "_call", call)
    with pytest.raises(ipc.MeshError):
        m.register()
    assert len(calls) == 1 and not m.client_info_refused


def test_a_second_refusal_is_not_retried_again(freg, tmp_path, monkeypatch):
    m = _mode(freg, tmp_path)
    calls = []

    def call(method, path, body=None, auth="mt", timeout=30.0):
        if path.endswith("/registration-challenge"):   # §4.3a: each registration fetches its challenge first
            return 200, {"challenge": "A" * 43}
        calls.append(body)
        e = ipc.MeshError("bad_field", "x")
        e.status, e.details = 400, {"field": "os"}
        raise e
    monkeypatch.setattr(m, "_call", call)
    with pytest.raises(ipc.MeshError):
        m.register()
    assert len(calls) == 2 and "os" in calls[0] and "os" not in calls[1]


def test_the_proxy_says_it_takes_the_client_version_and_the_launcher_passes_it(reg, tmp_path):
    caps = ipc.mesh_capabilities()
    assert caps["client_info"] is True
    path = str(pathlib.Path(ipc.__file__))
    key = _store_pinned()
    pre = {"mesh": {"tier": "reduced", "key": str(key), "mesh_id": MESH, "registry": "https://r.example"},
           "cfg": None, "name": "alice", "proxy_path": path}
    amdx._MESH_PROXY_CAPS.pop(path, None)
    argv, fds, _t = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    for fd in fds:
        os.close(fd)
    assert "--mesh-client-version" not in argv                         # an unasked (or older) proxy: no new flag
    assert amdx._mesh_proxy_supports(path)
    argv, fds, _t = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    for fd in fds:
        os.close(fd)
    i = argv.index("--mesh-client-version")
    assert argv[i + 1] == amdx.__version__


def test_the_proxy_run_parser_takes_the_client_version():
    src = pathlib.Path(ipc.__file__).read_text()
    assert '"--mesh-client-version"' in src


# ---- #1723: --mesh-lan-interface, a per-launch LAN opt-in -------------------------------------------------------
def test_a_lan_interface_named_on_the_launch_reaches_the_proxy(reg, tmp_path):
    import argparse as _ap
    path = str(pathlib.Path(ipc.__file__))
    key = _store_pinned()
    pre = {"mesh": {"tier": "reduced", "key": str(key), "mesh_id": MESH, "registry": "https://r.example"},
           "cfg": None, "name": "alice", "proxy_path": path, "lan_interfaces": ["Ethernet 10", "vEthernet (WSL)"]}
    amdx._MESH_PROXY_CAPS.pop(path, None)
    with pytest.raises(amdx.ConfigError, match="needs a newer ipc_proxy.py"):
        amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    assert amdx._mesh_proxy_supports(path)
    argv, fds, _t = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    for fd in fds:
        os.close(fd)
    pairs = [argv[i + 1] for i, v in enumerate(argv) if v == "--mesh-lan-interface"]
    assert pairs == ["Ethernet 10", "vEthernet (WSL)"]
    for bad in ("a,b", "", "x" * 65, "semi;colon"):
        with pytest.raises(_ap.ArgumentTypeError):
            amdx._mesh_lan_if_arg(bad)
    assert amdx.MESH_LAN_IF_RE.pattern == ipc.MESH_LAN_IF_RE.pattern


def test_the_proxy_honours_launch_named_lan_interfaces_in_reduced_isolation(tmp_path):
    host = StubHost("alice")
    mc = {"mesh_id": "msh_" + "a" * 32, "tier": "reduced", "registry": "http://127.0.0.1:9", "key": "k" * 32,
          "key_root": str(tmp_path / "keys"), "agent": "alice", "listen": None, "timing": dict(FAST),
          "site_interfaces": ["docker0"], "lan_interfaces": ("Ethernet 10",)}
    m = ipc.MeshMode(host, mc)
    assert m.site_ifs == ("Ethernet 10",)          # ipc.site_interfaces stays ignored in (c); the launch's name counts


def test_lan_interface_goes_with_mesh_and_is_capped(monkeypatch):
    import types as _t
    a = _t.SimpleNamespace(mesh=None, mesh_lan_interface=["eth1"])
    with pytest.raises(amdx.ConfigError, match="goes with --mesh"):
        amdx._ipc_preflight(a, None, "on")
    a = _t.SimpleNamespace(mesh=MESH, mesh_lan_interface=["n%d" % i for i in range(9)])
    with pytest.raises(amdx.ConfigError, match="at most 8"):
        amdx._ipc_preflight(a, None, "on")
