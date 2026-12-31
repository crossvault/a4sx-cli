"""`a4sx update` installs one exact version (#2817).

It asks GET /cli/version once, then takes the CLI, the release manifest and its signature from the immutable
/cli/<V>/ routes and checks them against V and each other, so a release landing between two requests can't mix
versions. RELEASE_FLOOR is never undercut (not with --version, not with --allow-downgrade) and nothing a server sends
moves it; the v1 manifest stays floor-free (a signed floor waits for manifest v2). A downgrade needs --allow-downgrade. Old servers (no /cli/<V>/):
the unversioned paths, with the same checks. Keys are generated here; no private key is committed."""
from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import re
import sys
import time
import types

import pytest
from tests._builders import load_python_module

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[1]
CLI_FILE = REPO / "cli" / "amdx.py"
amdx = load_python_module(CLI_FILE, "amdx_cli_update_versioned", cache=False)

KID = "a4sx-cli-release-unit"
SIB = b"#!/usr/bin/env python3\nprint('ipc proxy')\n"
SIB_SHA = hashlib.sha256(SIB).hexdigest()
INSTALLED = "0.59.170"                       # the running CLI in these tests (above RELEASE_FLOOR)
RUNNING_CELLS = "Running cells keep the previous version until they restart."
OLD_BYTES = b'# old cli\n__version__ = "0.59.170"\n'


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def other_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwk(k, test=False) -> dict:
    pub = k.public_key().public_numbers()
    i2b = lambda i: _b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))  # noqa: E731
    return {"kty": "RSA", "alg": "RS256", "n": i2b(pub.n), "e": i2b(pub.e), "test": test}


def _sign(k, manifest: bytes) -> bytes:
    return (_b64u(k.sign(amdx.release_signing_input(manifest), padding.PKCS1v15(), hashes.SHA256())) + "\n").encode()


def _cli(version: str) -> bytes:
    return f'__version__ = "{version}"\nIPC_PROXY_SHA = "{SIB_SHA}"\n'.encode()


def _manifest(cli: bytes, version: str, extra: dict | None = None) -> bytes:
    m = {"version": version, "files": {"amdx.py": hashlib.sha256(cli).hexdigest(), "ipc_proxy.py": SIB_SHA},
         "ipc_proxy_sha": SIB_SHA, "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "key_id": KID,
         "alg": "RS256"}
    m.update(extra or {})
    return amdx.release_manifest_canonical(m)


class Server:
    """A fake update server. `releases`: version -> files. `keep`: the versions /cli/<V>/ serves (default: only the
    current one, as the real server does today). `versioned=False`: an old server without /cli/<V>/ routes.
    `version_route=False`: an older one without /cli/version. `on_get`: called with each path before it is answered
    (a release can land there)."""

    def __init__(self, current: str, *, versioned=True, version_route=True, keep=None):
        self.current, self.versioned, self.version_route, self.keep = current, versioned, version_route, keep
        self.releases: dict = {}
        self.calls: list = []
        self.on_get = None

    def add(self, version, *, key=None, signed=True, cli=None, manifest=None, sig=None):
        cli = _cli(version) if cli is None else cli
        man = _manifest(cli, version) if manifest is None else manifest
        rel = {f"{amdx.CLI_NAME}.py": cli, "amdx.py": cli, "ipc_proxy.py": SIB, "release.json": man}
        if sig is not None:
            rel["release.json.sig"] = sig
        elif signed and key is not None:
            rel["release.json.sig"] = _sign(key, man)
        self.releases[version] = rel
        return self

    def http(self, method, host, path, raw=False, **kw):
        if self.on_get:
            self.on_get(self, path)
        self.calls.append(path)
        if path == "/cli/version":
            return (200, json.dumps({"cli": self.current}).encode()) if self.version_route else (404, b"{}")
        m = re.fullmatch(r"/cli/([0-9.]+)/([A-Za-z0-9_.]+)", path)
        if m:
            kept = self.keep if self.keep is not None else {self.current}
            if not self.versioned or m.group(1) not in kept or m.group(1) not in self.releases:
                return 404, b'{"error":"not_found"}'
            body = self.releases[m.group(1)].get(m.group(2))
            return (200, body) if body is not None else (404, b'{"error":"not_found"}')
        name = {"/cli/release.json": "release.json", "/cli/release.json.sig": "release.json.sig"}.get(
            path, path.rsplit("/", 1)[-1])
        body = self.releases.get(self.current, {}).get(name)
        return (200, body) if body is not None else (404, b'{"error":"not_found"}')


@pytest.fixture
def install(tmp_path, monkeypatch, key):
    d = tmp_path / "cli"
    d.mkdir()
    (d / "a4sx.py").write_bytes(OLD_BYTES)
    monkeypatch.setattr(amdx, "__file__", str(d / "a4sx.py"))
    monkeypatch.setattr(amdx, "__version__", INSTALLED)
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "collector.test"})
    monkeypatch.setattr(amdx, "_win_launcher_fix", lambda: None)
    monkeypatch.setattr(amdx, "_win_sh_launchers_ensure", lambda: False)
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {KID: _jwk(key)})
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)
    return d


def _serve(monkeypatch, srv: Server) -> Server:
    monkeypatch.setattr(amdx, "_http", srv.http)
    return srv


def _args(version=None, allow=False):
    return types.SimpleNamespace(base=None, pin_version=version, allow_downgrade=allow)


def _unchanged(install) -> bool:
    return (install / "a4sx.py").read_bytes() == OLD_BYTES and not (install / "ipc_proxy.py").exists()


def _refused(a) -> str:
    with pytest.raises(SystemExit) as e:
        amdx.cmd_update(a)
    return str(e.value.code)


@pytest.fixture(params=[False, True], ids=["warn-only", "require"])
def mode(request, monkeypatch):
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", request.param)
    return request.param


# ---- the shipped constants ------------------------------------------------------------------------------------

def test_the_floor_is_a_strict_version_no_higher_than_this_cli():
    real = load_python_module(CLI_FILE, "amdx_cli_update_versioned_real", cache=False)
    assert amdx._update_semver(real.RELEASE_FLOOR) is not None
    assert amdx._update_semver(real.RELEASE_FLOOR) <= amdx._update_semver(real.__version__)
    assert real.RELEASE_SIG_REQUIRED is True                       # require-mode is ON since CLI 1.0.0 Plan 1 Gate 1


def test_every_new_text_carries_cell01s_approval():
    src = CLI_FILE.read_text("utf-8")
    mark = "# tester-approved (cell01, 2026-12-16), verbatim — a4sx msg 563edd06\n"
    for name in ("UPDATE_TEXT_BELOW_FLOOR", "UPDATE_TEXT_DOWNGRADE", "UPDATE_TEXT_MOVED_ON", "UPDATE_TEXT_NOT_OFFERED",
                 "UPDATE_TEXT_BAD_VERSION", "UPDATE_TEXT_NO_VERSION"):
        assert f"{mark}{name} = " in src, name
    assert src.count(mark + '    p.add_argument("--version", dest="pin_version"') == 1
    assert src.count(mark + '    p.add_argument("--allow-downgrade"') == 1


def test_the_flags_reach_cmd_update(monkeypatch):
    seen = []
    for fn in ("_migrate_config", "_rewrite_legacy_base", "_rename_notice", "_set_cfg_dir"):
        monkeypatch.setattr(amdx, fn, lambda *a, **k: None)
    monkeypatch.setattr(amdx, "cmd_update", lambda a: seen.append(a) or 0)
    monkeypatch.setattr(sys, "argv", ["a4sx", "update", "--version", "1.2.3", "--allow-downgrade"])
    assert amdx.main() == 0
    assert seen[0].pin_version == "1.2.3" and seen[0].allow_downgrade is True
    monkeypatch.setattr(sys, "argv", ["a4sx", "update"])
    assert amdx.main() == 0
    assert seen[1].pin_version is None and seen[1].allow_downgrade is False


# ---- one exact version ------------------------------------------------------------------------------------------

def test_the_version_is_resolved_once_then_every_file_comes_from_its_route(install, monkeypatch, key, capsys, mode):
    srv = _serve(monkeypatch, Server("0.59.180").add("0.59.180", key=key))
    assert amdx.cmd_update(_args()) == 0
    assert srv.calls == ["/cli/version", f"/cli/0.59.180/{amdx.CLI_NAME}.py", "/cli/0.59.180/release.json",
                         "/cli/0.59.180/release.json.sig", "/cli/0.59.180/ipc_proxy.py"]
    assert (install / "a4sx.py").read_bytes() == _cli("0.59.180") and (install / "ipc_proxy.py").read_bytes() == SIB
    assert "release check passed: 0.59.180" in capsys.readouterr().err


def _land(new: str, after: str, key):
    """on_get: release `new` lands (and becomes the only version /cli/<V>/ serves) right after `after` was answered."""
    state = {"seen": False}

    def hook(srv, path):
        if state["seen"] and srv.current != new:
            srv.add(new, key=key)
            srv.current = new
        if path == after:
            state["seen"] = True
    return hook


def test_a_release_landing_between_the_requests_gives_no_mismatch(install, monkeypatch, key, capsys, mode):
    """The race: before 0.59.162 the CLI came from /cli/a4sx.py and the manifest from /cli/release.json, so a release
    in between paired 0.59.180's file with 0.59.181's manifest (file_mismatch; in require-mode a false refusal).
    Now every file names 0.59.180, so a server that still keeps it serves one consistent release."""
    srv = Server("0.59.180", keep={"0.59.180", "0.59.181"}).add("0.59.180", key=key)
    srv.on_get = _land("0.59.181", "/cli/version", key)
    _serve(monkeypatch, srv)
    assert amdx.cmd_update(_args()) == 0
    assert (install / "a4sx.py").read_bytes() == _cli("0.59.180")
    err = capsys.readouterr().err
    assert "release check passed: 0.59.180" in err and "doesn't match" not in err
    assert not any(c.startswith("/cli/0.59.181/") or c in ("/cli/a4sx.py", "/cli/release.json") for c in srv.calls)


@pytest.mark.parametrize("after", ["/cli/version", f"/cli/0.59.180/{amdx.CLI_NAME}.py",
                                   "/cli/0.59.180/release.json"])
def test_a_server_that_moved_on_meanwhile_says_run_it_again(install, monkeypatch, key, mode, after):
    """/cli/<V>/ serves only the current version today, so a release landing mid-update makes
    the next /cli/<V>/ file a 404: a plain "run it again", never a verification error, and nothing is changed."""
    srv = Server("0.59.180").add("0.59.180", key=key)
    srv.on_get = _land("0.59.181", after, key)
    _serve(monkeypatch, srv)
    text = _refused(_args())
    assert text == amdx.UPDATE_TEXT_MOVED_ON.format(prog="a4sx", base="session-exchange.com", new="0.59.180")
    assert text == ("a4sx: update stopped: another version was published on session-exchange.com while a4sx 0.59.180 "
                    "was being downloaded. Nothing was changed. Run `a4sx update` again.")
    assert _unchanged(install)


def test_a_file_of_another_version_at_a_versioned_route_is_refused(install, monkeypatch, key, mode):
    srv = Server("0.59.180").add("0.59.180", key=key, cli=_cli("0.59.181"))
    _serve(monkeypatch, srv)
    assert "another version was published" in _refused(_args())
    assert _unchanged(install)


def test_a_manifest_for_another_version_is_refused(install, monkeypatch, key, mode):
    """Signed and valid, but for 0.59.181, served next to 0.59.180's CLI: refused before any signature check."""
    other = _manifest(_cli("0.59.181"), "0.59.181")
    srv = Server("0.59.180").add("0.59.180", manifest=other, sig=_sign(key, other))
    _serve(monkeypatch, srv)
    assert "another version was published" in _refused(_args())
    assert _unchanged(install)


# ---- --version and downgrades -------------------------------------------------------------------------------

def test_version_installs_that_exact_version(install, monkeypatch, key, capsys):
    srv = _serve(monkeypatch, Server("0.59.182", keep={"0.59.181", "0.59.182"}).add("0.59.181", key=key)
                 .add("0.59.182", key=key))
    assert amdx.cmd_update(_args("0.59.181")) == 0
    assert (install / "a4sx.py").read_bytes() == _cli("0.59.181")
    assert f"/cli/0.59.181/{amdx.CLI_NAME}.py" in srv.calls and f"/cli/0.59.182/{amdx.CLI_NAME}.py" not in srv.calls
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("a4sx updated: 0.59.170 -> 0.59.181") and out[1:] == [
        RUNNING_CELLS, "To go back: a4sx update --version 0.59.170 --allow-downgrade"]


def test_python_and_go_say_the_same_about_running_cells():
    go = (REPO / "ipcproxy-go" / "internal" / "cli" / "texts_gen.go").read_text("utf-8")
    done = re.search(r'^const UpdateTextDone = "(.*)"$', go, re.M).group(1)
    assert amdx.UPDATE_TEXT_RUNNING_CELLS == RUNNING_CELLS and done.endswith(" at {exe}. " + RUNNING_CELLS)


def test_a_version_the_server_does_not_offer_is_a_plain_failure(install, monkeypatch, key, mode):
    _serve(monkeypatch, Server("0.59.182").add("0.59.182", key=key))
    assert _refused(_args("0.59.181")) == ("a4sx: update failed: session-exchange.com doesn't offer a4sx 0.59.181. "
                                           "Nothing was changed: a4sx 0.59.170 stays installed.")
    assert _unchanged(install)


@pytest.mark.parametrize("given", ["1.2", "v1.2.3", "01.2.3", "1.2.3-rc1", "latest"])
def test_a_malformed_version_is_refused_before_any_request(install, monkeypatch, given):
    srv = _serve(monkeypatch, Server("0.59.182"))
    assert _refused(_args(given)) == f"a4sx: --version takes a version like 1.2.3, not {given}. Nothing was changed."
    assert srv.calls == [] and _unchanged(install)


@pytest.mark.parametrize("pinned", [False, True])
def test_a_downgrade_without_the_flag_is_refused_before_any_download(install, monkeypatch, key, mode, pinned):
    srv = _serve(monkeypatch, Server("0.59.165").add("0.59.165", key=key))
    text = _refused(_args("0.59.165" if pinned else None))
    assert text == ("a4sx: update refused: 0.59.165 is older than the installed a4sx 0.59.170. To install an older "
                    "version on purpose, run the same command with --allow-downgrade. Nothing was changed.")
    assert srv.calls == ["/cli/version"] and _unchanged(install)


def test_a_downgrade_with_the_flag_installs_and_passes_the_signed_check(install, monkeypatch, key, capsys, mode):
    _serve(monkeypatch, Server("0.59.165").add("0.59.165", key=key))
    assert amdx.cmd_update(_args("0.59.165", allow=True)) == 0
    assert (install / "a4sx.py").read_bytes() == _cli("0.59.165")
    err = capsys.readouterr().err
    assert "release check passed: 0.59.165" in err and "older than" not in err


def test_the_same_version_again_is_no_downgrade(install, monkeypatch, key, capsys):
    _serve(monkeypatch, Server(INSTALLED).add(INSTALLED, key=key))
    assert amdx.cmd_update(_args()) == 0
    out = capsys.readouterr().out
    assert f"a4sx is already up to date ({INSTALLED})" in out
    assert "updated:" not in out
    assert "Running cells" not in out     # already up to date: nothing to restart for


def test_a_downgrade_from_an_old_server_is_refused_after_the_download(install, monkeypatch, key, mode):
    """No /cli/version at all: the version is only known from the downloaded bytes; nothing is written."""
    _serve(monkeypatch, Server("0.59.165", version_route=False).add("0.59.165", key=key))
    assert "is older than the installed a4sx 0.59.170" in _refused(_args())
    assert _unchanged(install)


# ---- the floor ---------------------------------------------------------------------------------------------------

def _below_floor() -> str:
    x, y, z = amdx._update_semver(amdx.RELEASE_FLOOR)
    return f"{x}.{y}.{z - 1}" if z else f"{x}.{y - 1}.999"


@pytest.mark.parametrize("pinned", [False, True])
def test_below_the_floor_is_refused_even_with_allow_downgrade(install, monkeypatch, key, mode, pinned):
    low = _below_floor()
    srv = _serve(monkeypatch, Server(low).add(low, key=key))
    text = _refused(_args(low if pinned else None, allow=True))
    assert text == (f"a4sx: update refused: {low} is older than {amdx.RELEASE_FLOOR}, the oldest version this a4sx "
                    "installs, even with --allow-downgrade. Nothing was changed: a4sx 0.59.170 stays installed.")
    assert not any("/a4sx.py" in c or "/amdx.py" in c for c in srv.calls)        # refused before any download
    assert _unchanged(install)


def test_an_old_server_below_the_floor_is_refused_after_the_download(install, monkeypatch, key, mode):
    low = _below_floor()
    _serve(monkeypatch, Server(low, version_route=False).add(low, key=key))
    assert "the oldest version this a4sx installs" in _refused(_args(allow=True))
    assert _unchanged(install)


def test_a_cli_that_names_no_version_is_refused(install, monkeypatch, key, mode):
    srv = Server("0.59.180", version_route=False).add("0.59.180", key=key)
    srv.releases["0.59.180"][f"{amdx.CLI_NAME}.py"] = b"print('no version here')\n"
    _serve(monkeypatch, srv)
    assert _refused(_args()) == ("a4sx: update refused: the downloaded a4sx doesn't say which version it is. Nothing "
                                 "was changed: a4sx 0.59.170 stays installed.")
    assert _unchanged(install)


def test_a_v1_manifest_stays_floor_free():
    """Compatibility: v1 parsers refuse unknown fields, so `floor` never goes into v1 release.json. A v1
    manifest without it parses (as it does for every installed CLI); one with it is still not v1."""
    cli = _cli("0.59.190")
    m = amdx.release_manifest_parse(_manifest(cli, "0.59.190"))
    assert m is not None and "floor" not in m
    assert amdx.release_manifest_parse(_manifest(cli, "0.59.190", {"floor": "0.59.185"})) is None
    assert not hasattr(amdx, "release_floor") and not hasattr(amdx, "_release_signed_floor")


def test_a_floor_field_from_the_server_never_moves_the_floor(install, monkeypatch, key):
    """A server that adds a (higher) floor to the v1 manifest, even signed: not v1, so warn-only warns and installs;
    require-mode refuses; the floor stays RELEASE_FLOOR."""
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", False)
    man = _manifest(_cli("0.59.180"), "0.59.180", {"floor": "0.59.180"})
    _serve(monkeypatch, Server("0.59.180").add("0.59.180", manifest=man, sig=_sign(key, man)))
    assert amdx.cmd_update(_args()) == 0
    assert (install / "a4sx.py").read_bytes() == _cli("0.59.180")


# ---- require-mode fails closed on the versioned path --------------------------------------------------------------

def _bad(name, key, other_key, srv: Server):
    v = "0.59.180"
    cli = _cli(v)
    man = _manifest(cli, v)
    if name == "missing_sig":
        srv.add(v, signed=False)
    elif name == "missing_manifest":
        srv.add(v, signed=False)
        del srv.releases[v]["release.json"]
    elif name == "bad_signature":
        srv.add(v, manifest=man, sig=_sign(other_key, man))
    elif name == "unsigned_summary":   # what the server serves at /cli/<V>/release.json while nothing is signed
        summary = json.dumps({"version": v, "files": {"amdx.py": hashlib.sha256(cli).hexdigest(),
                                                       "ipc_proxy.py": SIB_SHA}, "ipc_proxy_sha": SIB_SHA},
                             sort_keys=True, separators=(",", ":")).encode()
        srv.add(v, manifest=summary, signed=False)
    elif name == "file_mismatch":
        evil = cli + b"# evil\n"
        srv.add(v, cli=evil, manifest=man, sig=_sign(key, man))
    else:
        raise AssertionError(name)


@pytest.mark.parametrize("name", ["missing_sig", "missing_manifest", "bad_signature", "unsigned_summary",
                                  "file_mismatch"])
def test_require_mode_refuses_each_problem_and_warn_only_installs(install, monkeypatch, key, other_key, capsys, name):
    srv = Server("0.59.180")
    _bad(name, key, other_key, srv)
    _serve(monkeypatch, srv)
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", True)
    text = _refused(_args())
    assert text.startswith("a4sx: update refused (") and text.endswith("Nothing was changed: a4sx 0.59.170 stays "
                                                                       "installed.")
    assert _unchanged(install) and "/cli/0.59.180/ipc_proxy.py" not in srv.calls
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", False)
    assert amdx.cmd_update(_args()) == 0
    assert "NOT verified" in capsys.readouterr().err


def test_require_mode_refuses_a_test_key_on_the_versioned_path(install, monkeypatch, key):
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {KID: _jwk(key, test=True)})
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", True)
    _serve(monkeypatch, Server("0.59.180").add("0.59.180", key=key))
    assert "signed with the TEST key" in _refused(_args())
    assert _unchanged(install)


# ---- old servers ----------------------------------------------------------------------------------------------------

def test_an_old_server_without_versioned_routes_falls_back_with_the_same_checks(install, monkeypatch, key, capsys,
                                                                                 mode):
    """A 404 on /cli/<V>/ while /cli/version still names V: an older server. Falling back to the unversioned paths
    is safe: the downloaded CLI must still be V, the floor and downgrade rules hold, and the signed check (require-
    mode) still decides; the race only comes back as a refusal, never as other bytes accepted."""
    srv = _serve(monkeypatch, Server("0.59.180", versioned=False).add("0.59.180", key=key))
    assert amdx.cmd_update(_args()) == 0
    assert srv.calls[:4] == ["/cli/version", f"/cli/0.59.180/{amdx.CLI_NAME}.py", "/cli/version",
                             f"/cli/{amdx.CLI_NAME}.py"]
    assert "/cli/release.json" in srv.calls
    assert "release check passed: 0.59.180" in capsys.readouterr().err


def test_an_old_server_fallback_still_fails_closed_in_require_mode(install, monkeypatch, key):
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", True)
    _serve(monkeypatch, Server("0.59.180", versioned=False).add("0.59.180", signed=False))
    assert "no signed release manifest was served" in _refused(_args())
    assert _unchanged(install)


def test_an_old_server_fallback_that_serves_another_version_is_refused(install, monkeypatch, key, mode):
    srv = Server("0.59.180", versioned=False).add("0.59.180", key=key)
    srv.releases["0.59.180"][f"{amdx.CLI_NAME}.py"] = _cli("0.59.181")
    _serve(monkeypatch, srv)
    assert "another version was published" in _refused(_args())
    assert _unchanged(install)


def test_an_old_server_cannot_serve_a_pinned_version_other_than_its_current(install, monkeypatch, key, mode):
    _serve(monkeypatch, Server("0.59.182", versioned=False).add("0.59.182", key=key))
    assert "doesn't offer a4sx 0.59.181" in _refused(_args("0.59.181"))
    assert _unchanged(install)


@pytest.mark.parametrize("with_manifest", [False, True])
def test_another_versions_whole_release_at_the_asked_route_is_refused(install, monkeypatch, key, mode, with_manifest):
    """/cli/0.59.180/ serves 0.59.181's CLI with 0.59.181's own validly signed manifest (or none): consistent with each
    other, but not the version asked for, so refused (mutant M3: the CLI-vs-asked-version check alone catches it)."""
    other = _cli("0.59.181")
    man = _manifest(other, "0.59.181")
    srv = Server("0.59.180").add("0.59.180", cli=other, manifest=man, sig=_sign(key, man))
    if not with_manifest:
        del srv.releases["0.59.180"]["release.json"], srv.releases["0.59.180"]["release.json.sig"]
    _serve(monkeypatch, srv)
    assert "another version was published" in _refused(_args())
    assert _unchanged(install)


@pytest.mark.parametrize("hostile", ["0.59.170/../../x", "0.59.170%2Fx", "0.59.170\nx", "0.059.170", "00.59.170", "",
                                     " 0.59.170", "0.59.170 ", None, 59170, ["0.59.170"]])
def test_a_hostile_server_version_never_reaches_a_url(install, monkeypatch, key, hostile):
    """Review P3: /cli/version's answer is used only when it is a strict X.Y.Z; anything else counts as "no version"
    (an old server: the unversioned paths, with the same checks), so no /cli/<...>/ URL is ever built from it."""
    srv = Server("0.59.180").add("0.59.180", key=key)
    real = srv.http

    def http(method, host, path, raw=False, **kw):
        if path == "/cli/version":
            srv.calls.append(path)
            return 200, json.dumps({"cli": hostile}).encode()
        return real(method, host, path, raw=raw, **kw)
    monkeypatch.setattr(amdx, "_http", http)
    assert amdx._update_resolve("collector.test") is None
    amdx.cmd_update(_args())
    unversioned = {"/cli/version", f"/cli/{amdx.CLI_NAME}.py", "/cli/amdx.py", "/cli/release.json",
                   "/cli/release.json.sig", "/cli/ipc_proxy.py"}
    assert set(srv.calls) <= unversioned, srv.calls


def test_the_version_request_asks_caches_not_to_answer(install, monkeypatch, key):
    """Review P3: after a release a shared proxy or CDN must not hand out the old version for minutes."""
    seen = {}
    srv = Server("0.59.180").add("0.59.180", key=key)
    real = srv.http

    def http(method, host, path, raw=False, **kw):
        seen.setdefault(path, kw.get("headers") or {})
        return real(method, host, path, raw=raw, **kw)
    monkeypatch.setattr(amdx, "_http", http)
    assert amdx.cmd_update(_args()) == 0
    assert seen["/cli/version"] == {"cache-control": "no-cache", "pragma": "no-cache"}
