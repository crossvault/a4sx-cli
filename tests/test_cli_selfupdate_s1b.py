"""Cell self-update S1b (a4sx-protocol §43.3, §43.7 step 3): fetch, verify and
stage. Signed-only on this path whatever RELEASE_SIG_REQUIRED says, never a TEST key, every file hashed against the
manifest, strict §43.1 SemVer order, the 10-minute bound, each release_check verdict mapped to its §43.10 code, and a
new copy (S1a layout) only after everything passed. Keys are generated here; no private key is committed."""
from __future__ import annotations

import ast
import base64
import hashlib
import io
import threading
import urllib.error
import urllib.parse
import json
import os
import pathlib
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
amdx = load_python_module(CLI_FILE, "amdx_cli_selfupdate_s1b", cache=False)

KID = "a4sx-cli-release-unit"
SIB = b"#!/usr/bin/env python3\nprint('ipc proxy')\n"
SIB_SHA = hashlib.sha256(SIB).hexdigest()
CUR = "0.59.170"
NEW = "0.59.171"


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


def _cli(version: str, sib_sha: str = SIB_SHA) -> bytes:
    return f'__version__ = "{version}"\nIPC_PROXY_SHA = "{sib_sha}"\n'.encode()


def _manifest(cli: bytes, version: str, extra: dict | None = None, kid: str = KID) -> bytes:
    m = {"version": version, "files": {"amdx.py": hashlib.sha256(cli).hexdigest(), "ipc_proxy.py": SIB_SHA},
         "ipc_proxy_sha": SIB_SHA, "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "key_id": kid,
         "alg": "RS256"}
    m.update(extra or {})
    return amdx.release_manifest_canonical(m)


def _sign(k, manifest: bytes, domain: bool = True) -> bytes:
    data = amdx.release_signing_input(manifest) if domain else manifest
    return (_b64u(k.sign(data, padding.PKCS1v15(), hashes.SHA256())) + "\n").encode()


class Origin:
    """The cell's release origin: path -> (status, body); records every request (base, path, timeout)."""

    def __init__(self):
        self.files, self.asked, self.latest = {}, [], None

    def release(self, k, version, cli=None, sib=SIB, manifest=None, sig=None, at=None):
        at = at or version
        cli = _cli(version) if cli is None else cli
        manifest = _manifest(cli, version) if manifest is None else manifest
        self.files.update({f"/cli/{at}/release.json": manifest,
                           f"/cli/{at}/release.json.sig": _sign(k, manifest) if sig is None else sig,
                           f"/cli/{at}/a4sx.py": cli, f"/cli/{at}/ipc_proxy.py": sib})
        return self

    def http(self, method, base, path, raw=False, timeout=120, max_bytes=None, **k):
        self.asked.append((base, path, timeout))
        if path == "/cli/version":
            return (200, json.dumps({"cli": self.latest}).encode()) if self.latest else (404, b"")
        body = self.files.get(path)
        return (200, body) if body is not None else (404, b"")

    def open(self, req, timeout):
        """Stands in for _http_open (what _su_fetch uses): a 200 answer, or the HTTPError urllib raises."""
        u = urllib.parse.urlsplit(req.full_url)
        st, body = self.http("GET", u.netloc, u.path, timeout=timeout)
        if st != 200:
            raise urllib.error.HTTPError(req.full_url, st, "Not Found", {}, None)
        return Resp(body)


class Resp:
    def __init__(self, body):
        self.status, self._b = 200, io.BytesIO(body)

    def read1(self, n):
        return self._b.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def cell(monkeypatch, tmp_path, key):
    """A temp home, the test key trusted, a cell pinned to a copy of CUR, and an origin."""
    monkeypatch.setattr(sys, "platform", "linux")
    for var, sub in (("XDG_DATA_HOME", "data"), ("XDG_STATE_HOME", "state"), ("XDG_CACHE_HOME", "cache")):
        (tmp_path / sub).mkdir()
        monkeypatch.setenv(var, str(tmp_path / sub))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("A4SX_BASE", "releases.example")
    monkeypatch.delenv("AGENT_MDX_BASE", raising=False)
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {KID: _jwk(key)})
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", False)       # warn-only for `a4sx update`: never here
    root = tmp_path / "data" / "a4sx"
    run = amdx._su_new_copy(str(root), CUR, {"a4sx.py": _cli(CUR), "ipc_proxy.py": SIB}, "manual")
    amdx._su_pin_init("cell01", run)
    o = Origin()
    monkeypatch.setattr(amdx, "_http", o.http)
    monkeypatch.setattr(amdx, "_http_open", o.open)
    return types.SimpleNamespace(root=root, run=run, origin=o, tmp=tmp_path)


def _copies(c):
    return sorted(p.name for p in (c.root / "copies").iterdir())


def _refused(c, code, target=NEW, source="cell-local"):
    before = (_copies(c), pathlib.Path(amdx._su_pin_path("cell01")).read_bytes())
    got = amdx._su_stage("cell01", target, source)
    # up_to_date names the current version; downgrade_refused (S1c, text 7) the lower one
    assert got == {"ok": False, "err": code} or (code in ("up_to_date", "downgrade_refused") and got["err"] == code), got
    assert (_copies(c), pathlib.Path(amdx._su_pin_path("cell01")).read_bytes()) == before   # nothing written
    return got


# --- staged ------------------------------------------------------------------------------------------------------

def test_a_verified_release_is_staged_into_a_new_copy_that_matches_its_hashes(cell, key):
    cell.origin.release(key, NEW)
    pin_before = amdx._su_pin_read("cell01")[1]
    got = amdx._su_stage("cell01", NEW, "cell-local")
    assert got["ok"] and got["state"] == "staged" and got["version"] == NEW and got["from_version"] == CUR
    rec = got["copy"]
    assert rec["version"] == NEW and rec["files"] == {"a4sx.py": hashlib.sha256(_cli(NEW)).hexdigest(),
                                                       "ipc_proxy.py": SIB_SHA}
    d = cell.root / "copies" / rec["id"]
    assert (d / "a4sx.py").read_bytes() == _cli(NEW) and (d / "ipc_proxy.py").read_bytes() == SIB
    assert json.loads((d / "copy.json").read_text())["source"] == "staged"
    assert amdx._su_entry().copy_path(str(cell.root), rec) == str(d / "a4sx.py")
    assert amdx._su_pin_read("cell01")[1] == pin_before             # the pin moves only at the swap (S1d)
    assert {b for b, _, _ in cell.origin.asked} == {"releases.example"}   # the cell's own origin only


def test_every_staging_is_a_new_copy(cell, key):
    cell.origin.release(key, NEW)
    a = amdx._su_stage("cell01", NEW, "cli")["copy"]
    b = amdx._su_stage("cell01", NEW, "cli")["copy"]
    assert a["id"] != b["id"] and a["files"] == b["files"]


def test_latest_resolves_on_the_cells_own_origin(cell, key):
    cell.origin.latest = NEW
    cell.origin.release(key, NEW)
    got = amdx._su_stage("cell01", "latest", "peer")
    assert got["ok"] and got["version"] == NEW
    assert ("releases.example", "/cli/version") in [(b, p) for b, p, _ in cell.origin.asked]


def test_a_cell_without_a_pin_records_its_manual_install_first(cell, key, monkeypatch):
    os.unlink(amdx._su_pin_path("cell01"))
    made = []

    def migrate(root=None, cli_path=None, wait=None):
        made.append(root)
        return cell.run
    monkeypatch.setattr(amdx, "_su_migrate_manual", migrate)
    monkeypatch.setattr(amdx, "__version__", CUR)
    cell.origin.release(key, NEW)
    got = amdx._su_stage("cell01", NEW, "cli")
    assert got["ok"] and got["from_version"] == CUR and made == [str(cell.root)]
    assert amdx._su_pin_read("cell01")[1]["run"] == cell.run


# --- order (§43.1) ------------------------------------------------------------------------------------------------

def test_an_equal_version_is_up_to_date_with_its_version(cell, key):
    cell.origin.release(key, CUR)
    assert _refused(cell, "up_to_date", CUR) == {"ok": False, "err": "up_to_date", "version": CUR}
    cell.origin.latest = CUR
    assert _refused(cell, "up_to_date", "latest")["version"] == CUR


def test_a_lower_version_is_a_downgrade_from_every_source(cell, key):
    cell.origin.release(key, "0.59.169")
    for src in ("cli", "cell-local", "peer"):
        _refused(cell, "downgrade_refused", "0.59.169", src)
    cell.origin.latest = "0.59.169"
    _refused(cell, "downgrade_refused", "latest")
    assert not [p for _, p, _ in cell.origin.asked if p.startswith("/cli/0.59.169/")]   # refused before any fetch


def test_never_below_the_release_floor(cell, key, monkeypatch):
    monkeypatch.setattr(amdx, "RELEASE_FLOOR", "0.59.200")
    cell.origin.release(key, NEW)
    _refused(cell, "downgrade_refused", NEW, "cli")


def test_a_rolled_back_version_is_refused_for_every_source_but_cli(cell, key):
    pin = amdx._su_pin_read("cell01")[1]
    amdx._su_pin_write("cell01", dict(pin, rolled_back=[NEW]))
    cell.origin.release(key, NEW)
    for src in ("cell-local", "peer"):
        _refused(cell, "version_unknown", NEW, src)
    cell.origin.latest = NEW
    _refused(cell, "version_unknown", "latest", "peer")
    assert amdx._su_stage("cell01", NEW, "cli")["ok"]


@pytest.mark.parametrize("chain", [["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
                                    "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.1.0", "2.0.0"]])
def test_semver_precedence(chain):
    for a, b in zip(chain, chain[1:]):
        assert amdx._su_semver_cmp(a, b) == -1 and amdx._su_semver_cmp(b, a) == 1
    assert amdx._su_semver_cmp("1.0.0+b.1", "1.0.0+b.2") == 0          # build metadata is ignored
    assert amdx._su_semver_cmp("1.0.0", "01.0.0") is None
    assert amdx._su_semver_cmp("0.59.171", "0.59.170") == 1 and amdx._su_semver_cmp("0.59.99", "0.59.170") == -1


@pytest.mark.parametrize("target,source", [("", "cli"), ("1.2", "cli"), ("LATEST", "cli"), ("../0.1.0", "cli"),
                                           (None, "cli"), (NEW, "web"), (NEW, None)])
def test_a_bad_target_or_source_is_a_bad_request(cell, target, source):
    assert amdx._su_stage("cell01", target, source) == {"ok": False, "err": "bad_request"}
    assert cell.origin.asked == []


def test_a_current_version_it_cant_order_is_a_bad_request(cell, monkeypatch):
    os.unlink(amdx._su_pin_path("cell01"))
    monkeypatch.setattr(amdx, "__version__", "0.59.170.dev")
    assert amdx._su_stage("cell01", NEW, "cli") == {"ok": False, "err": "bad_request"}


def test_a_pin_it_cant_read_is_never_acted_on(cell):
    p = pathlib.Path(amdx._su_pin_path("cell01"))
    p.write_bytes(b"{")
    assert amdx._su_stage("cell01", NEW, "cli") == {"ok": False, "err": "stage_failed"}
    assert cell.origin.asked == []


# --- signed only (§43.3) ------------------------------------------------------------------------------------------

def test_no_manifest_is_manifest_unavailable_even_with_warn_only_update(cell):
    assert amdx.RELEASE_SIG_REQUIRED is False
    cell.origin.files[f"/cli/{NEW}/a4sx.py"] = _cli(NEW)
    cell.origin.files[f"/cli/{NEW}/ipc_proxy.py"] = SIB
    _refused(cell, "manifest_unavailable")


def test_no_signature_is_manifest_unavailable(cell, key):
    cell.origin.release(key, NEW)
    del cell.origin.files[f"/cli/{NEW}/release.json.sig"]
    _refused(cell, "manifest_unavailable")


def test_today_prod_without_any_signed_release_is_manifest_unavailable(cell):
    cell.origin.latest = NEW                                        # a newer version is served, nothing signed
    _refused(cell, "manifest_unavailable", "latest")
    cell.origin.latest = None
    _refused(cell, "manifest_unavailable", "latest")


def test_a_bad_signature_is_signature_invalid(cell, key, other_key):
    cell.origin.release(key, NEW)
    m = cell.origin.files[f"/cli/{NEW}/release.json"]
    cell.origin.files[f"/cli/{NEW}/release.json.sig"] = _sign(other_key, m)
    _refused(cell, "signature_invalid")
    cell.origin.files[f"/cli/{NEW}/release.json.sig"] = b"not base64!\n"
    _refused(cell, "signature_invalid")


def test_a_signature_without_the_domain_prefix_is_invalid(cell, key):
    cli = _cli(NEW)
    m = _manifest(cli, NEW)
    cell.origin.release(key, NEW, cli=cli, manifest=m, sig=_sign(key, m, domain=False))
    _refused(cell, "signature_invalid")


def test_an_unknown_key_is_signature_invalid(cell, key):
    cli = _cli(NEW)
    cell.origin.release(key, NEW, cli=cli, manifest=_manifest(cli, NEW, kid="someone-else"))
    _refused(cell, "signature_invalid")


def test_a_test_key_never_verifies_a_release(cell, key, monkeypatch):
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {KID: _jwk(key, test=True)})
    cell.origin.release(key, NEW)
    for src in ("cli", "cell-local", "peer"):
        _refused(cell, "signature_invalid", NEW, src)


def test_a_wrong_cli_hash_is_file_mismatch(cell, key):
    m = _manifest(_cli(NEW), NEW)
    cell.origin.release(key, NEW, cli=_cli(NEW) + b"# changed\n", manifest=m)
    _refused(cell, "file_mismatch")


def test_a_wrong_ipc_proxy_is_file_mismatch(cell, key):
    cell.origin.release(key, NEW, sib=SIB + b"# changed\n")
    _refused(cell, "file_mismatch")


def test_a_cli_pinning_another_ipc_proxy_is_file_mismatch(cell, key):
    cli = _cli(NEW, sib_sha="0" * 64)
    cell.origin.release(key, NEW, cli=cli)
    _refused(cell, "file_mismatch")


def test_a_manifest_for_another_version_is_version_unknown(cell, key):
    cell.origin.release(key, "0.59.172", at=NEW)                      # served under 0.59.171, names 0.59.172
    _refused(cell, "version_unknown")
    cli = _cli("0.59.172")                                           # the CLI names another version than its manifest
    cell.origin.release(key, NEW, cli=cli, manifest=_manifest(cli, NEW))
    _refused(cell, "version_unknown")


def test_no_such_version_is_manifest_unavailable(cell):
    _refused(cell, "manifest_unavailable", "0.59.180")


def test_an_old_manifest_is_refused(cell, key):
    cli = _cli(NEW)
    cell.origin.release(key, NEW, cli=cli, manifest=_manifest(cli, NEW, {"issued_at": "2020-01-01T00:00:00Z"}))
    _refused(cell, "manifest_unavailable")


@pytest.mark.parametrize("verdict", ["missing", "unreadable", "issued_at", "unknown_key", "unknown_alg",
                                     "bad_signature", "test_key", "downgrade", "version_mismatch", "file_mismatch",
                                     "pin_mismatch"])
def test_every_release_check_verdict_has_a_section_43_code(verdict):
    assert amdx.SU_CHECK_CODES[verdict] in {"manifest_unavailable", "signature_invalid", "downgrade_refused",
                                            "version_unknown", "file_mismatch"}
    assert set(amdx.SU_CHECK_CODES) | {"ok"} >= set(amdx.UPDATE_SIG_WHY) | {"ok"}


# --- the 10-minute bound ------------------------------------------------------------------------------------------

class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_fetch_past_the_bound_is_manifest_unavailable(cell, key, monkeypatch):
    cell.origin.release(key, NEW)
    clock = Clock()
    real = cell.origin.open

    def slow(req, timeout):
        clock.t += 400                                              # every request takes 400 s
        return real(req, timeout)
    monkeypatch.setattr(amdx, "_http_open", slow)
    got = amdx._su_stage("cell01", NEW, "cli", clock=clock)
    assert got == {"ok": False, "err": "manifest_unavailable"} and _copies(cell) == [cell.run["id"]]


def test_each_request_gets_at_most_the_time_left(cell, key):
    cell.origin.release(key, NEW)
    assert amdx._su_stage("cell01", NEW, "cli", bound=30)["ok"]
    assert {t for _, _, t in cell.origin.asked} <= set(range(1, 31))


def test_a_lock_wait_past_the_bound_is_stage_failed(cell, key):
    cell.origin.release(key, NEW)
    with amdx._SuInstallLock(str(cell.root)):                        # another cell's write holds the install
        t = time.monotonic()
        got = amdx._su_stage("cell01", NEW, "cli", bound=0.5)
        assert time.monotonic() - t < 5
    assert got == {"ok": False, "err": "stage_failed"} and _copies(cell) == [cell.run["id"]]


def test_a_write_that_fails_is_stage_failed(cell, key, monkeypatch):
    cell.origin.release(key, NEW)

    def full(p):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(amdx, "pf_create_private", full)
    assert amdx._su_stage("cell01", NEW, "cli") == {"ok": False, "err": "stage_failed"}
    assert _copies(cell) == [cell.run["id"]]


# --- the manual `a4sx update` is unchanged; this block is inert ----------------------------------------------------

def test_manual_update_stays_warn_only_and_never_reaches_the_pipeline(cell, monkeypatch, tmp_path, capsys):
    install = tmp_path / "install"
    install.mkdir()
    (install / "a4sx.py").write_bytes(_cli("0.59.166"))
    cell.origin.files[f"/cli/{NEW}/a4sx.py"] = _cli(NEW)              # no manifest at all
    cell.origin.latest = NEW
    monkeypatch.setattr(amdx, "__file__", str(install / "a4sx.py"))
    monkeypatch.setattr(amdx, "_cli_in_source_checkout", lambda: False)
    monkeypatch.setattr(amdx, "__version__", "0.59.166")
    monkeypatch.setattr(amdx, "_update_ipc_sibling", lambda *a, **k: "current")
    monkeypatch.setattr(amdx, "_win_launcher_fix", lambda: None)
    monkeypatch.setattr(amdx, "_win_sh_launchers_ensure", lambda: False)
    monkeypatch.setattr(amdx, "_su_stage", lambda *a, **k: pytest.fail("the manual update reached _su_stage"))
    assert amdx.cmd_update(types.SimpleNamespace(base=None, pin_version=None, allow_downgrade=False)) == 0
    assert (install / "a4sx.py").read_bytes() == _cli(NEW)
    assert "this update is NOT verified" in capsys.readouterr().err


S1B = {"_su_semver", "_su_semver_cmp", "_SuDeadline", "_su_fetch", "_su_sock_timeout", "_su_copy_referenced",
       "_su_remove_copy", "_su_unpin_new", "_su_stage"}


def test_the_pipeline_is_inert():
    tree = ast.parse(CLI_FILE.read_text(encoding="utf-8"))
    top = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    assert S1B <= top
    users = set()
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name not in S1B:
            for x in ast.walk(n):
                if isinstance(x, ast.Name) and x.id in S1B:
                    users.add(n.name)
    # _update_resolve only with a deadline, which only _su_stage passes; S1c: the launcher's update job runs it for
    # an accepted hook request (test_cli_selfupdate_s1c_hook)
    # S1d wires the pipeline into the launch path, only through the launch gate and its M1 follow-up
    assert users == {"_update_resolve", "_SuJobs", "_su_sweep_staged", "_su_undo", "_su_launch_gate",
                     "_su_follow_manual"}   # + the sweep (L1), the undo (D2)


def test_the_pipeline_has_no_unsigned_path():
    src = CLI_FILE.read_text(encoding="utf-8")
    body = src[src.index("\ndef _su_stage("):src.index("\nA4SX_DOCTOR_OUTSIDE = ")]
    assert "RELEASE_SIG_REQUIRED" not in body.replace("whatever RELEASE_SIG_REQUIRED says", "")
    assert "_release_verdict" not in body and body.count("keys=TRUSTED_RELEASE_KEYS") == 2
    # the signature is checked before any file is fetched (L1)
    assert body.index("release_check_manifest(") < body.index('f"/cli/{ver}/{CLI_NAME}.py"')


# --- review fixes (#3179): M1 bound over the whole request, M2 lock waits, M3 undo, L1 order, L2 -------------------

class Drip:
    """A real loopback server: answers 200 with a long Content-Length and then one byte every `every` seconds."""

    def __init__(self, every=0.2, total=10000):
        import http.server
        drip = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                drip.hits.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", str(total))
                self.end_headers()
                try:
                    for _ in range(total):
                        if drip.stop.is_set():
                            return
                        self.wfile.write(b"x")
                        self.wfile.flush()
                        time.sleep(every)
                except OSError:
                    pass

            def log_message(self, *a):
                pass
        self.hits, self.stop = [], threading.Event()
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.base = f"127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.stop.set()
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def drip(monkeypatch):
    d = Drip()
    monkeypatch.setattr(amdx, "_http_open", lambda req, timeout: amdx._HTTP_OPENER.open(req, timeout=timeout))
    yield d
    d.close()


def test_m1_a_slow_drip_never_outlasts_the_bound(drip):
    dl = amdx._SuDeadline(1.0)
    t = time.monotonic()
    assert amdx._su_fetch(drip.base, "/cli/0.59.171/release.json", dl, 1 << 20) is None
    assert time.monotonic() - t < 2.5 and drip.hits == ["/cli/0.59.171/release.json"]


def test_m1_a_slow_drip_on_latest_ends_the_request_in_time(cell, drip, monkeypatch):
    monkeypatch.setenv("A4SX_BASE", drip.base)
    t = time.monotonic()
    got = amdx._su_stage("cell01", "latest", "cli", bound=1.0)
    assert got == {"ok": False, "err": "manifest_unavailable"} and time.monotonic() - t < 2.5
    assert drip.hits == ["/cli/version"]


def test_m1_a_lookup_that_never_returns_is_abandoned_at_the_bound(monkeypatch):
    hang = threading.Event()

    def stuck(req, timeout):                                         # e.g. DNS that never answers
        hang.wait(10)
        raise OSError("gave up")
    monkeypatch.setattr(amdx, "_http_open", stuck)
    t = time.monotonic()
    assert amdx._su_fetch("releases.example", "/x", amdx._SuDeadline(0.5), 10) is None
    assert time.monotonic() - t < 1.5
    hang.set()


def test_m1_the_manual_update_resolve_is_unchanged(monkeypatch):
    calls = []
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (calls.append(k.get("timeout", 120)), (200, b'{"cli":"1.2.3"}'))[1])
    monkeypatch.setattr(amdx, "_su_fetch", lambda *a, **k: pytest.fail("the manual resolve used the self-update fetch"))
    assert amdx._update_resolve("releases.example") == "1.2.3" and calls == [120]


def test_m2_the_d8_lock_waits_count_inside_the_bound(cell, key, monkeypatch):
    os.unlink(amdx._su_pin_path("cell01"))
    waits = {}
    real_m, real_p = amdx._su_migrate_manual, amdx._su_pin_init

    def migrate(root=None, cli_path=None, wait=None):
        waits["migrate"] = wait
        return cell.run

    def pin_init(c, copy, wait=None, created=None, gen=None):
        waits["pin"] = wait
        return real_p(c, copy, wait=wait, created=created, gen=gen)
    monkeypatch.setattr(amdx, "_su_migrate_manual", migrate)
    monkeypatch.setattr(amdx, "_su_pin_init", pin_init)
    monkeypatch.setattr(amdx, "__version__", CUR)
    cell.origin.release(key, NEW)
    assert amdx._su_stage("cell01", NEW, "cli", bound=30)["ok"]
    assert 0 < waits["migrate"] <= 30 and 0 < waits["pin"] <= 30


def test_m2_a_held_pin_lock_past_the_bound_is_stage_failed_and_undone(cell, key, monkeypatch):
    os.unlink(amdx._su_pin_path("cell01"))
    monkeypatch.setattr(amdx, "_su_migrate_manual", lambda root=None, cli_path=None, wait=None: cell.run)
    monkeypatch.setattr(amdx, "__version__", CUR)
    cell.origin.release(key, NEW)
    before = _copies(cell)
    path = amdx._su_pin_path("cell01")
    with amdx._su_entry().PinLock(path):                             # another start holds the pin
        assert amdx._su_stage("cell01", NEW, "cli", bound=1.0) == {"ok": False, "err": "stage_failed"}
    assert _copies(cell) == before and not os.path.exists(path)


def test_m3_staging_that_ends_past_the_bound_is_removed(cell, key, monkeypatch):
    cell.origin.release(key, NEW)
    clock = Clock()
    real = amdx._su_new_copy

    def slow_copy(*a, **k):
        rec = real(*a, **k)
        clock.t += 700                                               # the write took longer than the bound
        return rec
    monkeypatch.setattr(amdx, "_su_new_copy", slow_copy)
    before = (_copies(cell), pathlib.Path(amdx._su_pin_path("cell01")).read_bytes())
    assert amdx._su_stage("cell01", NEW, "cli", clock=clock) == {"ok": False, "err": "stage_failed"}
    assert (_copies(cell), pathlib.Path(amdx._su_pin_path("cell01")).read_bytes()) == before


@pytest.mark.parametrize("fail", ["pin_init", "past_bound_after_pin"])
def test_m3_the_d8_path_is_undone_on_a_refusal(cell, key, monkeypatch, fail):
    os.unlink(amdx._su_pin_path("cell01"))
    before = _copies(cell)
    clock = Clock()
    made = []

    def migrate(root=None, cli_path=None, wait=None):                # records a NEW manual copy
        rec = amdx._su_new_copy(root, CUR, {"a4sx.py": _cli(CUR) + b"# manual\n", "ipc_proxy.py": SIB}, "manual")
        made.append(rec)
        return rec
    real_p = amdx._su_pin_init

    def pin_init(c, copy, wait=None, created=None, gen=None):
        if fail == "pin_init":
            raise amdx.SuError("bad_pin")
        pin = real_p(c, copy, wait=wait, created=created, gen=gen)
        clock.t += 700
        return pin
    monkeypatch.setattr(amdx, "_su_migrate_manual", migrate)
    monkeypatch.setattr(amdx, "_su_pin_init", pin_init)
    monkeypatch.setattr(amdx, "__version__", CUR)
    cell.origin.release(key, NEW)
    assert amdx._su_stage("cell01", NEW, "cli", clock=clock) == {"ok": False, "err": "stage_failed"}
    # the staged copy is gone; the manual one stays (N1: never undone, the next request reuses it)
    assert made and _copies(cell) == sorted(before + [made[0]["id"]])
    assert not os.path.exists(amdx._su_pin_path("cell01"))          # and the pin it wrote


def test_m3_a_copy_another_pin_names_is_never_removed(cell, key):
    other = amdx._su_new_copy(str(cell.root), "0.59.169", {"a4sx.py": _cli("0.59.169"), "ipc_proxy.py": SIB},
                              "manual")
    amdx._su_pin_init("cell02", other)
    amdx._su_remove_copy(str(cell.root), other)
    assert other["id"] in _copies(cell)
    third = amdx._su_new_copy(str(cell.root), "0.59.169", {"a4sx.py": _cli("0.59.169"), "ipc_proxy.py": SIB},
                              "staged")
    amdx._su_remove_copy(str(cell.root), third)
    assert third["id"] not in _copies(cell)


def test_l1_the_signature_is_checked_before_any_file_is_fetched(cell, key, other_key):
    cell.origin.release(key, NEW)
    m = cell.origin.files[f"/cli/{NEW}/release.json"]
    cell.origin.files[f"/cli/{NEW}/release.json.sig"] = _sign(other_key, m)
    _refused(cell, "signature_invalid")
    assert [p for _, p, _ in cell.origin.asked] == [f"/cli/{NEW}/release.json", f"/cli/{NEW}/release.json.sig"]


def test_l2_a_signed_older_manifest_at_the_exact_target_is_version_unknown(cell, key):
    cell.origin.release(key, "0.59.165", at=NEW)                      # validly signed, older than the current copy
    _refused(cell, "version_unknown")
    assert not [p for _, p, _ in cell.origin.asked if p.endswith((".py",))]


def test_release_check_split_keeps_the_manual_verdicts(key, monkeypatch):
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {KID: _jwk(key)})
    cli = _cli(NEW)
    m = _manifest(cli, NEW)
    assert amdx.release_check_manifest(m, _sign(key, m))[0] == "ok"
    assert amdx.release_check(m, _sign(key, m), cli, current=CUR)[0] == "ok"
    assert amdx.release_check(m, _sign(key, m), cli + b"#", current=CUR)[0] == "file_mismatch"
    assert amdx.release_check(m, b"!!", cli, current=CUR)[0] == "bad_signature"
    assert amdx.release_check(None, None, cli, current=CUR)[0] == "missing"


def test_n1_a_failed_request_never_removes_a_manual_copy_another_cell_pins(cell, key, monkeypatch, tmp_path):
    """The reviewer's interleaving: A records manual copy M; B reuses M in its own migration; A fails and undoes;
    B then pins M, which must still be there."""
    install = tmp_path / "install"
    install.mkdir()
    (install / "a4sx.py").write_bytes(_cli(CUR) + b"# today's install\n")
    (install / "ipc_proxy.py").write_bytes(SIB)
    real_m, real_p = amdx._su_migrate_manual, amdx._su_pin_init

    def migrate(root=None, cli_path=None, wait=None):
        return real_m(root, str(install / "a4sx.py"), wait)
    seen = {}

    def pin_init(c, copy, wait=None, created=None, gen=None):
        if c == "cell01":                                            # A: B migrates meanwhile, then A's write fails
            seen["b_copy"] = migrate(str(cell.root))
            raise amdx.SuError("bad_pin")
        return real_p(c, copy, wait=wait, created=created, gen=gen)
    monkeypatch.setattr(amdx, "_su_migrate_manual", migrate)
    monkeypatch.setattr(amdx, "_su_pin_init", pin_init)
    monkeypatch.setattr(amdx, "__version__", CUR)
    os.unlink(amdx._su_pin_path("cell01"))
    cell.origin.release(key, NEW)
    assert amdx._su_stage("cell01", NEW, "cli") == {"ok": False, "err": "stage_failed"}
    m = seen["b_copy"]
    amdx._su_pin_init("cell02", m)                                   # B pins M after A's undo
    e = amdx._su_entry()
    assert e.copy_path(str(cell.root), m) == str(cell.root / "copies" / m["id"] / "a4sx.py")
    assert e.decide(amdx._su_pin_read("cell02")[1]) == ("run", m)
    assert [c for c in _copies(cell) if c.startswith(NEW + "_")] == []   # A's staged copy is gone


def test_n1_the_undo_lock_waits_come_from_the_bound_with_a_floor(cell, key, monkeypatch):
    waits = []
    real = amdx._su_remove_copy
    monkeypatch.setattr(amdx, "_su_remove_copy", lambda root, rec, wait=None: (waits.append(wait), real(root, rec, wait))[1])
    clock = Clock()
    real_new = amdx._su_new_copy

    def slow_copy(*a, **k):
        rec = real_new(*a, **k)
        clock.t += 700
        return rec
    monkeypatch.setattr(amdx, "_su_new_copy", slow_copy)
    cell.origin.release(key, NEW)
    assert amdx._su_stage("cell01", NEW, "cli", clock=clock)["err"] == "stage_failed"
    assert waits == [amdx.SU_UNDO_WAIT_MIN_S]                         # the bound was spent: the floor
