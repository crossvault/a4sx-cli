"""CLI 0.59.193: the frozen Linux a4sx finds the system's trusted certificates on every distribution.

The binary carries the build machine's OpenSSL (Ubuntu: OPENSSLDIR /usr/lib/ssl). On Arch, Fedora/RHEL, openSUSE and
others that place holds nothing, so every HTTPS request failed (`update failed: could not reach …`). At import (the
PLATFORM block that amdx and ipc_proxy share: before any TLS context or child process), pf_frozen_linux_ca points
SSL_CERT_FILE (else SSL_CERT_DIR) at the system's bundle, in Go's crypto/x509 order, so the process and every child
use it. A value the person set is never replaced; script installs, macOS and Windows are never touched. Nothing found:
the failure names SSL_CERT_FILE (CA_TEXT_NOT_FOUND), verification stays on.
"""
import ast
import json
import os
import pathlib
import ssl
import sys
import types
import urllib.error

import pytest

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_cli_frozen_linux_ca", cache=False)
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_frozen_linux_ca", cache=False)

GO_FILES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem",
            "/etc/pki/tls/cacert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/cert.pem")
GO_DIRS = ("/etc/ssl/certs", "/etc/pki/tls/certs")
EMPTY = ssl.DefaultVerifyPaths(None, None, "SSL_CERT_FILE", "/usr/lib/ssl/cert.pem", "SSL_CERT_DIR",
                               "/usr/lib/ssl/certs")


def test_the_cli_version():
    assert amdx.__version__ == "1.1.1"


@pytest.fixture(params=["amdx", "ipc_proxy"])
def fs(request, monkeypatch):
    """A frozen Linux binary over a fake filesystem: files (readable or not), dirs with entries, no default paths."""
    mod = amdx if request.param == "amdx" else ipc
    st = types.SimpleNamespace(mod=mod, env={}, files={}, dirs={}, paths=EMPTY)
    monkeypatch.setattr(os, "environ", st.env)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os.path, "isfile", lambda p: p in st.files)
    monkeypatch.setattr(os.path, "isdir", lambda p: p in st.dirs)
    monkeypatch.setattr(os, "listdir", lambda p: list(st.dirs[p]))

    def access(p, mode):
        return st.files.get(p, True) if p in st.files else p in st.dirs
    monkeypatch.setattr(os, "access", access)
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: st.paths)
    return st


def _e(st) -> dict:
    """The fake environment, without pytest's own PYTEST_CURRENT_TEST."""
    return {k: v for k, v in st.env.items() if not k.startswith("PYTEST_")}


def test_the_list_is_gos(fs):
    assert fs.mod.PF_CA_FILES == GO_FILES and fs.mod.PF_CA_DIRS == GO_DIRS


def test_it_picks_the_first_existing_bundle(fs):
    fs.files.update({GO_FILES[4]: True, GO_FILES[2]: True, GO_FILES[5]: True})
    fs.dirs[GO_DIRS[0]] = ["a.pem"]
    assert fs.mod.pf_frozen_linux_ca() == "SSL_CERT_FILE"
    assert _e(fs) == {"SSL_CERT_FILE": GO_FILES[2]}


@pytest.mark.parametrize("i", range(len(GO_FILES)))
def test_each_distribution_bundle_is_found(fs, i):
    fs.files[GO_FILES[i]] = True
    assert fs.mod.pf_frozen_linux_ca() == "SSL_CERT_FILE" and _e(fs) == {"SSL_CERT_FILE": GO_FILES[i]}


def test_an_unreadable_bundle_is_skipped(fs):
    fs.files.update({GO_FILES[0]: False, GO_FILES[1]: True})
    assert fs.mod.pf_frozen_linux_ca() == "SSL_CERT_FILE" and _e(fs) == {"SSL_CERT_FILE": GO_FILES[1]}


@pytest.mark.parametrize("var", ["SSL_CERT_FILE", "SSL_CERT_DIR"])
@pytest.mark.parametrize("val", ["/my/own.pem", ""])
def test_a_value_the_person_set_is_never_replaced(fs, var, val):
    fs.files[GO_FILES[0]] = True
    fs.env[var] = val
    assert fs.mod.pf_frozen_linux_ca() is None
    assert _e(fs) == {var: val}


@pytest.mark.parametrize("frozen,platform", [(False, "linux"), (True, "darwin"), (True, "win32")])
def test_not_the_frozen_linux_binary_nothing_happens(fs, monkeypatch, frozen, platform):
    fs.files[GO_FILES[0]] = True
    if frozen:
        monkeypatch.setattr(sys, "frozen", True, raising=False)
    else:
        monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.setattr(sys, "platform", platform)
    assert fs.mod.pf_frozen_linux_ca() is None and _e(fs) == {}


def test_default_cafile_present_nothing_happens(fs):
    fs.files.update({GO_FILES[0]: True, "/usr/lib/ssl/cert.pem": True})
    fs.paths = ssl.DefaultVerifyPaths("/usr/lib/ssl/cert.pem", None, *EMPTY[2:])
    assert fs.mod.pf_frozen_linux_ca() is None and _e(fs) == {}


def test_default_capath_with_certificates_nothing_happens(fs):
    fs.files[GO_FILES[0]] = True
    fs.dirs["/usr/lib/ssl/certs"] = ["0123abcd.0"]
    fs.paths = ssl.DefaultVerifyPaths(None, "/usr/lib/ssl/certs", *EMPTY[2:])
    assert fs.mod.pf_frozen_linux_ca() is None and _e(fs) == {}


def test_an_empty_default_capath_still_looks(fs):
    fs.files[GO_FILES[0]] = True
    fs.dirs["/usr/lib/ssl/certs"] = []
    fs.paths = ssl.DefaultVerifyPaths(None, "/usr/lib/ssl/certs", *EMPTY[2:])
    assert fs.mod.pf_frozen_linux_ca() == "SSL_CERT_FILE" and _e(fs) == {"SSL_CERT_FILE": GO_FILES[0]}


def test_no_bundle_falls_back_to_the_dirs(fs):
    fs.dirs[GO_DIRS[0]] = []   # empty: not this one
    fs.dirs[GO_DIRS[1]] = ["ca.pem"]
    assert fs.mod.pf_frozen_linux_ca() == "SSL_CERT_DIR" and _e(fs) == {"SSL_CERT_DIR": GO_DIRS[1]}
    fs.env.clear()
    fs.dirs[GO_DIRS[0]] = ["x.0"]
    assert fs.mod.pf_frozen_linux_ca() == "SSL_CERT_DIR" and _e(fs) == {"SSL_CERT_DIR": GO_DIRS[0]}


def test_nothing_anywhere_changes_nothing(fs):
    assert fs.mod.pf_frozen_linux_ca() == "" and _e(fs) == {}


def test_the_platform_block_carries_it_verbatim():
    def block(rel):
        s = (ROOT / rel).read_text("utf-8")
        return s[s.index("# === PLATFORM BEGIN ==="):s.index("# === PLATFORM END ===")]
    a, b = block("cli/amdx.py"), block("cli/ipc_proxy.py")
    assert "def pf_frozen_linux_ca():" in a and a == b


# ---- where it runs: at import, before anything else ------------------------------------------------------------
# Python 3.12's urllib.request.HTTPSHandler() makes its SSL context when it is built, and cli/amdx.py builds
# _HTTP_OPENER at import: a probe in main() came too late (the first hotfix binary still failed, 12-19). The probe runs
# as the PLATFORM block's last statement, before every other module-level statement after the imports.
def _module_stmts(rel):
    return ast.parse((ROOT / rel).read_text("utf-8")).body


@pytest.mark.parametrize("rel", ["cli/amdx.py", "cli/ipc_proxy.py"])
def test_the_probe_runs_at_import_before_anything_else(rel):
    body = _module_stmts(rel)
    i = [k for k, n in enumerate(body) if ast.unparse(n) == "PF_CA_SET = pf_frozen_linux_ca()"]
    assert len(i) == 1
    for n in body[:i[0]]:   # before it: imports, the fcntl fallback, docstrings, defs and plain constants only
        if isinstance(n, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.ClassDef, ast.Try)):
            continue
        if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant):
            continue
        assert isinstance(n, (ast.Assign, ast.AnnAssign)), ast.unparse(n)
        calls = {ast.unparse(c.func) for c in ast.walk(n) if isinstance(c, ast.Call)}
        assert calls <= {"getattr", "frozenset", "dict", "tuple", "set"}, (ast.unparse(n), calls)


def test_amdx_builds_its_opener_after_the_probe():
    names = [ast.unparse(n.targets[0]) if isinstance(n, ast.Assign) else "" for n in _module_stmts("cli/amdx.py")]
    assert names.index("PF_CA_SET") < names.index("_HTTP_OPENER")


@pytest.fixture
def import_fs(monkeypatch):
    """A frozen Linux start over a fake CA layout (only the CA places are faked; everything else is the real disk)."""
    st = types.SimpleNamespace(files={}, dirs={}, at_opener=[])
    ca = tuple(GO_FILES) + tuple(GO_DIRS)
    real_isfile, real_isdir, real_access, real_listdir = os.path.isfile, os.path.isdir, os.access, os.listdir
    monkeypatch.setattr(os.path, "isfile", lambda p: p in st.files if p in ca else real_isfile(p))
    monkeypatch.setattr(os.path, "isdir", lambda p: p in st.dirs if p in ca else real_isdir(p))
    monkeypatch.setattr(os, "access", lambda p, m: (p in st.files or p in st.dirs) if p in ca else real_access(p, m))
    monkeypatch.setattr(os, "listdir", lambda p: list(st.dirs[p]) if p in ca else real_listdir(p))
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: EMPTY)
    for k in ("SSL_CERT_FILE", "SSL_CERT_DIR", "LD_LIBRARY_PATH", "LD_LIBRARY_PATH_ORIG",
              "PYINSTALLER_RESET_ENVIRONMENT"):   # set, then removed: the test's end restores the real value (or none)
        monkeypatch.setenv(k, "x")
        monkeypatch.delenv(k)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    import urllib.request
    real_build = urllib.request.build_opener

    def build(*a, **k):   # what the environment holds when an opener (and its HTTPS context) is made
        st.at_opener.append(os.environ.get("SSL_CERT_FILE"))
        return real_build(*a, **k)
    monkeypatch.setattr(urllib.request, "build_opener", build)
    return st


def test_importing_amdx_sets_it_before_the_opener_is_built(import_fs):
    import_fs.files[GO_FILES[1]] = True
    m = load_python_module(ROOT / "cli" / "amdx.py", "amdx_ca_import_t", cache=False)
    assert m.PF_CA_SET == "SSL_CERT_FILE" and os.environ["SSL_CERT_FILE"] == GO_FILES[1]
    assert not import_fs.at_opener  # _HTTP_OPENER is built lazily on first HTTP use
    _ = m._HTTP_OPENER.handlers
    assert import_fs.at_opener and import_fs.at_opener[0] == GO_FILES[1]
    assert m._CA_NOT_FOUND is False


def test_importing_the_proxy_sets_it(import_fs):
    import_fs.dirs[GO_DIRS[1]] = ["ca.pem"]
    m = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_ca_import_t", cache=False)
    assert m.PF_CA_SET == "SSL_CERT_DIR" and os.environ["SSL_CERT_DIR"] == GO_DIRS[1]


def test_nothing_found_at_import_is_remembered(import_fs):
    m = load_python_module(ROOT / "cli" / "amdx.py", "amdx_ca_import_none_t", cache=False)
    assert m.PF_CA_SET == "" and m._CA_NOT_FOUND is True and "SSL_CERT_FILE" not in os.environ


# ---- nothing found: the failure names SSL_CERT_FILE ---------------------------------------------------------------
CA_TEXT = ("a4sx: this computer's trusted certificates weren't found in the usual places, so secure connections "
           "can't be checked. Set SSL_CERT_FILE to your system's CA bundle (for example "
           "/etc/ssl/certs/ca-certificates.crt) and run the command again.")


def _verify_err():
    return urllib.error.URLError(ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] unable to get "
                                                                  "local issuer certificate"))


def test_the_text_is_the_stamped_one():
    assert amdx.CA_TEXT_NOT_FOUND == CA_TEXT
    src = (ROOT / "cli" / "amdx.py").read_text("utf-8")
    i = src.index("CA_TEXT_NOT_FOUND = (")
    assert src[:i].rstrip().endswith("# tester-approved (cell01, 2026-12-19), verbatim — cell01 texts-193-1, "
                                      "a4sx msg 35daccef")


@pytest.fixture
def net(monkeypatch):
    monkeypatch.setattr(amdx, "_CA_VERIFY_SEEN", False)
    err = {"e": _verify_err()}

    def boom(req, timeout):
        raise err["e"]
    monkeypatch.setattr(amdx, "_http_open", boom)
    return err


def test_no_certificates_the_failure_names_ssl_cert_file(net, monkeypatch):
    monkeypatch.setattr(amdx, "_CA_NOT_FOUND", True)
    st, body = amdx._http("GET", "session-exchange.com", "/cli/version")
    assert st == 0 and body == {"error": {"code": "network_error", "message": CA_TEXT}}
    assert amdx._update_failed_text("session-exchange.com", "", 0) == CA_TEXT


def test_update_names_it_too(net, monkeypatch):
    """`update`'s own request is raw (its text comes from _update_failed_text): the same text."""
    monkeypatch.setattr(amdx, "_CA_NOT_FOUND", True)
    assert amdx._update_resolve("session-exchange.com") is None
    assert amdx._update_failed_text("session-exchange.com", "", 0) == CA_TEXT


def test_certificates_found_the_text_stays(net, monkeypatch):
    monkeypatch.setattr(amdx, "_CA_NOT_FOUND", False)
    st, body = amdx._http("GET", "session-exchange.com", "/cli/version")
    assert body["error"]["message"].startswith("could not reach session-exchange.com: ")
    assert amdx._update_failed_text("session-exchange.com", "", 0) == \
        "update failed: could not reach session-exchange.com."


def test_another_network_failure_keeps_its_text(net, monkeypatch):
    monkeypatch.setattr(amdx, "_CA_NOT_FOUND", True)
    net["e"] = urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
    st, body = amdx._http("GET", "session-exchange.com", "/cli/version")
    assert body["error"]["message"].startswith("could not reach session-exchange.com: ")
    assert amdx._update_failed_text("session-exchange.com", "", 0) == \
        "update failed: could not reach session-exchange.com."


def test_verification_is_never_turned_off():
    import inspect
    src = "".join(inspect.getsource(f) for f in (amdx.pf_frozen_linux_ca, amdx._pf_ca_dir_ok,
                                                  amdx._ca_verify_failed, amdx._update_failed_text))
    for bad in ("CERT_NONE", "_create_unverified_context", "check_hostname", "verify_mode", "PYTHONHTTPSVERIFY"):
        assert bad not in src


# ---- on this machine, for real: OpenSSL takes the bundle the probe chose ------------------------------------------
@pytest.mark.skipif(not os.path.isfile(GO_FILES[0]), reason="no Debian-layout CA bundle on this machine")
def test_openssl_loads_the_chosen_bundle(monkeypatch):
    for k in ("SSL_CERT_FILE", "SSL_CERT_DIR"):   # set, then removed: the test's end restores the real value (or none)
        monkeypatch.setenv(k, "x")
        monkeypatch.delenv(k)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: EMPTY)
    assert amdx.pf_frozen_linux_ca() == "SSL_CERT_FILE" and os.environ["SSL_CERT_FILE"] == GO_FILES[0]
    assert ssl.create_default_context().cert_store_stats()["x509_ca"] > 0


# ---- a SCRIPT install's `update` never needs the binary --------------------------------
def test_a_script_update_never_asks_for_the_binary(monkeypatch, tmp_path, capsys):
    """The linux-x64 tarball withheld (404): a script-installed Linux CLI still updates through the script route."""
    import base64
    import hashlib
    import time
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    dest = tmp_path / "a4sx.py"
    dest.write_text('__version__ = "0.59.193"\n')
    monkeypatch.setattr(amdx, "__file__", str(dest))
    monkeypatch.setattr(amdx, "_cli_in_source_checkout", lambda: False)
    monkeypatch.setattr(amdx, "__version__", "0.59.192")
    pin = "0" * 64
    new = f'__version__ = "0.59.194"\nIPC_PROXY_SHA = "{pin}"\n'.encode()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()
    b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    ib64u = lambda i: b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))
    kid = "a4sx-cli-release-unit"
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {
        kid: {"kty": "RSA", "alg": "RS256", "n": ib64u(pub.n), "e": ib64u(pub.e), "test": False}
    })
    manifest = amdx.release_manifest_canonical({
        "version": "0.59.194",
        "files": {"amdx.py": hashlib.sha256(new).hexdigest(), "ipc_proxy.py": pin},
        "ipc_proxy_sha": pin,
        "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "key_id": kid,
        "alg": "RS256",
    })
    sig = (b64u(key.sign(amdx.release_signing_input(manifest), padding.PKCS1v15(), hashes.SHA256())) + "\n").encode()
    calls = []

    def http(method, host, path, raw=False, **kw):
        calls.append(path)
        if path == "/cli/version":
            return 200, json.dumps({"cli": "0.59.194"}).encode()
        if path == "/cli/0.59.194/a4sx.py":
            return 200, new
        if path == "/cli/0.59.194/release.json":
            return 200, manifest
        if path == "/cli/0.59.194/release.json.sig":
            return 200, sig
        return 404, b'{"error":"not_found"}'   # the tarball, binaries.json: withheld
    monkeypatch.setattr(amdx, "_http", http)
    monkeypatch.setattr(amdx, "_update_ipc_sibling", lambda *a, **k: "ok")
    for f in ("_runtime_update", "_win_launcher_fix", "_win_sh_launchers_ensure"):
        monkeypatch.setattr(amdx, f, lambda *a, **k: None)
    assert amdx.cmd_update(types.SimpleNamespace(base="collector.test", pin_version=None,
                                                 allow_downgrade=False)) == 0
    assert dest.read_bytes() == new
    assert not [c for c in calls if c.endswith(".tar.gz") or "binaries" in c]
