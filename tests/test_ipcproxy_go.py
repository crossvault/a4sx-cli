"""The Go ipc-proxy module (ipcproxy-go/, Go ipc-proxy M1): its shared texts are generated from cli/ipc_proxy.py and
must not drift (go-plan.md §6), and, where a Go toolchain is at hand, it builds, vets and passes its unit tests.

The Go toolchain is optional on a dev box and absent on the release host: `go` is taken from $A4SX_GO, else PATH;
without one only the drift check runs (it needs Python alone)."""
from __future__ import annotations

import ast
import concurrent.futures
import contextlib
import functools
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

import ipaddress

# Inlined pure-stdlib address-list helpers (from test_mesh_address_list.py, without server imports).
KNOWN_DIFFERENCE = ipaddress.ip_network("::ffff:127.0.0.0/104")


def _nets(*names):
    return tuple(ipaddress.ip_network(n) for n in names)


_OLD_V4 = _nets("0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/29",
                "192.0.0.170/31", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
                "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32")
_OLD_V6 = _nets("::1/128", "::/128", "::ffff:0:0/96", "100::/64", "2001::/23", "2001:2::/48", "2001:db8::/32",
                "2001:10::/28", "fc00::/7", "fe80::/10")
_NEW_V4 = _nets(*map(str, _OLD_V4), "192.0.0.0/24")
_NEW_V4_BUT = _nets("192.0.0.9/32", "192.0.0.10/32")
_NEW_V6 = _nets(*map(str, _OLD_V6), "64:ff9b:1::/48", "2002::/16", "3fff::/20")
_NEW_V6_BUT = _nets("2001:1::1/128", "2001:1::2/128", "2001:3::/32", "2001:4:112::/48", "2001:20::/28", "2001:30::/28")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _old_global(ip):
    return not any(ip in n for n in (*_OLD_V4, *_OLD_V6, _CGNAT))


def _new_global(ip):
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return (not any(ip in n for n in (*_NEW_V4, *_NEW_V6, _CGNAT))
            or any(ip in n for n in (*_NEW_V4_BUT, *_NEW_V6_BUT)))


SIMULATED = {"older": (_old_global, False), "newer": (_new_global, True), "lets all through": (lambda ip: True, True)}


def simulate(mp, name):
    """This Python's address classes answer as another version's would."""
    is_global, through = SIMULATED[name]
    v4_loop, v6_loop = ipaddress.ip_network("127.0.0.0/8"), ipaddress.IPv6Address("::1")
    mp.setattr(ipaddress.IPv4Address, "is_global", property(is_global))
    mp.setattr(ipaddress.IPv6Address, "is_global", property(is_global))
    mp.setattr(ipaddress.IPv6Address, "is_loopback", property(
        lambda ip: ip.ipv4_mapped in v4_loop if through and ip.ipv4_mapped is not None else ip == v6_loop))
    if name == "lets all through":
        for c in (ipaddress.IPv4Address, ipaddress.IPv6Address):
            mp.setattr(c, "is_multicast", property(lambda ip: False))


OWN = {**dict.fromkeys(("10.0.0.0", "10.0.0.5", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.0.0",
                        "192.168.1.5", "192.168.255.255", "fc00::1", "fd12:3456::5"), (False, False, True, True)),
       "127.0.0.1": (False, True, False, False), "127.0.0.2": (False, True, False, True),
       "::1": (False, True, False, False),
       **dict.fromkeys(("169.254.1.1", "fe80::1", "100.64.0.1", "fd7a:115c:a1e0::1", "fd00:ec2::254", "0.0.0.0", "::"),
                       (False, False, False, False)),
       **dict.fromkeys(("9.255.255.255", "11.0.0.0", "172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.0"),
                       (True, True, False, False))}

ROOT = pathlib.Path(__file__).resolve().parents[1]
MOD = ROOT / "ipcproxy-go"
NAMED = ROOT / "tools" / "go_test_named.py"
HEAD = "Go tests that skipped themselves"


@functools.lru_cache(maxsize=1)
def _gen():
    import importlib.util
    spec = importlib.util.spec_from_file_location("gen_texts_under_test", MOD / "gen" / "gen_texts.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@functools.lru_cache(maxsize=1)
def _base_sources():
    return _gen()._sources()


@functools.lru_cache(maxsize=1)
def _base_mirrors_bad():
    return _gen().check_mirrors(_base_sources())


@functools.lru_cache(maxsize=1)
def _ipc_proxy_src():
    return (ROOT / "cli" / "ipc_proxy.py").read_text(encoding="utf-8")


@functools.lru_cache(maxsize=1)
def _mesh_mode_stop_slice():
    """Extract MESH_MINT_STOP_CODES plus MeshMode.{_call,_bootstrap,_mint_or_stop} from cli/ipc_proxy.py so
    negative AST-extractor checks parse ~350 lines instead of re-parsing the full file on every mutation."""
    full = _ipc_proxy_src()
    lines = full.splitlines(keepends=True)
    tree = ast.parse(full)
    parts = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "MESH_MINT_STOP_CODES" for t in node.targets
        ):
            parts.append("".join(lines[node.lineno - 1:node.end_lineno]))
        elif isinstance(node, ast.ClassDef) and node.name == "MeshMode":
            methods = [
                "".join(lines[fn.lineno - 1:fn.end_lineno])
                for fn in node.body
                if isinstance(fn, ast.FunctionDef) and fn.name in ("_call", "_bootstrap", "_mint_or_stop")
            ]
            if methods:
                parts.append("class MeshMode:\n" + "".join(methods))
    return "\n".join(parts) + "\n"


def test_generated_texts_match_the_python_proxy():
    gen = _gen()
    base_src = _base_sources()
    base_bad = _base_mirrors_bad()
    orig_argv = sys.argv
    orig_sources = gen._sources
    orig_check_mirrors = gen.check_mirrors
    err = io.StringIO()
    try:
        sys.argv = [str(MOD / "gen" / "gen_texts.py"), "--check"]
        gen._sources = lambda: base_src
        gen.check_mirrors = lambda sources=None: base_bad if sources is None else orig_check_mirrors(sources)
        with contextlib.redirect_stderr(err):
            try:
                rc = gen.main()
            except SystemExit as exc:
                rc = exc.code if isinstance(exc.code, int) else 1
    finally:
        sys.argv = orig_argv
        gen._sources = orig_sources
        gen.check_mirrors = orig_check_mirrors
    assert rc == 0, err.getvalue()


@pytest.mark.parametrize("func,old,new,const", [
    # a reworded piece
    ("secure_dirs", 'f"refusing {cur}: owned by uid', 'f"rejecting {cur}: owned by uid', "DirOwnerUidText"),
    # a period added inside the text, and one at its end
    ("main_run", 'INBOUND_HINTS) + " (the a4sx launcher writes it)"', 'INBOUND_HINTS) + " (the a4sx launcher writes it.)"',
     "InboundHintText"),
    ("main_run", '(the agent host makes it)")', '(the agent host makes it).")', "HostControlFdLowText"),
    # a word added in the middle
    ("guard_isolation", "refusing to start: socket path", "refusing to start: the socket path", "SockPathLongText"),
], ids=["reworded", "period-inside", "period-at-end", "word-added"])
def test_the_drift_check_is_anchored_to_the_named_python_text(func, old, new, const):
    """F2 (#3024 round 1b): each GO_TEXTS mirror is matched whole, in its own Python function; a pieces-anywhere
    check let a reworded "refusing" or an added period through."""
    gen = _gen()
    base = _base_sources()
    assert _base_mirrors_bad() == []
    assert base["py"][func].count(old) == 1, (func, old)
    src = {**base, "py": {**base["py"], func: base["py"][func].replace(old, new)}}
    # All non-py mirrors (including the 5.5 MB amdx:* scan) were already verified by _base_mirrors_bad() above;
    # narrow GO_TEXTS to py:* entries here so each mutation checks every cli/ipc_proxy.py mirror without re-scanning amdx.
    orig_go_texts = gen.GO_TEXTS
    try:
        gen.GO_TEXTS = {
            pkg: [item for item in items if item[2].startswith("py:")]
            for pkg, items in orig_go_texts.items()
        }
        bad = gen.check_mirrors(src)
    finally:
        gen.GO_TEXTS = orig_go_texts
    assert len(bad) == 1 and f".{const}:" in bad[0], bad


def _go():
    g = os.environ.get("A4SX_GO") or shutil.which("go")
    return g if g and os.access(g, os.X_OK) else None


@contextlib.contextmanager
def _windows_syso_lock():
    """tools/build_ipc_proxy_go.sh writes and deletes a shared zz_genwinres_windows_<arch>.syso inside ipcproxy-go/;
    serialize concurrent --all-targets runs against the same checkout so parallel pytest processes never race on it."""
    try:
        import fcntl
    except ImportError:
        yield
        return
    import hashlib
    import tempfile
    key = hashlib.sha256(str(MOD).encode("utf-8")).hexdigest()[:16]
    lock_path = pathlib.Path(tempfile.gettempdir()) / f"a4sx-build-syso-{key}.lock"
    with open(lock_path, "a+") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@pytest.fixture(scope="session")
def _mesh_test_bin(tmp_path_factory):
    """Compile ./internal/mesh test binary once per session so the 6 interop tests skip repeated `go test` linking."""
    go = _go()
    if go is None:
        return None
    out_dir = tmp_path_factory.mktemp("mesh-test-bin")
    exe = out_dir / ("mesh.test.exe" if os.name == "nt" else "mesh.test")
    env = {**os.environ, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly"}
    r = subprocess.run(
        [go, "test", "-c", "-o", str(exe), "./internal/mesh"],
        cwd=MOD, capture_output=True, text=True, timeout=180, env=env,
    )
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]
    return exe


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX #!/bin/sh fake go wrapper")
@pytest.mark.parametrize("rc", [0, 1])
def test_the_go_step_names_the_tests_that_skipped_themselves(tmp_path, rc):
    p = "github.com/crossvault/a4sx-cli/ipcproxy-go/cmd/a4sx"
    events = [{"Action": "output", "Package": p, "Test": "TestA", "Output": "=== RUN   TestA\n"},
              {"Action": "output", "Package": p, "Test": "TestA", "Output": "    a_test.go:7: run as root\n"},
              {"Action": "output", "Package": p, "Test": "TestA", "Output": "--- SKIP: TestA (0.00s)\n"},
              {"Action": "skip", "Package": p, "Test": "TestA"},
              {"Action": "output", "Package": p, "Test": "TestB", "Output": "    b_test.go:9: what went wrong\n"},
              {"Action": "fail" if rc else "pass", "Package": p, "Test": "TestB"},
              {"Action": "output", "Package": p, "Output": "ok  \ta4sx\t0.1s\n"},
              {"Action": "skip", "Package": p + "/none"}]                     # a package without tests is no skipped test
    go = tmp_path / "go"
    go.write_text("#!/bin/sh\n[ \"$*\" = \"test -json -count=1 ./...\" ] || exit 9\ncat <<'END'\nnot from the runner\n"
                  + "\n".join(map(json.dumps, events)) + f"\nEND\nexit {rc}\n")
    go.chmod(0o755)
    r = subprocess.run([sys.executable, str(NAMED), str(go), "test", "-count=1", "./..."], capture_output=True, text=True, timeout=60)
    assert r.returncode == rc, r.stdout + r.stderr
    assert r.stdout.endswith(f"{HEAD}: 1\n  cmd/a4sx TestA: a_test.go:7: run as root\n"), r.stdout
    assert "not from the runner" in r.stdout and "ok  \ta4sx" in r.stdout and ("what went wrong" in r.stdout) == bool(rc)


# Every Go test below is skipped where no Go toolchain is at hand (no $A4SX_GO, no `go` on PATH); each pytest
# timeout is above its subprocess timeout(s), so a slow build fails with the Go output, not a pytest-timeout dump.
@pytest.mark.timeout(660)
@pytest.mark.skipif(_go() is None, reason="no Go toolchain (set A4SX_GO to a go binary)")
@pytest.mark.parametrize("args", [["vet", "./..."]], ids=["vet"])
def test_the_module_vets_and_passes_its_unit_tests(args, tmp_path):
    env = {**os.environ, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly"}
    r = subprocess.run([_go(), *args], cwd=MOD, capture_output=True, text=True, timeout=600, env=env)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]


@pytest.mark.timeout(660)
@pytest.mark.skipif(_go() is None, reason="no Go toolchain (set A4SX_GO to a go binary)")
@pytest.mark.parametrize("goos,goarch", [
    ("darwin", "amd64"),
    ("darwin", "arm64"),
    ("windows", "amd64"),
], ids=["darwin-amd64", "darwin-arm64", "windows-amd64"])
def test_cross_os_vet_passes(goos, goarch):
    """M2 cross-OS platform layer vets cleanly with CGO_ENABLED=0 for macOS and Windows (tests included, so the
    Windows-only fail-closed tests at least type-check here)."""
    env = {
        **os.environ,
        "GOTOOLCHAIN": "local",
        "CGO_ENABLED": "0",
        "GOOS": goos,
        "GOARCH": goarch,
        "GOFLAGS": "-mod=readonly",
    }
    r = subprocess.run([_go(), "vet", "./..."], cwd=MOD, capture_output=True, text=True, timeout=600, env=env)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]


@pytest.mark.skipif(os.name == "nt", reason="POSIX bash build script (tools/build_ipc_proxy_go.sh)")
@pytest.mark.timeout(660)
@pytest.mark.skipif(_go() is None, reason="no Go toolchain (set A4SX_GO to a go binary)")
def test_build_script_all_targets_emits_all_five_binaries(tmp_path):
    """tools/build_ipc_proxy_go.sh --all-targets builds Linux, macOS, and Windows binaries with matching SHA256SUMS."""
    import hashlib
    bash = shutil.which("bash") or "/bin/bash"
    env = {**os.environ, "GO": _go(), "GOTOOLCHAIN": "local"}
    with _windows_syso_lock():
        r = subprocess.run(
            [bash, str(ROOT / "tools" / "build_ipc_proxy_go.sh"), "--all-targets", "--out", str(tmp_path), "--version", "0.2.0"],
            cwd=ROOT, capture_output=True, text=True, timeout=600, env=env,
        )
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]
    d = tmp_path / "0.2.0"
    sums = (d / "SHA256SUMS").read_text().splitlines()
    assert [ln.split("  ")[1] for ln in sums] == [
        "a4sx-ipc-proxy-linux-amd64",
        "a4sx-ipc-proxy-linux-arm64",
        "a4sx-ipc-proxy-darwin-amd64",
        "a4sx-ipc-proxy-darwin-arm64",
        "a4sx-ipc-proxy-windows-amd64.exe",
    ]
    for ln in sums:
        h, f = ln.split("  ")
        assert hashlib.sha256((d / f).read_bytes()).hexdigest() == h


@pytest.mark.skipif(_go() is None, reason="no Go toolchain (set A4SX_GO to a go binary)")
def test_mesh_identity_and_pop_interop_with_python(tmp_path, _mesh_test_bin):
    """M4 Slice 1: Go-created MeshIdentity (key.pem/cert.pem/cert.der/instance.json) loads identically in
    cli/ipc_proxy.py with exact aid/s256 parity and cross-verifies Ed25519 PoP signatures."""
    import importlib.util
    import json

    key_dir = tmp_path / "mesh_key"
    key_dir.mkdir(mode=0o700)
    env = {
        **os.environ,
        "GOTOOLCHAIN": "local",
        "CGO_ENABLED": "0",
        "GOFLAGS": "-mod=readonly",
        "A4SX_MESH_INTEROP_DIR": str(key_dir),
    }
    r = subprocess.run(
        [str(_mesh_test_bin), "-test.count=1", "-test.run", "^TestInteropEmitForPython$"],
        cwd=MOD / "internal" / "mesh", capture_output=True, text=True, timeout=120, env=env,
    )
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]
    go_out = json.loads((key_dir / "interop_out.json").read_text(encoding="utf-8"))

    spec = importlib.util.spec_from_file_location("_ipc_proxy_m4_interop", ROOT / "cli" / "ipc_proxy.py")
    py_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(py_mod)

    py_id = py_mod.MeshIdentity(str(key_dir))
    assert py_id.aid == go_out["aid"]
    assert py_id.s256 == go_out["s256"]
    assert py_id.instance_id == "ins_gointerop1"

    pop_in = py_mod.mesh_pop_input("POST", "/meshes/msh_1/register", 1700000123, "nonce42", b'{"hello":"mesh"}')
    go_sig = py_mod.mesh_b64u_decode(go_out["sig_b64u"])
    assert py_mod.ed25519_verify_spki(py_id.spki, pop_in, go_sig) is True


@pytest.mark.skipif(_go() is None, reason="no Go toolchain (set A4SX_GO to a go binary)")
def test_mesh_python_signed_tokens_and_python_keys_verify_in_go(tmp_path, _mesh_test_bin):
    """#3027 F3: Python signs member tokens and revocation lists (the test-only `cryptography` signer the fake
    registry uses), good ones and negative vectors (tampered payload, wrong or unknown kid, expired, future iat,
    another alg, trailing data, wrong audience). cli/ipc_proxy.py's verifiers and Go's must give the same answer
    for every one, and each negative one is refused. Go also loads a key dir made by Python's MeshIdentity
    (openssl), with the same aid and spki_s256, and its PoP signature verifies in Python."""
    import base64
    import importlib.util
    import json

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    spec = importlib.util.spec_from_file_location("_ipc_proxy_m4_interop_py", ROOT / "cli" / "ipc_proxy.py")
    py = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(py)

    def b64u(b):
        return base64.urlsafe_b64encode(b).decode().rstrip("=")

    keys = {k: rsa.generate_private_key(public_exponent=65537, key_size=2048) for k in ("k1", "k2")}

    def jwk(kid):
        n = keys[kid].public_key().public_numbers()
        return {"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig",
                "n": b64u(n.n.to_bytes((n.n.bit_length() + 7) // 8, "big")), "e": b64u(n.e.to_bytes(3, "big"))}

    def sign(claims, typ, kid="k1", signer="k1", alg="RS256", raw_claims=None):
        h = b64u(json.dumps({"alg": alg, "typ": typ, "kid": kid}).encode())
        c = b64u(raw_claims if raw_claims is not None else json.dumps(claims).encode())
        si = f"{h}.{c}"
        return f"{si}.{b64u(keys[signer].sign(si.encode(), padding.PKCS1v15(), hashes.SHA256()))}"

    now, iss, mesh = 1700000000, "https://registry.example", "msh_interop1"
    jwks = {"keys": [jwk("k1"), jwk("k2")]}
    mt, rt = py.MESH_MEMBER_TYP, py.MESH_REVOCATIONS_TYP
    member = {"iss": iss, "aud": mesh, "sub": "ins_a1", "mbr": "mbr_a1", "iat": now - 5, "exp": now + 300}
    rev = {"iss": iss, "aud": mesh, "seq": 3, "mesh_status": "active", "entries": [], "feds": {}, "kids_revoked": [],
           "iat": now - 5, "exp": now + 600}
    good = sign(member, mt)
    h64, _, s64 = good.split(".")
    vectors = [
        ("member_ok", "member", good, "ok"),
        ("member_k2_ok", "member", sign(member, mt, kid="k2", signer="k2"), "ok"),
        ("member_tampered", "member", f"{h64}.{b64u(json.dumps({**member, 'aud': 'msh_other'}).encode())}.{s64}",
         "token_signature"),
        ("member_wrong_kid", "member", sign(member, mt, kid="k2", signer="k1"), "token_signature"),
        ("member_unknown_kid", "member", sign(member, mt, kid="k9"), "token_signature"),
        ("member_expired", "member", sign({**member, "iat": now - 400, "exp": now - 31}, mt), "token_expired"),
        ("member_future_iat", "member", sign({**member, "iat": now + 31, "exp": now + 300}, mt), "token_expired"),
        ("member_too_long", "member", sign({**member, "exp": now - 5 + 601}, mt), "token_expired"),
        ("member_wrong_iss", "member", sign({**member, "iss": "https://other.example"}, mt), "token_expired"),
        ("member_hs256", "member", sign(member, mt, alg="HS256"), "token_malformed"),
        ("member_none", "member", sign(member, mt, alg="none"), "token_malformed"),
        ("member_wrong_typ", "member", sign(member, rt), "token_malformed"),
        ("member_trailing", "member", sign(None, mt, raw_claims=json.dumps(member).encode() + b" {}"), "token_malformed"),
        ("member_bad_utf8", "member", sign(None, mt, raw_claims=b'{"iss":"\xff"}'), "token_malformed"),
        ("rev_ok", "revocations", sign(rev, rt), "ok"),
        ("rev_tampered", "revocations",
         ".".join([sign(rev, rt).split(".")[0], b64u(json.dumps({**rev, "seq": 99}).encode()), sign(rev, rt).split(".")[2]]),
         "revocation_stale"),
        ("rev_expired", "revocations", sign({**rev, "iat": now - 900, "exp": now}, rt), "revocation_stale"),
        ("rev_wrong_aud", "revocations", sign({**rev, "aud": "msh_other"}, rt), "revocation_stale"),
        ("rev_wrong_kid", "revocations", sign(rev, rt, kid="k2", signer="k1"), "revocation_stale"),
        ("rev_kid_self_revoked", "revocations", sign({**rev, "kids_revoked": ["k1"]}, rt), "revocation_stale"),
    ]
    py_codes = {}
    for name, kind, jws, want in vectors:
        try:
            if kind == "member":
                py.mesh_verify_jws(jws, mt, jwks, iss, now=now)
            else:
                py.mesh_verify_revocation_list(jws, jwks, iss, mesh, now=now)
            py_codes[name] = "ok"
        except py.MeshVerifyError as e:
            py_codes[name] = e.code
        assert py_codes[name] == want, (name, py_codes[name])

    key_dir = tmp_path / "py_key"
    key_dir.mkdir(mode=0o700)
    py_id = py.MeshIdentity(str(key_dir))          # openssl genpkey + req, as a Python cell makes it
    vec_path = tmp_path / "vectors.json"
    vec_path.write_text(json.dumps({"jwks": jwks, "issuer": iss, "mesh_id": mesh, "now": now, "key_dir": str(key_dir),
                                    "vectors": [{"name": n, "kind": k, "jws": j} for n, k, j, _ in vectors]}))
    env = {**os.environ, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly",
           "A4SX_MESH_INTEROP_VECTORS": str(vec_path)}
    r = subprocess.run([str(_mesh_test_bin), "-test.count=1", "-test.run", "^TestInteropVerifyFromPython$"],
                       cwd=MOD / "internal" / "mesh", capture_output=True, text=True, timeout=120, env=env)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]
    go_out = json.loads((tmp_path / "vectors.json.go.json").read_text(encoding="utf-8"))
    assert go_out["codes"] == py_codes
    assert go_out["aid"] == py_id.aid and go_out["s256"] == py_id.s256
    pop_in = py.mesh_pop_input("POST", "/meshes/msh_1/register", 1700000123, "nonce42", b'{"py":"key"}')
    assert py.ed25519_verify_spki(py_id.spki, pop_in, py.mesh_b64u_decode(go_out["sig_b64u"])) is True


def _in_known_difference(addr):
    import ipaddress
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return ip in KNOWN_DIFFERENCE


@pytest.mark.skipif(_go() is None, reason="no Go toolchain (set A4SX_GO to a go binary)")
def test_mesh_policy_and_dial_filters_agree_with_python(tmp_path, _mesh_test_bin):
    """#3029: R1 and the §8.1 filters, Go against cli/ipc_proxy.py's own functions on vectors made
    here: mesh_dialable / mesh_site_addr_ok (the shared address list, the Tailscale exclusion) on the edges of
    every special-purpose range Python knows plus seeded random addresses; mesh_parse_launch_mode +
    mesh_launch_unattended on launch strings (the launcher's own `permission_bypass=1,auto_allow_ipc=1` among them);
    grants_refusal on the full bits x launch x attended x own x cap x direction grid; mesh_rules_ok on
    good and bad `rules` claims; MeshDialBudget on dial
    sequences under a fake monotonic clock."""
    import importlib.util
    import ipaddress
    import json
    import random
    import types

    spec = importlib.util.spec_from_file_location("_ipc_proxy_m4_policy_py", ROOT / "cli" / "ipc_proxy.py")
    py = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(py)

    rnd = random.Random(3029)
    addrs = set()
    nets = [ipaddress.ip_network(n) for n in (
        "100.64.0.0/10", "fd7a:115c:a1e0::/48", "fd00:ec2::/64", "fc00::/7", "2001::/32", "64:ff9b::/96",
        "64:ff9b:1::/48", "2002::/16", "224.0.0.0/4", "ff00::/8", "fe80::/10", "fec0::/10", "::/96", "::ffff:0:0/96",
        "2001:10::/28", "2001:2::/48", "2001:db8::/32", "100::/64", "2000::/3")]
    for c in (ipaddress.IPv4Address._constants, ipaddress.IPv6Address._constants):   # Python's own is_global tables
        nets += [*c._private_networks, *c._private_networks_exceptions, *getattr(c, "_reserved_networks", ())]
    nets += [ipaddress.ip_network(n) for n in py.MESH_DIAL_REFUSED_NETS]
    nets += [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                               "169.254.0.0/16")]
    for n in nets:
        lo, hi = int(n.network_address), int(n.broadcast_address)
        top = 2 ** n.max_prefixlen - 1
        for v in (lo, hi, lo + 1, hi - 1, lo - 1, hi + 1, rnd.randint(lo, hi)):
            v = min(max(v, 0), top)
            addrs.add(str(ipaddress.ip_address(v) if n.version == 4 else ipaddress.IPv6Address(v)))
    for _ in range(1500):
        addrs.add(str(ipaddress.IPv4Address(rnd.getrandbits(32))))
        addrs.add(str(ipaddress.IPv6Address(rnd.getrandbits(128))))
        addrs.add(str(ipaddress.IPv6Address((0x2000 << 112) | rnd.getrandbits(115))))
        addrs.add("::ffff:" + str(ipaddress.IPv4Address(rnd.getrandbits(32))))
        addrs.add("64:ff9b::" + str(ipaddress.IPv4Address(rnd.getrandbits(32))))
    v4s = [a for a in list(addrs) if ":" not in a][:400]
    for a in v4s:            # every v4 edge in its embedded v6 forms too
        n = int(ipaddress.IPv4Address(a))
        addrs.update({"::ffff:" + a, "::" + a, "64:ff9b::" + a, str(ipaddress.IPv6Address((0x2002 << 112) | (n << 80))),
                      str(ipaddress.IPv6Address((0x64ff9b0001 << 88) | ((n >> 16) << 64) | ((n & 0xFFFF) << 40)))})
    odd = ["", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.2.3.04", "256.1.1.1", "::1%eth0", "fe80::1%1", "localhost",
           "[::1]", " 1.1.1.1", "1.1.1.1 ", "::FFFF:1.1.1.1", "2001:DB8::1", "0x1.1.1.1", "1:2:3:4:5:6:7:8:9",
           "00000::1", "::ffff:01.2.3.4", "1" * 70, "2606:4700:4700:0:0:0:0:1111", "::", "0.0.0.0", "127.0.0.2",
           "2001:db8::1", "100::1", "2001:2::1", "2001:10::1", "fd7a:115c:a1e0::1"]
    addrs = sorted(addrs | set(OWN)) + odd
    vec = []
    for a in addrs:
        for port, lb in ((8443, False), (8443, True)):
            vec.append({"addr": a, "port": port, "lb": lb})
    for port in (0, 1023, 1024, 65535, 65536, -1):
        vec.append({"addr": "1.1.1.1", "port": port, "lb": False})
        vec.append({"addr": "10.0.0.1", "port": port, "lb": False})

    launches = ["permission_bypass=1,auto_allow_ipc=1", "permission_bypass=1,auto_allow_ipc=0",
                "permission_bypass=0,auto_allow_ipc=1", "permission_bypass=0,auto_allow_ipc=0",
                "auto_allow_ipc=0,permission_bypass=0", "auto_allow_ipc=1,permission_bypass=0", "bypass", "unattended",
                "headless", "attended", "", ",", "=", "permission_bypass=0", "auto_allow_ipc=0",
                "permission_bypass=0,permission_bypass=0", "permission_bypass=0,permission_bypass=1,auto_allow_ipc=0",
                "permission_bypass=0,auto_allow_ipc=0,",
                "permission_bypass=0,auto_allow_ipc=0,x=1", "permission_bypass=false,auto_allow_ipc=false",
                "permission_bypass=0 ,auto_allow_ipc=0", "Permission_bypass=0,auto_allow_ipc=0",
                "permission_bypass=00,auto_allow_ipc=0", "permission_bypass==0,auto_allow_ipc=0",
                "permission_bypass=0;auto_allow_ipc=0", "permission_bypass=0,auto_allow_ipc=0" + " " * 30,
                "permission_bypass=0,auto_allow_ipc=0" + "é" * 3, "permission_bypass=２,auto_allow_ipc=0"]
    lpy = []
    for s in launches:
        lm = py.mesh_parse_launch_mode(s)
        lpy.append({"ok": lm is not None, "pb": None if lm is None else lm["permission_bypass"],
                    "aa": None if lm is None else lm["auto_allow_ipc"], "unattended": py.mesh_launch_unattended(lm)})
    assert lpy[0]["unattended"] is True and lpy[3]["unattended"] is False

    peer = "0123456789abcdef0123456789abcdef"
    grants, gpy = [], []
    for launch in (None, *launches[:4], "bypass"):
        for att in (True, False):
            for bits in range(64):
                for own in (True, False):
                    for cap in ("message", "reply", "other"):
                        for d in ("in", "out", "x"):
                            grants.append({"launch": launch, "attended": att, "bits": bits, "own": own, "cap": cap,
                                           "dir": d})
                            lm = py.mesh_parse_launch_mode(launch) if launch is not None else None
                            r = py.grants_refusal({"v": 1, "policy_rev": 1, "attended": att, "peers": {peer: bits}},
                                                  lm, peer, own, cap, d)
                            gpy.append(r or "")

    seqs = [[{"t": 0.0, "addr": "1.1.1.1", "port": 8443, "punch": False}] * 8,
            [{"t": float(i // 7) * 30.0, "addr": "1.1.1.1", "port": 8443, "punch": False} for i in range(30)],
            [{"t": 0.5 * i, "addr": f"9.9.9.{i % 5}", "port": 9000 + i % 3, "punch": i % 2 == 0} for i in range(150)],
            [{"t": 0.0, "addr": "2.2.2.2", "port": 9000, "punch": True}] * 45
            + [{"t": 1.0, "addr": f"3.3.3.{i}", "port": 9000, "punch": False} for i in range(25)]
            + [{"t": 61.0, "addr": "2.2.2.2", "port": 9000, "punch": True}] * 3,
            [{"t": 0.0, "addr": "5.5.5.5", "port": 9000, "punch": True}] * 12
            + [{"t": 1.0, "addr": "5.5.5.5", "port": 9000, "punch": False}] * 8,
            [{"t": float(rnd.randint(0, 240)) / 2, "addr": f"4.4.4.{rnd.randint(0, 3)}", "port": 9000,
              "punch": rnd.random() < 0.4} for _ in range(400)]]
    for s in seqs[-1:]:
        s.sort(key=lambda o: o["t"])
    bpy = []
    real_time = py.time
    try:
        for seq in seqs:
            clock = [0.0]
            py.time = types.SimpleNamespace(monotonic=lambda: 1000.0 + clock[0])
            b = py.MeshDialBudget()
            res = []
            for op in seq:
                clock[0] = op["t"]
                res.append(b.take(op["addr"], op["port"], punch=op["punch"]))
            bpy.append(res)
    finally:
        py.time = real_time

    own = "ins_" + "f" * 32
    base = {"v": 1, "sub": own, "policy_rev": 3, "attended": True, "peers": {peer: 5}}
    rules = [base, {**base, "v": 2}, {**base, "v": 1.0}, {**base, "v": True}, {**base, "v": "1"},
             {k: v for k, v in base.items() if k != "v"}, {**base, "sub": "ins_" + "e" * 32}, {**base, "sub": None},
             {**base, "policy_rev": -1}, {**base, "policy_rev": 0}, {**base, "policy_rev": 3.0},
             {**base, "policy_rev": True}, {**base, "policy_rev": "3"}, {**base, "policy_rev": 2 ** 63 - 1},
             {**base, "policy_rev": 2 ** 63}, {**base, "policy_rev": 2 ** 200}, {**base, "policy_rev": -(2 ** 63) - 1}, {**base, "rev": 3, "policy_rev": None},
             {**base, "attended": 1}, {**base, "attended": False}, {**base, "peers": []}, {**base, "peers": {}},
             {**base, "peers": {"f" * 32: 1}}, {**base, "peers": {"A" * 32: 1}}, {**base, "peers": {"a" * 31: 1}},
             {**base, "peers": {peer: 2 ** 31 - 1}}, {**base, "peers": {peer: 2 ** 31}}, {**base, "peers": {peer: -1}},
             {**base, "peers": {peer: 1.0}}, {**base, "peers": {peer: True}},
             {**base, "peers": {f"{i:032x}": 1 for i in range(1000)}},
             {**base, "peers": {f"{i:032x}": 1 for i in range(1001)}}, [], "x", None]
    rpy = [py.mesh_rules_ok(r, own) is not None for r in rules]
    assert rpy[0] and not rpy[1] and rpy[rules.index({**base, "policy_rev": 2 ** 200})]
    def dialable():
        return [py.mesh_dialable(v["addr"], v["port"], v["lb"]) for v in vec]

    pyd = {"this Python": dialable()}
    for name in SIMULATED:                                # another version's `ipaddress` changes no answer
        with pytest.MonkeyPatch.context() as mp:
            simulate(mp, name)
            pyd[name] = dialable()
    pys = [py.mesh_site_addr_ok(v["addr"], v["port"], v["lb"]) for v in vec]
    # these ranges must be in the vectors and refused by Python itself
    for a in ("2001:db8::1", "100::1", "2001:2::1", "2001:10::1"):
        assert py.mesh_dialable(a, 8443) is False, a
    assert py.mesh_site_addr_ok("fd7a:115c:a1e0::1", 8443) is False

    vec_path = tmp_path / "policy_vectors.json"
    vec_path.write_text(json.dumps({"addrs": vec, "launch": launches, "grants": grants, "budget": seqs,
                                    "rules_own": own, "rules": rules}))
    env = {**os.environ, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly",
           "A4SX_MESH_POLICY_VECTORS": str(vec_path)}
    r = subprocess.run([str(_mesh_test_bin), "-test.count=1", "-test.run", "^TestPolicyNetfilterFromPython$"],
                       cwd=MOD / "internal" / "mesh", capture_output=True, text=True, timeout=120, env=env)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]
    go = json.loads((tmp_path / "policy_vectors.json.go.json").read_text(encoding="utf-8"))
    known = {a for a in addrs if _in_known_difference(a)}
    assert known and not any(g for v, g in zip(vec, go["dialable"]) if v["addr"] in known)
    for name, res in pyd.items():
        bad = [(v, p, g) for v, p, g in zip(vec, res, go["dialable"])
               if p != g and not (v["lb"] and v["addr"] in known)]
        assert not bad, f"Dialable differs from mesh_dialable ({name}) on {len(bad)} vectors: {bad[:10]}"
    bad = [(v, p, g) for v, p, g in zip(vec, pys, go["site"]) if p != g]
    assert not bad, f"SiteAddrOK differs from mesh_site_addr_ok on {len(bad)} vectors: {bad[:10]}"
    got = {(v["addr"], v["lb"]): (d, t) for v, d, t in zip(vec, go["dialable"], go["site"]) if v["port"] == 8443}
    assert {a: (got[a, False][0], got[a, True][0], got[a, False][1], got[a, True][1]) for a in OWN} == OWN
    assert go["launch"] == lpy
    bad = [(v, p, g) for v, p, g in zip(grants, gpy, go["grants"]) if p != g]
    assert not bad, f"GrantsRefusal differs from grants_refusal on {len(bad)} vectors: {bad[:10]}"
    assert go["budget"] == bpy
    assert go["rules"] == rpy, [(r, p, g) for r, p, g in zip(rules, rpy, go["rules"]) if p != g][:5]
    assert any(bpy[0]) and not all(bpy[0]) and not all(bpy[3])


@pytest.mark.skipif(os.name == "nt", reason="POSIX bash build script (tools/build_ipc_proxy_go.sh)")
@pytest.mark.slow
@pytest.mark.timeout(960)
@pytest.mark.skipif(_go() is None, reason="no Go toolchain (set A4SX_GO to a go binary)")
def test_the_five_target_build_is_reproducible_offline(tmp_path):
    """Two independent builds of all five targets (each with its own empty Go build cache, GOPROXY=off so nothing
    is fetched, -trimpath and the release flags of tools/build_ipc_proxy_go.sh) give byte-identical binaries. The
    one module dependency must already be in the module cache (any earlier `go build` there puts it in)."""
    bash = shutil.which("bash") or "/bin/bash"
    sums = []
    with _windows_syso_lock():
        for run in ("a", "b"):
            env = {**os.environ, "GO": _go(), "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off",
                   "GOCACHE": str(tmp_path / f"cache-{run}"), "CGO_ENABLED": "0"}
            env.pop("GOFLAGS", None)
            r = subprocess.run([bash, str(ROOT / "tools" / "build_ipc_proxy_go.sh"), "--all-targets", "--out",
                                str(tmp_path / run), "--version", "0.0.0-repro"],
                               cwd=ROOT, capture_output=True, text=True, timeout=450, env=env)
            assert r.returncode == 0, ("offline build failed (is golang.org/x/sys in the module cache? run `go mod "
                                       "download` in ipcproxy-go once):\n" + r.stdout[-4000:] + r.stderr[-4000:])
            sums.append((tmp_path / run / "0.0.0-repro" / "SHA256SUMS").read_text())
    assert len(sums[0].splitlines()) == 5
    assert sums[0] == sums[1], "NOT reproducible:\n" + sums[0] + "\n" + sums[1]


class _LiveHost:
    """What MeshMode needs from the Proxy (tests/test_ipc_proxy_mesh.py's StubHost, trimmed): it records events."""

    def __init__(self, py, agent):
        import threading
        self.agent, self.rate, self.harness_present = agent, dict(py.RATE_DEFAULT), True
        self.mesh_aids, self.links, self.events, self.frames, self.local = set(), {}, [], [], []
        self.lock = threading.Lock()

    def event(self, kind, **kw):
        with self.lock:
            self.events.append((kind, kw))

    def ev(self, kind):
        with self.lock:
            return [kw for k, kw in self.events if k == kind]

    def mesh_link_up(self, link):
        self.links[link.peer] = link

    def mesh_link_down(self, link):
        if self.links.get(link.peer) is link:
            del self.links[link.peer]

    def on_frame(self, link, fr):
        self.frames.append((link.peer, fr))

    def mesh_notice(self, link, code, mid):
        pass

    def mesh_local_notice(self, key, text, *a, **kw):
        self.local.append((key, text))

    def mesh_link_notice(self, link, code, presence=False):
        self.local.append((f"{link.peer}:{code}", None))

    def mesh_wants(self, aid):
        self.mesh_aids.add(aid)
        return True


@pytest.mark.timeout(420)
@pytest.mark.skipif(_go() is None, reason="no Go toolchain (set A4SX_GO to a go binary)")
def test_live_mesh_handshake_between_go_and_python_both_ways(tmp_path, monkeypatch, _mesh_test_bin):
    """#3028 round 3b (B2): a real §8.2 handshake both ways between cli/ipc_proxy.py's MeshMode and the Go transport,
    each with its own instance key and a member token from the same fake registry (tests/_mesh_fake_registry.py):
    Go's DialTLS against Python's _serve_tls, then Python's dial_tls against Go's ServeTLS. The signed-input vectors
    (mesh_tls_client_input, mesh_island_input) are compared byte for byte as well."""
    import base64
    import importlib.util
    import json
    import time

    sys.path.insert(0, str(ROOT / "tests"))
    from _mesh_fake_registry import FakeRegistry

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))   # tier (c) refuses with a stored sign-in
    spec = importlib.util.spec_from_file_location("_ipc_proxy_m4_live", ROOT / "cli" / "ipc_proxy.py")
    py = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(py)

    def b64u(b):
        return base64.urlsafe_b64encode(b).decode().rstrip("=")

    def wait_for(fn, timeout):
        end = time.time() + timeout
        while time.time() < end:
            v = fn()
            if v:
                return v
            time.sleep(0.05)
        return None

    mesh = "msh_" + "a" * 32
    reg = FakeRegistry()
    host = _LiveHost(py, "pycell")
    timing = {"ping_s": 1.0, "pong_misses": 3, "hello_s": 5.0, "revocations_wait_s": 2, "peers_wait_s": 1,
              "poll_floor_s": 0.3, "backoff_start_s": 0.2, "backoff_max_s": 1.0, "handshake_s": 10.0,
              "publish_s": 30.0, "publish_gap_s": 0.3, "warming_backoff_start_s": 0.2, "warming_backoff_max_s": 1.0}
    node = py.MeshMode(host, {"mesh_id": mesh, "tier": "reduced", "registry": reg.origin, "key": "a4sx_lib_" + "t" * 32,
                              "key_root": str(tmp_path / "keys" / "pycell"), "agent": "pycell",
                              "listen": ("127.0.0.1", 0), "allow_loopback": True, "relay": False, "timing": timing})
    host.mesh = node
    proc = None
    try:
        node.start()
        assert node.started.wait(45), host.events
        go_dir = tmp_path / "gokey"
        go_dir.mkdir(mode=0o700)
        gid = py.MeshIdentity(str(go_dir))               # the Go end's key, made as a Python cell makes it
        go_iid = "ins_" + "6" * 32
        reg.instances[go_iid] = {"mesh_id": mesh, "member_id": "mbr_" + "6" * 32, "aid": gid.aid, "spki": gid.spki}
        out_dir = tmp_path / "out"
        out_dir.mkdir()
        cfg = {"jwks": reg.jwks(), "issuer": reg.origin, "mesh_id": mesh, "key_dir": str(go_dir),
               "instance_id": go_iid, "member_token": reg.member_token(go_iid), "revocations": reg.revocation_list(mesh),
               "py_instance_id": node.iid, "py_s256": node.ident.s256, "py_port": node.listen_sock.getsockname()[1],
               "out_dir": str(out_dir)}
        (tmp_path / "live.json").write_text(json.dumps(cfg))
        env = {**os.environ, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly",
               "A4SX_MESH_LIVE_CONFIG": str(tmp_path / "live.json")}
        proc = subprocess.Popen([str(_mesh_test_bin), "-test.count=1", "-test.run",
                                 "^TestInteropLiveHandshakeWithPython$"], cwd=MOD / "internal" / "mesh", env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        port = wait_for(lambda: (out_dir / "port").exists() and (out_dir / "port").read_text() or proc.poll() is not None,
                        300)
        assert isinstance(port, str) and port.isdigit(), proc.communicate(timeout=60)[0][-4000:]
        # (1) Go dialled us: our _serve_tls took it (and the link went down when Go closed it)
        assert any(e.get("peer") == go_iid for e in host.ev("mesh_link_up")), host.events[-10:]
        assert wait_for(lambda: go_iid not in node.direct, 15), host.events[-10:]
        # (2) we dial Go's ServeTLS, pinned to the Go end's key
        rec = {"mesh_id": mesh, "instance_id": go_iid, "aid": gid.aid, "pop_spki_s256": gid.s256, "seq": 1,
               "candidates": [], "name": "gocell"}
        link = node.dial_tls(rec, "127.0.0.1", int(port))
        assert link is not None, host.events[-10:]
        assert link.info["sub"] == go_iid and link.info["aud"] == mesh
        res = wait_for(lambda: (out_dir / "result.json").exists() and json.loads((out_dir / "result.json").read_text()),
                       30)
        (out_dir / "done").write_text("1")
        output = proc.communicate(timeout=120)[0]
        assert proc.returncode == 0, output[-4000:]
        assert res["dial"] == "ok" and res["dial_peer"] == node.iid, res
        assert res["serve"] == "ok" and res["serve_peer"] == node.iid, res
        assert res["s256"] == gid.s256
        assert not host.ev("mesh_handshake_refused") and not host.ev("dial_failed"), host.events[-10:]
        # the signed inputs, byte for byte
        assert res["tls_input"] == b64u(py.mesh_tls_client_input("SS", "CC", "NC", 1700000000, "msh_s", "ins_s",
                                                                 "msh_c", "ins_c"))
        assert res["island_input"] == b64u(py.mesh_island_input("init", "ni", "nr", "si", "sr", "mi", "mr", "ii", "ir"))
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        node.stop()
        reg.close()


@pytest.mark.timeout(180)
@pytest.mark.skipif(_go() is None, reason="no Go toolchain (set A4SX_GO to a go binary)")
def test_mesh_lan_rules_and_adapters_agree_with_python(tmp_path, _mesh_test_bin):
    """#3036 round 5: the LAN dial rules, Go against
    cli/ipc_proxy.py's own functions on the same inputs: this host's real interfaces through mesh_own_prefixes and
    mesh_site_prefixes (which adapters count: loopback, container/VM bridges and veths never; VPN/overlay links and
    overlay space never for a site; a named interface always), with several allow-lists; mesh_site_source on
    seeded prefixes and addresses; mesh_site_sig_ok on good and tampered candidates; MeshPreAuth.source; and
    MeshMode.lan_candidates (reach site + net + sig, own mesh, an int seq, the first MESH_MAX_SITE, own subnet)."""
    import importlib.util
    import ipaddress
    import json
    import random

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    spec = importlib.util.spec_from_file_location("_ipc_proxy_m4_lan_py", ROOT / "cli" / "ipc_proxy.py")
    py = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(py)
    rnd = random.Random(3036)

    def pfx_out(ps):
        return sorted([n, str(o), str(net)] for n, o, net in ps)

    names = sorted({n for n, _o, _net in py.mesh_own_prefixes(("lo", "docker0"))} | {"lo", "docker0"})
    allowed = [[], ["docker0"], ["lo"], ["tun0"], ["tailscale0"], names[:3]]
    own_py = [pfx_out(py.mesh_own_prefixes(tuple(a))) for a in allowed]
    site_py = [pfx_out(py.mesh_site_prefixes(tuple(a))) for a in allowed]

    fake = [("eth0", "192.168.1.10", "192.168.0.0/20"), ("wlan0", "10.20.30.40", "10.20.16.0/20"),
            ("eth1", "fd12:3456:789a:1::5", "fd12:3456:789a:1::/64"), ("tun0", "10.8.0.2", "10.8.0.0/24"),
            ("ts", "100.70.1.2", "100.64.0.0/10"), ("lo", "127.0.0.1", "127.0.0.0/20")]
    addrs = ["192.168.1.20", "192.168.1.10", "192.168.15.255", "192.168.16.1", "10.20.20.1", "10.8.0.9",
             "fd12:3456:789a:1::9", "fd12:3456:789a:2::9", "100.70.1.3", "127.0.0.2", "127.0.0.1", "8.8.8.8",
             "::ffff:192.168.1.20", "fe80::1", "", "x", "192.168.1.20%eth0"]
    addrs += [str(ipaddress.ip_address(rnd.getrandbits(32))) for _ in range(40)]
    addrs += [f"192.168.{rnd.randrange(0, 20)}.{rnd.randrange(1, 255)}" for _ in range(40)]
    source = []
    for a in addrs:
        for port in (4001, 80, 65535):
            for lb in (False, True):
                ps = [list(x) for x in rnd.sample(fake, rnd.randrange(1, len(fake) + 1))]
                source.append({"addr": a, "port": port, "lb": lb, "prefixes": ps})
    src_py = []
    for v in source:
        pre = [(n, ipaddress.ip_address(o), ipaddress.ip_network(net)) for n, o, net in v["prefixes"]]
        r = py.mesh_site_source(v["addr"], v["port"], pre, v["lb"])
        src_py.append(None if r is None else str(r))
    assert any(src_py) and not all(src_py)

    key = ed25519.Ed25519PrivateKey.generate()
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def signed(mesh, ins, addr, port, seq):
        return py.mesh_b64u(key.sign(py.mesh_site_sig_input(mesh, ins, addr, port, seq)))
    good = {"kind": "tls", "addr": "192.168.1.20", "port": 4001, "reach": "site", "net": "192.168.0.0/20",
            "sig": signed("msh_lan", "ins_b", "192.168.1.20", 4001, 9)}
    # a tampered signature: flip one bit in the middle of R (byte 10). Replacing the last two base64url
    # characters with "AA" only zeroed S's top byte, which is already zero for ~1 key in 16 -- a no-op tamper.
    raw = bytearray(py.mesh_b64u_decode(good["sig"]))
    raw[10] ^= 0x01
    bad_sig = py.mesh_b64u(bytes(raw))
    assert bad_sig != good["sig"]
    sig = [{"cand": good, "mesh": "msh_lan", "ins": "ins_b", "seq": 9},
           {"cand": good, "mesh": "msh_lan", "ins": "ins_b", "seq": 10},
           {"cand": good, "mesh": "msh_other", "ins": "ins_b", "seq": 9},
           {"cand": good, "mesh": "msh_lan", "ins": "ins_c", "seq": 9},
           {"cand": {**good, "addr": "192.168.1.21"}, "mesh": "msh_lan", "ins": "ins_b", "seq": 9},
           {"cand": {**good, "port": 4002}, "mesh": "msh_lan", "ins": "ins_b", "seq": 9},
           {"cand": {**good, "sig": bad_sig}, "mesh": "msh_lan", "ins": "ins_b", "seq": 9},
           {"cand": {**good, "sig": "!!"}, "mesh": "msh_lan", "ins": "ins_b", "seq": 9},
           {"cand": {k: v for k, v in good.items() if k != "sig"}, "mesh": "msh_lan", "ins": "ins_b", "seq": 9}]
    sig_py = [py.mesh_site_sig_ok(v["cand"], v["mesh"], v["ins"], v["seq"], spki) for v in sig]
    assert sig_py[0] and not any(sig_py[1:])
    for v in sig:
        v["spki"] = py.mesh_b64u(spki)

    pre_in = ["10.1.2.3:5", "[::ffff:10.1.2.3]:5", "[2001:db8:1:2:3:4:5:6]:5", "[fe80::1]:5", "[::1]:5",
              "127.0.0.1:9"]
    pre_py = [py.MeshPreAuth.source((a.rsplit(":", 1)[0].strip("[]"), 5)) for a in pre_in]

    m = object.__new__(py.MeshMode)
    m.mesh_id = "msh_lan"

    def ok(a, p, seq=9, **kw):
        return {"kind": "tls", "addr": a, "port": p, "reach": "site", "net": "192.168.0.0/20",
                "sig": signed("msh_lan", "ins_b", a, p if isinstance(p, int) else 0, seq), **kw}
    recs = [
        [ok("192.168.1.20", 4001)],
        [ok("192.168.1.20", 4001, reach="direct")],
        [{k: v for k, v in ok("192.168.1.20", 4001).items() if k != "net"}],
        [{**ok("192.168.1.20", 4001), "net": 5}],
        [{k: v for k, v in ok("192.168.1.20", 4001).items() if k != "sig"}],
        [ok("8.8.8.8", 4001), ok("192.168.1.20", 4001), ok("192.168.1.21", 4001)],      # the first 2 only
        [ok("192.168.1.10", 4001)],                                                     # our own address
        [ok("10.8.0.9", 4001)],                                                         # an overlay link's subnet
        [ok("127.0.0.2", 4001)], [ok("192.168.1.20", 80)], [ok("192.168.1.20", 4001, kind="relay")],
        [ok("192.168.1.20", "4001")], [ok("fd12:3456:789a:1::9", 4001)],
    ]
    lan, lan_py = [], []
    m.own_prefixes = lambda allowed: [(n, ipaddress.ip_address(o), ipaddress.ip_network(net)) for n, o, net in fake]
    for cands in recs:
        for seq in (9, "9", None):
            for mesh in ("msh_lan", "msh_x"):
                for lb in (False, True):
                    for ifs in ([], ["tun0"]):
                        rec = {"mesh_id": mesh, "candidates": cands, **({"seq": seq} if seq is not None else {})}
                        lan.append({"rec": rec, "lb": lb, "ifs": ifs, "prefixes": [list(x) for x in fake]})
                        m.allow_loopback, m.site_ifs = lb, tuple(ifs)
                        lan_py.append([[c.get("addr"), str(c.get("port")), str(s)] for c, s in m.lan_candidates(rec)])
    assert any(lan_py) and not all(lan_py)

    vec_path = tmp_path / "lan_vectors.json"
    vec_path.write_text(json.dumps({"allowed": allowed, "source": source, "sig": sig, "preauth": pre_in,
                                    "lan": lan}))
    env = {**os.environ, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly",
           "A4SX_MESH_LAN_VECTORS": str(vec_path)}
    r = subprocess.run([str(_mesh_test_bin), "-test.count=1", "-test.run", "^TestLanFromPython$"],
                       cwd=MOD / "internal" / "mesh", capture_output=True, text=True, timeout=120, env=env)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]
    go = json.loads((tmp_path / "lan_vectors.json.go.json").read_text(encoding="utf-8"))
    if sys.platform == "linux":
        assert [sorted(x) for x in go["own"]] == own_py, (allowed, go["own"], own_py)
        assert [sorted(x) for x in go["site"]] == site_py, (allowed, go["site"], site_py)
    bad = [(v["addr"], v["port"], v["lb"], p, g) for v, p, g in zip(source, src_py, go["source"]) if p != g]
    assert not bad, f"SiteSource differs from mesh_site_source on {len(bad)} vectors: {bad[:10]}"
    assert go["sig"] == sig_py
    assert go["preauth"] == pre_py
    bad = [(v, p, g) for v, p, g in zip(lan, lan_py, go["lan"]) if p != g]
    assert not bad, f"lanCandidates differs from lan_candidates on {len(bad)} vectors: {bad[:5]}"


_AUTH_NOW = 1797265400.25   # a fixed "now" with a quarter second, so x.5 offsets are exact in both languages


def _auth_vectors():
    """#3041 vectors for MeshMode._call / _relay_ws: each case a start state and calls, each call the registry's
    answers in order (a retry takes the next one; the last one repeats). `date_skew`: the answer's Date minus now."""
    pop = lambda st, d, **kw: {"status": st, "code": "pop_invalid", "date_skew": d, **kw}   # noqa: E731
    ok = {"status": 200, "code": None, "date_skew": 0.0}
    fresh = {"offset": 0, "skew": None, "notice": None, "auth_error": None, "count": 0, "stopped": False}
    bounded = {**fresh, "offset": 300, "skew": 300, "notice": ["bounded", 300]}
    unbounded = {**fresh, "skew": 4000, "notice": ["unbounded", 4000], "auth_error": "clock_skew"}
    stale = {**fresh, "skew": 4000}
    cases = []
    # the skew cap (1 h, both ways), its notice threshold and Python's round-half-to-even, from each start state
    skews = [0.0, 59.5, 60.0, 60.5, 61.0, 61.5, -60.5, -61.0, 299.0, 300.0, 315.0, 330.0, 330.5, 331.0, 3599.5,
             3600.0, 3600.25, 3600.5, 3600.75, 3601.0, -3600.0, -3600.5, -3601.0, 4000.0, 4030.0, 4031.0, 86400.0,
             -86400.0, 4.0e9, None]
    for st in (fresh, bounded, unbounded, stale):
        for d in skews:
            for auth in ("mt", "key+pop", "relay"):
                good = {"status": 101, "code": None, "date_skew": 0.0} if auth == "relay" else ok
                cases.append({"auth": auth, "state": st, "calls": [[pop(401, d), good]]})
                cases.append({"auth": auth, "state": st, "calls": [[pop(401, d), pop(401, d)], [good]]})
    # the local refusal set and its thresholds, one and two calls, every auth kind
    codes = [(401, "pop_invalid"), (403, "pop_invalid"), (401, "member_token_invalid"), (403, "member_revoked"),
             (403, "instance_revoked"), (403, "join_key_revoked"), (403, "key_revoked"),
             (403, "mesh_member_revoked"), (404, "instance_not_found"), (401, "auth_missing"), (403, "forbidden"),
             (401, None), (500, None), (0, None), (401, "Bad-Code"), (503, "warming"), (404, "mesh_not_found")]
    for auth in ("mt", "key", "key+pop", "relay"):
        for st_code in codes:
            for n in (1, 2, 3):
                for repl in (False, True):
                    for date in (None, 0.0, 120.0, 300.0):
                        a = {"status": st_code[0], "code": st_code[1], "date_skew": date, "replace_token": repl}
                        for st in (fresh, bounded):
                            cases.append({"auth": auth, "state": st, "calls": [[a] for _ in range(n)]})
    # recovery: a failing sign-in, then an answer that takes it; a stopped mode is mesh_stopped first
    for auth in ("mt", "key", "key+pop"):
        cases.append({"auth": auth, "state": {**fresh, "auth_error": "pop_invalid", "count": 1}, "calls": [[ok]]})
        cases.append({"auth": auth, "state": {**fresh, "stopped": True, "auth_error": "clock_skew"},
                      "calls": [[{"status": 401, "code": "auth_missing", "date_skew": None}]]})
    return cases


def _auth_python(py, cases):
    """cli/ipc_proxy.py's own answers for _auth_vectors: MeshMode._call / _relay_ws on a MeshMode with only the
    fields they read, a fake registry, its time.time() fixed at _AUTH_NOW (in this module copy only)."""
    import threading
    import time as _time
    import types

    class _T:
        def __getattr__(self, k):
            return getattr(_time, k)

        @staticmethod
        def time():
            return _AUTH_NOW

    py.time = _T()

    class _Ident:
        aid, s256, dir = "I" + "A" * 42, "B" * 43, None

        def sign(self, data):
            return b"sig:" + data[:16]

    class _Host:
        def __init__(self):
            self.events, self.notices = [], []

        def event(self, name, **kw):
            self.events.append((name, kw))

        def mesh_local_notice(self, key, text, *a, **kw):
            self.notices.append([key, text])

    out = []
    for c in cases:
        m = object.__new__(py.MeshMode)
        st = c["state"]
        host, said = _Host(), []
        m.mesh_id, m.iid, m.ident, m.host = "msh_" + "0" * 32, "ins_" + "a" * 32, _Ident(), host
        m.token, m._key, m.resumes, m.lock = "tok_1", "key_1", 0, threading.Lock()
        m.remint_gap, m.remint_asked, m.token_at = 10.0, float("-inf"), 0.0
        m.clock_offset_s, m.clock_skew_s = st["offset"], st["skew"]
        m._last_clock_notice = tuple(st["notice"]) if st["notice"] else None
        m.auth_error, m.auth_error_count = st["auth_error"], st["count"]
        m.stopped, m.stopped_code, m.paused = st["stopped"], None, None
        m.timing = {"relay_dial_s": 5.0}
        # the registry warming gate (MeshWarmGate) is its own feature, not #3041's: one that always admits
        m._warm_gate = types.SimpleNamespace(admit=lambda: True, done=lambda: None, ok=lambda: None,
                                             note=lambda *a, **kw: False, last_wait=None)
        m.say = said.append
        m.write_peer_view = lambda: None
        m.relay_claim = lambda: {"port": None}
        n = [0]
        answers = []
        reg = types.SimpleNamespace(clock_offset_s=st["offset"], date=None)

        def take(a, m=m, n=n, reg=reg):
            n[0] += 1
            if a.get("replace_token"):
                m.token = m.token + "x"
            reg.date = None if a["date_skew"] is None else _AUTH_NOW + a["date_skew"]
            return a

        def request(method, path, body=None, bearer=None, pop=None, timeout=30.0, answers=answers, take=take, **kw):
            a = take(answers[min(n[0], len(answers) - 1)])
            return a["status"], ({"error": {"code": a["code"]}} if a["code"] is not None else None)

        def take_date(reg=reg):
            d, reg.date = reg.date, None
            return d

        reg.request, reg.take_retry_after, reg.take_cut, reg.take_server_date = request, (lambda: None), (
            lambda: False), take_date
        m.reg = reg

        def ws_connect(r, path, hdr, timeout, port=None, answers=answers, take=take, reg=reg):
            a = take(answers[min(n[0], len(answers) - 1)])
            if a["status"] == 101:
                return object(), b""
            e = py.MeshError(a["code"] or f"http_{a['status']}", "x")
            e.status, e.server_date, e.details, e.retry_after, e.envelope = a["status"], reg.date, {}, None, False
            raise e

        py.mesh_ws_connect = ws_connect
        py.MeshRelayConn = lambda *a, **kw: types.SimpleNamespace(start=lambda: "conn")
        steps = []
        for call in c["calls"]:
            answers[:] = call
            n[0] = 0
            try:
                if c["auth"] == "relay":
                    m._relay_ws("op=listen")
                else:
                    m._call("GET", "/x", auth=c["auth"])
                good = True
            except py.MeshError:
                good = False
            steps.append({"requests": n[0], "ok": good, "offset": m.clock_offset_s, "auth_error": m.auth_error,
                          "count": m.auth_error_count, "skew": m.clock_skew_s,
                          "notice": list(m._last_clock_notice) if m._last_clock_notice else None,
                          "reg_offset": reg.clock_offset_s, "local_fault": m.local_fault(),
                          "notices": [list(x) for x in host.notices], "said": list(said),
                          "events": [[kw["code"], kw["offset_s"]] for e, kw in host.events
                                     if e == "mesh_clock_skew"]})
        out.append(steps)
    return out


@pytest.mark.timeout(300)
@pytest.mark.skipif(_go() is None, reason="no Go toolchain (set A4SX_GO to a go binary)")
def test_mesh_clock_skew_and_sign_in_faults_agree_with_python(tmp_path, _mesh_test_bin):
    """#3041 in Go (#3042): the clock-skew cap (1 h both ways, round half to even), the 30 s notice window, a stale
    clock_skew_s cleared, and which refusals count as this cell's own sign-in failing (a key's 401 and the
    revocation codes at once, a member token's from the second, a replaced token never) — Go's regCall and
    dialRelayWS against cli/ipc_proxy.py's own MeshMode._call and _relay_ws, call by call, texts included."""
    import importlib.util
    import json

    spec = importlib.util.spec_from_file_location("_ipc_proxy_3042_auth_py", ROOT / "cli" / "ipc_proxy.py")
    py = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(py)
    cases = _auth_vectors()
    want = _auth_python(py, cases)
    flat = [s for steps in want for s in steps]
    # the vectors reach what they are for (Python itself says so)
    assert py.MESH_CLOCK_SKEW_MAX_S == 3600 and py.MESH_CLOCK_SKEW_NOTICE_S == 60
    assert {s["auth_error"] for s in flat} >= {None, "clock_skew", "pop_invalid", "member_token_invalid",
                                               "join_key_revoked", "instance_revoked", "auth_missing", "http_401"}
    assert {s["local_fault"] for s in flat} == {None, "clock_skew", "mesh_auth_failed", "mesh_stopped"}
    assert any(s["offset"] == 3600 for s in flat) and any(s["offset"] == -3600 for s in flat)
    assert any(s["skew"] == 3601 and s["offset"] == 0 for s in flat)
    assert any(s["requests"] == 2 and s["ok"] for s in flat) and any(s["notices"] for s in flat)

    n_shards = min(8, max(2, (os.cpu_count() or 4) // 2))
    chunks = [cases[i::n_shards] for i in range(n_shards)]
    chunks = [c for c in chunks if c]
    n_active = len(chunks)
    base_env = {**os.environ, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly"}

    def _run_auth_chunk(idx_chunk):
        idx, chunk = idx_chunk
        vp = tmp_path / f"auth_vectors_{idx}.json"
        vp.write_text(json.dumps({"now": _AUTH_NOW, "cases": chunk}), encoding="utf-8")
        env = {**base_env, "A4SX_MESH_AUTH_VECTORS": str(vp)}
        r = subprocess.run(
            [str(_mesh_test_bin), "-test.count=1", "-test.run", "^TestAuthVectorsFromPython$"],
            cwd=MOD / "internal" / "mesh", capture_output=True, text=True, timeout=240, env=env,
        )
        assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]
        return json.loads((tmp_path / f"auth_vectors_{idx}.json.go.json").read_text(encoding="utf-8"))["cases"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=n_active) as pool:
        parts = list(pool.map(_run_auth_chunk, enumerate(chunks)))
    go = [None] * len(cases)
    for idx, part in enumerate(parts):
        go[idx::n_active] = part
    assert len(go) == len(want)
    bad = [(c, p, g) for c, p, g in zip(cases, want, go) if p != g]
    assert not bad, f"Go differs from MeshMode._call/_relay_ws on {len(bad)} of {len(cases)} cases: {bad[:3]}"


@pytest.mark.timeout(300)
@pytest.mark.skipif(_go() is None, reason="no Go toolchain (set A4SX_GO to a go binary)")
def test_peer_reasons_and_send_faults_agree_with_python(tmp_path):
    """#3041 in Go: peer_reason, Go's peerReason against Python's on every NOTICE_REASONS and OWN_SEND_REASONS key
    and junk: a peer's nack or notice naming one of this cell's own-send reasons (the three local ones included)
    is unaccepted_reason, never a cause the sender would blame on itself."""
    import importlib.util
    import json

    spec = importlib.util.spec_from_file_location("_ipc_proxy_3042_reason_py", ROOT / "cli" / "ipc_proxy.py")
    py = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(py)
    reasons = sorted(py.NOTICE_REASONS) + sorted(py.OWN_SEND_REASONS) + ["", "x", "OFFLINE", "mesh_stopped ",
                                                                         "unaccepted_reason", "gate_refused"]
    want_peer = [[py.peer_reason(r, "unknown"), py.peer_reason(r, "gate_refused")] for r in reasons]
    assert all(w == [py.UNACCEPTED_REASON] * 2 for w, r in zip(want_peer, reasons)
               if r in ("mesh_stopped", "clock_skew", "mesh_auth_failed"))
    vec_path = tmp_path / "reason_vectors.json"
    vec_path.write_text(json.dumps({"reasons": reasons}), encoding="utf-8")
    env = {**os.environ, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly",
           "A4SX_PROXY_REASON_VECTORS": str(vec_path)}
    r = subprocess.run([_go(), "test", "-count=1", "-run", "^TestReasonVectorsFromPython$", "./internal/proxy"],
                       cwd=MOD, capture_output=True, text=True, timeout=240, env=env)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]
    go = json.loads((tmp_path / "reason_vectors.json.go.json").read_text(encoding="utf-8"))
    bad = [(r, p, g) for r, p, g in zip(reasons, want_peer, go["peer"]) if p != g]
    assert not bad and len(go["peer"]) == len(reasons), bad


def test_own_refusal_codes_are_read_from_python_call():
    """#3042 review: Go's OwnRefusalCodes is generated from MeshMode._call's own source (gen_texts.py
    own_refusal_codes); the extractor finds exactly that branch, follows a change to it, and refuses to guess when the
    branch is gone or doubled."""
    gen = _gen()
    src = _ipc_proxy_src()
    codes = gen.own_refusal_codes(src)
    assert "join_key_revoked" in codes and "instance_revoked" in codes and len(codes) == len(set(codes))
    old = '"key_revoked", "mesh_member_revoked"'
    assert src.count(old) == 1
    sl = _mesh_mode_stop_slice()
    assert sl.count(old) == 1
    assert sorted(gen.own_refusal_codes(sl.replace(old, '"key_revoked", "mesh_member_revoked", "new_code"'))) == \
        sorted(codes + ["new_code"])
    for bad in (sl.replace('elif auth in ("key", "key+pop") and (', 'elif auth in ("key",) and ('),
                sl.replace("def _call(self", "def _call_renamed(self")):
        with pytest.raises(SystemExit):
            gen.own_refusal_codes(bad)


def test_stop_codes_are_read_from_python_and_any_other_shape_fails_loudly():
    """#3166 review (nit A): Go's BootstrapStopCodes and MintStopCodes are generated from MeshMode._bootstrap's stop
    `if` and MESH_MINT_STOP_CODES; the extractors refuse a code added or removed (the reviewed counts), another
    `e.code in` combined with the stop test, a second stop `if`, and a mint check that no longer reads the constant."""
    gen = _gen()
    src = _ipc_proxy_src()
    boot, mint = gen.bootstrap_stop_codes(src), gen.mint_stop_codes(src)
    assert len(boot) == gen.BOOTSTRAP_STOP_COUNT == 18 and "bad_pop_key" in boot and "client_update_required" in boot
    assert mint == ["member_inactive", "instance_revoked", "auth_invalid", "auth_missing", "mesh_inactive",
                    "client_update_required"]
    old_b, old_t = '"launch_profile_changed") \\\n                        or openssl_fails >= MESH_OPENSSL_TRIES:', \
        "or openssl_fails >= MESH_OPENSSL_TRIES:"
    assert src.count(old_b) == 1 and src.count(old_t) == 1
    old_m = '"mesh_inactive",\n                        "client_update_required")'
    assert src.count(old_m) == 1
    sl = _mesh_mode_stop_slice()
    assert sl.count(old_b) == 1 and sl.count(old_t) == 1 and sl.count(old_m) == 1
    for bad in (sl.replace(old_b, '"launch_profile_changed", "new_code") \\\n                        or openssl_fails >= '
                                  'MESH_OPENSSL_TRIES:'),
                sl.replace(old_t, 'or e.code in ("other",) or openssl_fails >= MESH_OPENSSL_TRIES:'),
                sl.replace(old_t, 'or openssl_fails > MESH_OPENSSL_TRIES:'),
                sl.replace("def _bootstrap(self", "def _bootstrap_renamed(self")):
        with pytest.raises(SystemExit):
            gen.bootstrap_stop_codes(bad)
    for bad in (sl.replace(old_m, '"mesh_inactive")'),
                sl.replace(old_m, '"mesh_inactive",\n                        "client_update_required", "x")'),
                sl.replace("if e.code in MESH_MINT_STOP_CODES:", "if e.code in MESH_MINT_STOP_CODES + ('x',):")):
        with pytest.raises(SystemExit):
            gen.mint_stop_codes(bad)


@pytest.mark.timeout(400)
@pytest.mark.skipif(_go() is None, reason="no Go toolchain (set A4SX_GO to a go binary)")
def test_mesh_capabilities_tiers_agree_with_python(tmp_path):
    """`mesh-capabilities` names the same isolation tiers as cli/ipc_proxy.py's mesh_capabilities() on this OS
    (only reduced on Windows and macOS), and both report mesh mode here. Run it on each OS to check that OS."""
    import json
    exe = tmp_path / ("a4sx-ipc-proxy.exe" if os.name == "nt" else "a4sx-ipc-proxy")
    env = {**os.environ, "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly"}
    r = subprocess.run([_go(), "build", "-o", str(exe), "./cmd/a4sx-ipc-proxy"], cwd=MOD, capture_output=True,
                       text=True, timeout=300, env=env)
    assert r.returncode == 0, r.stderr[-3000:]
    go = json.loads(subprocess.run([str(exe), "mesh-capabilities"], capture_output=True, text=True, timeout=60,
                                   check=True).stdout)
    py = json.loads(subprocess.run([sys.executable, "-I", str(ROOT / "cli" / "ipc_proxy.py"), "mesh-capabilities"],
                                   capture_output=True, text=True, timeout=60, check=True).stdout)
    assert go["tiers"] == py["tiers"], (go["tiers"], py["tiers"])
    assert go.get("mesh") == py.get("mesh"), (go.get("mesh"), py.get("mesh"))


@pytest.mark.skipif(os.name == "nt", reason="POSIX bash build script (tools/build_ipc_proxy_go.sh)")
@pytest.mark.timeout(300)
@pytest.mark.skipif(_go() is None, reason="no Go toolchain (set A4SX_GO to a go binary)")
def test_build_script_a4sx_refuses_placeholder_and_stamps_version(tmp_path):
    """W5-prep S3: --cmd a4sx enforces strict X.Y.Z non-placeholder versions and verifies the stamped binary."""
    bash = shutil.which("bash") or "/bin/bash"
    script = str(ROOT / "tools" / "build_ipc_proxy_go.sh")
    env = {**os.environ, "GO": _go(), "GOTOOLCHAIN": "local"}

    bad_vers = ("0.0.0", "0.0.0-go", "0.0.0-dev", "1.2")

    def _run_bad(idx_ver):
        idx, bad_ver = idx_ver
        out = tmp_path / f"bad-{idx}"
        out.mkdir()
        r = subprocess.run(
            [bash, script, "--cmd", "a4sx", "--out", str(out), "--targets", "linux/amd64", "--version", bad_ver],
            cwd=ROOT, capture_output=True, text=True, timeout=60, env=env,
        )
        return bad_ver, r.returncode

    def _run_ok():
        return subprocess.run(
            [bash, script, "--cmd", "a4sx", "--out", str(tmp_path), "--targets", "linux/amd64", "--version", "7.7.77"],
            cwd=ROOT, capture_output=True, text=True, timeout=240, env=env,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        f_ok = pool.submit(_run_ok)
        f_bad = [pool.submit(_run_bad, iv) for iv in enumerate(bad_vers)]
        for f in f_bad:
            bad_ver, rc = f.result()
            assert rc != 0, f"expected refusal for --cmd a4sx --version {bad_ver}, got 0"
        r_ok = f_ok.result()
    assert r_ok.returncode == 0, r_ok.stdout[-2000:] + r_ok.stderr[-2000:]
    built = tmp_path / "7.7.77" / "a4sx-linux-amd64"
    assert built.is_file() and b"a4sx-release-stamp:7.7.77" in built.read_bytes()
