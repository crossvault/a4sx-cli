"""#2817: the signed CLI release manifest, in REQUIRE-MODE (signed-only since CLI 1.0.0 Plan 1 Gate 1).

`a4sx update` fetches /cli/release.json + .sig, checks them against TRUSTED_RELEASE_KEYS, and checks the downloaded
files against the signed hashes. Require-mode (RELEASE_SIG_REQUIRED, ON): any problem, or a TEST key, refuses and keeps
the installed CLI. Warn-only (RELEASE_SIG_REQUIRED=False, tested via monkeypatch): any problem prints one warning and
the update goes on.
Every key here is generated fresh in the test and injected with `keys=` or monkeypatch; no private key is committed.
The pinned constant holds the owner's real public keys only (tests/test_cli_release_keys_pin.py)."""
from __future__ import annotations

import ast
import asyncio
import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import string
import time

import pytest
from tests._builders import load_python_module
from tests._netguard import guarded_env

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[1]
CLI_FILE = REPO / "cli" / "amdx.py"


def _load(name: str, path: pathlib.Path):
    return load_python_module(path, name, cache=False)


amdx = _load("amdx_cli_release_2817", CLI_FILE)
mtool = _load("cli_release_manifest_2817", REPO / "tools" / "cli_release_manifest.py")
stool = _load("cli_release_sign_2817", REPO / "tools" / "cli_release_sign.py")

SIB = b"#!/usr/bin/env python3\nprint('ipc proxy v3')\n"
SIB_SHA = hashlib.sha256(SIB).hexdigest()
NEW_VERSION = "9.9.9"
KID = "a4sx-cli-release-unit"


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _int_b64u(i: int) -> str:
    return _b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def other_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwk(k, test=False) -> dict:
    pub = k.public_key().public_numbers()
    return {"kty": "RSA", "alg": "RS256", "n": _int_b64u(pub.n), "e": _int_b64u(pub.e), "test": test}


def _sign(k, manifest: bytes) -> bytes:
    sig = k.sign(amdx.release_signing_input(manifest), padding.PKCS1v15(), hashes.SHA256())
    return (_b64u(sig) + "\n").encode()


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _new_cli(version=NEW_VERSION, pin=SIB_SHA) -> bytes:
    return f'__version__ = "{version}"\nIPC_PROXY_SHA = "{pin}"\n'.encode()


def _manifest(cli: bytes, *, version=NEW_VERSION, sib_sha=SIB_SHA, pin=SIB_SHA, issued=None, kid=KID,
              alg="RS256") -> bytes:
    m = {"version": version, "files": {"amdx.py": hashlib.sha256(cli).hexdigest(), "ipc_proxy.py": sib_sha},
         "ipc_proxy_sha": pin, "issued_at": _iso(time.time() if issued is None else issued), "key_id": kid}
    if alg is not None:
        m["alg"] = alg
    return amdx.release_manifest_canonical(m)


@pytest.fixture
def install(tmp_path, monkeypatch):
    d = tmp_path / "cli"
    d.mkdir()
    cli = d / "a4sx.py"
    cli.write_bytes(b'# old cli\n__version__ = "0.0.1"\n')
    monkeypatch.setattr(amdx, "__file__", str(cli))
    monkeypatch.setattr(amdx, "_load_lib", lambda: {"base": "collector.test"})
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    for var in ("A4SX_BASE", "AGENT_MDX_BASE"):   # `update` with no base: the apex (_http is faked, nothing is sent)
        monkeypatch.delenv(var, raising=False)
    return d


@pytest.fixture
def trust(monkeypatch, key):
    keys = {KID: _jwk(key)}
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", keys)
    return keys


def _server(monkeypatch, files: dict):
    calls = []

    def fake_http(method, host, path, raw=False, **kw):
        calls.append(path)
        return (200, files[path]) if path in files else (404, b'{"error":"not_found"}')
    monkeypatch.setattr(amdx, "_http", fake_http)
    return calls


def _serve_release(monkeypatch, cli: bytes, manifest: bytes | None, sig: bytes | None, sib: bytes = SIB):
    files = {f"/cli/{amdx.CLI_NAME}.py": cli, "/cli/ipc_proxy.py": sib}
    if manifest is not None:
        files["/cli/release.json"] = manifest
    if sig is not None:
        files["/cli/release.json.sig"] = sig
    return _server(monkeypatch, files)


# ---- the shipped defaults ------------------------------------------------------------------------------

def test_require_mode_ships_on():
    assert amdx.RELEASE_SIG_REQUIRED is True


def test_only_release_keys_are_pinned_and_none_is_marked_test():
    """0.59.123: the owner's real keys replace the TEST keys; the tests bring their TEST keys via keys= / monkeypatch
    (fingerprints: tests/test_cli_release_keys_pin.py)."""
    assert amdx.TRUSTED_RELEASE_KEYS
    for kid, k in amdx.TRUSTED_RELEASE_KEYS.items():
        assert k.get("test") is False and "TEST" not in kid
        assert set(k) == {"kty", "alg", "n", "e", "test", "role"}       # a public key only: no d, p, q, ...
        assert int.from_bytes(amdx.mesh_b64u_decode(k["n"]), "big").bit_length() >= 2048


# ---- manifest format + generation tool -----------------------------------------------------------------

def _cli_copy(tmp_path) -> pathlib.Path:
    d = tmp_path / "cli"
    d.mkdir()
    for n in ("amdx.py", "ipc_proxy.py"):
        shutil.copy2(REPO / "cli" / n, d / n)
    return d


def test_manifest_is_deterministic_and_canonical(tmp_path):
    d = _cli_copy(tmp_path)
    a = mtool.build(d, issued_at="2026-12-08T09:00:00Z", key_id=KID, alg="RS256")
    b = mtool.build(d, issued_at="2026-12-08T09:00:00Z", key_id=KID, alg="RS256")
    assert a == b
    m = json.loads(a)
    assert a == json.dumps(m, sort_keys=True, separators=(",", ":")).encode()
    assert not re.search(rb"\s", a)
    assert m == {"version": amdx.__version__, "ipc_proxy_sha": amdx.IPC_PROXY_SHA, "issued_at": "2026-12-08T09:00:00Z",
                 "key_id": KID, "alg": "RS256", "files": {"amdx.py": hashlib.sha256((d / "amdx.py").read_bytes()).hexdigest(),
                                          "ipc_proxy.py": amdx.IPC_PROXY_SHA}}


def test_manifest_default_time_comes_from_source_date_epoch(tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1796720400")
    assert mtool.default_issued_at() == "2026-12-08T09:00:00Z"


def test_manifest_check_passes_then_fails_after_a_change(tmp_path):
    d = _cli_copy(tmp_path)
    out = tmp_path / "m.json"
    assert mtool.main(["--cli-dir", str(d), "--key-id", KID, "--alg", "RS256", "--issued-at", "2026-12-08T09:00:00Z", "-o", str(out)]) == 0
    assert mtool.main(["--cli-dir", str(d), "--check", str(out)]) == 0
    (d / "amdx.py").write_bytes((d / "amdx.py").read_bytes() + b"\n# changed\n")
    assert mtool.main(["--cli-dir", str(d), "--check", str(out)]) == 1


def test_manifest_tool_refuses_a_stale_ipc_pin(tmp_path):
    d = _cli_copy(tmp_path)
    (d / "ipc_proxy.py").write_bytes(b"# not the pinned file\n")
    with pytest.raises(SystemExit, match="stamp_ipc_proxy_sha"):
        mtool.build(d, issued_at="2026-12-08T09:00:00Z", key_id=KID, alg="RS256")


@pytest.mark.parametrize("mutate", [
    lambda raw: raw.replace(b",", b", ", 1),                                     # whitespace: not canonical
    lambda raw: raw[:-1] + b',"extra":1}',                                       # unknown field
    lambda raw: raw.replace(b'"key_id"', b'"key_id":"x","key_id"', 1),          # a duplicate key
    lambda raw: raw.replace(b'"version":"9.9.9"', b'"version":"9.9"'),          # not X.Y.Z
])
def test_parse_refuses_non_canonical_or_malformed(mutate):
    raw = _manifest(_new_cli())
    assert amdx.release_manifest_parse(raw) is not None
    assert amdx.release_manifest_parse(mutate(raw)) is None


# ---- the standalone signer: release context, key handling, isolation, cross-verification -------------------

@pytest.fixture
def release_env(monkeypatch):
    for v in (stool.CONTEXT_ENV, stool.KEY_ENV):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv(stool.CONTEXT_ENV, "1")
    return monkeypatch


def _pem(k, password: bytes | None = None, fmt=serialization.PrivateFormat.PKCS8) -> bytes:
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return k.private_bytes(serialization.Encoding.PEM, fmt, enc)


def _key_file(tmp_path, k, mode=0o600) -> pathlib.Path:
    p = tmp_path / "release-key.pem"
    if p.exists():
        p.unlink()
    p.write_bytes(_pem(k))
    os.chmod(p, mode)
    return p


def _pub_file(tmp_path, k, kid=KID) -> pathlib.Path:
    p = tmp_path / "pub.json"
    p.write_text(json.dumps(dict(_jwk(k), key_id=kid)))
    return p


def _m_file(tmp_path) -> pathlib.Path:
    m = tmp_path / "m.json"
    m.write_bytes(_manifest(_new_cli()))
    return m


TAG = f"v{NEW_VERSION}"


def test_sign_tool_then_cli_verify_round_trip(tmp_path, key, release_env):
    """The workflow's order: keyless manifest + pubkey (data), the standalone signer, then the CLI's verifier."""
    d = _cli_copy(tmp_path)
    m = tmp_path / "a4sx-cli-release.json"
    assert mtool.main(["--cli-dir", str(d), "--key-id", KID, "--alg", "RS256", "--issued-at", _iso(time.time()),
                       "-o", str(m)]) == 0
    release_env.setenv(stool.KEY_ENV, _pem(key).decode())
    assert stool.main([str(m), "--release-tag", f"v{amdx.__version__}", "--pubkey",
                       str(_pub_file(tmp_path, key))]) == 0
    sig = (tmp_path / "a4sx-cli-release.json.sig").read_bytes()
    code, info = amdx.release_check(m.read_bytes(), sig, (d / "amdx.py").read_bytes(), current="0.0.1",
                                    keys={KID: _jwk(key)})
    assert (code, info["key_id"], info["version"]) == ("ok", KID, amdx.__version__)


def test_workflow_tools_pubkey_out_and_verify_sig(tmp_path, monkeypatch, key, release_env):
    """--pubkey-out writes the pinned key as data; --verify-sig runs the CLI's release_check (both keyless)."""
    d = _cli_copy(tmp_path)
    # the copy's pinned primary is swapped for a TEST key generated here (the real primary's private half is not ours)
    real = next(k for k, v in amdx.TRUSTED_RELEASE_KEYS.items() if v["role"] == "primary")
    kid = "TEST-a4sx-cli-release-unit"
    src = (d / "amdx.py").read_text()
    jwk = _jwk(key, test=True)
    i = src.index(f'    "{real}": {{')
    j = src.index("    },\n", i) + len("    },\n")
    (d / "amdx.py").write_text(src[:i] + f'    "{kid}": {{"kty": "RSA", "alg": "RS256", "e": "{jwk["e"]}", '
                               f'"test": True, "role": "primary", "n": "{jwk["n"]}"}},\n' + src[j:])
    m, pub = tmp_path / "a4sx-cli-release.json", tmp_path / "release-pubkey.json"
    assert mtool.main(["--cli-dir", str(d), "--key-id", kid, "--issued-at", _iso(time.time()), "-o", str(m),
                       "--pubkey-out", str(pub)]) == 0
    assert json.loads(pub.read_text())["n"] == jwk["n"]
    assert mtool.main(["--cli-dir", str(d), "--verify-sig", str(m)]) == 1            # not signed yet
    release_env.setenv(stool.KEY_ENV, _pem(key).decode())
    v = re.search(r'__version__ = "([^"]+)"', src).group(1)
    assert stool.main([str(m), "--release-tag", f"v{v}", "--pubkey", str(pub)]) == 0
    assert mtool.main(["--cli-dir", str(d), "--verify-sig", str(m)]) == 0


@pytest.mark.parametrize("fmt", [serialization.PrivateFormat.PKCS8, serialization.PrivateFormat.TraditionalOpenSSL])
def test_the_signers_own_rs256_matches_an_independent_implementation(key, fmt):
    """PKCS#1 v1.5 is deterministic: the stdlib signer must produce cryptography's exact bytes, and the CLI's
    verifier (separate code) must accept them."""
    data = stool.SIG_DOMAIN + _manifest(_new_cli())
    ours = stool.rs256_sign(stool.load_key(_pem(key, fmt=fmt)), data)
    assert ours == key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    assert amdx.mesh_rs256_ok(_jwk(key), data, ours)
    pub = key.public_key().public_numbers()
    assert stool.rs256_verify(pub.n, pub.e, data, ours)
    assert not stool.rs256_verify(pub.n, pub.e, data + b"x", ours)


def test_the_signer_shares_the_domain_and_the_manifest_rules_with_the_cli():
    assert stool.SIG_DOMAIN == amdx.RELEASE_SIG_DOMAIN
    good = _manifest(_new_cli())
    for raw in (good, good.replace(b",", b", ", 1), _manifest(_new_cli(), alg=None), _manifest(_new_cli(), alg="EdDSA"),
                _manifest(_new_cli(), version="9.9"), good[:-1] + b',"extra":1}',
                _manifest(_new_cli(), sib_sha=SIB_SHA, pin=hashlib.sha256(b"x").hexdigest())):
        cli_ok = amdx.release_manifest_parse(raw) is not None and json.loads(raw).get("alg") == "RS256" \
            and json.loads(raw)["ipc_proxy_sha"] == json.loads(raw)["files"]["ipc_proxy.py"]
        assert (stool.parse_manifest(raw) is not None) == cli_ok, raw


def test_the_signer_is_standalone_and_stdlib_only():
    """No repo code can run in the sign step: the signer imports only the standard library and has no way to load,
    exec or call out to anything else."""
    import sys
    src = (REPO / "tools" / "cli_release_sign.py").read_text()
    tree = ast.parse(src)
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "relative import"
            mods.add((node.module or "").split(".")[0])
    assert mods and mods <= set(sys.stdlib_module_names), mods - set(sys.stdlib_module_names)
    assert not mods & {"importlib", "runpy", "subprocess", "ctypes", "pickle", "marshal", "imp", "pkgutil"}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not names & {"exec", "eval", "compile", "__import__", "open_code", "breakpoint"}
    assert not attrs & {"system", "popen", "execv", "execve", "execl", "spawnv", "fork", "import_module", "exec_module"}
    assert "amdx" not in src.replace("cli/amdx.py", "").replace('"amdx.py"', "")   # a manifest key + prose only


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_sign_tool_takes_a_private_key_file(tmp_path, key, release_env, mode):
    m = _m_file(tmp_path)
    assert stool.main([str(m), "--release-tag", TAG, "--key-file", str(_key_file(tmp_path, key, mode)),
                       "--pubkey", str(_pub_file(tmp_path, key))]) == 0
    sig = (tmp_path / "m.json.sig").read_bytes()
    assert amdx.release_check(m.read_bytes(), sig, _new_cli(), current="0.0.1", keys={KID: _jwk(key)})[0] == "ok"


@pytest.mark.parametrize("ctx,tag,why", [
    (None, TAG, "A4SX_RELEASE_SIGN=1 is not set"),
    ("0", TAG, "A4SX_RELEASE_SIGN=1 is not set"),
    ("1", None, "--release-tag is missing"),
    ("1", "v9.9.8", "is not v9.9.9, the manifest"),
    ("1", "main", "is not v9.9.9, the manifest"),
    ("1", "cli-v9.9.9", "is not v9.9.9, the manifest"),   # agent-mdx cli-v* tags never sign
])
def test_sign_tool_refuses_outside_a_release_context(tmp_path, key, release_env, ctx, tag, why):
    if ctx is None:
        release_env.delenv(stool.CONTEXT_ENV)
    else:
        release_env.setenv(stool.CONTEXT_ENV, ctx)
    release_env.setenv(stool.KEY_ENV, _pem(key).decode())
    m = _m_file(tmp_path)
    with pytest.raises(SystemExit, match=re.escape(why)):
        stool.main([str(m), "--pubkey", str(_pub_file(tmp_path, key))] + (["--release-tag", tag] if tag else []))
    assert not (tmp_path / "m.json.sig").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o660, 0o610])
def test_sign_tool_refuses_a_key_file_others_can_access(tmp_path, key, release_env, mode):
    m = _m_file(tmp_path)
    with pytest.raises(SystemExit, match="readable or writable by others"):
        stool.main([str(m), "--release-tag", TAG, "--key-file", str(_key_file(tmp_path, key, mode)),
                    "--pubkey", str(_pub_file(tmp_path, key))])
    assert not (tmp_path / "m.json.sig").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership")
def test_sign_tool_refuses_a_key_file_of_another_user(tmp_path, key, release_env, monkeypatch):
    m = _m_file(tmp_path)
    p = _key_file(tmp_path, key)
    monkeypatch.setattr(stool.os, "getuid", lambda: os.stat(p).st_uid + 1)
    with pytest.raises(SystemExit, match="belongs to another user"):
        stool.main([str(m), "--release-tag", TAG, "--key-file", str(p), "--pubkey", str(_pub_file(tmp_path, key))])
    assert not (tmp_path / "m.json.sig").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX")
def test_sign_tool_checks_the_opened_file_not_the_path(tmp_path, key, release_env, monkeypatch):
    """fstat on the fd: a path that looks fine to stat() but opens as something else is judged by what was opened.
    Here os.stat is made to lie (0600) while the opened file is 0644: the refusal must still come."""
    m = _m_file(tmp_path)
    p = _key_file(tmp_path, key, 0o644)
    real_stat = os.stat

    def lying_stat(path, *a, **k):
        st = real_stat(path, *a, **k)
        return os.stat_result((st.st_mode & ~0o777 | 0o600,) + tuple(st)[1:]) if str(path) == str(p) else st
    monkeypatch.setattr(stool.os, "stat", lying_stat)
    with pytest.raises(SystemExit, match="readable or writable by others"):
        stool.main([str(m), "--release-tag", TAG, "--key-file", str(p), "--pubkey", str(_pub_file(tmp_path, key))])


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_sign_tool_refuses_a_symlinked_key_file(tmp_path, key, release_env):
    m = _m_file(tmp_path)
    p = _key_file(tmp_path, key)
    link = tmp_path / "link.pem"
    link.symlink_to(p)
    with pytest.raises(SystemExit, match="cannot open the key file"):
        stool.main([str(m), "--release-tag", TAG, "--key-file", str(link), "--pubkey", str(_pub_file(tmp_path, key))])


def test_sign_tool_refuses_no_key_and_two_keys(tmp_path, key, release_env):
    m = _m_file(tmp_path)
    with pytest.raises(SystemExit, match="no key"):
        stool.main([str(m), "--release-tag", TAG, "--pubkey", str(_pub_file(tmp_path, key))])
    release_env.setenv(stool.KEY_ENV, _pem(key).decode())
    with pytest.raises(SystemExit, match="not both"):
        stool.main([str(m), "--release-tag", TAG, "--key-file", str(_key_file(tmp_path, key)),
                    "--pubkey", str(_pub_file(tmp_path, key))])
    assert not (tmp_path / "m.json.sig").exists()


def test_sign_tool_refuses_a_key_that_is_not_the_pinned_one(tmp_path, key, other_key, release_env):
    release_env.setenv(stool.KEY_ENV, _pem(other_key).decode())
    m = _m_file(tmp_path)
    with pytest.raises(SystemExit, match="not the key pinned"):
        stool.main([str(m), "--release-tag", TAG, "--pubkey", str(_pub_file(tmp_path, key))])
    assert not (tmp_path / "m.json.sig").exists()


def test_sign_tool_writes_nothing_when_its_own_signature_fails_to_verify(tmp_path, key, release_env, monkeypatch):
    release_env.setenv(stool.KEY_ENV, _pem(key).decode())
    m = _m_file(tmp_path)
    monkeypatch.setattr(stool, "rs256_sign", lambda *a: b"\x01" * 256)
    with pytest.raises(SystemExit, match="does not verify"):
        stool.main([str(m), "--release-tag", TAG, "--pubkey", str(_pub_file(tmp_path, key))])
    assert not (tmp_path / "m.json.sig").exists()


def _secret_fragments(k, extra: list[bytes]) -> list[str]:
    """Pieces of the private key that must never be printed: every 16-char window of the PEM body, the PEM label,
    and the leading hex/decimal digits of d, p, q, dmp1, dmq1, iqmp."""
    frags = ["PRIVATE KEY"]
    for pem in [_pem(k)] + extra:
        for line in pem.decode().splitlines():
            if line.startswith("-----"):
                continue
            frags += [line[i:i + 16] for i in range(0, max(1, len(line) - 15), 4)]
    pn = k.private_numbers()
    for v in (pn.d, pn.p, pn.q, pn.dmp1, pn.dmq1, pn.iqmp):
        frags += [format(v, "x")[:16], str(v)[:16], _int_b64u(v)[:16]]
    return [f for f in frags if len(f) >= 11]


def _run_signer(args, env_extra, cwd):
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items() if not k.startswith("A4SX_")}
    env.update(env_extra)
    r = subprocess.run([sys.executable, "-I", str(REPO / "tools" / "cli_release_sign.py")] + args, cwd=cwd, env=env,
                       capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr


def test_nothing_key_like_reaches_stdout_or_stderr(tmp_path, key, other_key):
    """Success and every key-related error, run as the workflow runs it (`python3 -I`, key in the env)."""
    m = _m_file(tmp_path)
    pub = str(_pub_file(tmp_path, key))
    good = _pem(key).decode()
    enc = _pem(key, b"hunter2-passphrase").decode()
    broken = good[: len(good) // 2] + "\n-----END PRIVATE KEY-----\n"            # a truncated PEM: key-like input
    ctx = {"A4SX_RELEASE_SIGN": "1"}
    runs = [
        (0, [str(m), "--release-tag", TAG, "--pubkey", pub], dict(ctx, A4SX_RELEASE_KEY=good)),
        (1, [str(m), "--release-tag", TAG, "--pubkey", pub], dict(ctx, A4SX_RELEASE_KEY=broken)),
        (1, [str(m), "--release-tag", TAG, "--pubkey", pub], dict(ctx, A4SX_RELEASE_KEY=enc)),
        (1, [str(m), "--release-tag", TAG, "--pubkey", pub], dict(ctx, A4SX_RELEASE_KEY=good[::-1])),
        (1, [str(m), "--release-tag", TAG, "--pubkey", pub], dict(ctx, A4SX_RELEASE_KEY=_pem(other_key).decode())),
        (1, [str(m), "--release-tag", "v0.0.1", "--pubkey", pub], dict(ctx, A4SX_RELEASE_KEY=good)),
        (1, [str(m), "--release-tag", TAG, "--pubkey", pub], {"A4SX_RELEASE_KEY": good}),
        (1, [str(m), "--release-tag", TAG, "--pubkey", pub, "--key-file", str(_key_file(tmp_path, key, 0o644))],
         ctx),
    ]
    frags = _secret_fragments(key, [enc.encode(), broken.encode()]) + _secret_fragments(other_key, []) + \
        ["hunter2-passphrase"]
    for want_rc, args, env in runs:
        rc, out = _run_signer(args, env, tmp_path)
        assert rc == want_rc, out
        assert "Traceback" not in out, out
        leaked = [f for f in frags if f in out]
        assert leaked == [], (args, env.keys(), leaked)


def test_two_keys_are_pinned_a_primary_and_a_backup():
    roles = sorted(k.get("role") for k in amdx.TRUSTED_RELEASE_KEYS.values())
    assert roles == ["backup", "primary"]
    assert len({k["n"] for k in amdx.TRUSTED_RELEASE_KEYS.values()}) == 2


def test_the_backup_key_verifies_and_a_dropped_key_no_longer_does(key, other_key):
    """Rotation / revocation: a release signed with the backup verifies; once a release pins only the backup, a
    manifest signed with the dropped (compromised) primary is an unknown key."""
    cli = _new_cli()
    both = {"primary": _jwk(key), "backup": _jwk(other_key)}
    m_b = _manifest(cli, kid="backup")
    assert amdx.release_check(m_b, _sign(other_key, m_b), cli, current="0.0.1", keys=both)[0] == "ok"
    m_a = _manifest(cli, kid="primary")
    assert amdx.release_check(m_a, _sign(key, m_a), cli, current="0.0.1", keys=both)[0] == "ok"
    assert amdx.release_check(m_a, _sign(key, m_a), cli, current="0.0.1",
                              keys={"backup": _jwk(other_key)})[0] == "unknown_key"





# ---- the verdict reaches stderr before anything is written ----------------------------------------------------

class _BrokenStdout:
    def write(self, *_a):
        raise OSError(5, "stdout is gone")

    def flush(self):
        raise OSError(5, "stdout is gone")


@pytest.mark.parametrize("signed", [False, True])
def test_the_verdict_is_on_stderr_before_the_write_even_with_a_broken_stdout(install, trust, key, monkeypatch,
                                                                             capsys, signed):
    if not signed:
        monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", False)
    cli = _new_cli()
    man = _manifest(cli) if signed else None
    _serve_release(monkeypatch, cli, man, _sign(key, man) if signed else None)
    seen = []
    real_write = amdx._atomic_write

    def spy(target, body, mode):
        seen.append(capsys.readouterr().err)                               # what stderr had at the moment of writing
        return real_write(target, body, mode)
    monkeypatch.setattr(amdx, "_atomic_write", spy)
    monkeypatch.setattr(amdx.sys, "stdout", _BrokenStdout())
    with pytest.raises(OSError):
        amdx.cmd_update(None)                                              # stdout breaks at the "updated" line
    want = "release check passed" if signed else "NOT verified"
    assert seen and want in seen[0]
    assert "It is installed anyway" in seen[0] or signed


# the two warnings, byte-exact as approved them
APPROVED_WARN_HTTPS = ("a4sx: warning: this update is NOT verified (no signed release manifest was served for it). It is "
                       "installed anyway, like every update so far, protected only by the secure connection (HTTPS) to "
                       "{base}.")
APPROVED_WARN_HTTP = ("a4sx: warning: this update is NOT verified (no signed release manifest was served for it). It is "
                      "installed anyway, like every update so far, with no protection at all: it came over plain HTTP "
                      "from {base}.")


def test_the_https_warning_is_the_approved_text(install, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", False)
    _serve_release(monkeypatch, _new_cli(), None, None)
    monkeypatch.setattr(amdx, "_update_base", lambda a: ("example.org", "--base"))
    assert amdx.cmd_update(None) == 0
    err = capsys.readouterr().err.splitlines()
    assert APPROVED_WARN_HTTPS.format(base="example.org") in err


def test_the_plain_http_warning_is_the_approved_text(install, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", False)
    _serve_release(monkeypatch, _new_cli(), None, None)
    monkeypatch.setattr(amdx, "_update_base", lambda a: ("localhost:8080", "--base"))
    assert amdx.cmd_update(None) == 0
    err = capsys.readouterr().err.splitlines()
    assert APPROVED_WARN_HTTP.format(base="localhost:8080") in err
    assert not any("secure connection" in ln for ln in err)


def test_the_approved_warning_constants_are_byte_exact():
    assert amdx.UPDATE_TEXT_SIG_WARN_HTTPS == ("{prog}: warning: this update is NOT verified ({why}). It is installed "
                                               "anyway, like every update so far, protected only by the secure "
                                               "connection (HTTPS) to {base}.")
    assert amdx.UPDATE_TEXT_SIG_WARN_HTTP == ("{prog}: warning: this update is NOT verified ({why}). It is installed "
                                              "anyway, like every update so far, with no protection at all: it came "
                                              "over plain HTTP from {base}.")
    src = CLI_FILE.read_text("utf-8")
    for name in ("UPDATE_TEXT_SIG_WARN_HTTPS", "UPDATE_TEXT_SIG_WARN_HTTP"):
        assert (f"# tester-approved (cell01, 2026-12-08), verbatim — a4sx msg f2cdef29\n"
                f"# tester-approved (cell01, 2026-12-08), verbatim — a4sx msg 155a38ad\n{name} = ") in src
    assert not hasattr(amdx, "UPDATE_TEXT_SIG_CONN_HTTPS") and not hasattr(amdx, "UPDATE_TEXT_SIG_WARN")


def test_release_bodies_are_capped_while_reading(monkeypatch):
    seen = {}

    def fake_http(method, host, path, raw=False, max_bytes=None, **kw):
        seen[path] = max_bytes
        return 200, b"x" * (max_bytes + 1)
    monkeypatch.setattr(amdx, "_http", fake_http)
    assert amdx._release_fetch("h", amdx.RELEASE_MANIFEST_PATH) is None
    assert seen == {amdx.RELEASE_MANIFEST_PATH: amdx.RELEASE_BODY_MAX}


# ---- the update: verified, warn-only, require-mode -------------------------------------------------------

def test_a_signed_release_updates_and_says_it_was_checked(install, trust, key, monkeypatch, capsys):
    cli = _new_cli()
    man = _manifest(cli)
    _serve_release(monkeypatch, cli, man, _sign(key, man))
    assert amdx.cmd_update(None) == 0
    assert (install / "a4sx.py").read_bytes() == cli
    assert (install / "ipc_proxy.py").read_bytes() == SIB
    err = capsys.readouterr().err
    assert f"release check passed: {NEW_VERSION} matches the release manifest signed with the release key {KID}." in err
    assert "TEST" not in err and "NOT verified" not in err


def test_a_test_key_signature_says_test_and_never_passed(install, key, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", False)
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {KID: _jwk(key, test=True)})
    cli = _new_cli()
    man = _manifest(cli)
    _serve_release(monkeypatch, cli, man, _sign(key, man))
    assert amdx.cmd_update(None) == 0
    err = capsys.readouterr().err
    assert "TEST key" in err and "treat this update as not verified. It is installed anyway." in err
    assert "passed" not in err


def test_a_test_key_is_refused_in_require_mode(install, key, monkeypatch):
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {KID: _jwk(key, test=True)})
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", True)
    cli = _new_cli()
    man = _manifest(cli)
    _serve_release(monkeypatch, cli, man, _sign(key, man))
    with pytest.raises(SystemExit, match="signed with the TEST key"):
        amdx.cmd_update(None)
    assert b'"0.0.1"' in (install / "a4sx.py").read_bytes()


def _case(name, key, other_key):
    """(cli served, manifest, sig, sibling served, the `why` text expected) for one failing release."""
    cli = _new_cli()
    man = _manifest(cli)
    if name == "tampered_file":
        return cli + b"# evil\n", man, _sign(key, man), SIB, "the downloaded amdx.py doesn't match"
    if name == "tampered_manifest":   # the served CLI must name its version (0.59.162: else refused before any check)
        evil = cli + b"# evil\n"
        bad = man.replace(hashlib.sha256(cli).hexdigest().encode(), hashlib.sha256(evil).hexdigest().encode())
        return evil, bad, _sign(key, man), SIB, "the signature on its release manifest is not valid"
    if name == "wrong_key":
        return cli, man, _sign(other_key, man), SIB, "the signature on its release manifest is not valid"
    if name == "unknown_key_id":
        m2 = _manifest(cli, kid="someone-else")
        return cli, m2, _sign(key, m2), SIB, "signed with the key someone-else, which this a4sx doesn't know"
    if name == "downgrade":
        c2 = _new_cli(version="0.0.9")
        m2 = _manifest(c2, version="0.0.9")
        return c2, m2, _sign(key, m2), SIB, "the signed release is 0.0.9, older than the installed a4sx 0.59.114"
    if name == "expired":
        m2 = _manifest(cli, issued=time.time() - amdx.RELEASE_ISSUED_MAX_AGE_S - 3600)
        return cli, m2, _sign(key, m2), SIB, "which is more than 180 days ago or in the future"
    if name == "future":
        m2 = _manifest(cli, issued=time.time() + amdx.RELEASE_ISSUED_MAX_SKEW_S + 3600)
        return cli, m2, _sign(key, m2), SIB, "which is more than 180 days ago or in the future"
    if name == "version_mismatch":
        c2 = _new_cli(version="9.9.8")
        m2 = _manifest(c2)
        return c2, m2, _sign(key, m2), SIB, "the downloaded a4sx is 9.9.8, but its signed release manifest names 9.9.9"
    if name == "pin_mismatch":
        other = hashlib.sha256(b"other sibling").hexdigest()
        m2 = _manifest(cli, sib_sha=other, pin=other)
        return cli, m2, _sign(key, m2), SIB, "pins a different ipc-proxy than its signed release manifest"
    if name == "garbled_sig":
        return cli, man, b"not base64 !!\n", SIB, "the signature on its release manifest is not valid"
    if name == "missing":
        return cli, None, None, SIB, "no signed release manifest was served for it"
    if name == "sig_missing":
        return cli, man, None, SIB, "no signed release manifest was served for it"
    if name == "unreadable":
        return cli, b"<html>not json</html>", b"AAAA", SIB, "the release manifest that was served is not in the expected format"
    raise AssertionError(name)


# "downgrade" (0.0.9 under 0.59.114) left these lists in 0.59.162: `update` now refuses it in both modes before any
# signature check (below RELEASE_FLOOR, and older without --allow-downgrade): tests/test_cli_update_versioned_fetch.py
CASES = ["tampered_file", "tampered_manifest", "wrong_key", "unknown_key_id", "expired", "future",
         "version_mismatch", "pin_mismatch", "garbled_sig", "missing", "sig_missing", "unreadable"]


@pytest.mark.parametrize("name", CASES)
def test_warn_only_warns_once_and_updates_as_before(install, trust, key, other_key, monkeypatch, capsys, name):
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", False)
    monkeypatch.setattr(amdx, "__version__", "0.59.114")
    cli, man, sig, sib, why = _case(name, key, other_key)
    _serve_release(monkeypatch, cli, man, sig, sib)
    assert amdx.cmd_update(None) == 0
    assert (install / "a4sx.py").read_bytes() == cli                    # the update went on, as today
    out, err = capsys.readouterr()
    assert "updated" in out
    lines = [ln for ln in err.splitlines() if "NOT verified" in ln]
    assert len(lines) == 1, err
    assert lines[0].startswith("a4sx: warning: this update is NOT verified (") and why in lines[0]
    assert lines[0].endswith(f"It is installed anyway, like every update so far, protected only by the secure "
                             f"connection (HTTPS) to {amdx._update_base(None)[0]}.")
    assert "passed" not in err and "verified" not in err.replace("NOT verified (", "")


@pytest.mark.parametrize("name", CASES)
def test_require_mode_refuses_and_keeps_the_old_cli(install, trust, key, other_key, monkeypatch, name):
    monkeypatch.setattr(amdx, "__version__", "0.59.114")
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", True)
    cli, man, sig, sib, why = _case(name, key, other_key)
    calls = _serve_release(monkeypatch, cli, man, sig, sib)
    before = (install / "a4sx.py").read_bytes()
    with pytest.raises(SystemExit) as e:
        amdx.cmd_update(None)
    assert str(e.value.code).startswith("a4sx: update refused (") and why in str(e.value.code)
    assert str(e.value.code).endswith("). Nothing was changed: a4sx 0.59.114 stays installed.")
    assert (install / "a4sx.py").read_bytes() == before
    assert not (install / "ipc_proxy.py").exists() and "/cli/ipc_proxy.py" not in calls


def test_a_missing_manifest_with_require_off_is_todays_update(install, monkeypatch, capsys):
    """With require-mode explicitly off, against a server that has no manifest yet."""
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", False)
    cli = _new_cli()
    calls = _serve_release(monkeypatch, cli, None, None)
    assert amdx.cmd_update(None) == 0
    assert (install / "a4sx.py").read_bytes() == cli and (install / "ipc_proxy.py").read_bytes() == SIB
    assert calls[2:4] == ["/cli/release.json", "/cli/ipc_proxy.py"]   # no .sig asked for without a manifest
    assert "no signed release manifest was served" in capsys.readouterr().err


# ---- the sibling against the manifest -----------------------------------------------------------------------

def test_a_verified_release_never_writes_a_sibling_that_differs_from_the_manifest(install, trust, key, monkeypatch,
                                                                                    capsys):
    cli = _new_cli()
    man = _manifest(cli)
    _serve_release(monkeypatch, cli, man, _sign(key, man), sib=b"# a different sibling\n")
    assert amdx.cmd_update(None) == 0
    assert not (install / "ipc_proxy.py").exists()
    assert "could not be updated now" in capsys.readouterr().err


def test_the_sibling_step_refuses_a_pin_that_differs_from_the_signed_sha(install, monkeypatch):
    calls = _server(monkeypatch, {"/cli/ipc_proxy.py": SIB})
    other = hashlib.sha256(b"other").hexdigest()
    assert amdx._update_ipc_sibling("collector.test", _new_cli(pin=SIB_SHA), signed=other) == "unavailable"
    assert calls == [] and not (install / "ipc_proxy.py").exists()
    assert amdx._update_ipc_sibling("collector.test", _new_cli(pin=SIB_SHA), signed=SIB_SHA) == "updated"


# ---- server ----------------------------------------------------------------------------------------------


# ---- the RS256 verifier against published vectors (Wycheproof) -------------------------------------------------

VECTORS = json.loads((REPO / "tests" / "vectors" / "wycheproof-rs256-subset.json").read_text())


def _vector_cases():
    for g in VECTORS["groups"]:
        for t in g["tests"]:
            yield pytest.param(g, t, id=f"{g['keySize']}-tc{t['tcId']}")


@pytest.mark.parametrize("g,t", list(_vector_cases()))
def test_rs256_verify_matches_wycheproof(g, t):
    jwk = {"kty": "RSA", "alg": "RS256", "n": g["n"], "e": g["e"]}
    got = amdx._RELEASE_VERIFIERS["RS256"](jwk, bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]))
    if t["result"] == "valid":
        assert got is True
    elif t["result"] == "invalid":
        assert got is False, t["comment"]


def test_the_vector_set_has_both_outcomes_and_both_key_sizes():
    res = [t["result"] for g in VECTORS["groups"] for t in g["tests"]]
    assert res.count("valid") >= 10 and res.count("invalid") >= 300
    assert {g["keySize"] for g in VECTORS["groups"]} == {2048, 3072}


# ---- texts ------------------------------------------------------------------------------------------------

def test_every_why_formats_with_the_shared_fields():
    fields = dict(prog="a4sx", base="b", key_id="k", version="1.2.3", cur="1.2.2", got="1.2.4", file="amdx.py",
                  issued_at="2026-01-01T00:00:00Z", ipc="ipc_proxy.py", alg="RS256")
    for code, text in amdx.UPDATE_SIG_WHY.items():
        need = {f for _, f, _, _ in string.Formatter().parse(text) if f}
        assert need <= set(fields), code
        text.format(**fields)


M155 = "# tester-approved (cell01, 2026-12-08), verbatim — a4sx msg 155a38ad"
MF2C = "# tester-approved (cell01, 2026-12-08), verbatim — a4sx msg f2cdef29"

# every person-facing text of #2824, byte-exact as approved it
APPROVED_TEXTS = {
    "UPDATE_TEXT_SIG_VERIFIED": "{prog}: release check passed: {version} matches the release manifest signed with the "
                                "release key {key_id}.",
    "UPDATE_TEXT_SIG_VERIFIED_TEST": "{prog}: release check: {version} matches its release manifest, whose signature is "
                                     "valid, but it was made with a TEST key ({key_id}). A TEST key does not show who "
                                     "published this release, so treat this update as not verified. It is installed "
                                     "anyway.",
    "UPDATE_TEXT_SIG_WARN_HTTPS": "{prog}: warning: this update is NOT verified ({why}). It is installed anyway, like "
                                  "every update so far, protected only by the secure connection (HTTPS) to {base}.",
    "UPDATE_TEXT_SIG_WARN_HTTP": "{prog}: warning: this update is NOT verified ({why}). It is installed anyway, like "
                                 "every update so far, with no protection at all: it came over plain HTTP from {base}.",
    "UPDATE_TEXT_SIG_REFUSED": "{prog}: update refused ({why}). Nothing was changed: {prog} {cur} stays installed.",
}
APPROVED_WHY = {
    "missing": "no signed release manifest was served for it",
    "unreadable": "the release manifest that was served is not in the expected format",
    "unknown_key": "its release manifest is signed with the key {key_id}, which this {prog} doesn't know",
    "bad_signature": "the signature on its release manifest is not valid",
    "downgrade": "the signed release is {version}, older than the installed {prog} {cur}",
    "issued_at": "its release manifest is dated {issued_at}, which is more than 180 days ago or in the future",
    "file_mismatch": "the downloaded {file} doesn't match its signed release manifest",
    "version_mismatch": "the downloaded {prog} is {got}, but its signed release manifest names {version}",
    "pin_mismatch": "the downloaded {prog} pins a different ipc-proxy than its signed release manifest",
    "test_key": "its release manifest is signed with the TEST key {key_id}, not a release key",
    "unknown_alg": "its release manifest names the signature algorithm {alg}, which this {prog} doesn't accept for the "
                   "key {key_id}",
}


def test_every_text_is_the_approved_text_byte_for_byte():
    for name, text in APPROVED_TEXTS.items():
        assert getattr(amdx, name) == text, name
    assert amdx.UPDATE_SIG_WHY == APPROVED_WHY


def test_every_text_carries_its_approval_marker():
    src = CLI_FILE.read_text("utf-8")
    assert "PENDING cell01's OK" not in src[src.index("UPDATE_TEXT_SIG_VERIFIED = "):src.index("def _release_verdict")]
    for name in APPROVED_TEXTS:
        if name.startswith("UPDATE_TEXT_SIG_WARN_"):
            assert f"{MF2C}\n{M155}\n{name} = " in src, name
        else:
            assert f"{M155}\n{name} = " in src, name
    block = src[src.index("UPDATE_SIG_WHY = {"):]
    block = block[:block.index("\n}\n")]
    for code in APPROVED_WHY:
        assert f"    {M155}\n    \"{code}\": " in block, code


def test_no_reason_carries_brackets():
    """{why} sits in brackets in the warning and the refusal, so a reason with its own brackets would nest them."""
    for code, text in amdx.UPDATE_SIG_WHY.items():
        assert "(" not in text and ")" not in text, code


REALISTIC = dict(prog="a4sx", base="session-exchange.com", key_id="a4sx-cli-release-2027-01", version="0.59.119",
                 cur="0.59.114", got="0.59.110", file="amdx.py", issued_at="2026-05-01T09:00:00Z", ipc="ipc_proxy.py",
                 alg="EdDSA")


@pytest.mark.parametrize("tmpl", ["UPDATE_TEXT_SIG_WARN_HTTPS", "UPDATE_TEXT_SIG_WARN_HTTP", "UPDATE_TEXT_SIG_REFUSED"])
@pytest.mark.parametrize("code", sorted(APPROVED_WHY))
def test_rendered_with_every_reason_no_nested_or_doubled_brackets(tmpl, code):
    line = getattr(amdx, tmpl).format(prog="a4sx", base=REALISTIC["base"], cur=REALISTIC["cur"],
                                      why=amdx.UPDATE_SIG_WHY[code].format(**REALISTIC))
    for bad in ("((", "))", ") )", "( ("):
        assert bad not in line, (tmpl, code, line)
    assert line.count("(") == line.count(")")
    assert "{" not in line and "}" not in line


def test_the_pin_mismatch_reason_says_ipc_proxy_literally():
    """{ipc} is IPC_PROXY_FILE ("ipc_proxy.py"), so the approved wording writes "ipc-proxy" as a literal."""
    assert amdx.IPC_PROXY_FILE == "ipc_proxy.py"
    assert "{ipc}" not in amdx.UPDATE_SIG_WHY["pin_mismatch"]
    assert amdx.UPDATE_SIG_WHY["pin_mismatch"].format(**REALISTIC) == \
        "the downloaded a4sx pins a different ipc-proxy than its signed release manifest"


def test_the_180_days_in_the_issued_at_text_is_the_real_window():
    assert amdx.RELEASE_ISSUED_MAX_AGE_S == 180 * 86400


def test_the_test_key_line_only_shows_in_warn_only(install, key, monkeypatch, capsys):
    """VERIFIED_TEST says "It is installed anyway", so it must never print in require-mode (there: test_key)."""
    monkeypatch.setattr(amdx, "TRUSTED_RELEASE_KEYS", {KID: _jwk(key, test=True)})
    cli = _new_cli()
    man = _manifest(cli)
    keep, line, _ = amdx._release_verdict("h.example", man, _sign(key, man), cli, required=True)
    assert keep is False and "It is installed anyway" not in line and "TEST key " + KID in line
    keep, line, _ = amdx._release_verdict("h.example", man, _sign(key, man), cli, required=False)
    assert keep is True and line == APPROVED_TEXTS["UPDATE_TEXT_SIG_VERIFIED_TEST"].format(
        prog="a4sx", version=NEW_VERSION, key_id=KID)


def test_text_format_calls_pass_every_field():
    """AST: every `<NAME>_TEXT_<...>.format(...)` call in the CLI passes every field its text names."""
    tree = ast.parse(CLI_FILE.read_text("utf-8"))
    consts = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                v = ast.literal_eval(node.value)
            except ValueError:
                continue
            if isinstance(v, str):
                consts[node.targets[0].id] = v
    bad = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
                and isinstance(node.func.value, ast.Name) and "_TEXT_" in node.func.value.id
                and node.func.value.id in consts and not any(k.arg is None for k in node.keywords)):
            need = {f.split(".")[0].split("[")[0] for _, f, _, _ in string.Formatter().parse(consts[node.func.value.id])
                    if f}
            have = {k.arg for k in node.keywords}
            if need - have:
                bad.append((node.func.value.id, node.lineno, sorted(need - have)))
    assert bad == []


# ---- the alg field: required, known, and the pinned key's ----------------------------

@pytest.mark.parametrize("alg,code", [(None, "unreadable"), ("EdDSA", "unknown_alg"), ("none", "unknown_alg"),
                                      ("HS256", "unknown_alg"), ("RS256", "ok")])
def test_the_manifest_alg_must_be_present_known_and_the_keys(key, alg, code):
    cli = _new_cli()
    man = _manifest(cli, alg=alg)
    assert amdx.release_check(man, _sign(key, man), cli, current="0.0.1", keys={KID: _jwk(key)})[0] == code


def test_an_alg_the_cli_knows_but_the_key_is_not_for_is_refused(key, monkeypatch):
    monkeypatch.setitem(amdx._RELEASE_VERIFIERS, "XS999", lambda *a: True)     # a verifier that accepts anything
    cli = _new_cli()
    man = _manifest(cli, alg="XS999")
    assert amdx.release_check(man, b"AAAA", cli, current="0.0.1", keys={KID: _jwk(key)})[0] == "unknown_alg"


@pytest.mark.parametrize("alg,missing", [("EdDSA", False), (None, True)])
def test_unknown_or_missing_alg_warns_in_warn_only_and_refuses_in_require_mode(install, trust, key, monkeypatch,
                                                                               capsys, alg, missing):
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", False)
    monkeypatch.setattr(amdx, "__version__", "0.59.114")
    cli = _new_cli()
    man = _manifest(cli, alg=alg)
    _serve_release(monkeypatch, cli, man, _sign(key, man))
    why = ("the release manifest that was served is not in the expected format" if missing else
           f"its release manifest names the signature algorithm EdDSA, which this a4sx doesn't accept for the key {KID}")
    assert amdx.cmd_update(None) == 0
    assert (install / "a4sx.py").read_bytes() == cli
    assert f"NOT verified ({why})." in capsys.readouterr().err
    (install / "a4sx.py").write_bytes(b'# old cli\n__version__ = "0.0.1"\n')
    monkeypatch.setattr(amdx, "RELEASE_SIG_REQUIRED", True)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_update(None)
    assert str(e.value.code) == f"a4sx: update refused ({why}). Nothing was changed: a4sx 0.59.114 stays installed."
    assert b'"0.0.1"' in (install / "a4sx.py").read_bytes()


def test_manifest_tool_writes_the_pinned_keys_alg_and_refuses_an_unknown_one(tmp_path):
    d = _cli_copy(tmp_path)
    kid = next(iter(amdx.TRUSTED_RELEASE_KEYS))
    assert json.loads(mtool.build(d, issued_at="2026-12-08T09:00:00Z", key_id=kid))["alg"] == "RS256"
    with pytest.raises(SystemExit, match="not one the CLI verifies"):
        mtool.build(d, issued_at="2026-12-08T09:00:00Z", key_id=KID, alg="EdDSA")
    with pytest.raises(SystemExit, match="give --alg"):
        mtool.build(d, issued_at="2026-12-08T09:00:00Z", key_id=KID)


def test_manifest_check_fails_when_the_alg_is_changed(tmp_path):
    d = _cli_copy(tmp_path)
    kid = next(iter(amdx.TRUSTED_RELEASE_KEYS))
    raw = mtool.build(d, issued_at="2026-12-08T09:00:00Z", key_id=kid)
    out = tmp_path / "m.json"
    out.write_bytes(raw.replace(b'"alg":"RS256"', b'"alg":"EdDSA"'))
    with pytest.raises(SystemExit, match="not one the CLI verifies"):
        mtool.main(["--cli-dir", str(d), "--check", str(out)])


def test_sign_tool_refuses_a_manifest_alg_it_does_not_sign(tmp_path, key, release_env):
    release_env.setenv(stool.KEY_ENV, _pem(key).decode())
    m = tmp_path / "m.json"
    m.write_bytes(_manifest(_new_cli(), alg="EdDSA"))
    with pytest.raises(SystemExit, match="not a canonical RS256 release manifest"):
        stool.main([str(m), "--release-tag", TAG, "--pubkey", str(_pub_file(tmp_path, key))])
    assert not (tmp_path / "m.json.sig").exists()


# ---- same version accepted, strictly lower refused -----------------------------------

@pytest.mark.parametrize("current,code", [("9.9.9", "ok"), ("9.9.8", "ok"), ("0.0.1", "ok"),
                                          ("9.9.10", "downgrade"), ("9.10.0", "downgrade"), ("10.0.0", "downgrade")])
def test_same_version_is_accepted_and_only_a_strictly_lower_one_is_a_downgrade(key, current, code):
    cli = _new_cli()
    man = _manifest(cli)
    assert amdx.release_check(man, _sign(key, man), cli, current=current, keys={KID: _jwk(key)})[0] == code


# ---- the signer's CRT fault check (delta review F2) -------------------------------------------------------

@pytest.mark.parametrize("idx", [5, 6, 7])          # dp, dq, qinv
def test_a_crt_fault_is_refused_and_no_signature_comes_out(key, idx):
    ints = list(stool.load_key(_pem(key)))
    ints[idx] += 1
    with pytest.raises(SystemExit, match="refused: signing failed"):
        stool.rs256_sign(ints, b"data")


def test_a_crt_fault_in_the_signer_writes_no_signature(tmp_path, key, release_env, monkeypatch):
    release_env.setenv(stool.KEY_ENV, _pem(key).decode())
    m = _m_file(tmp_path)
    real = stool.load_key

    def faulty(pem):
        ints = list(real(pem))
        ints[5] ^= 1 << 7                              # a flipped bit in dp: one CRT half comes out wrong
        return ints
    monkeypatch.setattr(stool, "load_key", faulty)
    with pytest.raises(SystemExit, match="refused: signing failed"):
        stool.main([str(m), "--release-tag", TAG, "--pubkey", str(_pub_file(tmp_path, key))])
    assert not (tmp_path / "m.json.sig").exists()





import subprocess  # noqa: E402







