"""Plan A (a stock Mac, no extra install): the ipc-proxy's mesh identity without an OpenSSL 3 `openssl` command.

The pure-Python RFC 8032 Ed25519 (keygen, sign, verify) against the §7.1 vectors, `cryptography` and the system
OpenSSL 3 both ways; the self-signed certificate it builds, byte for byte the one `openssl req -x509` makes from
_CERT_CNF with the same key, serial and second; the PKCS#8 key file, interchangeable with openssl's; stdlib ssl
loading it and two proxies linking over TLS 1.3 with pure-made identities; and the switch: only an openssl that
can't sign (or none at all) takes the pure path, and then no mesh_stopped "openssl" fires.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import ssl
import subprocess
import sys
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import (FAST, MESH, clean_store, link_between, make_proxy, nodes, reg,  # noqa: E402,F401
                                 short_tmp, wait_for)
from test_ipc_proxy_mesh import ipc  # noqa: E402

OPENSSL = shutil.which("openssl")


def _openssl3():
    if not OPENSSL:
        return False
    r = subprocess.run([OPENSSL, "version"], capture_output=True, text=True)
    v = ipc.openssl_parse_version(r.stdout)
    return v is not None and v[0] == "OpenSSL" and v[1] >= (3, 0, 0)


needs_openssl3 = pytest.mark.skipif(not _openssl3(), reason="needs an OpenSSL 3 `openssl`")


@pytest.fixture
def too_old(monkeypatch):
    """The openssl reports 1.1.1a without -rawin (Git for Windows' copy; a Mac's LibreSSL is the same case), and
    any call to it fails the test: the pure path must not need it."""
    monkeypatch.setattr(ipc, "_OPENSSL_VERSIONS", {})
    monkeypatch.setattr(ipc, "openssl_version", lambda: ("openssl", "OpenSSL 1.1.1a  20 Nov 2018",
                                                         ("OpenSSL", (1, 1, 1))))
    monkeypatch.setattr(ipc, "openssl_has_rawin", lambda exe: False)

    def no_openssl(args, *a, **kw):
        pytest.fail(f"openssl was run: {args[:1]}")
    monkeypatch.setattr(ipc, "_openssl", no_openssl)


# --- RFC 8032 §7.1 ---------------------------------------------------------------------------------------------------
VECTORS = [   # (secret key, public key, message, signature): TEST 1, 2, 3 and SHA(abc)
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24"
     "655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aee"
     "b00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28d"
     "c027beceea1ec40a"),
    ("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e"
     "2a9ac94fa54ca49f",
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17a"
     "d9bef1177331a704"),
]


@pytest.mark.parametrize("sk,pk,msg,sig", VECTORS)
def test_rfc8032_vectors_sign_and_verify(sk, pk, msg, sig):
    sk, pk, msg, sig = (bytes.fromhex(x) for x in (sk, pk, msg, sig))
    assert ipc.ed25519_public(sk) == pk
    assert ipc.ed25519_sign(sk, msg) == sig
    assert ipc.ed25519_sign(sk, msg, pk) == sig
    assert ipc.ed25519_verify(pk, msg, sig)
    assert not ipc.ed25519_verify(pk, msg + b"x", sig)
    assert not ipc.ed25519_verify(pk, msg, sig[:-1] + bytes([sig[-1] ^ 1]))


def test_signatures_agree_with_cryptography():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    for n in (0, 1, 31, 200, 1000):
        seed, msg = os.urandom(32), os.urandom(n)
        k = Ed25519PrivateKey.from_private_bytes(seed)
        pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        assert ipc.ed25519_public(seed) == pub
        sig = ipc.ed25519_sign(seed, msg)
        assert sig == k.sign(msg)
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)     # raises when it doesn't


def test_a_private_key_is_32_bytes():
    with pytest.raises(ValueError):
        ipc.ed25519_public(b"\x00" * 31)


# --- the key file ------------------------------------------------------------------------------------------------------
@needs_openssl3
def test_the_key_file_is_byte_for_byte_openssls_and_reads_both_ways(tmp_path):
    k = tmp_path / "k.pem"
    subprocess.run([OPENSSL, "genpkey", "-algorithm", "ed25519", "-out", str(k)], check=True)
    seed = ipc.ed25519_key_from_pem(k.read_text())
    assert seed is not None and len(seed) == 32
    assert ipc.ed25519_key_pem(seed) == k.read_text()
    mine = tmp_path / "mine.pem"
    mine.write_text(ipc.ed25519_key_pem(os.urandom(32)))
    out = subprocess.run([OPENSSL, "pkey", "-in", str(mine), "-text", "-noout"], capture_output=True, text=True)
    assert out.returncode == 0 and "ED25519 Private-Key" in out.stdout


@pytest.mark.parametrize("text", ["", "garbage", "-----BEGIN PRIVATE KEY-----\n!!\n-----END PRIVATE KEY-----\n",
                                  ipc._pem("PRIVATE KEY", bytes.fromhex("302e020100300506032b657104220420") + b"k" * 32),
                                  ipc._pem("PRIVATE KEY", ipc.MESH_ED25519_PKCS8_PREFIX + b"k" * 31)])
def test_a_key_file_that_is_no_ed25519_key_gives_none(text):
    assert ipc.ed25519_key_from_pem(text) is None


# --- interop with the OpenSSL 3 command line ----------------------------------------------------------------------------
@needs_openssl3
def test_a_pure_signature_verifies_in_openssl_and_an_openssl_one_in_pure_python(tmp_path):
    k, msg_f, sig_f, pub_f = (tmp_path / n for n in ("k.pem", "msg", "sig", "pub.pem"))
    seed = os.urandom(32)
    k.write_text(ipc.ed25519_key_pem(seed))
    subprocess.run([OPENSSL, "pkey", "-in", str(k), "-pubout", "-out", str(pub_f)], check=True)
    msg = b"a4sx-mesh-pop/1\n" + os.urandom(100)
    msg_f.write_bytes(msg)
    sig_f.write_bytes(ipc.ed25519_sign(seed, msg))
    ok = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_f), "-rawin", "-in", str(msg_f),
                         "-sigfile", str(sig_f)], capture_output=True, text=True)
    assert ok.returncode == 0 and "Signature Verified Successfully" in ok.stdout
    sig_f.write_bytes(ipc.ed25519_sign(seed, msg + b"!"))
    bad = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_f), "-rawin", "-in",
                          str(msg_f), "-sigfile", str(sig_f)], capture_output=True, text=True)
    assert bad.returncode != 0
    # the other way: openssl's key and signature
    k2 = tmp_path / "k2.pem"
    subprocess.run([OPENSSL, "genpkey", "-algorithm", "ed25519", "-out", str(k2)], check=True)
    sig = subprocess.run([OPENSSL, "pkeyutl", "-sign", "-inkey", str(k2), "-rawin", "-in", str(msg_f)],
                         capture_output=True, check=True).stdout
    seed2 = ipc.ed25519_key_from_pem(k2.read_text())
    assert ipc.ed25519_verify(ipc.ed25519_public(seed2), msg, sig)
    assert ipc.ed25519_sign(seed2, msg) == sig                      # deterministic: the very same bytes


# --- the certificate ----------------------------------------------------------------------------------------------------
@needs_openssl3
def test_the_pure_certificate_is_openssls_byte_for_byte(tmp_path):
    """openssl req -x509 with today's config, key and serial; the pure builder at the same second gives the same
    DER (every field, the extensions and even the signature: Ed25519 is deterministic) and the same PEM."""
    from cryptography import x509
    k, cnf, der, pem = (tmp_path / n for n in ("k.pem", "c.cnf", "c.der", "c.pem"))
    subprocess.run([OPENSSL, "genpkey", "-algorithm", "ed25519", "-out", str(k)], check=True)
    cnf.write_text(ipc._CERT_CNF)
    serial = bytes.fromhex("4a112233445566778899aabbccddeeff")
    subprocess.run([OPENSSL, "req", "-new", "-x509", "-key", str(k), "-config", str(cnf), "-days", "7305",
                    "-set_serial", "0x" + serial.hex(), "-outform", "DER", "-out", str(der)], check=True)
    subprocess.run([OPENSSL, "x509", "-inform", "DER", "-in", str(der), "-out", str(pem)], check=True)
    theirs = der.read_bytes()
    nb = x509.load_der_x509_certificate(theirs).not_valid_before_utc.timestamp()
    mine = ipc.mesh_cert_der(ipc.ed25519_key_from_pem(k.read_text()), serial, now=nb)
    assert mine == theirs
    assert ipc._pem("CERTIFICATE", mine) == pem.read_text()


@pytest.mark.parametrize("year,tag", [(2026, 0x17), (2049, 0x17), (2050, 0x18), (2100, 0x18)])
def test_times_are_utctime_through_2049_and_generalizedtime_after(year, tag):
    import calendar
    t = ipc._der_time(calendar.timegm((year, 6, 1, 12, 0, 0)))
    assert t[0] == tag and t[2:].decode().endswith("0601120000Z")


# --- the switch -----------------------------------------------------------------------------------------------------
def test_an_openssl_3_keeps_the_openssl_path(monkeypatch):
    monkeypatch.setattr(ipc, "openssl_version", lambda: ("openssl", "OpenSSL 3.0.13", ("OpenSSL", (3, 0, 13))))
    assert ipc.mesh_ed25519_pure() is False


def test_a_too_old_openssl_takes_the_pure_path(too_old):
    assert ipc.mesh_ed25519_pure() is True


def test_a_too_old_openssl_and_an_ssl_without_ed25519_is_still_refused(too_old, monkeypatch):
    monkeypatch.setattr(ipc, "mesh_ssl_takes_ed25519", lambda mod=None: False)
    with pytest.raises(ipc.MeshError) as ei:
        ipc.mesh_ed25519_pure()
    assert ei.value.code == "openssl" and "too old for the mesh" in str(ei.value)


def test_no_openssl_at_all_takes_the_pure_path_and_one_that_cant_be_asked_does_not(monkeypatch, tmp_path):
    monkeypatch.setattr(ipc, "openssl_version", lambda: None)
    monkeypatch.setattr(ipc, "openssl_exe", lambda: "openssl")
    monkeypatch.setenv("PATH", str(tmp_path / "nothing"))
    assert ipc.mesh_ed25519_pure() is True
    exe = tmp_path / "openssl"
    exe.write_text("")
    monkeypatch.setattr(ipc, "openssl_exe", lambda: str(exe))      # there, but it didn't answer: as before
    assert ipc.mesh_ed25519_pure() is False


@pytest.mark.parametrize("ver,info,tls13,ok", [
    ("OpenSSL 3.0.13 30 Jan 2024", (3, 0, 0, 13, 0), True, True),
    ("OpenSSL 1.1.1w  11 Sep 2023", (1, 1, 1, 23, 15), True, True),
    ("LibreSSL 2.8.3", (2, 0, 0, 0, 0), False, False),             # a stock Mac's /usr/bin/python3
    ("LibreSSL 3.3.6", (2, 0, 0, 0, 0), True, False),
    ("OpenSSL 3.0.13 30 Jan 2024", (3, 0, 0, 13, 0), False, False),
])
def test_which_ssl_takes_the_pure_certificate(ver, info, tls13, ok):
    class Mod:
        OPENSSL_VERSION, OPENSSL_VERSION_INFO, HAS_TLSv1_3 = ver, info, tls13
    assert ipc.mesh_ssl_takes_ed25519(Mod) is ok


def test_a_pure_identity_is_made_and_used_without_openssl(too_old, tmp_path):
    kd = ipc.mesh_key_dir(str(tmp_path / "k"), "alice", MESH)
    ident = ipc.MeshIdentity(kd)
    assert ident.pure
    assert sorted(os.listdir(kd)) == ["cert.der", "cert.pem", "key.pem"]
    for n in ("cert.der", "cert.pem", "key.pem"):
        assert os.stat(os.path.join(kd, n)).st_mode & 0o777 == 0o600
    assert ipc.ed25519_verify_spki(ident.spki, b"m", ident.sign(b"m"))
    again = ipc.MeshIdentity(kd)                                    # read back: the same key and certificate
    assert again.spki == ident.spki and again.sign(b"m") == ident.sign(b"m")


@needs_openssl3
def test_an_openssl_made_identity_works_on_the_pure_path_and_a_pure_one_on_openssls(tmp_path, monkeypatch):
    monkeypatch.setattr(ipc, "_OPENSSL_VERSIONS", {})
    real = ipc._openssl
    kd = ipc.mesh_key_dir(str(tmp_path / "k"), "alice", MESH)
    by_openssl = ipc.MeshIdentity(kd)
    assert not by_openssl.pure
    sig = by_openssl.sign(b"m")
    with monkeypatch.context() as mp:                               # the same files, now without a usable openssl
        mp.setattr(ipc, "openssl_version", lambda: ("openssl", "LibreSSL 3.3.6", ("LibreSSL", (3, 3, 6))))
        mp.setattr(ipc, "openssl_has_rawin", lambda exe: False)
        mp.setattr(ipc, "_openssl", lambda *a, **kw: pytest.fail("openssl was run"))
        pure = ipc.MeshIdentity(kd)
        assert pure.pure and pure.spki == by_openssl.spki and pure.sign(b"m") == sig
        kd2 = ipc.mesh_key_dir(str(tmp_path / "k"), "bob", MESH)
        made_pure = ipc.MeshIdentity(kd2)
    assert ipc._openssl is real
    back = ipc.MeshIdentity(kd2)                                    # the real OpenSSL 3 signs with the pure key
    assert not back.pure and back.sign(b"x") == made_pure.sign(b"x")


def test_a_key_that_does_not_match_the_certificate_is_refused(too_old, tmp_path):
    kd = ipc.mesh_key_dir(str(tmp_path / "k"), "alice", MESH)
    ipc.MeshIdentity(kd)
    with open(os.path.join(kd, "key.pem"), "w") as f:
        f.write(ipc.ed25519_key_pem(os.urandom(32)))
    with pytest.raises(ipc.MeshError, match="does not match the instance certificate"):
        ipc.MeshIdentity(kd)
    with open(os.path.join(kd, "key.pem"), "w") as f:
        f.write("not a key")
    with pytest.raises(ipc.MeshError, match="isn't a valid key of an a4sx cell"):
        ipc.MeshIdentity(kd)


# --- the mesh, end to end ---------------------------------------------------------------------------------------------
def test_two_pure_identities_link_over_tls_13_and_carry_a_message(too_old, nodes, reg):
    """Both nodes make their identity in pure Python (an openssl that can't sign, and any call to it fails the
    test): the registry takes their PoP, stdlib ssl serves the pure certificates, and the pinned TLS 1.3 link
    carries a message."""
    a, b = nodes("alice"), nodes("bob")
    assert a.ident.pure and b.ident.pure
    la = link_between(a, b)
    assert la is not None, (a.host.events[-10:], b.host.events[-10:])
    assert la.kind == "tls" and la.sock.version() == "TLSv1.3"
    la.send({"v": 1, "op": "msg", "msg_id": "m-pure", "body": "hi"})
    assert wait_for(lambda: [f for p, f in b.host.frames if f.get("msg_id") == "m-pure" and p == a.iid])
    for m in (a, b):
        assert m.host.ev("mesh_ed25519_pure") == [{"ssl": ssl.OPENSSL_VERSION, "reason": "openssl"}]
        assert not m.host.ev("mesh_stopped")


def test_the_proxy_starts_its_mesh_with_a_too_old_openssl(too_old, reg, short_tmp):
    """The proxy's own start_mesh: before plan A this ended in mesh_stopped code=openssl."""
    import json
    tmp_path = short_tmp
    p = make_proxy(tmp_path, "alice", [])
    p.harness_present = True
    p.conf["mesh"] = {"mesh_id": MESH, "tier": "reduced", "registry": reg.origin, "key": "a4sx_lib_" + "t" * 32,
                      "key_root": str(tmp_path / "keys"), "listen": ("127.0.0.1", 0), "allow_loopback": True, "timing": FAST}
    p.start_mesh()
    try:
        assert p.mesh is not None and p.mesh.ident.pure
        assert wait_for(lambda: p.mesh.started.is_set(), timeout=30)
        log = pathlib.Path(p.state) / "proxy.log"
        evs = [json.loads(x)["ev"] for x in log.read_text().splitlines()]
        assert "mesh_ed25519_pure" in evs and "mesh_stopped" not in evs
    finally:
        if p.mesh:
            p.mesh.stop()


# --- plan A, 2026-12-18: on a4sx's own macOS runtime, always the pure path ------
@pytest.fixture
def brew_openssl3(monkeypatch):
    """A Homebrew openssl@3 that could sign; any call to it fails the test: on the own runtime it is never used."""
    monkeypatch.setattr(ipc, "_OPENSSL_VERSIONS", {})
    monkeypatch.setattr(ipc, "openssl_version", lambda: ("/opt/homebrew/bin/openssl", "OpenSSL 3.5.4 30 Sep 2025",
                                                         ("OpenSSL", (3, 5, 4))))

    def no_openssl(args, *a, **kw):
        pytest.fail(f"openssl was run: {args[:1]}")
    monkeypatch.setattr(ipc, "_openssl", no_openssl)


def test_own_runtime_is_sys_executable_under_the_runtime_root_on_macos_only(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    py = tmp_path / ".local" / "share" / "a4sx" / "python" / "3.12.16+20261201" / "bin" / "python3.12"
    py.parent.mkdir(parents=True)
    py.write_text("")
    os.symlink("python3.12", py.parent / "python3")
    monkeypatch.setattr(ipc, "pf_mac", lambda: True)
    assert ipc.mesh_own_runtime(str(py.parent / "python3")) is True
    for other in ("/opt/homebrew/bin/python3", "/usr/bin/python3", str(tmp_path / ".local" / "share" / "a4sx"
                                                                          / "pythonX" / "bin" / "python3")):
        assert ipc.mesh_own_runtime(other) is False, other
    monkeypatch.setattr(ipc, "pf_mac", lambda: False)
    assert ipc.mesh_own_runtime(str(py.parent / "python3")) is False


def test_on_the_own_runtime_a_homebrew_openssl3_is_never_used(brew_openssl3, monkeypatch):
    assert ipc.mesh_ed25519_pure_reason() is None and ipc.mesh_ed25519_pure() is False   # elsewhere: openssl 3
    monkeypatch.setattr(ipc, "mesh_own_runtime", lambda exe=None: True)
    assert ipc.mesh_ed25519_pure_reason() == "own_runtime" and ipc.mesh_ed25519_pure() is True
    monkeypatch.setattr(ipc, "mesh_ssl_takes_ed25519", lambda mod=None: False)   # a runtime that couldn't: as before
    assert ipc.mesh_ed25519_pure_reason() is None


def test_own_runtime_identities_link_and_log_the_reason(brew_openssl3, monkeypatch, nodes, reg):
    monkeypatch.setattr(ipc, "mesh_own_runtime", lambda exe=None: True)
    a, b = nodes("alice"), nodes("bob")
    assert a.ident.pure_reason == "own_runtime" and b.ident.pure
    la = link_between(a, b)
    assert la is not None and la.kind == "tls" and la.sock.version() == "TLSv1.3"
    for m in (a, b):
        assert m.host.ev("mesh_ed25519_pure") == [{"ssl": ssl.OPENSSL_VERSION, "reason": "own_runtime"}]


# --- review S2 (feat/mac-plan-a): what verification refuses, and the signer's key size ------------------
def _good_sig():
    seed = bytes(range(32))
    pub = ipc.ed25519_public(seed)
    msg = b"plan A review S2"
    sig = ipc.ed25519_sign(seed, msg, pub)
    assert ipc.ed25519_verify(pub, msg, sig)
    return pub, msg, sig


def _with_s(sig, s):
    return sig[:32] + s.to_bytes(32, "little")


def test_verify_refuses_a_non_reduced_s():
    pub, msg, sig = _good_sig()
    s = int.from_bytes(sig[32:], "little")
    assert s + ipc._ED_L < 1 << 256
    assert not ipc.ed25519_verify(pub, msg, _with_s(sig, s + ipc._ED_L))    # S+L: the same point, malleable
    assert not ipc.ed25519_verify(pub, msg, _with_s(sig, ipc._ED_L))        # S = L
    assert not ipc.ed25519_verify(pub, msg, _with_s(sig, (1 << 256) - 1))   # S = 2^256-1


def _non_canonical(enc):
    """The same point with y + p (y >= p) in its 255 bits: only possible for y < 19."""
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    return ((int.from_bytes(enc, "little") >> 255) << 255 | (y + ipc._ED_P)).to_bytes(32, "little")


def test_verify_refuses_non_canonical_r_and_a_and_an_off_curve_a():
    pub, msg, sig = _good_sig()
    one = (1).to_bytes(32, "little")                       # y = 1: the identity point, x = 0 (a small y)
    nc = _non_canonical(one)
    assert ipc._ed_point(one) is not None and ipc._ed_point(nc) is None
    assert not ipc.ed25519_verify(pub, msg, nc + sig[32:])            # R with y >= p
    assert not ipc.ed25519_verify(nc, msg, sig)                       # A with y >= p
    y = 2
    while ipc._ed_x(y, 0) is not None:                     # a y with no x on the curve
        y += 1
    off = y.to_bytes(32, "little")
    assert ipc._ed_point(off) is None and not ipc.ed25519_verify(off, msg, sig)
    assert not ipc.ed25519_verify(pub, msg, off + sig[32:])           # an off-curve R too


@pytest.mark.parametrize("seed", [b"", bytes(31), bytes(33), "x" * 32, None])
def test_sign_takes_a_32_byte_seed_only(seed):
    with pytest.raises(ValueError):
        ipc.ed25519_sign(seed, b"m")


def test_the_proxy_names_the_runtime_folder_after_the_cli():
    from tests._builders import load_python_module
    cli = load_python_module(pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py", "amdx_s2_name",
                             cache=False)
    assert ipc.CLI_NAME == cli.CLI_NAME and ipc.MESH_OWN_RUNTIME_ROOT[3] == cli.CLI_NAME
