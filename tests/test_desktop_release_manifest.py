"""Tests for §43.3b signed desktop release manifest (`tools/cli_release_sign.py --kind desktop`)."""
from __future__ import annotations

import base64
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from tests._netguard import guarded_env

REPO = Path(__file__).resolve().parent.parent


def _load_signer():
    spec = importlib.util.spec_from_file_location("cli_release_sign_desktop", REPO / "tools" / "cli_release_sign.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SIGNER = _load_signer()
KID = "release-2026-test"
VER = "0.60.1"
TAG = f"v{VER}"
REL_SHA = "a" * 64


def _b64u_int(v: int) -> str:
    b = v.to_bytes((v.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


@pytest.fixture(scope="module")
def rsa_keypair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    pub_nums = priv.public_key().public_numbers()
    pub_jwk = {
        "key_id": KID,
        "kty": "RSA",
        "alg": "RS256",
        "n": _b64u_int(pub_nums.n),
        "e": _b64u_int(pub_nums.e),
        "test": True,
    }
    return pem, pub_jwk, pub_nums.n, pub_nums.e


def _sample_desktop(version: str = VER, artifacts: dict | None = None, **overrides) -> dict:
    if artifacts is None:
        artifacts = {
            "macos-universal-app-tar": {
                "sha256": "1" * 64,
                "size": 42_000_000,
                "url_path": f"/cli/{version}/a4sx-desktop-macos-universal.app.tar.gz",
            },
            "macos-universal-dmg": {
                "sha256": "2" * 64,
                "size": 48_000_000,
                "url_path": f"/cli/{version}/a4sx-desktop-macos-universal.dmg",
            },
            "windows-x64-app-zip": {
                "sha256": "3" * 64,
                "size": 39_500_000,
                "url_path": f"/cli/{version}/a4sx-desktop-windows-x64.zip",
            },
        }
    m = {
        "schema_version": 1,
        "alg": "RS256",
        "key_id": KID,
        "version": version,
        "issued_at": "2026-12-20T12:00:00Z",
        "release_manifest_sha256": REL_SHA,
        "artifacts": artifacts,
    }
    m.update(overrides)
    return m


def _sample_desktop_v2(
    version: str = VER,
    app_version: str = "0.1.3-beta",
    artifacts: dict | None = None,
    **overrides,
) -> dict:
    return _sample_desktop(version=version, artifacts=artifacts, schema_version=2, app_version=app_version, **overrides)


def _write_key_and_pub(tmp_path: Path, pem: bytes, pub_jwk: dict) -> tuple[Path, Path]:
    key_path = tmp_path / "key.pem"
    key_path.write_bytes(pem)
    if os.name == "posix":
        os.chmod(key_path, 0o600)
    pub_path = tmp_path / "pub.json"
    pub_path.write_text(json.dumps(pub_jwk), encoding="ascii")
    return key_path, pub_path


def _decode_sig(sig_bytes: bytes) -> bytes:
    s = sig_bytes.decode("ascii").strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def test_desktop_sign_and_verify_roundtrip(tmp_path, rsa_keypair):
    pem, pub_jwk, n, e = rsa_keypair
    key_path, pub_path = _write_key_and_pub(tmp_path, pem, pub_jwk)
    raw = SIGNER.canonical(_sample_desktop())
    manifest_path = tmp_path / "desktop.json"
    manifest_path.write_bytes(raw)

    rc = SIGNER.main(
        [str(manifest_path), "--kind", "desktop", "--release-tag", TAG, "--key-file", str(key_path), "--pubkey", str(pub_path)],
        env={SIGNER.CONTEXT_ENV: "1"},
    )
    assert rc == 0
    sig = _decode_sig((tmp_path / "desktop.json.sig").read_bytes())

    assert SIGNER.rs256_verify(n, e, SIGNER.DESKTOP_SIG_DOMAIN + raw, sig)
    # Cross-domain replay must fail.
    assert not SIGNER.rs256_verify(n, e, SIGNER.BINARIES_SIG_DOMAIN + raw, sig)
    assert not SIGNER.rs256_verify(n, e, SIGNER.SIG_DOMAIN + raw, sig)


def test_desktop_subprocess_isolated_stdlib_only(tmp_path, rsa_keypair):
    pem, pub_jwk, n, e = rsa_keypair
    key_path, pub_path = _write_key_and_pub(tmp_path, pem, pub_jwk)
    raw = SIGNER.canonical(_sample_desktop())
    manifest_path = tmp_path / "desktop.json"
    manifest_path.write_bytes(raw)

    env = guarded_env({"A4SX_RELEASE_SIGN": "1", "PATH": os.environ.get("PATH", "")})
    res = subprocess.run(
        [sys.executable, "-I", "-S", str(REPO / "tools" / "cli_release_sign.py"),
         str(manifest_path), "--kind", "desktop", "--release-tag", TAG,
         "--key-file", str(key_path), "--pubkey", str(pub_path)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert "(desktop manifest)" in res.stderr
    sig = _decode_sig((tmp_path / "desktop.json.sig").read_bytes())
    assert SIGNER.rs256_verify(n, e, SIGNER.DESKTOP_SIG_DOMAIN + raw, sig)


def test_desktop_forward_compat_unknown_well_formed_key_accepted(tmp_path, rsa_keypair):
    pem, pub_jwk, n, e = rsa_keypair
    key_path, pub_path = _write_key_and_pub(tmp_path, pem, pub_jwk)
    m = _sample_desktop()
    m["artifacts"]["linux-x64-app-tar"] = {
        "sha256": "4" * 64,
        "size": 512 * 1024 * 1024,
        "url_path": f"/cli/{VER}/a4sx-desktop-linux-x64.tar.gz",
    }
    raw = SIGNER.canonical(m)
    assert SIGNER.parse_desktop(raw) is not None

    manifest_path = tmp_path / "desktop.json"
    manifest_path.write_bytes(raw)
    assert SIGNER.main(
        [str(manifest_path), "--kind", "desktop", "--release-tag", TAG, "--key-file", str(key_path), "--pubkey", str(pub_path)],
        env={SIGNER.CONTEXT_ENV: "1"},
    ) == 0
    sig = _decode_sig((tmp_path / "desktop.json.sig").read_bytes())
    assert SIGNER.rs256_verify(n, e, SIGNER.DESKTOP_SIG_DOMAIN + raw, sig)


@pytest.mark.parametrize("bad_key", [
    "single",
    "UPPER-case",
    "linux_x64_app",
    "-leading-dash",
    "trailing-dash-",
    "double--dash",
    "a-b-c-d-e-f-g",
    "linux-x64/evil",
])
def test_desktop_rejects_malformed_artifact_keys(bad_key):
    m = _sample_desktop()
    m["artifacts"][bad_key] = {
        "sha256": "9" * 64,
        "size": 1024,
        "url_path": f"/cli/{VER}/a4sx-other.tar.gz",
    }
    assert SIGNER.parse_desktop(SIGNER.canonical(m)) is None


@pytest.mark.parametrize("bad_url", [
    f"/cli/{VER}/../0.59.0/a4sx.dmg",
    f"/cli/{VER}/a..b.dmg",
    f"/cli/{VER}/.",
    "/cli/0.60.0/a4sx.dmg",
    f"https://evil.test/cli/{VER}/a4sx.dmg",
    f"//evil.test/cli/{VER}/a4sx.dmg",
    f"/cli/{VER}/a\\b.dmg",
    f"/cli/{VER}/a4sx.dmg?x=1",
    f"/cli/{VER}/a4sx.dmg#frag",
    f"/cli/{VER}/sub/a4sx.dmg",
    "",
])
def test_desktop_rejects_bad_url_path(bad_url):
    m = _sample_desktop()
    m["artifacts"]["linux-x64-app-tar"] = {
        "sha256": "4" * 64,
        "size": 1024,
        "url_path": bad_url,
    }
    assert SIGNER.parse_desktop(SIGNER.canonical(m)) is None


def test_desktop_rejects_malformed_descriptors_and_schema():
    # Extra field on unknown key
    m = _sample_desktop()
    m["artifacts"]["linux-x64-app-tar"] = {
        "sha256": "4" * 64,
        "size": 1024,
        "url_path": f"/cli/{VER}/a4sx.tar.gz",
        "extra": 1,
    }
    assert SIGNER.parse_desktop(SIGNER.canonical(m)) is None

    # Size bounds & bool-is-int trap
    for bad_size in (0, -1, 512 * 1024 * 1024 + 1, True, "1024", 1.5):
        m = _sample_desktop()
        m["artifacts"]["macos-universal-dmg"]["size"] = bad_size
        assert SIGNER.parse_desktop(SIGNER.canonical(m)) is None

    # Unsupported schema_version or bool / wrong type
    for bad_sv in (0, 3, -1, True, False, "1", "2", 1.0, None):
        m = _sample_desktop(schema_version=bad_sv)
        assert SIGNER.parse_desktop(SIGNER.canonical(m)) is None
        m_with_av = _sample_desktop(schema_version=bad_sv, app_version="0.1.3-beta")
        assert SIGNER.parse_desktop(SIGNER.canonical(m_with_av)) is None

    # v2 without app_version refused; v1 with app_version refused
    assert SIGNER.parse_desktop(SIGNER.canonical(_sample_desktop(schema_version=2))) is None
    assert SIGNER.parse_desktop(SIGNER.canonical(_sample_desktop(app_version="0.1.3-beta"))) is None

    # Unknown top-level field
    m = _sample_desktop(extra_field="nope")
    assert SIGNER.parse_desktop(SIGNER.canonical(m)) is None

    # Empty artifacts & > 8 artifacts
    assert SIGNER.parse_desktop(SIGNER.canonical(_sample_desktop(artifacts={}))) is None
    nine = {
        f"target-{i}-app": {"sha256": "1" * 64, "size": 100, "url_path": f"/cli/{VER}/a-{i}.zip"}
        for i in range(1, 10)
    }
    assert SIGNER.parse_desktop(SIGNER.canonical(_sample_desktop(artifacts=nine))) is None

    # Non-canonical trailing newline
    assert SIGNER.parse_desktop(SIGNER.canonical(_sample_desktop()) + b"\n") is None
    assert SIGNER.parse_desktop(SIGNER.canonical(_sample_desktop()) + b"\r\n") is None


def test_desktop_v2_build_sign_and_verify_roundtrip(tmp_path, rsa_keypair):
    pem, pub_jwk, n, e = rsa_keypair
    key_path, pub_path = _write_key_and_pub(tmp_path, pem, pub_jwk)
    sample = _sample_desktop()
    raw = SIGNER.build_desktop_manifest(
        version=VER,
        issued_at=sample["issued_at"],
        key_id=KID,
        release_manifest_sha256=REL_SHA,
        artifacts=sample["artifacts"],
        app_version="0.1.3-beta",
    )
    assert not raw.endswith(b"\n") and not raw.endswith(b"\r")
    assert raw == json.dumps(
        _sample_desktop_v2(app_version="0.1.3-beta"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    parsed = SIGNER.parse_desktop(raw)
    assert parsed is not None
    assert parsed["schema_version"] == 2
    assert parsed["app_version"] == "0.1.3-beta"
    assert set(parsed) == SIGNER.DESKTOP_FIELDS_V2

    manifest_path = tmp_path / "desktop.json"
    manifest_path.write_bytes(raw)
    rc = SIGNER.main(
        [
            str(manifest_path),
            "--kind",
            "desktop",
            "--release-tag",
            TAG,
            "--app-version",
            "0.1.3-beta",
            "--key-file",
            str(key_path),
            "--pubkey",
            str(pub_path),
        ],
        env={SIGNER.CONTEXT_ENV: "1"},
    )
    assert rc == 0
    sig = _decode_sig((tmp_path / "desktop.json.sig").read_bytes())
    assert SIGNER.rs256_verify(n, e, SIGNER.DESKTOP_SIG_DOMAIN + raw, sig)
    # Cross-domain replay must fail.
    assert not SIGNER.rs256_verify(n, e, SIGNER.BINARIES_SIG_DOMAIN + raw, sig)
    assert not SIGNER.rs256_verify(n, e, SIGNER.SIG_DOMAIN + raw, sig)
    # Tampering app_version invalidates the signature.
    tampered = raw.replace(b'"0.1.3-beta"', b'"0.1.2-beta"')
    assert tampered != raw
    assert not SIGNER.rs256_verify(n, e, SIGNER.DESKTOP_SIG_DOMAIN + tampered, sig)


def test_desktop_v2_sign_without_app_version_flag_and_isolated_subprocess(tmp_path, rsa_keypair):
    pem, pub_jwk, n, e = rsa_keypair
    key_path, pub_path = _write_key_and_pub(tmp_path, pem, pub_jwk)
    raw = SIGNER.canonical(_sample_desktop_v2(app_version="0.1.3-beta.1"))
    manifest_path = tmp_path / "desktop.json"
    manifest_path.write_bytes(raw)

    # Signing a v2 manifest without passing --app-version still validates & signs under desktop domain.
    rc = SIGNER.main(
        [str(manifest_path), "--kind", "desktop", "--release-tag", TAG, "--key-file", str(key_path), "--pubkey", str(pub_path)],
        env={SIGNER.CONTEXT_ENV: "1"},
    )
    assert rc == 0
    sig = _decode_sig((tmp_path / "desktop.json.sig").read_bytes())
    assert SIGNER.rs256_verify(n, e, SIGNER.DESKTOP_SIG_DOMAIN + raw, sig)

    # Isolated stdlib-only subprocess with --app-version flag.
    out_sig = tmp_path / "v2.sig"
    env = guarded_env({"A4SX_RELEASE_SIGN": "1", "PATH": os.environ.get("PATH", "")})
    res = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            str(REPO / "tools" / "cli_release_sign.py"),
            str(manifest_path),
            "--kind",
            "desktop",
            "--release-tag",
            TAG,
            "--app-version",
            "0.1.3-beta.1",
            "--key-file",
            str(key_path),
            "--pubkey",
            str(pub_path),
            "-o",
            str(out_sig),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert "(desktop manifest)" in res.stderr
    assert "app_version 0.1.3-beta.1" in res.stderr
    assert SIGNER.rs256_verify(n, e, SIGNER.DESKTOP_SIG_DOMAIN + raw, _decode_sig(out_sig.read_bytes()))


def test_desktop_v1_build_backwards_compat():
    sample = _sample_desktop()
    raw = SIGNER.build_desktop_manifest(
        version=VER,
        issued_at=sample["issued_at"],
        key_id=KID,
        release_manifest_sha256=REL_SHA,
        artifacts=sample["artifacts"],
    )
    assert not raw.endswith(b"\n")
    parsed = SIGNER.parse_desktop(raw)
    assert parsed is not None
    assert parsed["schema_version"] == 1
    assert "app_version" not in parsed
    assert set(parsed) == SIGNER.DESKTOP_FIELDS


@pytest.mark.parametrize("good_app_ver", [
    "0.1.3",
    "0.1.3-beta",
    "0.1.3-beta.1",
    "0.1.3-rc.0",
    "0.1.3-0.3.7",
    "1.0.0-alpha.1+build.42",
    "1.0.0-01a",
    "0.1.3-RC.1",
    "1.0.0+20130313144700",
    "1.0.0-x-y-z.--",
])
def test_desktop_v2_accepts_valid_semver_app_version(good_app_ver):
    sample = _sample_desktop()
    raw = SIGNER.build_desktop_manifest(
        version=VER,
        issued_at=sample["issued_at"],
        key_id=KID,
        release_manifest_sha256=REL_SHA,
        artifacts=sample["artifacts"],
        app_version=good_app_ver,
    )
    parsed = SIGNER.parse_desktop(raw)
    assert parsed is not None
    assert parsed["schema_version"] == 2
    assert parsed["app_version"] == good_app_ver


@pytest.mark.parametrize("bad_app_ver", [
    "",
    "v0.1.3",
    "0.1",
    "1",
    "0.1.3.4",
    "01.2.3",
    "1.02.3",
    "1.2.03",
    "0.1.3-",
    "0.1.3+",
    "0.1.3-+build",
    "0.1.3-01",
    "0.1.3-beta.01",
    "0.1.3-beta..1",
    "0.1.3-.beta",
    "0.1.3-beta.",
    "0.1.3+build.",
    "0.1.3+.build",
    "0.1.3-beta_1",
    "0.1.3 beta",
    "0.1.3\n",
    " 0.1.3",
    "0.1.3+a+b",
    "1.0.0-" + "a" * 130,
    None,
    123,
    True,
    ["0.1.3"],
])
def test_desktop_v2_rejects_invalid_semver_app_version(bad_app_ver):
    raw = SIGNER.canonical(_sample_desktop_v2(app_version=bad_app_ver))
    assert SIGNER.parse_desktop(raw) is None
    sample = _sample_desktop()
    with pytest.raises(SIGNER.Refused):
        SIGNER.build_desktop_manifest(
            version=VER,
            issued_at=sample["issued_at"],
            key_id=KID,
            release_manifest_sha256=REL_SHA,
            artifacts=sample["artifacts"],
            app_version=bad_app_ver,
            schema_version=2,
        )


def test_desktop_v2_rejects_extra_missing_keys_and_non_canonical():
    # Extra top-level key on v2
    assert SIGNER.parse_desktop(SIGNER.canonical(_sample_desktop_v2(extra="nope"))) is None

    # Missing any required top-level key on v2
    base_v2 = _sample_desktop_v2()
    for key in list(base_v2):
        trimmed = dict(base_v2)
        del trimmed[key]
        assert SIGNER.parse_desktop(SIGNER.canonical(trimmed)) is None, f"expected refusal when missing {key}"

    # Missing any required top-level key on v1
    base_v1 = _sample_desktop()
    for key in list(base_v1):
        trimmed = dict(base_v1)
        del trimmed[key]
        assert SIGNER.parse_desktop(SIGNER.canonical(trimmed)) is None, f"expected refusal when missing {key}"

    # Non-canonical encodings on v2 (trailing newline, CRLF, pretty-printed, unsorted keys)
    canon_v2 = SIGNER.canonical(base_v2)
    assert SIGNER.parse_desktop(canon_v2 + b"\n") is None
    assert SIGNER.parse_desktop(canon_v2 + b"\r\n") is None
    pretty_v2 = json.dumps(base_v2, sort_keys=True, indent=2).encode("ascii")
    assert SIGNER.parse_desktop(pretty_v2) is None
    unsorted_v2 = json.dumps(base_v2, sort_keys=False, separators=(",", ":")).encode("ascii")
    assert unsorted_v2 != canon_v2
    assert SIGNER.parse_desktop(unsorted_v2) is None


def test_desktop_build_refuses_schema_version_mismatches():
    sample = _sample_desktop()
    common = dict(
        version=VER,
        issued_at=sample["issued_at"],
        key_id=KID,
        release_manifest_sha256=REL_SHA,
        artifacts=sample["artifacts"],
    )
    # v1 + app_version refused
    with pytest.raises(SIGNER.Refused):
        SIGNER.build_desktop_manifest(**common, app_version="0.1.3-beta", schema_version=1)
    # v2 without app_version refused
    with pytest.raises(SIGNER.Refused):
        SIGNER.build_desktop_manifest(**common, app_version=None, schema_version=2)
    # unknown schema_version refused
    for bad_sv in (0, 3, -1, True, False, "2"):
        with pytest.raises(SIGNER.Refused):
            SIGNER.build_desktop_manifest(**common, app_version="0.1.3-beta", schema_version=bad_sv)


def test_desktop_cli_app_version_refusals(tmp_path, rsa_keypair):
    pem, pub_jwk, _, _ = rsa_keypair
    key_path, pub_path = _write_key_and_pub(tmp_path, pem, pub_jwk)
    v1_path = tmp_path / "v1.json"
    v1_path.write_bytes(SIGNER.canonical(_sample_desktop()))
    v2_path = tmp_path / "v2.json"
    v2_path.write_bytes(SIGNER.canonical(_sample_desktop_v2(app_version="0.1.3-beta")))
    v2_nl_path = tmp_path / "v2_nl.json"
    v2_nl_path.write_bytes(SIGNER.canonical(_sample_desktop_v2(app_version="0.1.3-beta")) + b"\n")

    # --app-version against v1 manifest refused
    with pytest.raises(SIGNER.Refused, match="schema_version 2"):
        SIGNER.main(
            [str(v1_path), "--kind", "desktop", "--release-tag", TAG, "--app-version", "0.1.3-beta",
             "--key-file", str(key_path), "--pubkey", str(pub_path)],
            env={SIGNER.CONTEXT_ENV: "1"},
        )
    assert not (tmp_path / "v1.json.sig").exists()

    # --app-version mismatch against v2 manifest refused
    with pytest.raises(SIGNER.Refused, match="app_version"):
        SIGNER.main(
            [str(v2_path), "--kind", "desktop", "--release-tag", TAG, "--app-version", "0.1.4-beta",
             "--key-file", str(key_path), "--pubkey", str(pub_path)],
            env={SIGNER.CONTEXT_ENV: "1"},
        )
    assert not (tmp_path / "v2.json.sig").exists()

    # --app-version with invalid SemVer refused
    with pytest.raises(SIGNER.Refused, match="SemVer"):
        SIGNER.main(
            [str(v2_path), "--kind", "desktop", "--release-tag", TAG, "--app-version", "v0.1.3",
             "--key-file", str(key_path), "--pubkey", str(pub_path)],
            env={SIGNER.CONTEXT_ENV: "1"},
        )

    # --app-version with non-desktop --kind refused
    with pytest.raises(SIGNER.Refused, match="--kind desktop"):
        SIGNER.main(
            [str(v2_path), "--kind", "binaries", "--release-tag", TAG, "--app-version", "0.1.3-beta",
             "--key-file", str(key_path), "--pubkey", str(pub_path)],
            env={SIGNER.CONTEXT_ENV: "1"},
        )

    # --app-version with missing value refused
    with pytest.raises(SIGNER.Refused, match="missing value"):
        SIGNER.main(
            [str(v2_path), "--kind", "desktop", "--release-tag", TAG, "--pubkey", str(pub_path), "--app-version"],
            env={SIGNER.CONTEXT_ENV: "1"},
        )

    # v2 manifest with trailing newline refused by CLI
    with pytest.raises(SIGNER.Refused):
        SIGNER.main(
            [str(v2_nl_path), "--kind", "desktop", "--release-tag", TAG, "--app-version", "0.1.3-beta",
             "--key-file", str(key_path), "--pubkey", str(pub_path)],
            env={SIGNER.CONTEXT_ENV: "1"},
        )
    assert not (tmp_path / "v2_nl.json.sig").exists()


def test_binaries_kind_stays_strictly_cli_keys():
    m = {
        "alg": "RS256",
        "key_id": KID,
        "version": VER,
        "issued_at": "2026-12-20T12:00:00Z",
        "release_manifest_sha256": REL_SHA,
        "binaries": {
            "macos-universal-dmg": {
                "sha256": "2" * 64,
                "size": 48_000_000,
                "url_path": f"/cli/{VER}/a4sx-macos-universal-dmg.tar.gz",
            },
        },
    }
    assert SIGNER.parse_binaries(SIGNER.canonical(m)) is None
