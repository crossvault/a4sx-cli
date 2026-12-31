"""Zero-external-dependency cryptographic helpers for the a4sx v0.12.48 protocol conformance kit.

Uses only the Python standard library and the system `openssl` CLI (OpenSSL 1.1.1+ / 3.x).
Implements:
  - Base64url encoding/decoding (RFC 4648 §5, unpadded)
  - RSA-2048 keypair generation, JWK export, and RS256 JWT signing (§4.6)
  - Ed25519 keypair generation, DER SPKI extraction, self-signed X.509 certificate creation (§2.5, §8.2)
  - Canonical mesh `aid` derivation (§2.5) and `spki_s256` pinning digest (§8.2)
  - Canonical request PoP (`a4sx-mesh-pop/1`, §4.3), registration challenge (`a4sx-mesh-reg/1`, §4.3a),
    and TLS client handshake input (`a4sx-mesh-tls-client/2`, §8.2)
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ED25519_SPKI_PREFIX = bytes([0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00])


def require_openssl() -> str:
    """Locate the system openssl executable or raise RuntimeError."""
    exe = shutil.which("openssl")
    if not exe:
        raise RuntimeError("openssl CLI not found in PATH (required for zero-pip crypto)")
    return exe


def b64u_encode(data: bytes) -> str:
    """Encode bytes as unpadded base64url (RFC 4648 §5)."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64u_decode(text: str) -> bytes:
    """Decode unpadded base64url (RFC 4648 §5)."""
    if not isinstance(text, str) or len(text) % 4 == 1:
        raise ValueError("invalid base64url length")
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def spki_s256(spki_der: bytes) -> str:
    """Compute base64url(SHA-256(spki_der)) (§4.4, §8.2)."""
    return b64u_encode(hashlib.sha256(spki_der).digest())


def ed25519_raw_from_spki(spki_der: bytes) -> bytes:
    """Extract the 32-byte raw Ed25519 public key from a 44-byte DER SPKI."""
    if len(spki_der) != 44 or not spki_der.startswith(ED25519_SPKI_PREFIX):
        raise ValueError("not a valid 44-byte Ed25519 DER SubjectPublicKeyInfo")
    return spki_der[12:]


def aid_from_spki(spki_der: bytes) -> str:
    """Compute the canonical §2.5 mesh aid from a 44-byte Ed25519 DER SPKI."""
    raw = ed25519_raw_from_spki(spki_der)
    inception = {"b": [], "bt": 0, "k": [f"ed25519:{b64u_encode(raw)}"], "nt": [], "v": "a4sx-icp-0"}
    canon = json.dumps(inception, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "I" + b64u_encode(hashlib.sha256(canon).digest())


def pop_input(method: str, path_and_query: str, ts: int, nonce: str, body: bytes) -> bytes:
    """Build the §4.3 request PoP signing input (`a4sx-mesh-pop/1`)."""
    digest = hashlib.sha256(body).hexdigest()
    return f"a4sx-mesh-pop/1\n{method.upper()}\n{path_and_query}\n{ts}\n{nonce}\n{digest}".encode("utf-8")


def reg_challenge_input(path: str, challenge: str, body: bytes) -> bytes:
    """Build the §4.3a registration-challenge signing input (`a4sx-mesh-reg/1`)."""
    digest = hashlib.sha256(body).hexdigest()
    return f"a4sx-mesh-reg/1\nPOST\n{path}\n{challenge}\n{digest}".encode("utf-8")


def tls_client_input(
    server_s256: str,
    client_s256: str,
    nonce_c: str,
    ts: int,
    server_mesh: str,
    server_ins: str,
    client_mesh: str,
    client_ins: str,
) -> bytes:
    """Build the §8.2 TLS client hello signing input (`a4sx-mesh-tls-client/2`)."""
    parts = [
        "a4sx-mesh-tls-client/2",
        server_s256,
        client_s256,
        nonce_c,
        str(ts),
        server_mesh,
        server_ins,
        client_mesh,
        client_ins,
    ]
    return "\n".join(parts).encode("utf-8")


def _run_openssl(args: list[str], stdin_bytes: bytes | None = None) -> bytes:
    exe = require_openssl()
    proc = subprocess.run(
        [exe, *args],
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"openssl {' '.join(args[:2])} failed ({proc.returncode}): {err}")
    return proc.stdout


def extract_spki_from_cert_der(cert_der: bytes) -> bytes:
    """Extract DER SubjectPublicKeyInfo from a DER-encoded X.509 certificate."""
    return _run_openssl(["x509", "-inform", "DER", "-pubkey", "-noout"], stdin_bytes=cert_der)


def extract_spki_der_from_cert_der(cert_der: bytes) -> bytes:
    """Extract raw DER SPKI bytes from a DER-encoded X.509 certificate."""
    pub_pem = extract_spki_from_cert_der(cert_der)
    return _run_openssl(["pkey", "-pubin", "-inform", "PEM", "-outform", "DER"], stdin_bytes=pub_pem)


def verify_ed25519_spki(spki_der: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte Ed25519 signature against a 44-byte DER SPKI using openssl."""
    if len(spki_der) != 44 or len(signature) != 64:
        return False
    with tempfile.TemporaryDirectory(prefix="a4sx_v_") as td:
        p_pub = Path(td) / "pub.der"
        p_msg = Path(td) / "msg.bin"
        p_sig = Path(td) / "sig.bin"
        p_pub.write_bytes(spki_der)
        p_msg.write_bytes(message)
        p_sig.write_bytes(signature)
        exe = require_openssl()
        proc = subprocess.run(
            [
                exe,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(p_pub),
                "-keyform",
                "DER",
                "-rawin",
                "-in",
                str(p_msg),
                "-sigfile",
                str(p_sig),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        return proc.returncode == 0


class RS256Signer:
    """RSA-2048 RS256 JWS signer and JWK exporter backed by openssl."""

    def __init__(self, workdir: Path, kid: str = "k1") -> None:
        self.kid = kid
        self.key_path = workdir / f"rsa_{kid}.pem"
        _run_openssl(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(self.key_path)])
        os.chmod(self.key_path, 0o600)
        self._n_bytes, self._e_bytes = self._parse_rsa_pub()

    def _parse_rsa_pub(self) -> tuple[bytes, bytes]:
        txt = _run_openssl(["pkey", "-in", str(self.key_path), "-pubout", "-text", "-noout"]).decode("utf-8")
        # Extract Modulus hex block and Exponent integer.
        m_mod = re.search(r"Modulus:\s*\n((?:\s+[0-9a-fA-F:]+\n)+)", txt)
        m_exp = re.search(r"Exponent:\s+(\d+)", txt)
        if not m_mod or not m_exp:
            raise RuntimeError("failed to parse RSA public key parameters from openssl output")
        hex_str = re.sub(r"[^0-9a-fA-F]", "", m_mod.group(1))
        n_bytes = bytes.fromhex(hex_str).lstrip(b"\x00")
        e_int = int(m_exp.group(1))
        e_len = max(1, (e_int.bit_length() + 7) // 8)
        e_bytes = e_int.to_bytes(e_len, "big")
        return n_bytes, e_bytes

    def jwk(self) -> dict[str, Any]:
        return {
            "kid": self.kid,
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "n": b64u_encode(self._n_bytes),
            "e": b64u_encode(self._e_bytes),
        }

    def sign_jwt(self, claims: dict[str, Any], typ: str) -> str:
        header = {"alg": "RS256", "typ": typ, "kid": self.kid}
        h_b64 = b64u_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        c_b64 = b64u_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_b64}.{c_b64}".encode("ascii")
        sig = _run_openssl(["dgst", "-sha256", "-sign", str(self.key_path)], stdin_bytes=signing_input)
        return f"{h_b64}.{c_b64}.{b64u_encode(sig)}"


class Ed25519Identity:
    """Ed25519 cell identity with self-signed TLS 1.3 X.509 certificate."""

    def __init__(self, workdir: Path, name: str = "ref-peer") -> None:
        self.name = name
        self.key_path = workdir / f"ed25519_{name}.key.pem"
        self.cert_path = workdir / f"ed25519_{name}.cert.pem"
        _run_openssl(["genpkey", "-algorithm", "ED25519", "-out", str(self.key_path)])
        os.chmod(self.key_path, 0o600)
        _run_openssl(
            [
                "req",
                "-new",
                "-x509",
                "-key",
                str(self.key_path),
                "-out",
                str(self.cert_path),
                "-days",
                "1",
                "-subj",
                f"/CN={name}",
            ]
        )
        self.spki_der = _run_openssl(["pkey", "-in", str(self.key_path), "-pubout", "-outform", "DER"])
        self.s256 = spki_s256(self.spki_der)
        self.aid = aid_from_spki(self.spki_der)

    def sign(self, message: bytes) -> bytes:
        with tempfile.TemporaryDirectory(prefix="a4sx_s_") as td:
            p_msg = Path(td) / "msg.bin"
            p_sig = Path(td) / "sig.bin"
            p_msg.write_bytes(message)
            _run_openssl(
                [
                    "pkeyutl",
                    "-sign",
                    "-inkey",
                    str(self.key_path),
                    "-rawin",
                    "-in",
                    str(p_msg),
                    "-out",
                    str(p_sig),
                ]
            )
            return p_sig.read_bytes()
