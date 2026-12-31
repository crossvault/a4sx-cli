"""Tests for the public v0.12.48 protocol conformance test kit (tools/protocol_conformance/)."""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
KIT_DIR = ROOT / "tools" / "protocol_conformance"
RUNNER = KIT_DIR / "run_conformance.py"

# Strict public-hygiene blocklist: zero internal names, private orgs, or local-only draft features
# may appear anywhere inside tools/protocol_conformance/.
FORBIDDEN_PUBLIC_TERMS = (
    "crossvault",
    "agent-mdx",
    "rcpt_keep",
    "reported_isolation",
    "open_preset",
    "cant_answer",
    "kept_too_long",
    "/v1/shutdown",
)


def test_public_hygiene_zero_private_names():
    """Verify tools/protocol_conformance/ contains zero internal names or local-only draft terms."""
    files = sorted(p for p in KIT_DIR.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    assert files, f"no files found in {KIT_DIR}"
    violations: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace").lower()
        for term in FORBIDDEN_PUBLIC_TERMS:
            if term.lower() in text:
                violations.append(f"{path.relative_to(ROOT)}: contains forbidden term {term!r}")
        if re.search(r"pr\s*#\d{3,5}", text):
            violations.append(f"{path.relative_to(ROOT)}: contains internal PR number reference")
    assert not violations, "Public-hygiene violations in tools/protocol_conformance/:\n" + "\n".join(violations)


def test_crypto_stdlib_roundtrip(tmp_path):
    """Verify zero-dependency stdlib+openssl crypto helpers produce valid v0.12.48 primitives."""
    if not shutil.which("openssl"):
        pytest.skip("openssl CLI not available")
    from tools.protocol_conformance.crypto_stdlib import (
        Ed25519Identity,
        RS256Signer,
        aid_from_spki,
        pop_input,
        spki_s256,
        tls_client_input,
        verify_ed25519_spki,
    )

    signer = RS256Signer(tmp_path, kid="k-test")
    jwk = signer.jwk()
    assert jwk["kty"] == "RSA" and jwk["alg"] == "RS256" and jwk["kid"] == "k-test"
    jwt = signer.sign_jwt({"sub": "ins_1", "aud": "msh_1"}, "a4sx-mesh-member+jwt")
    assert jwt.count(".") == 2

    ident = Ed25519Identity(tmp_path, name="unit-peer")
    assert len(ident.spki_der) == 44
    assert ident.aid == aid_from_spki(ident.spki_der) and ident.aid.startswith("I")
    assert len(spki_s256(ident.spki_der)) == 43

    msg = pop_input("POST", "/meshes/msh_1/credential", 1700000000, "nonce12345678901234567", b"{}")
    sig = ident.sign(msg)
    assert verify_ed25519_spki(ident.spki_der, msg, sig)
    assert not verify_ed25519_spki(ident.spki_der, msg + b"x", sig)

    tls_in = tls_client_input("s", "c", "n", 1700000000, "m1", "i1", "m2", "i2")
    assert tls_in.startswith(b"a4sx-mesh-tls-client/2\n")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX fd passing and signals")
def test_conformance_kit_against_python_client(tmp_path):
    """Run the full 10-check conformance kit live against cli/ipc_proxy.py."""
    if not shutil.which("openssl"):
        pytest.skip("openssl CLI not available")
    out_json = tmp_path / "py_conformance.json"
    cmd = [
        sys.executable,
        str(RUNNER),
        "--preset",
        "ipc-proxy",
        "--client-cmd",
        f"{sys.executable} {ROOT / 'cli' / 'ipc_proxy.py'}",
        "--json-out",
        str(out_json),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    assert r.returncode == 0, f"stdout:\n{r.stdout}\nstderr:\n{r.stderr}"
    report = json.loads(out_json.read_text(encoding="utf-8"))
    assert report["summary"]["PASS"] == 10
    assert report["summary"]["FAIL"] == 0
    assert report["summary"]["SKIP"] == 0
    by_id = {c["id"]: c for c in report["checks"]}
    assert by_id["identity_and_registration"]["diagnostics"]["reg_forms"] == ["c1"]
    assert by_id["graceful_shutdown"]["diagnostics"]["peer_record_deleted"] is True


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX fd passing and signals")
def test_conformance_kit_against_go_client(tmp_path):
    """Run the full 10-check conformance kit live against ipcproxy-go when Go toolchain is present."""
    from tests._go import go_tool

    go = go_tool()
    if not go or not shutil.which("openssl"):
        pytest.skip("go or openssl not available")
    go_bin = tmp_path / "a4sx-ipc-proxy"
    env = dict(os.environ, GOMAXPROCS="2")
    build = subprocess.run(
        [go, "build", "-o", str(go_bin), "./cmd/a4sx-ipc-proxy"],
        cwd=str(ROOT / "ipcproxy-go"),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert build.returncode == 0, f"go build failed:\n{build.stderr}"

    out_json = tmp_path / "go_conformance.json"
    cmd = [
        sys.executable,
        str(RUNNER),
        "--preset",
        "ipc-proxy",
        "--client-cmd",
        str(go_bin),
        "--json-out",
        str(out_json),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    assert r.returncode == 0, f"stdout:\n{r.stdout}\nstderr:\n{r.stderr}"
    report = json.loads(out_json.read_text(encoding="utf-8"))
    assert report["summary"]["PASS"] == 10
    assert report["summary"]["FAIL"] == 0
    assert report["summary"]["SKIP"] == 0


def test_conformance_kit_vectors_only(tmp_path):
    """Verify --vectors-only runs offline public protocol vectors cleanly without a client binary."""
    if not shutil.which("openssl"):
        pytest.skip("openssl CLI not available")
    out_json = tmp_path / "vectors_conformance.json"
    cmd = [
        sys.executable,
        str(RUNNER),
        "--vectors-only",
        "--json-out",
        str(out_json),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    assert r.returncode == 0, f"stdout:\n{r.stdout}\nstderr:\n{r.stderr}"
    report = json.loads(out_json.read_text(encoding="utf-8"))
    assert report["summary"]["PASS"] == 1
    assert report["summary"]["FAIL"] == 0
    assert report["checks"][0]["id"] == "public_protocol_vectors"


def test_windows_command_splitting_and_temp_dir(tmp_path, monkeypatch):
    """Verify --client-cmd splitting preserves Windows backslashes and temp dir uses tempfile.gettempdir()."""
    from tools.protocol_conformance import run_conformance as rc

    assert rc._split_client_cmd(
        r"C:\Python312\python.exe C:\work\cli\ipc_proxy.py",
        is_windows=True,
    ) == [r"C:\Python312\python.exe", r"C:\work\cli\ipc_proxy.py"]

    assert rc._split_client_cmd(
        r'"C:\Program Files\Python312\python.exe" "C:\my work\ipc_proxy.py"',
        is_windows=True,
    ) == [r"C:\Program Files\Python312\python.exe", r"C:\my work\ipc_proxy.py"]

    assert rc._split_client_cmd(
        "/usr/bin/python3 '/opt/my work/ipc_proxy.py'",
        is_windows=False,
    ) == ["/usr/bin/python3", "/opt/my work/ipc_proxy.py"]

    monkeypatch.setattr(rc.tempfile, "gettempdir", lambda: str(tmp_path))
    created = rc._make_temp_dir("a4sx_conf_")
    try:
        assert created.is_dir()
        assert created.parent == tmp_path
        assert created.name.startswith("a4sx_conf_")
    finally:
        shutil.rmtree(created, ignore_errors=True)


def test_sut_terminate_windows_uses_ctrl_break(monkeypatch):
    """Verify SUTProcess.terminate() sends CTRL_BREAK_EVENT on Windows instead of raw SIGTERM."""
    from tools.protocol_conformance import run_conformance as rc

    sent: list[int] = []

    class _FakeProc:
        returncode = 0

        def poll(self):
            return None

        def send_signal(self, sig):
            sent.append(sig)

        def wait(self, timeout=None):
            return 0

        def terminate(self):
            sent.append(-999)

        def kill(self):
            sent.append(-998)

    sut = object.__new__(rc.SUTProcess)
    sut.proc = _FakeProc()

    monkeypatch.setattr(rc.os, "name", "nt")
    monkeypatch.setattr(rc.signal, "CTRL_BREAK_EVENT", 1, raising=False)
    assert sut.terminate(timeout=1.0) == 0
    assert sent == [1]
