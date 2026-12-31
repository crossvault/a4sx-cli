"""Regression tests for client tools/build_win_runtime.py and tools/build_ipc_proxy_go.sh."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import build_win_runtime as bwr  # noqa: E402


def _make_zip(path: Path, files: dict[str, bytes]) -> str:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(zipfile.ZipInfo(filename=name, date_time=(2025, 1, 1, 0, 0, 0)), data)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_build_win_runtime_verify_rejects_backslash_duplicate_pth(tmp_path: Path):
    ossl_lic = b"Apache License\nVersion 2.0\n"
    py_zip = tmp_path / "py.zip"
    ossl_zip = tmp_path / "ossl.zip"
    py_sha = _make_zip(
        py_zip,
        {
            "python.exe": b"MZ-py",
            "python312._pth": b"python312.zip\r\n.\r\nimport site\r\n",
            "LICENSE.txt": b"PSF",
        },
    )
    ossl_sha = _make_zip(
        ossl_zip,
        {
            "x64/bin/openssl.exe": b"MZ-ossl",
            "x64/bin/libcrypto-3-x64.dll": b"MZ-crypto",
            "x64/bin/libssl-3-x64.dll": b"MZ-ssl",
            "ssl/openssl.cnf": b"openssl_conf = openssl_init\n",
            "LICENSE.txt": ossl_lic,
        },
    )
    py_spec = {**bwr.PYTHON_COMPONENT, "filename": py_zip.name, "sha256": py_sha}
    ossl_spec = {
        **bwr.OPENSSL_COMPONENT,
        "filename": ossl_zip.name,
        "sha256": ossl_sha,
        "license_sha256": hashlib.sha256(ossl_lic).hexdigest(),
    }
    good = tmp_path / "good.zip"
    bwr.build_runtime_zip(py_zip, ossl_zip, good, python_component=py_spec, openssl_component=ossl_spec)

    smuggled = tmp_path / "smuggled.zip"
    evil_name = "runtime/python\\python312._pth"
    evil_bytes = b"python312.zip\r\n.\r\nimport site\r\n"
    with zipfile.ZipFile(good, "r") as zin:
        entries = {n: zin.read(n) for n in zin.namelist()}
    manifest = json.loads(entries["runtime/RUNTIME-MANIFEST.json"].decode("utf-8"))
    entries[evil_name] = evil_bytes
    manifest["files"][evil_name] = hashlib.sha256(evil_bytes).hexdigest()
    entries["runtime/RUNTIME-MANIFEST.json"] = json.dumps(manifest).encode("utf-8")
    with zipfile.ZipFile(smuggled, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for k, v in entries.items():
            zout.writestr(k, v)

    with pytest.raises(ValueError, match="backslash|duplicate"):
        bwr.verify_runtime_zip(smuggled, python_component=py_spec, openssl_component=ossl_spec)


@pytest.mark.parametrize("bad_name", ["runtime/python/CON .txt", "runtime/python/nul .dll"])
def test_build_win_runtime_validate_rejects_reserved_name_with_trailing_space_before_dot(bad_name: str):
    with pytest.raises(ValueError, match="Windows reserved"):
        bwr._validate_zip_member(bad_name)


@pytest.mark.skipif(not shutil.which("bash"), reason="bash not on PATH")
@pytest.mark.parametrize(
    "args",
    [
        ["--version", "1.2.3\ninjected"],
        ["--version", "1.2.3", "--watchdog-sha256", ("a" * 64) + "\ninjected"],
    ],
)
def test_build_ipc_proxy_go_rejects_multiline_version_and_watchdog_sha(tmp_path: Path, args: list[str]):
    fake_go = tmp_path / "go"
    fake_go.write_text("#!/usr/bin/env bash\necho FAKE_GO_CALLED >&2\nexit 99\n", encoding="utf-8")
    fake_go.chmod(0o755)
    env = {**os.environ, "GO": str(fake_go)}
    r = subprocess.run(
        ["bash", str(ROOT / "tools" / "build_ipc_proxy_go.sh"), *args, "--out", str(tmp_path / "out")],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r.returncode != 0
    assert "FAKE_GO_CALLED" not in r.stderr, r.stderr
