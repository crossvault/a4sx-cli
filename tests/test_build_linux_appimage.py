import json
import os
import pathlib
import subprocess
import sys
import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "tools" / "build_linux_appimage.sh"


def test_build_linux_appimage_bash_syntax():
    if os.name == "nt":
        pytest.skip("bash syntax check runs on POSIX hosts")
    res = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_build_linux_appimage_write_build_info_json(tmp_path):
    """Regression test: write_build_info_json must write valid JSON without NameError."""
    if os.name == "nt":
        pytest.skip("bash function test runs on POSIX hosts")
    script_text = SCRIPT.read_text(encoding="utf-8")
    start = script_text.index("write_build_info_json() {")
    end = script_text.index("\nAPPIMAGE_NAME=", start)
    func_src = script_text[start:end]

    out_json = tmp_path / "build-info.json"
    harness = f"""set -euo pipefail
PYTHON_BIN={sys.executable!r}
GIT_COMMIT=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
GIT_COMMIT_LABEL=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
GIT_DIRTY=0
IS_EXPORTED=0
ACTUAL_GO_VERSION=1.27.5
ACTUAL_GO_RAW="go version go1.27.5 linux/amd64"
IPC_GO_VERSION=1.26.0
UI_GO_VERSION=1.27.5
REQUIRED_GO_VERSION=1.27.5
VERSION=0.1.7-rc
CLI_VERSION=1.0.3
GTK_STACK=gtk4
BUILD_TAGS="production purego"
GO_ARCHIVE_NAME=go1.27.5.linux-amd64.tar.gz
GO_ARCHIVE_SHA256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
{func_src}
write_build_info_json {str(out_json)!r} 1 a4sx-mesh-0.1.7-rc-x86_64.AppImage cccc dddd eeee ffff 1111
"""
    res = subprocess.run(["bash", "-c", harness], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["target"] == "linux-x64-appimage"
    assert data["packed"] is True
    assert data["cgo_enabled"] is False
    assert data["bundled_libs"] is False
    assert data["archives"] == {"a4sx-mesh-0.1.7-rc-x86_64.AppImage": "cccc"}


def test_build_linux_appimage_sha256_pin_validation_and_verify(tmp_path):
    """Verify optional APPIMAGETOOL_SHA256 / --appimagetool-sha256 validation and matching."""
    if os.name == "nt":
        pytest.skip("bash function test runs on POSIX hosts")
    import hashlib

    fake_tool = tmp_path / "appimagetool"
    fake_tool.write_bytes(b"#!/bin/sh\necho fake-appimagetool\n")
    good_sha = hashlib.sha256(fake_tool.read_bytes()).hexdigest()
    bad_sha = "0" * 64

    # 1. --dry-run accepts valid 64-char hex pin via flag or env var and mentions it in the plan.
    res_ok = subprocess.run(
        ["bash", str(SCRIPT), "--version", "0.1.7-rc", "--dry-run", "--allow-dirty", "--appimagetool-sha256", good_sha],
        capture_output=True,
        text=True,
    )
    assert res_ok.returncode == 0, res_ok.stderr
    assert good_sha in res_ok.stdout

    # 2. Invalid (non-64-hex) pin is rejected fail-closed.
    res_invalid = subprocess.run(
        ["bash", str(SCRIPT), "--version", "0.1.7-rc", "--dry-run", "--allow-dirty", "--appimagetool-sha256", "not-a-sha"],
        capture_output=True,
        text=True,
    )
    assert res_invalid.returncode != 0
    assert "APPIMAGETOOL_SHA256" in res_invalid.stderr

    # 3. verify_appimagetool_sha256 accepts matching SHA-256, skips when unset, and fails closed on mismatch.
    script_text = SCRIPT.read_text(encoding="utf-8")
    sha_start = script_text.index("sha256_file() {")
    sha_end = script_text.index("\nverify_go_toolchain() {", sha_start)
    ver_start = script_text.index("verify_appimagetool_sha256() {")
    ver_end = script_text.index("\nwrite_appdir_metadata() {", ver_start)
    funcs = script_text[sha_start:sha_end] + "\n" + script_text[ver_start:ver_end]

    harness = f"""set -euo pipefail
PROG=test
PYTHON_BIN={sys.executable!r}
die() {{ echo "$PROG: $*" >&2; exit 1; }}
{funcs}
verify_appimagetool_sha256 {str(fake_tool)!r} ""
verify_appimagetool_sha256 {str(fake_tool)!r} {good_sha!r}
"""
    res_match = subprocess.run(["bash", "-c", harness], capture_output=True, text=True)
    assert res_match.returncode == 0, res_match.stderr

    harness_bad = f"""set -euo pipefail
PROG=test
PYTHON_BIN={sys.executable!r}
die() {{ echo "$PROG: $*" >&2; exit 1; }}
{funcs}
verify_appimagetool_sha256 {str(fake_tool)!r} {bad_sha!r}
"""
    res_mismatch = subprocess.run(["bash", "-c", harness_bad], capture_output=True, text=True)
    assert res_mismatch.returncode != 0
    assert "refusing appimagetool" in res_mismatch.stderr
