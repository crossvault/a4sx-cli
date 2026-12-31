"""Unit tests for tools/cut_client_release.py (Wave 3 C4)."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import sys
import tarfile
import zipfile

import pytest

from tests._netguard import guarded_env

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "cut_client_release.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("cut_client_release", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["cut_client_release"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_deterministic_archives(tmp_path: pathlib.Path) -> None:
    mod = _load_module()
    payload = [( "b.txt", b"hello-b", 0o644), ("a.bin", b"\x00\x01\x02binary", 0o755)]
    mtime = 1766659200  # fixed epoch

    t1 = tmp_path / "one.tar.gz"
    t2 = tmp_path / "two.tar.gz"
    mod.write_deterministic_targz(t1, payload, mtime)
    mod.write_deterministic_targz(t2, list(reversed(payload)), mtime)
    assert t1.read_bytes() == t2.read_bytes()

    z1 = tmp_path / "one.zip"
    z2 = tmp_path / "two.zip"
    mod.write_deterministic_zip(z1, payload, mtime)
    mod.write_deterministic_zip(z2, list(reversed(payload)), mtime)
    assert z1.read_bytes() == z2.read_bytes()


def test_ephemeral_ed25519_sign_and_tamper_detection(tmp_path: pathlib.Path) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization

    mod = _load_module()
    msg = b"a4sx-cli-binaries/v1\n{\"version\":\"1.0.7\"}"
    sig_path = tmp_path / "binaries.json.sig"
    info = mod.generate_ephemeral_ed25519_and_sign(tmp_path / "keys", {sig_path: msg})

    assert info["ephemeral"] is True
    assert info["verified"] is True
    assert info["key_id"] == "a4sx-test-key-ephemeral"
    assert sig_path.is_file()

    pub = serialization.load_pem_public_key((tmp_path / "keys" / "ephemeral-ed25519.pub").read_bytes())
    sig_bytes = base64.b64decode(sig_path.read_text(encoding="ascii").strip())
    pub.verify(sig_bytes, msg)

    with pytest.raises(InvalidSignature):
        pub.verify(sig_bytes, msg + b"tampered")


def test_rejects_invalid_version_and_out_dir_inside_repo(tmp_path: pathlib.Path) -> None:
    mod = _load_module()
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(ValueError, match="invalid --version"):
        mod.cut_client_release(repo=repo, commit_ref="HEAD", version="not-a-semver", out_dir=tmp_path / "out")

    with pytest.raises(ValueError, match="must be outside"):
        mod.cut_client_release(repo=repo, commit_ref="HEAD", version="1.0.7", out_dir=repo / "dist")


def test_render_proof_markdown_contains_all_sections() -> None:
    mod = _load_module()
    summary = {
        "version": "1.0.7-rc1",
        "commit": "a" * 40,
        "issued_at": "2026-12-25T10:00:00Z",
        "wall_clock_s": 42.5,
        "all_passed": True,
        "changes": {
            "base_ref": "0.276.0",
            "commit_count": 3,
            "shortstat": "2 files changed, 10 insertions(+)",
            "subjects": ["abc1234 feat: add c4 release cut"],
        },
        "manifests": {
            "release_sha256": "b" * 64,
            "binaries_sha256": "c" * 64,
            "sha256sums_sha256": "d" * 64,
        },
        "signing": {
            "key_id": "a4sx-test-key-ephemeral",
            "alg": "Ed25519-test-only",
            "pubkey_sha256": "e" * 64,
            "ephemeral": True,
            "verified": True,
        },
        "checks": [
            {"language": "Go", "name": "go vet", "passed": True, "duration_s": 1.1, "summary": "clean", "command": "go vet"},
            {"language": "Python", "name": "stamp check", "passed": True, "duration_s": 0.2, "summary": "ok", "command": "stamp"},
        ],
        "artifacts": [
            {"key": "linux-x64", "filename": "a4sx-linux-x64.tar.gz", "size": 12345, "sha256": "f" * 64, "url_path": "/cli/1.0.7-rc1/a4sx-linux-x64.tar.gz"},
        ],
        "rollback": {
            "prev_version": "1.0.6",
            "go_downgrade_cmd": "a4sx update --version 1.0.6 --allow-downgrade",
            "go_downgrade_verified": True,
            "python_fallback_cmd": "tar -xzf a4sx-python-1.0.7-rc1.tar.gz && python3 amdx.py --version",
            "python_fallback_verified": True,
            "python_fallback_output": "amdx 1.0.3",
        },
    }
    md = mod.render_proof_markdown(summary)
    assert "EPHEMERAL TEST KEY ONLY" in md
    assert "What Changed" in md
    assert "Automated Proofs (Go + Python + Rollback)" in md
    assert "Unsigned Packages & SHA-256 Checksums" in md
    assert "Going Back (Rollback)" in md
    assert "a4sx update --version 1.0.6 --allow-downgrade" in md
    assert "a4sx-linux-x64.tar.gz" in md


def test_base_go_ldflags_match_build_ipc_proxy_go_contract() -> None:
    mod = _load_module()
    mod_path = "github.com/crossvault/a4sx-cli/ipcproxy-go"
    flags = mod._base_go_ldflags(mod_path, "1.2.3")
    assert "-s -w -buildid=" in flags
    assert "-X main.version=1.2.3" in flags
    assert f"-X {mod_path}/internal/cli.Version=1.2.3" in flags
    assert f"-X {mod_path}/internal/ccplugin.PluginVersion=1.2.3" in flags
    assert f"-X {mod_path}/internal/release.StampedVersionMarker=a4sx-release-stamp:1.2.3" in flags


def test_cut_client_release_reproducible_two_runs_on_mini_repo(tmp_path: pathlib.Path) -> None:
    mod = _load_module()
    repo = tmp_path / "mini-repo"
    (repo / "cli").mkdir(parents=True)
    go_root = repo / "ipcproxy-go"
    for sub in (
        "cmd/a4sx",
        "cmd/a4sx-ipc-proxy",
        "cmd/a4sx-watchdog",
        "internal/cli",
        "internal/ccplugin",
        "internal/release",
        "internal/install",
    ):
        (go_root / sub).mkdir(parents=True)

    ipc_code = b"# stub ipc_proxy\n"
    ipc_sha = hashlib.sha256(ipc_code).hexdigest()
    (repo / "cli" / "ipc_proxy.py").write_bytes(ipc_code)
    (repo / "cli" / "amdx.py").write_text(
        f'__version__ = "1.0.3"\nIPC_PROXY_SHA = "{ipc_sha}"\nprint("amdx 1.0.3")\n',
        encoding="utf-8",
    )
    (go_root / "go.mod").write_text(
        "module example.com/mini\n\ngo 1.22\n",
        encoding="utf-8",
    )
    (go_root / "internal" / "cli" / "cli.go").write_text(
        'package cli\nvar Version = "0.0.0"\n',
        encoding="utf-8",
    )
    (go_root / "internal" / "ccplugin" / "plugin.go").write_text(
        'package ccplugin\nvar PluginVersion = "0.0.0"\n',
        encoding="utf-8",
    )
    (go_root / "internal" / "release" / "stamp.go").write_text(
        'package release\nvar StampedVersionMarker = "a4sx-release-stamp:unstamped"\n',
        encoding="utf-8",
    )
    (go_root / "internal" / "install" / "watchdog_verify.go").write_text(
        'package install\nvar expectedWatchdogSHA256 string\nfunc ExpectedWatchdogSHA256() string { return expectedWatchdogSHA256 }\n',
        encoding="utf-8",
    )
    (go_root / "cmd" / "a4sx" / "main.go").write_text(
        'package main\n'
        'import (\n'
        '\t"encoding/json"\n'
        '\t"fmt"\n'
        '\t"example.com/mini/internal/ccplugin"\n'
        '\t"example.com/mini/internal/cli"\n'
        '\t"example.com/mini/internal/install"\n'
        '\t"example.com/mini/internal/release"\n'
        ')\n'
        'var version = "0.0.0"\n'
        'func main() {\n'
        '\tout, _ := json.Marshal(map[string]string{\n'
        '\t\t"version": version,\n'
        '\t\t"cli_version": cli.Version,\n'
        '\t\t"plugin_version": ccplugin.PluginVersion,\n'
        '\t\t"stamp": release.StampedVersionMarker,\n'
        '\t\t"watchdog_sha256": install.ExpectedWatchdogSHA256(),\n'
        '\t})\n'
        '\tfmt.Println(string(out))\n'
        '}\n',
        encoding="utf-8",
    )
    (go_root / "cmd" / "a4sx-ipc-proxy" / "main.go").write_text(
        'package main\n'
        'import ("encoding/json"; "fmt"; "example.com/mini/internal/ccplugin")\n'
        'var version = "0.0.0"\n'
        'func main() { out, _ := json.Marshal(map[string]string{"version": version, "plugin_version": ccplugin.PluginVersion}); fmt.Println(string(out)) }\n',
        encoding="utf-8",
    )
    (go_root / "cmd" / "a4sx-watchdog" / "main.go").write_text(
        'package main\n'
        'import ("fmt"; "example.com/mini/internal/release")\n'
        'var version = "0.0.0"\n'
        'func main() { fmt.Println(version, release.StampedVersionMarker) }\n',
        encoding="utf-8",
    )

    env = {
        "GIT_AUTHOR_NAME": "test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_AUTHOR_DATE": "2026-12-25T10:00:00Z",
        "GIT_COMMITTER_DATE": "2026-12-25T10:00:00Z",
    }
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, env=guarded_env(env), check=True)

    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"
    targets = ("linux/amd64", "windows/amd64")
    s1 = mod.cut_client_release(
        repo=repo,
        commit_ref="HEAD",
        version="1.0.7-test",
        out_dir=out1,
        targets=targets,
        build_slot=None,
        skip_tests=True,
    )
    s2 = mod.cut_client_release(
        repo=repo,
        commit_ref="HEAD",
        version="1.0.7-test",
        out_dir=out2,
        targets=targets,
        build_slot=None,
        skip_tests=True,
    )

    assert s1["all_passed"] is True
    assert s2["all_passed"] is True
    # Byte-for-byte deterministic archives, manifests, and SHA256SUMS
    assert s1["manifests"] == s2["manifests"]
    assert s1["artifacts"] == s2["artifacts"]
    assert (out1 / "packages" / "SHA256SUMS").read_bytes() == (out2 / "packages" / "SHA256SUMS").read_bytes()
    assert (out1 / "packages" / "a4sx-cli-binaries.json").read_bytes() == (out2 / "packages" / "a4sx-cli-binaries.json").read_bytes()
    assert (out1 / "packages" / "a4sx-linux-x64.tar.gz").read_bytes() == (out2 / "packages" / "a4sx-linux-x64.tar.gz").read_bytes()
    assert (out1 / "packages" / "a4sx-windows-x64.zip").read_bytes() == (out2 / "packages" / "a4sx-windows-x64.zip").read_bytes()

    # Verify Linux archive members + stamped ldflags + watchdog SHA-256 pin
    linux_tar = out1 / "packages" / "a4sx-linux-x64.tar.gz"
    extract_linux = tmp_path / "extract-linux"
    extract_linux.mkdir()
    with tarfile.open(linux_tar, "r:gz") as tf:
        assert tf.getnames() == ["a4sx", "a4sx-ipc-proxy", "a4sx-watchdog"]
        for member in tf.getmembers():
            assert member.mode == 0o755
            assert member.mtime == s1["commit_epoch"]
        tf.extractall(path=extract_linux, filter="data")

    linux_wd_sha = mod.sha256_file(extract_linux / "a4sx-watchdog")
    a4sx_out = subprocess.run([str(extract_linux / "a4sx")], capture_output=True, text=True, check=True)
    stamped = json.loads(a4sx_out.stdout)
    assert stamped == {
        "version": "1.0.7-test",
        "cli_version": "1.0.7-test",
        "plugin_version": "1.0.7-test",
        "stamp": "a4sx-release-stamp:1.0.7-test",
        "watchdog_sha256": linux_wd_sha,
    }
    proxy_out = subprocess.run([str(extract_linux / "a4sx-ipc-proxy")], capture_output=True, text=True, check=True)
    assert json.loads(proxy_out.stdout) == {"version": "1.0.7-test", "plugin_version": "1.0.7-test"}

    # Verify Windows archive members + per-platform watchdog SHA-256 pin
    win_zip = out1 / "packages" / "a4sx-windows-x64.zip"
    with zipfile.ZipFile(win_zip, "r") as zf:
        assert zf.namelist() == ["a4sx-ipc-proxy.exe", "a4sx-watchdog.exe", "a4sx.exe"]
        win_wd_bytes = zf.read("a4sx-watchdog.exe")
        win_a4sx_bytes = zf.read("a4sx.exe")
    win_wd_sha = hashlib.sha256(win_wd_bytes).hexdigest()
    assert win_wd_sha != linux_wd_sha
    assert win_wd_sha.encode("ascii") in win_a4sx_bytes
    assert linux_wd_sha.encode("ascii") not in win_a4sx_bytes
    assert b"a4sx-release-stamp:1.0.7-test" in win_a4sx_bytes
    assert b"a4sx-release-stamp:1.0.7-test" in win_wd_bytes

    # Verify archive_members recorded in release-summary.json
    by_key = {a["key"]: a for a in s1["artifacts"]}
    assert by_key["linux-x64"]["archive_members"] == ["a4sx", "a4sx-ipc-proxy", "a4sx-watchdog"]
    assert by_key["windows-x64"]["archive_members"] == ["a4sx-ipc-proxy.exe", "a4sx-watchdog.exe", "a4sx.exe"]

    # Fresh ephemeral key per run
    assert s1["signing"]["pubkey_sha256"] != s2["signing"]["pubkey_sha256"]
    # Caller repo untouched
    status = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, text=True, check=True)
    assert status.stdout.strip() == ""
    assert (out1 / "RELEASE-PROOF.md").is_file()
    assert json.loads((out1 / "release-summary.json").read_text(encoding="utf-8"))["version"] == "1.0.7-test"
