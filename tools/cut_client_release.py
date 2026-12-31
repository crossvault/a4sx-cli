#!/usr/bin/env python3
"""One-command unsigned client release cut & 1-page dual-language proof (Wave 3 C4).

From a fixed git commit to finished, deterministic, unsigned client packages
(Go binaries for Linux/macOS/Windows + Python CLI fallback bundle), test-key
signed manifests, automated Go + Python + rollback proofs, and a concise
1-page RELEASE-PROOF.md — all without touching real keys, mutating the caller's
working tree, or publishing anything.

Security invariants:
  - Test key ONLY: generates a fresh ephemeral Ed25519 keypair per run inside
    <out-dir>/test-key/ (never reads or accepts production signing keys).
  - Zero network publish: GOPROXY=off, no git push, no tag creation, no upload.
  - Read-only repo access: exports --commit via `git archive` into <out-dir>/src.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import gzip
import hashlib
import io
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from dataclasses import asdict, dataclass, field
from typing import Any

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
TEST_KEY_ID = "a4sx-test-key-ephemeral"
TEST_KEY_ALG = "Ed25519-test-only"
RELEASE_SIG_PREFIX = b"a4sx-cli-release/v1\n"
BINARIES_SIG_PREFIX = b"a4sx-cli-binaries/v1\n"

DEFAULT_TARGETS = (
    "linux/amd64",
    "linux/arm64",
    "darwin/amd64",
    "darwin/arm64",
    "windows/amd64",
)

TARGET_SPEC: dict[str, tuple[str, str, str, str]] = {
    # target: (manifest_key, archive_name, binary_name, archive_fmt)
    "linux/amd64": ("linux-x64", "a4sx-linux-x64.tar.gz", "a4sx", "tar.gz"),
    "linux/arm64": ("linux-arm64", "a4sx-linux-arm64.tar.gz", "a4sx", "tar.gz"),
    "darwin/amd64": ("macos-x64", "a4sx-macos-x64.tar.gz", "a4sx", "tar.gz"),
    "darwin/arm64": ("macos-arm64", "a4sx-macos-arm64.tar.gz", "a4sx", "tar.gz"),
    "windows/amd64": ("windows-x64", "a4sx-windows-x64.zip", "a4sx.exe", "zip"),
}

DEFAULT_GO_MOD_PATH = "github.com/crossvault/a4sx-cli/ipcproxy-go"

# Build order matters: a4sx-watchdog MUST be built before a4sx so its SHA-256
# can be stamped into a4sx via -X <mod>/internal/install.expectedWatchdogSHA256.
GO_BINARIES: tuple[tuple[str, str, str], ...] = (
    ("a4sx-watchdog", "./cmd/a4sx-watchdog", "a4sx Host Watchdog"),
    ("a4sx-ipc-proxy", "./cmd/a4sx-ipc-proxy", "a4sx IPC Proxy"),
    ("a4sx", "./cmd/a4sx", "a4sx CLI"),
)

DEFAULT_BUILD_SLOT = pathlib.Path("/tmp/a4sx-build-slot.sh")


@dataclass
class CheckResult:
    name: str
    language: str
    passed: bool
    duration_s: float
    summary: str
    command: str


@dataclass
class ArtifactRecord:
    key: str
    filename: str
    sha256: str
    size: int
    url_path: str
    archive_members: list[str] = field(default_factory=list)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_json(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _wrap_cmd(cmd: list[str], build_slot: pathlib.Path | None) -> list[str]:
    if build_slot is not None and build_slot.is_file() and os.access(build_slot, os.X_OK):
        return [str(build_slot), *cmd]
    return cmd


def _run(
    cmd: list[str],
    *,
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
    unset_env: tuple[str, ...] = (),
    build_slot: pathlib.Path | None = None,
    timeout: int = 600,
) -> tuple[int, str, str, float]:
    full_cmd = _wrap_cmd(cmd, build_slot)
    run_env = os.environ.copy()
    for k in unset_env:
        run_env.pop(k, None)
    run_env.setdefault("GOMAXPROCS", "2")
    if env:
        run_env.update(env)
    t0 = time.monotonic()
    proc = subprocess.run(
        full_cmd,
        cwd=str(cwd) if cwd else None,
        env=run_env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    dt = round(time.monotonic() - t0, 2)
    return proc.returncode, proc.stdout, proc.stderr, dt


def resolve_commit(repo: pathlib.Path, commit_ref: str) -> tuple[str, int, str]:
    rc, out, err, _ = _run(["git", "-C", str(repo), "rev-parse", "--verify", f"{commit_ref}^{{commit}}"])
    if rc != 0:
        raise RuntimeError(f"cannot resolve commit {commit_ref!r}: {err.strip()}")
    sha = out.strip()
    rc, ts_out, err, _ = _run(["git", "-C", str(repo), "show", "-s", "--format=%ct", sha])
    if rc != 0:
        raise RuntimeError(f"cannot read commit timestamp for {sha}: {err.strip()}")
    epoch = int(ts_out.strip())
    issued_at = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return sha, epoch, issued_at


def detect_base_ref(repo: pathlib.Path, commit_sha: str, explicit_base: str | None) -> str:
    if explicit_base:
        rc, out, err, _ = _run(["git", "-C", str(repo), "rev-parse", "--verify", f"{explicit_base}^{{commit}}"])
        if rc != 0:
            raise RuntimeError(f"cannot resolve --base-ref {explicit_base!r}: {err.strip()}")
        return explicit_base
    rc, out, _, _ = _run(["git", "-C", str(repo), "describe", "--tags", "--abbrev=0", f"{commit_sha}^"])
    if rc == 0 and out.strip():
        return out.strip()
    # Fallback: 20 commits back (or root commit if history is shorter)
    rc, out, _, _ = _run(["git", "-C", str(repo), "rev-parse", "--verify", f"{commit_sha}~20"])
    if rc == 0 and out.strip():
        return f"{commit_sha[:12]}~20"
    rc, out, _, _ = _run(["git", "-C", str(repo), "rev-list", "--max-parents=0", commit_sha])
    if rc == 0 and out.strip():
        return out.strip().splitlines()[0]
    return commit_sha


def collect_changes(repo: pathlib.Path, commit_sha: str, base_ref: str, max_subjects: int = 12) -> dict[str, Any]:
    rev_range = f"{base_ref}..{commit_sha}"
    rc, count_out, _, _ = _run(["git", "-C", str(repo), "rev-list", "--count", rev_range])
    commit_count = int(count_out.strip()) if rc == 0 and count_out.strip().isdigit() else 0

    rc, stat_out, _, _ = _run(["git", "-C", str(repo), "diff", "--shortstat", base_ref, commit_sha])
    shortstat = stat_out.strip() if rc == 0 and stat_out.strip() else "0 files changed"

    rc, log_out, _, _ = _run(
        ["git", "-C", str(repo), "log", "--no-merges", f"-n{max_subjects}", "--format=%h %s", rev_range]
    )
    subjects = [ln.strip() for ln in log_out.splitlines() if ln.strip()] if rc == 0 else []
    if not subjects:
        rc, log_out, _, _ = _run(["git", "-C", str(repo), "log", f"-n{max_subjects}", "--format=%h %s", rev_range])
        subjects = [ln.strip() for ln in log_out.splitlines() if ln.strip()] if rc == 0 else []

    return {
        "base_ref": base_ref,
        "commit_count": commit_count,
        "shortstat": shortstat,
        "subjects": subjects,
    }


def export_snapshot(repo: pathlib.Path, commit_sha: str, src_dir: pathlib.Path) -> None:
    if src_dir.exists():
        shutil.rmtree(src_dir)
    src_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["git", "-C", str(repo), "archive", "--format=tar", commit_sha],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git archive failed: {proc.stderr.decode('utf-8', 'replace')}")
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as tf:
        tf.extractall(path=src_dir, filter="data")


def write_deterministic_targz(
    dest: pathlib.Path,
    entries: list[tuple[str, bytes, int]],
    mtime: int,
) -> None:
    """Create a byte-for-byte deterministic .tar.gz archive."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("wb") as raw_f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_f, mtime=0, compresslevel=9) as gz_f:
            with tarfile.open(fileobj=gz_f, mode="w", format=tarfile.GNU_FORMAT) as tf:
                for arcname, data, mode in sorted(entries, key=lambda item: item[0]):
                    ti = tarfile.TarInfo(name=arcname)
                    ti.size = len(data)
                    ti.mtime = mtime
                    ti.mode = mode
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = ""
                    ti.gname = ""
                    tf.addfile(ti, io.BytesIO(data))


def write_deterministic_zip(
    dest: pathlib.Path,
    entries: list[tuple[str, bytes, int]],
    mtime: int,
) -> None:
    """Create a byte-for-byte deterministic .zip archive."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    dt = datetime.datetime.fromtimestamp(mtime, tz=datetime.timezone.utc)
    # Zip timestamps start at 1980-01-01
    zip_dt = (max(dt.year, 1980), dt.month, dt.day, dt.hour, dt.minute, dt.second - (dt.second % 2))
    with zipfile.ZipFile(dest, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname, data, mode in sorted(entries, key=lambda item: item[0]):
            zi = zipfile.ZipInfo(filename=arcname, date_time=zip_dt)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3  # Unix permissions preserved cleanly
            zi.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(zi, data)


def _read_go_module_path(go_mod_dir: pathlib.Path) -> str:
    go_mod = go_mod_dir / "go.mod"
    if go_mod.is_file():
        for line in go_mod.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("module "):
                mod = stripped.split(None, 1)[1].strip()
                if mod:
                    return mod
    return DEFAULT_GO_MOD_PATH


def _base_go_ldflags(mod_path: str, version: str) -> str:
    return (
        f"-s -w -buildid="
        f" -X main.version={version}"
        f" -X {mod_path}/internal/cli.Version={version}"
        f" -X {mod_path}/internal/ccplugin.PluginVersion={version}"
        f" -X {mod_path}/internal/release.StampedVersionMarker=a4sx-release-stamp:{version}"
    )


def _generate_windows_syso(
    go_mod_dir: pathlib.Path,
    pkg_rel: str,
    bin_base: str,
    description: str,
    goarch: str,
    version: str,
    commit_epoch: int,
    build_slot: pathlib.Path | None,
) -> pathlib.Path | None:
    if not (go_mod_dir / "tools" / "genwinres").is_dir():
        return None
    syso_path = go_mod_dir / pkg_rel.lstrip("./") / f"zz_genwinres_windows_{goarch}.syso"
    cmd = [
        "go",
        "run",
        "./tools/genwinres",
        "-arch",
        goarch,
        "-version",
        version,
        "-product-version",
        version,
        "-company",
        "crossVault GmbH",
        "-product",
        "a4sx",
        "-description",
        description,
        "-internal-name",
        bin_base,
        "-original-filename",
        f"{bin_base}.exe",
        "-assembly-name",
        f"de.crossvault.{bin_base}",
        "-out",
        str(syso_path),
    ]
    env = {
        "CGO_ENABLED": "0",
        "GOFLAGS": "-mod=readonly",
        "GOPROXY": "off",
        "GOMAXPROCS": "2",
        "SOURCE_DATE_EPOCH": str(commit_epoch),
    }
    rc, out, err, _ = _run(
        cmd,
        cwd=go_mod_dir,
        env=env,
        unset_env=("GOOS", "GOARCH"),
        build_slot=build_slot,
    )
    if rc != 0:
        syso_path.unlink(missing_ok=True)
        raise RuntimeError(f"genwinres failed for windows/{goarch} ({bin_base}):\n{out}\n{err}")
    return syso_path


def build_go_packages(
    src_dir: pathlib.Path,
    pkg_dir: pathlib.Path,
    version: str,
    targets: tuple[str, ...],
    commit_epoch: int,
    build_slot: pathlib.Path | None,
) -> list[ArtifactRecord]:
    go_mod_dir = src_dir / "ipcproxy-go"
    if not (go_mod_dir / "go.mod").is_file():
        raise RuntimeError(f"missing Go module at {go_mod_dir}")
    mod_path = _read_go_module_path(go_mod_dir)
    base_ldflags = _base_go_ldflags(mod_path, version)
    has_release_stamp = (go_mod_dir / "internal" / "release").is_dir()
    has_watchdog_verify = (go_mod_dir / "internal" / "install" / "watchdog_verify.go").is_file()

    records: list[ArtifactRecord] = []
    with tempfile.TemporaryDirectory(prefix="a4sx-gobuild-") as tmp_bin_dir:
        tmp_root = pathlib.Path(tmp_bin_dir)
        for target in targets:
            if target not in TARGET_SPEC:
                raise ValueError(f"unsupported target {target!r}; supported: {', '.join(TARGET_SPEC)}")
            goos, goarch = target.split("/", 1)
            key, archive_name, _primary_bin, archive_fmt = TARGET_SPEC[target]
            exe_suffix = ".exe" if goos == "windows" else ""
            env = {
                "CGO_ENABLED": "0",
                "GOOS": goos,
                "GOARCH": goarch,
                "GOFLAGS": "-mod=readonly",
                "GOPROXY": "off",
                "GOMAXPROCS": "2",
                "SOURCE_DATE_EPOCH": str(commit_epoch),
            }

            entries: list[tuple[str, bytes, int]] = []
            watchdog_sha256 = ""
            for bin_base, pkg_rel, desc in GO_BINARIES:
                arc_bin_name = f"{bin_base}{exe_suffix}"
                out_bin = tmp_root / f"{key}-{arc_bin_name}"
                ldflags = base_ldflags
                if bin_base == "a4sx-watchdog" and goos == "windows":
                    ldflags = f"{base_ldflags} -H=windowsgui"
                elif bin_base == "a4sx":
                    if not watchdog_sha256:
                        raise RuntimeError(f"missing watchdog SHA-256 before building a4sx for {target}")
                    ldflags = f"{base_ldflags} -X {mod_path}/internal/install.expectedWatchdogSHA256={watchdog_sha256}"

                syso_path: pathlib.Path | None = None
                try:
                    if goos == "windows":
                        syso_path = _generate_windows_syso(
                            go_mod_dir, pkg_rel, bin_base, desc, goarch, version, commit_epoch, build_slot
                        )
                    cmd = [
                        "go",
                        "build",
                        "-trimpath",
                        "-buildvcs=false",
                        f"-ldflags={ldflags}",
                        "-o",
                        str(out_bin),
                        pkg_rel,
                    ]
                    rc, out, err, _ = _run(cmd, cwd=go_mod_dir, env=env, build_slot=build_slot)
                    if rc != 0:
                        raise RuntimeError(f"go build failed for {target} ({bin_base}):\n{out}\n{err}")
                finally:
                    if syso_path is not None:
                        syso_path.unlink(missing_ok=True)

                bin_bytes = out_bin.read_bytes()
                if has_release_stamp and bin_base in ("a4sx", "a4sx-watchdog"):
                    marker = f"a4sx-release-stamp:{version}".encode("ascii")
                    if marker not in bin_bytes:
                        raise RuntimeError(
                            f"built binary {arc_bin_name} ({target}) missing stamped version marker {marker!r}"
                        )
                if bin_base == "a4sx-watchdog":
                    watchdog_sha256 = sha256_bytes(bin_bytes)
                elif bin_base == "a4sx" and has_watchdog_verify:
                    if watchdog_sha256.encode("ascii") not in bin_bytes:
                        raise RuntimeError(
                            f"built binary {arc_bin_name} ({target}) missing expectedWatchdogSHA256 pin"
                        )
                entries.append((arc_bin_name, bin_bytes, 0o755))

            archive_path = pkg_dir / archive_name
            if archive_fmt == "tar.gz":
                write_deterministic_targz(archive_path, entries, commit_epoch)
            elif archive_fmt == "zip":
                write_deterministic_zip(archive_path, entries, commit_epoch)
            else:
                raise RuntimeError(f"unknown archive format: {archive_fmt}")
            records.append(
                ArtifactRecord(
                    key=key,
                    filename=archive_name,
                    sha256=sha256_file(archive_path),
                    size=archive_path.stat().st_size,
                    url_path=f"/cli/{version}/{archive_name}",
                    archive_members=sorted(arcname for arcname, _, _ in entries),
                )
            )
    return records


def build_python_package(
    src_dir: pathlib.Path,
    pkg_dir: pathlib.Path,
    version: str,
    commit_epoch: int,
) -> tuple[ArtifactRecord, dict[str, str]]:
    amdx_path = src_dir / "cli" / "amdx.py"
    ipc_path = src_dir / "cli" / "ipc_proxy.py"
    if not amdx_path.is_file() or not ipc_path.is_file():
        raise RuntimeError(f"missing cli/amdx.py or cli/ipc_proxy.py under {src_dir}")
    amdx_bytes = amdx_path.read_bytes()
    ipc_bytes = ipc_path.read_bytes()
    file_hashes = {
        "amdx.py": sha256_bytes(amdx_bytes),
        "ipc_proxy.py": sha256_bytes(ipc_bytes),
    }
    archive_name = f"a4sx-python-{version}.tar.gz"
    archive_path = pkg_dir / archive_name
    write_deterministic_targz(
        archive_path,
        [("amdx.py", amdx_bytes, 0o755), ("ipc_proxy.py", ipc_bytes, 0o644)],
        commit_epoch,
    )
    rec = ArtifactRecord(
        key="python",
        filename=archive_name,
        sha256=sha256_file(archive_path),
        size=archive_path.stat().st_size,
        url_path=f"/cli/{version}/{archive_name}",
        archive_members=["amdx.py", "ipc_proxy.py"],
    )
    return rec, file_hashes


def generate_ephemeral_ed25519_and_sign(
    key_dir: pathlib.Path,
    payloads: dict[pathlib.Path, bytes],
) -> dict[str, Any]:
    """Generate a throwaway Ed25519 keypair, sign each payload, and verify immediately."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(key_dir, 0o700)
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    priv_path = key_dir / "ephemeral-ed25519.key"
    pub_path = key_dir / "ephemeral-ed25519.pub"
    priv_path.write_bytes(priv_pem)
    os.chmod(priv_path, 0o600)
    pub_path.write_bytes(pub_pem)
    os.chmod(pub_path, 0o644)

    verified_sigs: dict[str, bool] = {}
    for sig_path, message in payloads.items():
        sig = priv.sign(message)
        sig_b64 = base64.b64encode(sig).decode("ascii") + "\n"
        sig_path.write_text(sig_b64, encoding="ascii")
        # Immediately verify from disk to prove signature integrity
        loaded_sig = base64.b64decode(sig_path.read_text(encoding="ascii").strip())
        pub.verify(loaded_sig, message)
        verified_sigs[sig_path.name] = True

    return {
        "key_id": TEST_KEY_ID,
        "alg": TEST_KEY_ALG,
        "pubkey_sha256": sha256_bytes(pub_raw),
        "ephemeral": True,
        "verified": all(verified_sigs.values()),
        "signatures": verified_sigs,
    }


def detect_prev_version(src_dir: pathlib.Path, explicit_prev: str | None) -> str:
    if explicit_prev:
        return explicit_prev
    rel_json = src_dir / "cli" / "a4sx-cli-release.json"
    if rel_json.is_file():
        try:
            data = json.loads(rel_json.read_text(encoding="utf-8"))
            if isinstance(data.get("version"), str) and SEMVER_RE.fullmatch(data["version"]):
                return data["version"]
        except (ValueError, OSError):
            pass
    amdx_path = src_dir / "cli" / "amdx.py"
    if amdx_path.is_file():
        m = re.search(r'^__version__\s*=\s*"([^"]+)"', amdx_path.read_text(encoding="utf-8"), re.M)
        if m:
            return m.group(1)
    return "1.0.2"


def _parse_go_test_counts(output: str) -> str:
    passed = len(re.findall(r"^--- PASS:", output, re.M))
    failed = len(re.findall(r"^--- FAIL:", output, re.M))
    ok_pkgs = len(re.findall(r"^ok\s+", output, re.M))
    if passed or failed:
        return f"{passed} passed, {failed} failed ({ok_pkgs} pkg ok)"
    return f"{ok_pkgs} pkg ok"


def _parse_pytest_summary(output: str) -> str:
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    for ln in reversed(lines):
        if "passed" in ln or "failed" in ln or "error" in ln:
            return ln
    return lines[-1] if lines else "no output"


def run_dual_language_proofs(
    src_dir: pathlib.Path,
    pkg_dir: pathlib.Path,
    version: str,
    prev_version: str,
    targets: tuple[str, ...],
    build_slot: pathlib.Path | None,
) -> tuple[list[CheckResult], dict[str, Any]]:
    checks: list[CheckResult] = []
    go_dir = src_dir / "ipcproxy-go"

    # 1. Go vet
    cmd = [
        "go",
        "vet",
        "./cmd/a4sx",
        "./cmd/a4sx-ipc-proxy",
        "./cmd/a4sx-watchdog",
        "./internal/cli",
        "./internal/release",
    ]
    rc, out, err, dt = _run(cmd, cwd=go_dir, env={"GOPROXY": "off"}, build_slot=build_slot)
    checks.append(
        CheckResult(
            name="go vet (cmd/a4sx, cmd/a4sx-ipc-proxy, cmd/a4sx-watchdog, internal/cli, internal/release)",
            language="Go",
            passed=(rc == 0),
            duration_s=dt,
            summary="clean" if rc == 0 else (err or out).strip().splitlines()[-1],
            command=" ".join(cmd),
        )
    )

    # 2. Go sentence guard
    cmd = ["go", "test", "-v", "-count=1", "./internal/proxy", "-run", "TestNoPrintedSentencesOutsideGeneratedTexts"]
    rc, out, err, dt = _run(cmd, cwd=go_dir, env={"GOPROXY": "off"}, build_slot=build_slot)
    checks.append(
        CheckResult(
            name="Go TestNoPrintedSentencesOutsideGeneratedTexts",
            language="Go",
            passed=(rc == 0),
            duration_s=dt,
            summary=_parse_go_test_counts(out) if rc == 0 else (out + "\n" + err).strip().splitlines()[-1],
            command=" ".join(cmd),
        )
    )

    # 3. Go core release + rollback/version tests
    cmd = ["go", "test", "-v", "-count=1", "./internal/release/..."]
    rc, out, err, dt = _run(cmd, cwd=go_dir, env={"GOPROXY": "off"}, build_slot=build_slot)
    checks.append(
        CheckResult(
            name="Go internal/release tests",
            language="Go",
            passed=(rc == 0),
            duration_s=dt,
            summary=_parse_go_test_counts(out) if rc == 0 else (out + "\n" + err).strip().splitlines()[-1],
            command=" ".join(cmd),
        )
    )

    cmd = ["go", "test", "-v", "-count=1", "./cmd/a4sx", "-run", "Test.*(Goback|Downgrade|Version)"]
    rc, out, err, dt = _run(cmd, cwd=go_dir, env={"GOPROXY": "off"}, build_slot=build_slot)
    checks.append(
        CheckResult(
            name="Go cmd/a4sx rollback & version tests",
            language="Go",
            passed=(rc == 0),
            duration_s=dt,
            summary=_parse_go_test_counts(out) if rc == 0 else (out + "\n" + err).strip().splitlines()[-1],
            command=" ".join(cmd),
        )
    )

    # 4. Python IPC proxy SHA pin check
    cmd = [sys.executable, str(src_dir / "tools" / "stamp_ipc_proxy_sha.py"), "--repo", str(src_dir), "--check"]
    rc, out, err, dt = _run(cmd, cwd=src_dir)
    checks.append(
        CheckResult(
            name="Python stamp_ipc_proxy_sha --check",
            language="Python",
            passed=(rc == 0),
            duration_s=dt,
            summary="pin matches cli/ipc_proxy.py" if rc == 0 else (err or out).strip(),
            command="python3 tools/stamp_ipc_proxy_sha.py --check",
        )
    )

    # 5. Python text approvals exact-text check
    cmd = [sys.executable, str(src_dir / "tools" / "check_text_approvals.py"), "--exact-text"]
    rc, out, err, dt = _run(cmd, cwd=src_dir)
    checks.append(
        CheckResult(
            name="Python check_text_approvals --exact-text",
            language="Python",
            passed=(rc == 0),
            duration_s=dt,
            summary=(out.strip().splitlines()[-1] if out.strip() else "ok") if rc == 0 else (err or out).strip(),
            command="python3 tools/check_text_approvals.py --exact-text",
        )
    )

    # 6. Core Python CLI pytest suite
    py_tests = [
        "tests/test_cli_ipc_sibling.py",
        "tests/test_cli_release_keys_pin.py",
        "tests/test_cli_binary_frozen.py",
    ]
    existing_py_tests = [t for t in py_tests if (src_dir / t).is_file()]
    cmd = [sys.executable, "-m", "pytest", "-q", *existing_py_tests]
    rc, out, err, dt = _run(cmd, cwd=src_dir, build_slot=build_slot)
    checks.append(
        CheckResult(
            name="Python core CLI release & sibling tests",
            language="Python",
            passed=(rc == 0),
            duration_s=dt,
            summary=_parse_pytest_summary(out if rc == 0 else out + "\n" + err),
            command=f"pytest -q {' '.join(existing_py_tests)}",
        )
    )

    # 7. Native Go binary smoke + rollback flag check (when host matches built target)
    host_sys = platform.system().lower()
    host_arch = "amd64" if platform.machine().lower() in ("x86_64", "amd64") else (
        "arm64" if platform.machine().lower() in ("aarch64", "arm64") else ""
    )
    host_target = f"{host_sys}/{host_arch}"
    go_downgrade_verified = False
    go_version_output = ""
    if host_target in targets and host_target in TARGET_SPEC:
        _, archive_name, bin_name, archive_fmt = TARGET_SPEC[host_target]
        with tempfile.TemporaryDirectory(prefix="a4sx-gosmoke-") as td:
            td_path = pathlib.Path(td)
            archive_path = pkg_dir / archive_name
            if archive_fmt == "tar.gz":
                with tarfile.open(archive_path, "r:gz") as tf:
                    tf.extractall(path=td_path, filter="data")
            elif archive_fmt == "zip":
                with zipfile.ZipFile(archive_path, "r") as zf:
                    zf.extractall(path=td_path)
            exe_suffix = ".exe" if host_sys == "windows" else ""
            expected_bins = [f"{name}{exe_suffix}" for name, _, _ in GO_BINARIES]
            missing_bins = [b for b in expected_bins if not (td_path / b).is_file()]
            checks.append(
                CheckResult(
                    name=f"Go archive sibling binaries present ({host_target})",
                    language="Go",
                    passed=(len(missing_bins) == 0),
                    duration_s=0.0,
                    summary=", ".join(sorted(expected_bins)) if not missing_bins else f"missing: {', '.join(missing_bins)}",
                    command=f"archive members of {archive_name}",
                )
            )
            bin_path = td_path / bin_name
            rc1, out1, err1, dt1 = _run([str(bin_path), "--version"], cwd=td_path)
            go_version_output = (out1 or err1).strip()
            ver_ok = (rc1 == 0) and (version in go_version_output)
            checks.append(
                CheckResult(
                    name=f"Built Go binary --version ({host_target})",
                    language="Go",
                    passed=ver_ok,
                    duration_s=dt1,
                    summary=go_version_output or f"exit {rc1}",
                    command=f"./{bin_name} --version",
                )
            )
            proxy_bin_name = f"a4sx-ipc-proxy{exe_suffix}"
            proxy_path = td_path / proxy_bin_name
            rc_cap, out_cap, err_cap, dt_cap = _run([str(proxy_path), "mesh-capabilities"], cwd=td_path)
            cap_ok = False
            cap_summary = (err_cap or out_cap).strip() or f"exit {rc_cap}"
            if rc_cap == 0:
                try:
                    cap_json = json.loads(out_cap)
                    cap_ok = isinstance(cap_json, dict)
                    cap_summary = f"json keys={len(cap_json)}" if cap_ok else "non-object JSON"
                except ValueError as exc:
                    cap_summary = f"invalid json: {exc}"
            checks.append(
                CheckResult(
                    name=f"Built Go ipc-proxy mesh-capabilities ({host_target})",
                    language="Go",
                    passed=cap_ok,
                    duration_s=dt_cap,
                    summary=cap_summary,
                    command=f"./{proxy_bin_name} mesh-capabilities",
                )
            )
            rc2, out2, err2, dt2 = _run([str(bin_path), "update", "--help"], cwd=td_path)
            help_text = out2 + "\n" + err2
            go_downgrade_verified = (rc2 == 0) and ("--allow-downgrade" in help_text) and ("--version" in help_text)
            checks.append(
                CheckResult(
                    name="Go binary rollback flag (--allow-downgrade)",
                    language="Rollback",
                    passed=go_downgrade_verified,
                    duration_s=dt2,
                    summary="--version and --allow-downgrade present" if go_downgrade_verified else "missing rollback flags",
                    command=f"./{bin_name} update --help",
                )
            )

    # 8. Rollback-to-Python bundle verification
    py_archive = pkg_dir / f"a4sx-python-{version}.tar.gz"
    py_fallback_ok = False
    py_fallback_out = ""
    with tempfile.TemporaryDirectory(prefix="a4sx-pyrollback-") as td:
        td_path = pathlib.Path(td)
        with tarfile.open(py_archive, "r:gz") as tf:
            tf.extractall(path=td_path, filter="data")
        amdx_ext = td_path / "amdx.py"
        ipc_ext = td_path / "ipc_proxy.py"
        ipc_sha = sha256_file(ipc_ext)
        pin_match = ipc_sha in amdx_ext.read_text(encoding="utf-8")
        rc_py, out_py, err_py, dt_py = _run([sys.executable, str(amdx_ext), "--version"], cwd=td_path)
        py_fallback_out = (out_py or err_py).strip()
        py_fallback_ok = (rc_py == 0) and pin_match and ("amdx" in py_fallback_out.lower())
        checks.append(
            CheckResult(
                name="Rollback-to-Python standalone bundle smoke",
                language="Rollback",
                passed=py_fallback_ok,
                duration_s=dt_py,
                summary=f"{py_fallback_out}; IPC_PROXY_SHA pin ok" if py_fallback_ok else f"rc={rc_py} pin={pin_match}",
                command="tar -xzf a4sx-python-<ver>.tar.gz && python3 amdx.py --version",
            )
        )

    rollback_info = {
        "prev_version": prev_version,
        "go_downgrade_cmd": f"a4sx update --version {prev_version} --allow-downgrade",
        "go_downgrade_verified": go_downgrade_verified,
        "python_fallback_cmd": f"tar -xzf a4sx-python-{version}.tar.gz && python3 amdx.py --version",
        "python_fallback_verified": py_fallback_ok,
        "python_fallback_output": py_fallback_out,
        "go_version_output": go_version_output,
    }
    return checks, rollback_info


def render_proof_markdown(summary: dict[str, Any]) -> str:
    changes = summary["changes"]
    sig = summary["signing"]
    rb = summary["rollback"]
    checks = summary["checks"]
    artifacts = summary["artifacts"]
    all_passed = summary["all_passed"]
    verdict = "PASS" if all_passed else "FAIL"

    lines = [
        f"# Client Release Proof — `a4sx` v{summary['version']} ({verdict})",
        "",
        f"- **Commit:** `{summary['commit']}` | **Commit Time:** `{summary['issued_at']}` | **Wall-Clock:** `{summary['wall_clock_s']:.2f}s`",
        f"- **Signing Mode:** **EPHEMERAL TEST KEY ONLY** (`{sig['key_id']}`, `{sig['alg']}`, pubkey sha256 `{sig['pubkey_sha256'][:16]}...`, verified: `{sig['verified']}`) — **UNSIGNED / NOT PUBLISHED**",
        f"- **Manifests:** `a4sx-cli-release.json` (`{summary['manifests']['release_sha256'][:16]}...`), `a4sx-cli-binaries.json` (`{summary['manifests']['binaries_sha256'][:16]}...`)",
        "",
        f"## 1. What Changed (since `{changes['base_ref']}`)",
        f"- **{changes['commit_count']} commits** — {changes['shortstat']}",
    ]
    for subj in changes["subjects"][:10]:
        lines.append(f"  - `{subj}`")

    lines += [
        "",
        "## 2. Automated Proofs (Go + Python + Rollback)",
        "| Lang | Check | Result | Time | Details |",
        "|---|---|---|---|---|",
    ]
    for c in checks:
        status = "PASS" if c["passed"] else "FAIL"
        details = str(c["summary"]).replace("|", "\\|").replace("\n", " ")[:120]
        lines.append(f"| {c['language']} | {c['name']} | **{status}** | {c['duration_s']:.2f}s | {details} |")

    lines += [
        "",
        "## 3. Unsigned Packages & SHA-256 Checksums",
        "| Target | Archive | Size (bytes) | SHA-256 |",
        "|---|---|---:|---|",
    ]
    for a in artifacts:
        lines.append(f"| `{a['key']}` | `{a['filename']}` | {a['size']:,} | `{a['sha256']}` |")

    lines += [
        "",
        "## 4. Going Back (Rollback)",
        f"- **Go binary downgrade:** `{rb['go_downgrade_cmd']}` (verified `--allow-downgrade` flag: `{rb['go_downgrade_verified']}`)",
        f"- **Python fallback:** `{rb['python_fallback_cmd']}` (verified standalone run: `{rb['python_fallback_verified']}`, output: `{rb['python_fallback_output']}`)",
        "",
    ]
    return "\n".join(lines)


def cut_client_release(
    *,
    repo: pathlib.Path,
    commit_ref: str,
    version: str,
    out_dir: pathlib.Path,
    base_ref: str | None = None,
    prev_version: str | None = None,
    targets: tuple[str, ...] = DEFAULT_TARGETS,
    build_slot: pathlib.Path | None = None,
    skip_tests: bool = False,
) -> dict[str, Any]:
    t_start = time.monotonic()
    if not SEMVER_RE.fullmatch(version):
        raise ValueError(f"invalid --version {version!r}: expected SemVer X.Y.Z[-pre]")

    repo_resolved = repo.resolve()
    out_resolved = out_dir.resolve()
    try:
        out_resolved.relative_to(repo_resolved)
        raise ValueError(f"--out-dir {out_resolved} must be outside --repo {repo_resolved} to avoid mutating the repo")
    except ValueError as exc:
        if "must be outside" in str(exc):
            raise

    commit_sha, commit_epoch, issued_at = resolve_commit(repo_resolved, commit_ref)
    resolved_base = detect_base_ref(repo_resolved, commit_sha, base_ref)
    changes = collect_changes(repo_resolved, commit_sha, resolved_base)

    src_dir = out_resolved / "src"
    pkg_dir = out_resolved / "packages"
    key_dir = out_resolved / "test-key"
    if pkg_dir.exists():
        shutil.rmtree(pkg_dir)
    if key_dir.exists():
        shutil.rmtree(key_dir)
    pkg_dir.mkdir(parents=True, exist_ok=True)

    export_snapshot(repo_resolved, commit_sha, src_dir)
    detected_prev = detect_prev_version(src_dir, prev_version)

    go_artifacts = build_go_packages(src_dir, pkg_dir, version, targets, commit_epoch, build_slot)
    py_artifact, py_file_hashes = build_python_package(src_dir, pkg_dir, version, commit_epoch)
    all_artifacts = [*go_artifacts, py_artifact]

    # Deterministic manifests (unsigned test-only)
    release_manifest = {
        "alg": TEST_KEY_ALG,
        "commit": commit_sha,
        "files": py_file_hashes,
        "ipc_proxy_sha": py_file_hashes["ipc_proxy.py"],
        "issued_at": issued_at,
        "key_id": TEST_KEY_ID,
        "unsigned_test_build": True,
        "version": version,
    }
    release_raw = canonical_json(release_manifest)
    release_path = pkg_dir / "a4sx-cli-release.json"
    release_path.write_bytes(release_raw)
    release_sha = sha256_bytes(release_raw)

    binaries_manifest = {
        "alg": TEST_KEY_ALG,
        "binaries": {
            a.key: {"sha256": a.sha256, "size": a.size, "url_path": a.url_path}
            for a in sorted(go_artifacts, key=lambda x: x.key)
        },
        "commit": commit_sha,
        "issued_at": issued_at,
        "key_id": TEST_KEY_ID,
        "python_bundle": {
            "filename": py_artifact.filename,
            "sha256": py_artifact.sha256,
            "size": py_artifact.size,
        },
        "release_manifest_sha256": release_sha,
        "unsigned_test_build": True,
        "version": version,
    }
    binaries_raw = canonical_json(binaries_manifest)
    binaries_path = pkg_dir / "a4sx-cli-binaries.json"
    binaries_path.write_bytes(binaries_raw)
    binaries_sha = sha256_bytes(binaries_raw)

    # Deterministic SHA256SUMS (covers all archives + canonical JSON manifests)
    sum_entries = [(a.filename, a.sha256) for a in all_artifacts]
    sum_entries.append((release_path.name, release_sha))
    sum_entries.append((binaries_path.name, binaries_sha))
    sum_lines = [f"{digest}  {fname}" for fname, digest in sorted(sum_entries, key=lambda x: x[0])]
    sha256sums_path = pkg_dir / "SHA256SUMS"
    sha256sums_path.write_text("\n".join(sum_lines) + "\n", encoding="ascii")

    # Ephemeral Ed25519 test-key signing + immediate verification
    signing = generate_ephemeral_ed25519_and_sign(
        key_dir,
        {
            pkg_dir / "a4sx-cli-release.json.sig": RELEASE_SIG_PREFIX + release_raw,
            pkg_dir / "a4sx-cli-binaries.json.sig": BINARIES_SIG_PREFIX + binaries_raw,
        },
    )

    if skip_tests:
        checks: list[CheckResult] = []
        rollback_info = {
            "prev_version": detected_prev,
            "go_downgrade_cmd": f"a4sx update --version {detected_prev} --allow-downgrade",
            "go_downgrade_verified": False,
            "python_fallback_cmd": f"tar -xzf a4sx-python-{version}.tar.gz && python3 amdx.py --version",
            "python_fallback_verified": False,
            "python_fallback_output": "(skipped)",
            "go_version_output": "(skipped)",
        }
    else:
        checks, rollback_info = run_dual_language_proofs(
            src_dir, pkg_dir, version, detected_prev, targets, build_slot
        )

    wall_clock_s = round(time.monotonic() - t_start, 2)
    all_passed = signing["verified"] and all(c.passed for c in checks)

    summary = {
        "version": version,
        "commit": commit_sha,
        "commit_epoch": commit_epoch,
        "issued_at": issued_at,
        "wall_clock_s": wall_clock_s,
        "all_passed": all_passed,
        "changes": changes,
        "artifacts": [asdict(a) for a in all_artifacts],
        "manifests": {
            "release_sha256": release_sha,
            "binaries_sha256": binaries_sha,
            "sha256sums_sha256": sha256_file(sha256sums_path),
        },
        "signing": signing,
        "checks": [asdict(c) for c in checks],
        "rollback": rollback_info,
    }

    proof_md = render_proof_markdown(summary)
    (out_resolved / "RELEASE-PROOF.md").write_text(proof_md, encoding="utf-8")
    (out_resolved / "release-summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Cut deterministic unsigned client packages from a fixed commit with 1-page dual-language proof."
    )
    ap.add_argument("--commit", required=True, help="Git commit SHA or ref to release from")
    ap.add_argument("--version", required=True, help="Release SemVer (e.g. 1.0.7-rc1)")
    ap.add_argument("--out-dir", required=True, type=pathlib.Path, help="Output directory (must be outside repo)")
    ap.add_argument(
        "--repo",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parents[1],
        help="Source git repository root (never mutated)",
    )
    ap.add_argument("--base-ref", default=None, help="Base tag/commit for 'what changed' diff")
    ap.add_argument("--prev-version", default=None, help="Previous version for rollback command")
    ap.add_argument(
        "--targets",
        default=",".join(DEFAULT_TARGETS),
        help=f"Comma-separated Go targets (default: {','.join(DEFAULT_TARGETS)})",
    )
    ap.add_argument(
        "--build-slot",
        type=pathlib.Path,
        default=DEFAULT_BUILD_SLOT if DEFAULT_BUILD_SLOT.is_file() else None,
        help="Optional build-slot wrapper script (default: /tmp/a4sx-build-slot.sh if present)",
    )
    ap.add_argument("--skip-tests", action="store_true", help="Skip automated proof tests (packaging only)")
    args = ap.parse_args(argv)

    targets = tuple(t.strip() for t in args.targets.split(",") if t.strip())
    summary = cut_client_release(
        repo=args.repo,
        commit_ref=args.commit,
        version=args.version,
        out_dir=args.out_dir,
        base_ref=args.base_ref,
        prev_version=args.prev_version,
        targets=targets,
        build_slot=args.build_slot,
        skip_tests=args.skip_tests,
    )
    print(
        f"cut_client_release: v{summary['version']} @ {summary['commit'][:12]} -> "
        f"{'PASS' if summary['all_passed'] else 'FAIL'} in {summary['wall_clock_s']:.2f}s "
        f"(proof: {args.out_dir / 'RELEASE-PROOF.md'})"
    )
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
