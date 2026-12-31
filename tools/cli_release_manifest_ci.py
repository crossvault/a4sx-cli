#!/usr/bin/env python3
"""Deterministic, keyless CLI release & binaries manifest automation (#3368).

Safe anywhere (CI runner, ops/develop-ci.sh, or release helper): it verifies
commit ancestry against the fully qualified `refs/remotes/origin/develop`,
detects a `cli/amdx.py` `__version__` bump between `--base` and `--head`,
deterministically builds the unsigned `a4sx-cli-release.json` (and
`a4sx-cli-binaries.json` when `--artifacts-dir` is passed with the complete
expected set of built archives), verifies each manifest with the real `--check`
tool plus a build-twice byte-equality check using `python -I`, and stops
cleanly at `status: "awaiting_signature"` with a structured JSON + Markdown
handoff summary for the offline RS256 signing and the bot pair-PR body.

IMPORTANT FETCH CONTRACT:
  Callers MUST run `git fetch origin +refs/heads/develop:refs/remotes/origin/develop`
  (non-shallow) right before invoking this script so `refs/remotes/origin/develop`
  is current; the resolved SHA is recorded in the handoff (`origin_develop_sha`)
  so whoever signs can compare it against the remote.

IMPORTANT EXIT-CODE CONTRACT:
  When `cli/amdx.py` `__version__` is unchanged between `--base` and `--head`,
  this tool exits `0` with `{"status": "no_version_bump", "version": "<v>"}`
  and writes no manifests or handoff files. Any calling wrapper or workflow
  MUST inspect the JSON `status` field (`"awaiting_signature"` vs
  `"no_version_bump"`) rather than assuming exit code `0` means manifests were
  produced.

ZERO KEY CUSTODY BY DESIGN: this tool never reads, accepts, touches, or
fabricates any private signing key and never invokes `tools/cli_release_sign.py`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import time

TOOLS_DIR = pathlib.Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.append(str(TOOLS_DIR))     # last: no file in tools/ stands in for a module of Python

import cli_release_manifest  # noqa: E402

ROOT = TOOLS_DIR.parent
RELEASE_MANIFEST_SCRIPT = TOOLS_DIR / "cli_release_manifest.py"
BINARIES_MANIFEST_SCRIPT = TOOLS_DIR / "cli_binaries_manifest.py"

DEVELOP_REF = "refs/remotes/origin/develop"

VERSION_LINE_RE = re.compile(r"""^__version__\s*=\s*["']([^"']+)["']""", re.MULTILINE)
SEMVER_RE = re.compile(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})")
SHA40_RE = re.compile(r"[0-9a-f]{40}")
ARCHIVE_NAME_RE = re.compile(r"^a4sx-([a-z0-9-]+)\.(tar\.gz|zip)$")

# Reviewed constant for the currently shipped CLI binary platform pair.
# Callers can override explicitly via --expected-platforms when new platforms ship.
SHIPPED_BINARY_KEYS = frozenset({
    "linux-x64",
    "macos-arm64",
})
EXPECTED_BINARY_KEYS = SHIPPED_BINARY_KEYS

RELEASE_MANIFEST_NAME = "a4sx-cli-release.json"
BINARIES_MANIFEST_NAME = "a4sx-cli-binaries.json"


class ManifestCIError(SystemExit):
    """Refusal or validation error with a clear, fixed-prefix stderr message."""

    def __init__(self, msg: str) -> None:
        super().__init__(f"cli_release_manifest_ci: {msg}")


def _git(repo: pathlib.Path, *args: str, text: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=text,
        check=False,
    )


def resolve_commit(repo: pathlib.Path, ref: str, label: str = "ref") -> str:
    if not ref or not ref.strip():
        raise ManifestCIError(f"empty git ref for {label}")
    proc = _git(repo, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}")
    sha = proc.stdout.strip()
    if proc.returncode != 0 or not SHA40_RE.fullmatch(sha):
        raise ManifestCIError(f"cannot resolve 40-hex git commit for {label} ({ref!r})")
    return sha


def verify_ancestry(repo: pathlib.Path, *, base_sha: str, head_sha: str, develop_sha: str) -> None:
    """Fail closed unless head is an ancestor of refs/remotes/origin/develop AND base is an ancestor of head."""
    head_in_dev = _git(repo, "merge-base", "--is-ancestor", "--", head_sha, develop_sha)
    if head_in_dev.returncode != 0:
        raise ManifestCIError(
            f"head commit {head_sha[:12]} is not an ancestor of {DEVELOP_REF!r} ({develop_sha[:12]})"
        )
    base_in_head = _git(repo, "merge-base", "--is-ancestor", "--", base_sha, head_sha)
    if base_in_head.returncode != 0:
        raise ManifestCIError(
            f"base commit {base_sha[:12]} is not an ancestor of head commit {head_sha[:12]}"
        )


def read_blob(repo: pathlib.Path, commit_sha: str, rel_path: str) -> bytes:
    proc = _git(repo, "show", f"{commit_sha}:{rel_path}", text=False)
    if proc.returncode != 0:
        raise ManifestCIError(f"missing {rel_path!r} at commit {commit_sha[:12]}")
    return proc.stdout


def extract_version(amdx_bytes: bytes, label: str) -> str:
    try:
        text = amdx_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ManifestCIError(f"{label}: cli/amdx.py is not valid UTF-8: {exc}") from None
    m = VERSION_LINE_RE.search(text)
    if not m:
        raise ManifestCIError(f"{label}: __version__ not found in cli/amdx.py")
    version = m.group(1)
    if not SEMVER_RE.fullmatch(version):
        raise ManifestCIError(f"{label}: malformed semver __version__={version!r} (expected X.Y.Z)")
    return version


def _semver_tuple(version: str) -> tuple[int, int, int]:
    parts = version.split(".")
    return (int(parts[0]), int(parts[1]), int(parts[2]))


def ensure_clean_worktree(repo: pathlib.Path, head_sha: str) -> None:
    """Verify the working tree has no uncommitted changes to tracked files when building HEAD."""
    cur = _git(repo, "rev-parse", "--verify", "--end-of-options", "HEAD^{commit}")
    if cur.returncode != 0 or cur.stdout.strip() != head_sha:
        return
    proc = _git(repo, "status", "--porcelain", "--untracked-files=no")
    if proc.returncode != 0:
        raise ManifestCIError("failed to check git working tree status")
    dirty = [line[3:].strip() for line in proc.stdout.splitlines() if line.strip()]
    if dirty:
        sample = ", ".join(dirty[:5])
        raise ManifestCIError(
            f"working tree is not clean ({sample}); commit or stash changes before building manifests"
        )


def head_commit_timestamp(repo: pathlib.Path, head_sha: str) -> int:
    """Always derive timestamp from <head> commit time; never inherit SOURCE_DATE_EPOCH."""
    proc = _git(repo, "log", "-1", "--format=%ct", head_sha)
    raw = proc.stdout.strip()
    if proc.returncode != 0 or not re.fullmatch(r"[0-9]+", raw):
        raise ManifestCIError(f"cannot read commit timestamp for {head_sha[:12]}")
    return int(raw)


def _child_env(head_ct: int) -> dict[str, str]:
    """Sanitized environment for isolated child Pythons: pin SOURCE_DATE_EPOCH, strip key & PYTHON* vars."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("PYTHON") and k not in ("A4SX_RELEASE_KEY", "A4SX_RELEASE_SIGN")
    }
    env["SOURCE_DATE_EPOCH"] = str(head_ct)
    return env


def default_key_id(cli) -> str:
    primaries = [
        kid
        for kid, meta in sorted(cli.TRUSTED_RELEASE_KEYS.items())
        if not meta.get("test") and meta.get("role") == "primary"
    ]
    if len(primaries) == 1:
        return primaries[0]
    non_test = [
        kid
        for kid, meta in sorted(cli.TRUSTED_RELEASE_KEYS.items())
        if not meta.get("test")
    ]
    if len(non_test) == 1:
        return non_test[0]
    raise ManifestCIError("cannot determine a single default primary key_id from TRUSTED_RELEASE_KEYS: pass --key-id")


def parse_expected_platforms(cli, raw: str | None) -> frozenset[str]:
    """Parse optional comma-separated --expected-platforms, defaulting to SHIPPED_BINARY_KEYS.

    Supersets of SHIPPED_BINARY_KEYS are allowed; dropping any shipped platform is refused
    (removing a shipped platform must be a reviewed change to SHIPPED_BINARY_KEYS).
    """
    if raw is None:
        return SHIPPED_BINARY_KEYS
    parts = [p.strip() for p in raw.split(",")]
    if not parts or any(not p for p in parts):
        raise ManifestCIError(f"invalid --expected-platforms {raw!r}: must be a non-empty comma-separated list")
    keys: set[str] = set()
    for p in parts:
        if not cli.BIN_KEY_RE.fullmatch(p):
            raise ManifestCIError(f"invalid platform key {p!r} in --expected-platforms")
        if p in keys:
            raise ManifestCIError(f"duplicate platform key {p!r} in --expected-platforms")
        keys.add(p)
    missing_shipped = sorted(SHIPPED_BINARY_KEYS - keys)
    if missing_shipped:
        raise ManifestCIError(
            f"--expected-platforms must include all shipped platforms "
            f"({', '.join(sorted(SHIPPED_BINARY_KEYS))}); missing: {', '.join(missing_shipped)}"
        )
    return frozenset(keys)


def validate_out_dir(out_dir: pathlib.Path | None) -> pathlib.Path | None:
    """Validate an explicit --out-dir before building (must be absent or clean/empty directory)."""
    if out_dir is None:
        return None
    resolved = out_dir.resolve()
    if resolved.exists():
        if resolved.is_symlink() or not resolved.is_dir():
            raise ManifestCIError(f"--out-dir must be a directory: {out_dir}")
        existing = sorted(p.name for p in resolved.iterdir())
        if existing:
            sample = ", ".join(existing[:5])
            raise ManifestCIError(
                f"--out-dir is not empty ({sample}); pass a clean/empty directory to prevent stale manifest or .sig files"
            )
    return resolved


def discover_binary_archives(
    cli,
    artifacts_dir: pathlib.Path,
    *,
    expected_keys: frozenset[str] = SHIPPED_BINARY_KEYS,
) -> dict[str, pathlib.Path]:
    """Strictly validate every entry in artifacts_dir; refuse empty dirs, unexpected files, or partial sets."""
    if not artifacts_dir.exists() or artifacts_dir.is_symlink() or not artifacts_dir.is_dir():
        raise ManifestCIError(f"--artifacts-dir does not exist or is not a directory: {artifacts_dir}")

    real_dir = os.path.realpath(artifacts_dir)
    entries = sorted(artifacts_dir.iterdir(), key=lambda p: p.name)
    if not entries:
        raise ManifestCIError(
            f"--artifacts-dir is empty ({artifacts_dir}); omit --artifacts-dir to build release manifest only"
        )

    found: dict[str, pathlib.Path] = {}
    for entry in entries:
        try:
            st = os.lstat(entry)
        except OSError as exc:
            raise ManifestCIError(f"cannot stat artifact {entry.name!r}: {exc}") from None

        if not stat.S_ISREG(st.st_mode):
            raise ManifestCIError(f"artifact {entry.name!r} is not a regular file (symlinks, dirs, FIFOs refused)")
        if st.st_nlink != 1:
            raise ManifestCIError(f"artifact {entry.name!r} is hard-linked (st_nlink={st.st_nlink}); refused")

        real_entry = os.path.realpath(entry)
        try:
            common = os.path.commonpath([real_dir, real_entry])
        except ValueError:
            common = ""
        if common != real_dir or os.path.dirname(real_entry) != real_dir:
            raise ManifestCIError(f"artifact {entry.name!r} resolves outside --artifacts-dir; refused")

        # an archive's build record (tools/build_binary.py): cli_binaries_manifest.py reads it with its archive
        if entry.name.endswith(".build.json") and (artifacts_dir / entry.name[:-len(".build.json")]).is_file():
            continue

        m = ARCHIVE_NAME_RE.fullmatch(entry.name)
        if not m:
            raise ManifestCIError(
                f"unexpected artifact filename {entry.name!r} (expected lowercase a4sx-<os>-<arch>.tar.gz or .zip)"
            )
        key = m.group(1)
        if not cli.BIN_KEY_RE.fullmatch(key) or key not in expected_keys:
            raise ManifestCIError(f"unknown or disallowed binary platform key {key!r} from {entry.name!r}")
        want_name = cli.bin_name(key)
        if entry.name != want_name:
            raise ManifestCIError(
                f"archive {entry.name!r} for {key} has wrong extension (expected {want_name!r})"
            )
        if st.st_size < 1:
            raise ManifestCIError(f"artifact {entry.name!r} is empty (size 0)")
        if key in found:
            raise ManifestCIError(f"duplicate archive for {key} in {artifacts_dir}")
        found[key] = entry

    missing = sorted(expected_keys - set(found))
    if missing:
        raise ManifestCIError(
            f"incomplete binary artifact set in {artifacts_dir}; missing: {', '.join(missing)}"
        )
    return found


def _run_tool(cmd: list[str], *, env: dict[str, str], label: str) -> None:
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip() or f"exit {proc.returncode}"
        raise ManifestCIError(f"{label} failed: {detail}")


def _display_path(path: pathlib.Path, repo: pathlib.Path) -> str:
    try:
        return path.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def render_handoff_markdown(summary: dict) -> str:
    expected_list = ", ".join(f"`{k}`" for k in summary["expected_platforms"])
    expected_note = (
        " (**WARNING:** custom `--expected-platforms` override differs from default shipped set)"
        if summary.get("expected_platforms_custom")
        else ""
    )
    lines: list[str] = [
        f"## CLI Release Manifest Handoff (`{summary['release_tag']}`)",
        "",
        f"- **Status:** `{summary['status']}` (unsigned; zero private key custody)",
        f"- **Version:** `{summary['base_version']}` -> `{summary['version']}`",
        f"- **Commit SHA:** `{summary['commit_sha']}` (base: `{summary['base_commit']}`)",
        f"- **Origin develop SHA (`{DEVELOP_REF}`):** `{summary['origin_develop_sha']}`",
        f"- **Issued at:** `{summary['issued_at']}`",
        f"- **Signing key:** `{summary['key_id']}` (`{summary['alg']}`)",
        f"- **Expected platforms:** {expected_list}{expected_note}",
        "",
        "### Built Manifests",
        "",
        "| File | SHA-256 | Size (bytes) |",
        "| --- | --- | ---: |",
    ]
    rm = summary["release_manifest"]
    lines.append(f"| `{rm['path']}` | `{rm['sha256']}` | {rm['size']} |")
    bm = summary.get("binaries_manifest")
    if bm is not None:
        lines.append(f"| `{bm['path']}` | `{bm['sha256']}` | {bm['size']} |")

    binaries = summary.get("binaries") or {}
    if binaries:
        lines.extend([
            "",
            "### Binary Artifacts",
            "",
            "| Platform | `url_path` | Size (bytes) | SHA-256 |",
            "| --- | --- | ---: | --- |",
        ])
        for key in sorted(binaries):
            item = binaries[key]
            lines.append(f"| `{key}` | `{item['url_path']}` | {item['size']} | `{item['sha256']}` |")

    lines.extend([
        "",
        "### Offline RS256 Signing Handoff",
        "",
        "Run on the offline signing host (no private key is held or touched by CI):",
        "",
        "```bash",
        *summary["signing_commands"],
        "```",
        "",
        "After committing the `.sig` file(s), verify keylessly with:",
        "",
        "```bash",
        f"python3 -I tools/cli_release_manifest.py --verify-sig {rm['path']}",
    ])
    if bm is not None:
        lines.append(
            f"python3 -I tools/cli_binaries_manifest.py --verify-sig {bm['path']} --release-manifest {rm['path']}"
        )
    lines.extend(["```", ""])
    return "\n".join(lines)


def resolve_handoff_paths(handoff_out: str | pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    """Resolve JSON + Markdown handoff file paths; refuse trailing slashes or existing directories."""
    raw_str = str(handoff_out)
    if not raw_str or raw_str.endswith(("/", "\\")):
        raise ManifestCIError(f"--handoff-out must be a file path, not a directory path ({raw_str!r})")
    p = pathlib.Path(raw_str)
    if p.exists() and p.is_dir():
        raise ManifestCIError(f"--handoff-out points to an existing directory ({raw_str!r}); pass a file path")
    suffix = p.suffix.lower()
    if suffix == ".json":
        return p, p.with_suffix(".md")
    if suffix == ".md":
        return p.with_suffix(".json"), p
    return p.with_name(p.name + ".json"), p.with_name(p.name + ".md")


def run(
    *,
    repo: pathlib.Path,
    base: str = "HEAD~1",
    head: str = "HEAD",
    out_dir: pathlib.Path | None = None,
    artifacts_dir: pathlib.Path | None = None,
    expected_platforms: str | None = None,
    key_id: str | None = None,
    alg: str | None = None,
    with_runtime: bool = False,
    pubkey_out: pathlib.Path | None = None,
    handoff_out: str | pathlib.Path | None = None,
    allow_dirty: bool = False,
) -> dict:
    repo = repo.resolve()
    base_sha = resolve_commit(repo, base, "--base")
    head_sha = resolve_commit(repo, head, "--head")
    develop_sha = resolve_commit(repo, DEVELOP_REF, DEVELOP_REF)

    # F1: fail closed on ancestry against fully qualified refs/remotes/origin/develop.
    verify_ancestry(repo, base_sha=base_sha, head_sha=head_sha, develop_sha=develop_sha)

    # Validate --handoff-out and --out-dir early before any work.
    handoff_paths: tuple[pathlib.Path, pathlib.Path] | None = None
    if handoff_out is not None:
        handoff_paths = resolve_handoff_paths(handoff_out)
    validated_out_dir = validate_out_dir(out_dir)

    base_amdx = read_blob(repo, base_sha, "cli/amdx.py")
    head_amdx = read_blob(repo, head_sha, "cli/amdx.py")

    base_version = extract_version(base_amdx, f"base ({base_sha[:12]})")
    head_version = extract_version(head_amdx, f"head ({head_sha[:12]})")

    if head_version == base_version:
        return {"status": "no_version_bump", "version": head_version}

    if _semver_tuple(head_version) < _semver_tuple(base_version):
        raise ManifestCIError(
            f"version regression detected: {base_version} -> {head_version} (must increase)"
        )

    if not allow_dirty:
        ensure_clean_worktree(repo, head_sha)

    head_ct = head_commit_timestamp(repo, head_sha)
    effective_issued_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(head_ct))
    env = _child_env(head_ct)

    # Stage everything in tmp_path first so failures never leave partial files in target_out_dir.
    with tempfile.TemporaryDirectory(prefix="a4sx-manifest-ci-") as tmp:
        tmp_path = pathlib.Path(tmp)
        staged_cli = tmp_path / "cli"
        staged_cli.mkdir(parents=True, exist_ok=True)
        (staged_cli / "amdx.py").write_bytes(head_amdx)

        cli = cli_release_manifest.load_cli(staged_cli)
        for name in cli.RELEASE_FILES:
            if name == "amdx.py":
                continue
            (staged_cli / name).write_bytes(read_blob(repo, head_sha, f"cli/{name}"))

        effective_key_id = key_id or default_key_id(cli)
        expected_keys = parse_expected_platforms(cli, expected_platforms)

        # Validate --artifacts-dir up front before writing any outputs.
        discovered: dict[str, pathlib.Path] | None = None
        if artifacts_dir is not None:
            discovered = discover_binary_archives(cli, artifacts_dir, expected_keys=expected_keys)

        # Build release manifest twice via isolated python -I + real --check in staged tmp_path.
        staged_release = tmp_path / RELEASE_MANIFEST_NAME
        staged_release_2 = tmp_path / "release_repeat.json"
        staged_pubkey = tmp_path / "release-pubkey.json"

        rel_common = [
            sys.executable,
            "-I",
            str(RELEASE_MANIFEST_SCRIPT),
            "--cli-dir",
            str(staged_cli),
            "--key-id",
            effective_key_id,
        ]
        if alg:
            rel_common.extend(["--alg", alg])
        if with_runtime:
            rel_common.append("--with-runtime")

        pass1_cmd = [*rel_common, "-o", str(staged_release)]
        if pubkey_out is not None:
            pass1_cmd.extend(["--pubkey-out", str(staged_pubkey)])

        _run_tool(pass1_cmd, env=env, label="cli_release_manifest.py build (pass 1)")
        _run_tool([*rel_common, "-o", str(staged_release_2)], env=env, label="cli_release_manifest.py build (pass 2)")

        release_raw = staged_release.read_bytes()
        if release_raw != staged_release_2.read_bytes():
            raise ManifestCIError("non-deterministic cli_release_manifest.py build: repeat run differed")

        _run_tool(
            [
                sys.executable,
                "-I",
                str(RELEASE_MANIFEST_SCRIPT),
                "--cli-dir",
                str(staged_cli),
                "--check",
                str(staged_release),
            ],
            env=env,
            label="cli_release_manifest.py --check",
        )

        release_doc = json.loads(release_raw.decode("ascii"))
        release_sha256 = hashlib.sha256(release_raw).hexdigest()

        binaries_raw: bytes | None = None
        binaries_doc: dict | None = None
        if discovered is not None:
            staged_binaries = tmp_path / BINARIES_MANIFEST_NAME
            staged_binaries_2 = tmp_path / "binaries_repeat.json"
            bin_common = [
                sys.executable,
                "-I",
                str(BINARIES_MANIFEST_SCRIPT),
                "--cli-dir",
                str(staged_cli),
                "--repo",
                str(repo),
                "--commit",
                head_sha,
                "--release-manifest",
                str(staged_release),
                "--key-id",
                effective_key_id,
                "--alg",
                release_doc["alg"],
            ]
            binary_args: list[str] = []
            for k in sorted(discovered):
                binary_args.extend(["--binary", f"{k}={discovered[k]}"])

            _run_tool(
                [*bin_common, *binary_args, "-o", str(staged_binaries)],
                env=env,
                label="cli_binaries_manifest.py build (pass 1)",
            )
            _run_tool(
                [*bin_common, *binary_args, "-o", str(staged_binaries_2)],
                env=env,
                label="cli_binaries_manifest.py build (pass 2)",
            )

            binaries_raw = staged_binaries.read_bytes()
            if binaries_raw != staged_binaries_2.read_bytes():
                raise ManifestCIError("non-deterministic cli_binaries_manifest.py build: repeat run differed")

            _run_tool(
                [
                    sys.executable,
                    "-I",
                    str(BINARIES_MANIFEST_SCRIPT),
                    "--cli-dir",
                    str(staged_cli),
                    "--repo",
                    str(repo),
                    "--commit",
                    head_sha,
                    "--release-manifest",
                    str(staged_release),
                    "--check",
                    str(staged_binaries),
                    *binary_args,
                ],
                env=env,
                label="cli_binaries_manifest.py --check",
            )
            binaries_doc = json.loads(binaries_raw.decode("ascii"))

        pubkey_bytes = staged_pubkey.read_bytes() if pubkey_out is not None else None

    # All validations, repeat builds, and --check steps passed: materialize outputs cleanly.
    if validated_out_dir is None:
        target_out_dir = pathlib.Path(tempfile.mkdtemp(prefix=f"a4sx-cli-manifest-{head_version}-")).resolve()
    else:
        target_out_dir = validated_out_dir
        target_out_dir.mkdir(parents=True, exist_ok=True)

    release_path = target_out_dir / RELEASE_MANIFEST_NAME
    release_path.write_bytes(release_raw)

    if pubkey_out is not None and pubkey_bytes is not None:
        pubkey_out.parent.mkdir(parents=True, exist_ok=True)
        pubkey_out.write_bytes(pubkey_bytes)

    binaries_manifest_info: dict | None = None
    binaries_entries: dict[str, dict] = {}
    if binaries_raw is not None and binaries_doc is not None:
        binaries_path = target_out_dir / BINARIES_MANIFEST_NAME
        binaries_path.write_bytes(binaries_raw)
        binaries_manifest_info = {
            "path": _display_path(binaries_path, repo),
            "sha256": hashlib.sha256(binaries_raw).hexdigest(),
            "size": len(binaries_raw),
        }
        binaries_entries = {
            k: {
                "sha256": binaries_doc["binaries"][k]["sha256"],
                "size": binaries_doc["binaries"][k]["size"],
                "url_path": binaries_doc["binaries"][k]["url_path"],
            }
            for k in sorted(binaries_doc["binaries"])
        }

    release_rel = _display_path(release_path, repo)
    release_tag = f"v{head_version}"
    signing_commands = [
        f"A4SX_RELEASE_SIGN=1 python3 -I -S tools/cli_release_sign.py {release_rel} "
        f"--release-tag {release_tag} --pubkey <pubkey.json> --key-file <offline-key.pem>"
    ]
    if binaries_manifest_info is not None:
        signing_commands.append(
            f"A4SX_RELEASE_SIGN=1 python3 -I -S tools/cli_release_sign.py {binaries_manifest_info['path']} "
            f"--kind binaries --release-tag {release_tag} --pubkey <pubkey.json> --key-file <offline-key.pem>"
        )

    summary = {
        "alg": release_doc["alg"],
        "base_commit": base_sha,
        "base_version": base_version,
        "binaries": binaries_entries,
        "binaries_manifest": binaries_manifest_info,
        "commit_sha": head_sha,
        "expected_platforms": sorted(expected_keys),
        "expected_platforms_custom": expected_keys != SHIPPED_BINARY_KEYS,
        "issued_at": effective_issued_at,
        "key_id": effective_key_id,
        "origin_develop_sha": develop_sha,
        "out_dir": _display_path(target_out_dir, repo),
        "release_manifest": {
            "path": release_rel,
            "sha256": release_sha256,
            "size": len(release_raw),
        },
        "release_tag": release_tag,
        "signing_commands": signing_commands,
        "status": "awaiting_signature",
        "version": head_version,
    }

    if handoff_paths is not None:
        json_path, md_path = handoff_paths
        json_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        md_path.write_text(
            render_handoff_markdown(summary),
            encoding="utf-8",
            newline="\n",
        )

    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__.split("\n", 1)[0],
        epilog=(
            "Fetch contract: callers MUST run "
            "'git fetch origin +refs/heads/develop:refs/remotes/origin/develop' (non-shallow) "
            "right before invoking this script. "
            "Exit code 0 is returned for BOTH 'awaiting_signature' (manifests built) and "
            "'no_version_bump' (no change in cli/amdx.py __version__). Callers MUST inspect "
            "the JSON 'status' field on stdout."
        ),
    )
    ap.add_argument("--repo", type=pathlib.Path, default=ROOT, help="git repository root (default: repo root)")
    ap.add_argument("--base", default="HEAD~1", help="base git ref to compare __version__ against (default: HEAD~1)")
    ap.add_argument("--head", default="HEAD", help="head git ref to build manifests from (default: HEAD)")
    ap.add_argument(
        "--out-dir",
        type=pathlib.Path,
        help="clean/empty output directory for manifest JSON files (default: fresh temp dir, never cli/)",
    )
    ap.add_argument(
        "--artifacts-dir",
        type=pathlib.Path,
        help="directory containing the complete set of built a4sx-<os>-<arch> archives (must be non-empty)",
    )
    ap.add_argument(
        "--expected-platforms",
        help="comma-separated expected binary platform keys (default: linux-x64,macos-arm64)",
    )
    ap.add_argument("--key-id", help="release key_id pinned in cli/amdx.py (default: primary non-test key)")
    ap.add_argument("--alg", help="signature algorithm (default: pinned key's alg)")
    ap.add_argument("--with-runtime", action="store_true", help="include optional macOS runtime pins (off by default)")
    ap.add_argument("--pubkey-out", type=pathlib.Path, help="optional path to write the pinned public key JSON")
    ap.add_argument(
        "--handoff-out",
        type=str,
        help="file path for structured JSON + Markdown handoff summary (trailing slash or directory refused)",
    )
    ap.add_argument("--allow-dirty", action="store_true", help="skip clean-worktree check when --head is HEAD")
    args = ap.parse_args(argv)

    result = run(
        repo=args.repo,
        base=args.base,
        head=args.head,
        out_dir=args.out_dir,
        artifacts_dir=args.artifacts_dir,
        expected_platforms=args.expected_platforms,
        key_id=args.key_id,
        alg=args.alg,
        with_runtime=args.with_runtime,
        pubkey_out=args.pubkey_out,
        handoff_out=args.handoff_out,
        allow_dirty=args.allow_dirty,
    )
    sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
