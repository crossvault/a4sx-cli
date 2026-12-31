"""Tests for tools/cli_release_manifest_ci.py (#3368)."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import textwrap

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS_DIR = ROOT / "tools"
SCRIPT = TOOLS_DIR / "cli_release_manifest_ci.py"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import build_binary_pins as pins  # noqa: E402
import cli_release_manifest_ci as ci_tool  # noqa: E402
import cli_release_sign  # noqa: E402



def _make_stub_amdx(version: str, ipc_proxy_bytes: bytes, *, ipc_pin_override: str | None = None) -> bytes:
    """Minimal deterministic cli/amdx.py stub matching the real CLI manifest contract."""
    pin = ipc_pin_override if ipc_pin_override is not None else hashlib.sha256(ipc_proxy_bytes).hexdigest()
    body = textwrap.dedent(
        f'''\
        #!/usr/bin/env python3
        import json
        import re

        __version__ = "{version}"
        IPC_PROXY_FILE = "ipc_proxy.py"
        RELEASE_FILES = ("amdx.py", "ipc_proxy.py")
        IPC_PROXY_SHA = "{pin}"
        IPC_PROXY_PIN_RX = r'^IPC_PROXY_SHA\\s*=\\s*"([0-9a-f]{{64}})"'

        TRUSTED_RELEASE_KEYS = {{
            "a4sx-cli-release-2026-12": {{
                "kty": "RSA",
                "alg": "RS256",
                "e": "AQAB",
                "n": "stub-modulus-not-a-secret",
                "test": False,
                "role": "primary",
            }},
        }}
        _RELEASE_VERIFIERS = {{"RS256": lambda *a, **kw: False}}

        _SEMVER = re.compile(r"(0|[1-9][0-9]{{0,5}})\\.(0|[1-9][0-9]{{0,5}})\\.(0|[1-9][0-9]{{0,5}})")
        _SHA = re.compile(r"[0-9a-f]{{64}}")
        _ISSUED = re.compile(r"[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}Z")
        _KEY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}")
        BIN_KEY_RE = re.compile(r"(linux|macos|windows)-(x64|arm64)")
        BIN_MAX = 256 * 1024 * 1024
        BINARIES_FIELDS = frozenset({{"alg", "key_id", "version", "issued_at", "release_manifest_sha256", "binaries"}})


        def bin_name(key: str) -> str:
            ext = ".zip" if key.startswith("windows-") else ".tar.gz"
            return f"a4sx-{{key}}{{ext}}"


        def release_manifest_canonical(m: dict) -> bytes:
            return json.dumps(m, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


        def release_manifest_parse(raw: bytes):
            try:
                m = json.loads(raw.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                return None
            if not isinstance(m, dict) or release_manifest_canonical(m) != raw:
                return None
            f = m.get("files")
            ok = (
                isinstance(m.get("version"), str)
                and bool(_SEMVER.fullmatch(m["version"]))
                and isinstance(f, dict)
                and set(f) == set(RELEASE_FILES)
                and all(isinstance(v, str) and bool(_SHA.fullmatch(v)) for v in f.values())
                and m.get("ipc_proxy_sha") == f.get("ipc_proxy.py")
                and isinstance(m.get("issued_at"), str)
                and bool(_ISSUED.fullmatch(m["issued_at"]))
                and isinstance(m.get("key_id"), str)
                and bool(_KEY_ID.fullmatch(m["key_id"]))
                and m.get("alg") == "RS256"
            )
            return m if ok else None


        def binaries_parse(raw: bytes):
            try:
                m = json.loads(raw.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                return None
            if not isinstance(m, dict) or release_manifest_canonical(m) != raw or set(m) != BINARIES_FIELDS:
                return None
            b = m.get("binaries")
            v = m.get("version")
            ok = (
                isinstance(v, str)
                and bool(_SEMVER.fullmatch(v))
                and isinstance(m.get("issued_at"), str)
                and bool(_ISSUED.fullmatch(m["issued_at"]))
                and isinstance(m.get("key_id"), str)
                and bool(_KEY_ID.fullmatch(m["key_id"]))
                and m.get("alg") == "RS256"
                and isinstance(m.get("release_manifest_sha256"), str)
                and bool(_SHA.fullmatch(m["release_manifest_sha256"]))
                and isinstance(b, dict)
                and 1 <= len(b) <= 12
                and all(
                    isinstance(k, str)
                    and bool(BIN_KEY_RE.fullmatch(k))
                    and isinstance(e, dict)
                    and set(e) == {{"sha256", "size", "url_path"}}
                    and isinstance(e["sha256"], str)
                    and bool(_SHA.fullmatch(e["sha256"]))
                    and type(e["size"]) is int
                    and 1 <= e["size"] <= BIN_MAX
                    and e["url_path"] == f"/cli/{{v}}/{{bin_name(k)}}"
                    for k, e in b.items()
                )
            )
            return m if ok else None
        '''
    )
    return body.encode("utf-8")


def _git(repo: pathlib.Path, *args: str, env_extra: dict[str, str] | None = None) -> str:
    env = os.environ.copy()
    env["GIT_AUTHOR_NAME"] = "test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    return proc.stdout.strip()


def _set_origin_develop(repo: pathlib.Path, rev: str = "HEAD") -> str:
    sha = _git(repo, "rev-parse", "--verify", "--end-of-options", f"{rev}^{{commit}}")
    _git(repo, "update-ref", ci_tool.DEVELOP_REF, sha)
    return sha


def _init_repo(tmp_path: pathlib.Path, *, version: str = "0.59.192", commit_ts: int = 1797600000) -> pathlib.Path:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "develop")
    cli_dir = repo / "cli"
    cli_dir.mkdir()
    ipc = b"# stub ipc proxy v1\n"
    (cli_dir / "ipc_proxy.py").write_bytes(ipc)
    (cli_dir / "amdx.py").write_bytes(_make_stub_amdx(version, ipc))
    _git(repo, "add", "cli/amdx.py", "cli/ipc_proxy.py")
    ts_str = f"{commit_ts} +0000"
    _git(
        repo,
        "commit",
        "-q",
        "-m",
        f"init {version}",
        env_extra={"GIT_AUTHOR_DATE": ts_str, "GIT_COMMITTER_DATE": ts_str},
    )
    _set_origin_develop(repo, "HEAD")
    return repo


def _commit_cli(
    repo: pathlib.Path,
    *,
    version: str,
    ipc_bytes: bytes = b"# stub ipc proxy v1\n",
    ipc_pin_override: str | None = None,
    commit_ts: int = 1797603600,
    msg: str = "bump",
    update_origin_develop: bool = True,
) -> str:
    cli_dir = repo / "cli"
    (cli_dir / "ipc_proxy.py").write_bytes(ipc_bytes)
    (cli_dir / "amdx.py").write_bytes(_make_stub_amdx(version, ipc_bytes, ipc_pin_override=ipc_pin_override))
    _git(repo, "add", "cli/amdx.py", "cli/ipc_proxy.py")
    ts_str = f"{commit_ts} +0000"
    _git(
        repo,
        "commit",
        "-q",
        "-m",
        msg,
        env_extra={"GIT_AUTHOR_DATE": ts_str, "GIT_COMMITTER_DATE": ts_str},
    )
    sha = _git(repo, "rev-parse", "HEAD")
    if update_origin_develop:
        _set_origin_develop(repo, sha)
    return sha


def _write_build_record(archive: pathlib.Path, key: str, version: str, commit: str) -> None:
    """The build record tools/build_binary.py writes beside `archive`."""
    pins.write_record(archive, base=pins.base(key), packages=pins.packages(key), test_build=False, version=version,
                      commit=commit, dirty=False)


def _populate_shipped_artifacts(
    artifacts_dir: pathlib.Path,
    repo: pathlib.Path,
    keys: frozenset[str] = ci_tool.SHIPPED_BINARY_KEYS,
    version: str = "0.59.193",
    rev: str = "HEAD",
) -> dict[str, bytes]:
    """Create the shipped binary artifact set (linux-x64 + macos-arm64 by default)."""
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    payloads: dict[str, bytes] = {}
    for key in sorted(keys):
        ext = ".zip" if key.startswith("windows-") else ".tar.gz"
        raw = f"deterministic-archive-payload-{key}".encode("ascii")
        (artifacts_dir / f"a4sx-{key}{ext}").write_bytes(raw)
        _write_build_record(artifacts_dir / f"a4sx-{key}{ext}", key, version, _git(repo, "rev-parse", rev))
        payloads[key] = raw
    return payloads


def _run_cli(args: list[str], *, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env.pop("SOURCE_DATE_EPOCH", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def test_help_documents_no_version_bump_exit_0_and_no_develop_ref_flag() -> None:
    proc = _run_cli(["--help"])
    assert proc.returncode == 0
    assert "no_version_bump" in proc.stdout
    assert "awaiting_signature" in proc.stdout
    assert "status" in proc.stdout
    normalized = " ".join(proc.stdout.split())
    assert "git fetch origin +refs/heads/develop:refs/remotes/origin/develop" in normalized
    assert "--develop-ref" not in proc.stdout


def test_develop_ref_cli_flag_removed(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193")
    proc = _run_cli(["--repo", str(repo), "--develop-ref", "HEAD"])
    assert proc.returncode != 0
    assert "unrecognized arguments: --develop-ref" in proc.stderr


def test_no_version_bump_early_exit(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    (repo / "README.md").write_text("docs touch only\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "docs only")
    _set_origin_develop(repo, "HEAD")

    handoff = tmp_path / "handoff.json"
    proc = _run_cli([
        "--repo", str(repo),
        "--base", "HEAD~1",
        "--head", "HEAD",
        "--handoff-out", str(handoff),
    ])
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload == {"status": "no_version_bump", "version": "0.59.192"}
    assert not (repo / "cli" / "a4sx-cli-release.json").exists()
    assert not handoff.exists()


def test_version_bump_uses_fresh_default_out_dir_and_does_not_pollute_cli(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192", commit_ts=1797600000)
    head_sha = _commit_cli(repo, version="0.59.193", commit_ts=1797603600, msg="bump to 0.59.193")
    base_sha = _git(repo, "rev-parse", "HEAD~1")

    handoff_json = tmp_path / "out" / "handoff.json"
    handoff_md = tmp_path / "out" / "handoff.md"
    pubkey_out = tmp_path / "out" / "release-pubkey.json"

    proc = _run_cli(
        [
            "--repo", str(repo),
            "--base", "HEAD~1",
            "--head", "HEAD",
            "--handoff-out", str(handoff_json),
            "--pubkey-out", str(pubkey_out),
        ],
        env_extra={"A4SX_RELEASE_KEY": "SENTINEL-NEVER-READ-OR-LOG"},
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)

    assert data["status"] == "awaiting_signature"
    assert data["base_version"] == "0.59.192"
    assert data["version"] == "0.59.193"
    assert data["release_tag"] == "v0.59.193"
    assert data["base_commit"] == base_sha
    assert data["commit_sha"] == head_sha
    assert data["origin_develop_sha"] == head_sha
    assert data["expected_platforms"] == ["linux-x64", "macos-arm64"]
    assert data["expected_platforms_custom"] is False
    assert data["key_id"] == "a4sx-cli-release-2026-12"
    assert data["alg"] == "RS256"
    assert data["issued_at"] == "2026-12-18T14:20:00Z"
    assert data["binaries_manifest"] is None
    assert data["binaries"] == {}

    # F7: default output does NOT pollute repo/cli/
    assert not (repo / "cli" / "a4sx-cli-release.json").exists()
    assert not (repo / "cli" / "a4sx-cli-release.json.sig").exists()
    assert not (repo / "cli" / "a4sx-cli-binaries.json").exists()

    manifest_path = pathlib.Path(data["release_manifest"]["path"])
    assert manifest_path.is_file()
    raw = manifest_path.read_bytes()
    assert data["release_manifest"]["sha256"] == hashlib.sha256(raw).hexdigest()
    assert data["release_manifest"]["size"] == len(raw)

    parsed = cli_release_sign.parse_manifest(raw)
    assert parsed is not None
    assert parsed["version"] == "0.59.193"
    assert parsed["issued_at"] == "2026-12-18T14:20:00Z"

    assert not manifest_path.with_name(manifest_path.name + ".sig").exists()
    assert "SENTINEL-NEVER-READ-OR-LOG" not in proc.stdout
    assert "SENTINEL-NEVER-READ-OR-LOG" not in proc.stderr

    assert handoff_json.is_file()
    assert handoff_md.is_file()
    assert json.loads(handoff_json.read_text(encoding="utf-8")) == data
    md_text = handoff_md.read_text(encoding="utf-8")
    assert "awaiting_signature" in md_text
    assert head_sha in md_text
    assert f"Origin develop SHA (`{ci_tool.DEVELOP_REF}`):** `{head_sha}`" in md_text
    assert "Expected platforms:** `linux-x64`, `macos-arm64`" in md_text
    assert "WARNING:" not in md_text
    assert data["release_manifest"]["sha256"] in md_text
    assert "tools/cli_release_sign.py" in md_text
    assert "SENTINEL-NEVER-READ-OR-LOG" not in md_text

    pub = json.loads(pubkey_out.read_text(encoding="ascii"))
    assert pub["key_id"] == "a4sx-cli-release-2026-12"
    assert pub["alg"] == "RS256"


def test_inherited_source_date_epoch_is_ignored(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192", commit_ts=1797600000)
    _commit_cli(repo, version="0.59.193", commit_ts=1797603600, msg="bump")

    out_dir = tmp_path / "out"
    proc = _run_cli(
        ["--repo", str(repo), "--out-dir", str(out_dir)],
        env_extra={"SOURCE_DATE_EPOCH": "946684800"},
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["issued_at"] == "2026-12-18T14:20:00Z"
    parsed = cli_release_sign.parse_manifest((out_dir / "a4sx-cli-release.json").read_bytes())
    assert parsed is not None
    assert parsed["issued_at"] == "2026-12-18T14:20:00Z"


def test_deterministic_repeat_run_byte_identical_and_stale_out_dir_refused(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192", commit_ts=1797600000)
    _commit_cli(repo, version="0.59.193", commit_ts=1797603600, msg="bump to 0.59.193")

    artifacts = tmp_path / "artifacts"
    _populate_shipped_artifacts(artifacts, repo)

    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"
    for out_dir in (out1, out2):
        proc = _run_cli([
            "--repo", str(repo),
            "--out-dir", str(out_dir),
            "--artifacts-dir", str(artifacts),
        ])
        assert proc.returncode == 0, proc.stderr

    assert (out1 / "a4sx-cli-release.json").read_bytes() == (out2 / "a4sx-cli-release.json").read_bytes()
    assert (out1 / "a4sx-cli-binaries.json").read_bytes() == (out2 / "a4sx-cli-binaries.json").read_bytes()

    stale_proc = _run_cli(["--repo", str(repo), "--out-dir", str(out1)])
    assert stale_proc.returncode != 0
    assert "not empty" in stale_proc.stderr


def test_binaries_manifest_shipped_pair_and_expected_platforms_override(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193")

    # 1. Default shipped pair: linux-x64 + macos-arm64
    artifacts = tmp_path / "dist"
    payloads = _populate_shipped_artifacts(artifacts, repo)
    out_dir = tmp_path / "out"
    handoff = tmp_path / "handoff.json"
    proc = _run_cli([
        "--repo", str(repo),
        "--out-dir", str(out_dir),
        "--artifacts-dir", str(artifacts),
        "--handoff-out", str(handoff),
    ])
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)

    rel_raw = (out_dir / "a4sx-cli-release.json").read_bytes()
    bin_raw = (out_dir / "a4sx-cli-binaries.json").read_bytes()

    parsed_bin = cli_release_sign.parse_binaries(bin_raw)
    assert parsed_bin is not None
    assert parsed_bin["version"] == "0.59.193"
    assert parsed_bin["release_manifest_sha256"] == hashlib.sha256(rel_raw).hexdigest()
    assert set(parsed_bin["binaries"]) == {"linux-x64", "macos-arm64"}

    for key, raw_bytes in payloads.items():
        entry = parsed_bin["binaries"][key]
        assert set(entry.keys()) == {"sha256", "size", "url_path"}
        assert entry["sha256"] == hashlib.sha256(raw_bytes).hexdigest()
        assert entry["size"] == len(raw_bytes)
        assert entry["url_path"] == f"/cli/0.59.193/a4sx-{key}.tar.gz"

    assert data["binaries_manifest"]["sha256"] == hashlib.sha256(bin_raw).hexdigest()
    assert len(data["signing_commands"]) == 2
    assert "--kind binaries" in data["signing_commands"][1]
    assert not (out_dir / "a4sx-cli-binaries.json.sig").exists()

    # 2. Explicit --expected-platforms superset including windows-x64 (.zip)
    custom_keys = frozenset({"linux-x64", "macos-arm64", "windows-x64"})
    artifacts_win = tmp_path / "dist_win"
    _populate_shipped_artifacts(artifacts_win, repo, keys=custom_keys)
    out_win = tmp_path / "out_win"
    handoff_win = tmp_path / "handoff_win.json"
    proc_win = _run_cli([
        "--repo", str(repo),
        "--out-dir", str(out_win),
        "--artifacts-dir", str(artifacts_win),
        "--expected-platforms", "linux-x64,macos-arm64,windows-x64",
        "--handoff-out", str(handoff_win),
    ])
    assert proc_win.returncode == 0, proc_win.stderr
    data_win = json.loads(proc_win.stdout)
    assert data_win["expected_platforms"] == ["linux-x64", "macos-arm64", "windows-x64"]
    assert data_win["expected_platforms_custom"] is True
    md_win = (tmp_path / "handoff_win.md").read_text(encoding="utf-8")
    assert "WARNING:" in md_win
    assert "`windows-x64`" in md_win
    parsed_win = cli_release_sign.parse_binaries((out_win / "a4sx-cli-binaries.json").read_bytes())
    assert parsed_win is not None
    assert set(parsed_win["binaries"]) == custom_keys
    assert parsed_win["binaries"]["windows-x64"]["url_path"] == "/cli/0.59.193/a4sx-windows-x64.zip"


def test_refuses_expected_platforms_dropping_shipped_platform(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193")
    artifacts = tmp_path / "dist_subset"
    artifacts.mkdir()
    (artifacts / "a4sx-linux-x64.tar.gz").write_bytes(b"only-linux")
    out_dir = tmp_path / "out_subset"
    out_dir.mkdir()

    proc = _run_cli([
        "--repo", str(repo),
        "--out-dir", str(out_dir),
        "--artifacts-dir", str(artifacts),
        "--expected-platforms", "linux-x64",
    ])
    assert proc.returncode != 0
    assert "must include all shipped platforms" in proc.stderr
    assert "macos-arm64" in proc.stderr
    assert list(out_dir.iterdir()) == []


def test_refuses_empty_artifacts_dir_and_leaves_out_dir_empty(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193")
    empty_dir = tmp_path / "empty_dist"
    empty_dir.mkdir()
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    proc = _run_cli([
        "--repo", str(repo),
        "--out-dir", str(out_dir),
        "--artifacts-dir", str(empty_dir),
    ])
    assert proc.returncode != 0
    assert "empty" in proc.stderr
    # Atomic staging: no partial release.json left in out_dir on refusal.
    assert list(out_dir.iterdir()) == []


def test_refuses_ipc_proxy_sha_mismatch(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193", ipc_pin_override="0" * 64)
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    proc = _run_cli(["--repo", str(repo), "--out-dir", str(out_dir)])
    assert proc.returncode != 0
    assert "IPC_PROXY_SHA" in proc.stderr
    assert list(out_dir.iterdir()) == []


def test_refuses_head_not_on_origin_develop_even_with_shadowing_branch_or_tag(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193")

    # Feature branch commit NOT on refs/remotes/origin/develop.
    _git(repo, "checkout", "-q", "-b", "side", "HEAD~1")
    side_sha = _commit_cli(repo, version="0.59.194", msg="side branch bump", update_origin_develop=False)

    # Attempt to shadow short name `origin/develop` with a local branch AND a tag pointing at side_sha.
    _git(repo, "branch", "origin/develop", side_sha)
    _git(repo, "tag", "origin/develop", side_sha)

    handoff = tmp_path / "handoff.json"
    proc_head = _run_cli([
        "--repo", str(repo),
        "--base", "HEAD~1",
        "--head", side_sha,
        "--handoff-out", str(handoff),
    ])
    assert proc_head.returncode != 0
    assert "not an ancestor of 'refs/remotes/origin/develop'" in proc_head.stderr
    assert not handoff.exists()

    # Unrelated base refused.
    proc_base = _run_cli([
        "--repo", str(repo),
        "--base", side_sha,
        "--head", "develop",
    ])
    assert proc_base.returncode != 0
    assert "not an ancestor of head" in proc_base.stderr


def test_refuses_option_like_git_ref_via_end_of_options(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193")

    proc = _run_cli(["--repo", str(repo), "--base=--all", "--head", "HEAD"])
    assert proc.returncode != 0
    assert "cannot resolve 40-hex git commit" in proc.stderr


def test_refuses_symlinked_artifact_and_writes_nothing_to_out_dir(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193")
    artifacts = tmp_path / "dist"
    _populate_shipped_artifacts(artifacts, repo)

    target = tmp_path / "outside.tar.gz"
    target.write_bytes(b"outside-payload")
    sym = artifacts / "a4sx-linux-x64.tar.gz"
    sym.unlink()
    sym.symlink_to(target)

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    proc = _run_cli([
        "--repo", str(repo),
        "--out-dir", str(out_dir),
        "--artifacts-dir", str(artifacts),
    ])
    assert proc.returncode != 0
    assert "not a regular file" in proc.stderr
    assert list(out_dir.iterdir()) == []


def test_refuses_hardlinked_artifact(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193")
    artifacts = tmp_path / "dist"
    _populate_shipped_artifacts(artifacts, repo)

    outside = tmp_path / "outside_hardlink.tar.gz"
    outside.write_bytes(b"hardlinked-payload")
    hl = artifacts / "a4sx-linux-x64.tar.gz"
    hl.unlink()
    os.link(outside, hl)

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    proc = _run_cli([
        "--repo", str(repo),
        "--out-dir", str(out_dir),
        "--artifacts-dir", str(artifacts),
    ])
    assert proc.returncode != 0
    assert "hard-linked" in proc.stderr
    assert list(out_dir.iterdir()) == []


@pytest.mark.parametrize(
    "bad_name,expected_err",
    [
        ("a4sx_linux-x64.tar.gz", "unexpected artifact filename"),
        ("A4SX-linux-x64.tar.gz", "unexpected artifact filename"),
        ("a4sx-Linux-x64.tar.gz", "unexpected artifact filename"),
        ("a4sx-freebsd-x64.tar.gz", "unknown or disallowed binary platform key"),
        ("a4sx-windows-x64.tar.gz", "unknown or disallowed binary platform key"),
        ("README.txt", "unexpected artifact filename"),
    ],
)
def test_refuses_bad_artifact_names_and_unknown_keys(
    tmp_path: pathlib.Path, bad_name: str, expected_err: str
) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193")
    artifacts = tmp_path / "dist"
    _populate_shipped_artifacts(artifacts, repo)
    (artifacts / bad_name).write_bytes(b"bad-artifact-payload")

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    proc = _run_cli([
        "--repo", str(repo),
        "--out-dir", str(out_dir),
        "--artifacts-dir", str(artifacts),
    ])
    assert proc.returncode != 0
    assert expected_err in proc.stderr
    assert list(out_dir.iterdir()) == []


def test_refuses_partial_artifact_set(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193")
    artifacts = tmp_path / "dist"
    artifacts.mkdir()
    (artifacts / "a4sx-linux-x64.tar.gz").write_bytes(b"only-linux")

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    proc = _run_cli([
        "--repo", str(repo),
        "--out-dir", str(out_dir),
        "--artifacts-dir", str(artifacts),
    ])
    assert proc.returncode != 0
    assert "incomplete binary artifact set" in proc.stderr
    assert "macos-arm64" in proc.stderr
    assert list(out_dir.iterdir()) == []


def test_check_step_failure_kills_mutant_for_release_and_binaries(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prove that dropping the --check step for either release or binaries is caught."""
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193")
    artifacts = tmp_path / "dist"
    _populate_shipped_artifacts(artifacts, repo)

    def _make_check_failing_wrapper(wrapper_path: pathlib.Path, real_script: pathlib.Path) -> pathlib.Path:
        wrapper_path.write_text(
            textwrap.dedent(
                f"""\
                import subprocess, sys
                if "--check" in sys.argv:
                    sys.stderr.write("synthetic --check failure\\n")
                    sys.exit(1)
                sys.exit(subprocess.call([sys.executable, "-I", {str(real_script)!r}, *sys.argv[1:]]))
                """
            ),
            encoding="utf-8",
            newline="\n",
        )
        return wrapper_path

    # 1. Release --check fails after build passes -> must fail and write nothing to out_dir.
    rel_wrapper = _make_check_failing_wrapper(tmp_path / "rel_check_fail.py", ci_tool.RELEASE_MANIFEST_SCRIPT)
    out1 = tmp_path / "out_rel_check_fail"
    out1.mkdir()
    with monkeypatch.context() as m:
        m.setattr(ci_tool, "RELEASE_MANIFEST_SCRIPT", rel_wrapper)
        with pytest.raises(ci_tool.ManifestCIError, match=r"cli_release_manifest\.py --check failed"):
            ci_tool.run(repo=repo, out_dir=out1, artifacts_dir=artifacts)
    assert list(out1.iterdir()) == []

    # 2. Binaries --check fails after build passes -> must fail and write nothing to out_dir.
    bin_wrapper = _make_check_failing_wrapper(tmp_path / "bin_check_fail.py", ci_tool.BINARIES_MANIFEST_SCRIPT)
    out2 = tmp_path / "out_bin_check_fail"
    out2.mkdir()
    with monkeypatch.context() as m:
        m.setattr(ci_tool, "BINARIES_MANIFEST_SCRIPT", bin_wrapper)
        with pytest.raises(ci_tool.ManifestCIError, match=r"cli_binaries_manifest\.py --check failed"):
            ci_tool.run(repo=repo, out_dir=out2, artifacts_dir=artifacts)
    assert list(out2.iterdir()) == []


def test_refuses_handoff_out_trailing_slash_or_existing_dir(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193")

    existing_dir = tmp_path / "existing_dir"
    existing_dir.mkdir()

    for bad_arg in (str(tmp_path / "h") + "/", str(tmp_path / "h") + "\\", str(existing_dir)):
        proc = _run_cli([
            "--repo", str(repo),
            "--out-dir", str(tmp_path / "out_unused"),
            "--handoff-out", bad_arg,
        ])
        assert proc.returncode != 0
        assert "--handoff-out" in proc.stderr


def test_refuses_malformed_version_and_regression(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path / "r1", version="0.59.192")
    _commit_cli(repo, version="0.59.193-rc1")
    proc = _run_cli(["--repo", str(repo)])
    assert proc.returncode != 0
    assert "malformed semver" in proc.stderr

    repo2 = _init_repo(tmp_path / "r2", version="0.59.193")
    _commit_cli(repo2, version="0.59.192")
    proc2 = _run_cli(["--repo", str(repo2)])
    assert proc2.returncode != 0
    assert "version regression" in proc2.stderr


def test_refuses_missing_amdx_or_ipc_proxy(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path / "r1", version="0.59.192")
    _git(repo, "rm", "-q", "cli/amdx.py")
    _git(repo, "commit", "-q", "-m", "remove amdx.py")
    _set_origin_develop(repo, "HEAD")
    proc = _run_cli(["--repo", str(repo)])
    assert proc.returncode != 0
    assert "missing 'cli/amdx.py'" in proc.stderr

    repo2 = _init_repo(tmp_path / "r2", version="0.59.192")
    _commit_cli(repo2, version="0.59.193")
    _git(repo2, "rm", "-q", "cli/ipc_proxy.py")
    _git(repo2, "commit", "-q", "-m", "remove ipc_proxy.py")
    _set_origin_develop(repo2, "HEAD")
    proc2 = _run_cli(["--repo", str(repo2), "--base", "HEAD~2", "--head", "HEAD"])
    assert proc2.returncode != 0
    assert "missing 'cli/ipc_proxy.py'" in proc2.stderr


def test_refuses_dirty_worktree_unless_allowed(tmp_path: pathlib.Path) -> None:
    repo = _init_repo(tmp_path, version="0.59.192")
    _commit_cli(repo, version="0.59.193")
    amdx_path = repo / "cli" / "amdx.py"
    amdx_path.write_bytes(amdx_path.read_bytes() + b"\n# dirty\n")

    proc = _run_cli(["--repo", str(repo), "--out-dir", str(tmp_path / "out1")])
    assert proc.returncode != 0
    assert "working tree is not clean" in proc.stderr

    proc_ok = _run_cli([
        "--repo", str(repo),
        "--out-dir", str(tmp_path / "out2"),
        "--allow-dirty",
    ])
    assert proc_ok.returncode == 0, proc_ok.stderr
    assert json.loads(proc_ok.stdout)["status"] == "awaiting_signature"


def test_resolve_handoff_paths_variants(tmp_path: pathlib.Path) -> None:
    assert ci_tool.resolve_handoff_paths(str(tmp_path / "h.json")) == (tmp_path / "h.json", tmp_path / "h.md")
    assert ci_tool.resolve_handoff_paths(str(tmp_path / "h.md")) == (tmp_path / "h.json", tmp_path / "h.md")
    assert ci_tool.resolve_handoff_paths(str(tmp_path / "h")) == (tmp_path / "h.json", tmp_path / "h.md")
    d = tmp_path / "dir"
    d.mkdir()
    for bad in (str(tmp_path / "h") + "/", str(tmp_path / "h") + "\\", str(d)):
        with pytest.raises(ci_tool.ManifestCIError):
            ci_tool.resolve_handoff_paths(bad)
