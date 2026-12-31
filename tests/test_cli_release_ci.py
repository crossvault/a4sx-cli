"""Unit and structural security tests for the verify-only CLI release-manifest workflow.

Pure standard library (+ system openssl for ephemeral 2048-bit RSA test keys) so these
tests run cleanly under both `python -I tests/test_cli_release_ci.py -v` (in CI, with
zero third-party installs) and `pytest`.
"""
from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[1]
CI_TOOL = REPO / "tools" / "cli_release_ci.py"
WORKFLOW = REPO / ".github" / "workflows" / "cli-release-manifests.yml"
MAIN_CI_WORKFLOW = REPO / ".github" / "workflows" / "ci.yml"

_SECRET_RX = re.compile(r"secrets\s*(\.|\[)|toJSON\s*\(\s*secrets", re.I)
_PINNED_ACTION_WITH_VER_RX = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}\s+#\s+v[0-9]+\.[0-9]+\.[0-9]+$"
)
_SIG_DOMAIN = b"a4sx-cli-release/v1\n"
_BINARIES_SIG_DOMAIN = b"a4sx-cli-binaries/v1\n"


def _load_ci_tool():
    spec = importlib.util.spec_from_file_location("_test_cli_release_ci", CI_TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_test_rsa_keypair(tmp_dir: pathlib.Path, name: str = "test.pem") -> tuple[pathlib.Path, dict]:
    key_path = tmp_dir / name
    subprocess.run(
        [
            "openssl", "genpkey", "-algorithm", "RSA",
            "-pkeyopt", "rsa_keygen_bits:2048",
            "-pkeyopt", "rsa_keygen_pubexp:65537",
            "-out", str(key_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    mod_out = subprocess.run(
        ["openssl", "rsa", "-in", str(key_path), "-modulus", "-noout"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if not mod_out.startswith("Modulus="):
        raise RuntimeError(f"unexpected openssl modulus output: {mod_out!r}")
    n_bytes = bytes.fromhex(mod_out.split("=", 1)[1])
    pub_jwk = {
        "kty": "RSA",
        "alg": "RS256",
        "n": base64.urlsafe_b64encode(n_bytes).rstrip(b"=").decode("ascii"),
        "e": "AQAB",
        "test": True,
    }
    return key_path, pub_jwk


def _sign_bytes_rs256(key_path: pathlib.Path, payload: bytes) -> str:
    res = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(key_path)],
        input=payload,
        check=True,
        capture_output=True,
    )
    return base64.urlsafe_b64encode(res.stdout).rstrip(b"=").decode("ascii")


def _canonical_json(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _git(repo: pathlib.Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = dict(os.environ)
    merged.setdefault("GIT_AUTHOR_NAME", "Test User")
    merged.setdefault("GIT_AUTHOR_EMAIL", "test@example.com")
    merged.setdefault("GIT_COMMITTER_NAME", "Test User")
    merged.setdefault("GIT_COMMITTER_EMAIL", "test@example.com")
    if env:
        merged.update(env)
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        env=merged,
        text=True,
        capture_output=True,
        check=True,
    )


def _inject_key_into_literal(amdx_text: str, key_id: str, pub_jwk: dict) -> str:
    marker = "TRUSTED_RELEASE_KEYS = {"
    idx = amdx_text.index(marker)
    insert_at = idx + len(marker)
    return amdx_text[:insert_at] + f"\n    {key_id!r}: {pub_jwk!r}," + amdx_text[insert_at:]


def _write_signed_release_files(
    repo: pathlib.Path,
    *,
    key_path: pathlib.Path,
    key_id: str,
    version: str,
    issued_at: str,
    include_binaries: bool,
) -> tuple[bytes, bytes | None]:
    amdx_sha = hashlib.sha256((repo / "cli" / "amdx.py").read_bytes()).hexdigest()
    ipc_sha = hashlib.sha256((repo / "cli" / "ipc_proxy.py").read_bytes()).hexdigest()
    rel_obj = {
        "alg": "RS256",
        "files": {"amdx.py": amdx_sha, "ipc_proxy.py": ipc_sha},
        "ipc_proxy_sha": ipc_sha,
        "issued_at": issued_at,
        "key_id": key_id,
        "version": version,
    }
    rel_raw = _canonical_json(rel_obj)
    (repo / "cli" / "a4sx-cli-release.json").write_bytes(rel_raw)
    (repo / "cli" / "a4sx-cli-release.json.sig").write_text(
        _sign_bytes_rs256(key_path, _SIG_DOMAIN + rel_raw) + "\n", encoding="ascii"
    )
    bin_raw: bytes | None = None
    if include_binaries:
        bin_obj = {
            "alg": "RS256",
            "binaries": {
                "linux-x64": {
                    "sha256": hashlib.sha256(b"linux-x64-payload").hexdigest(),
                    "size": len(b"linux-x64-payload"),
                    "url_path": f"/cli/{version}/a4sx-linux-x64.tar.gz",
                },
                "macos-arm64": {
                    "sha256": hashlib.sha256(b"macos-arm64-payload").hexdigest(),
                    "size": len(b"macos-arm64-payload"),
                    "url_path": f"/cli/{version}/a4sx-macos-arm64.tar.gz",
                },
            },
            "issued_at": issued_at,
            "key_id": key_id,
            "release_manifest_sha256": hashlib.sha256(rel_raw).hexdigest(),
            "version": version,
        }
        bin_raw = _canonical_json(bin_obj)
        (repo / "cli" / "a4sx-cli-binaries.json").write_bytes(bin_raw)
        (repo / "cli" / "a4sx-cli-binaries.json.sig").write_text(
            _sign_bytes_rs256(key_path, _BINARIES_SIG_DOMAIN + bin_raw) + "\n", encoding="ascii"
        )
    return rel_raw, bin_raw


def _build_signed_mini_repo(
    tmp_dir: pathlib.Path,
    *,
    key_path: pathlib.Path,
    pub_jwk: dict,
    key_id: str = "test-key-ci",
    prev_version: str = "0.59.191",
    version: str = "0.59.192",
    issued_at: str = "2026-12-19T09:15:11Z",
    include_binaries: bool = True,
) -> tuple[pathlib.Path, str, str]:
    """Create a 2-commit git repo on `main`: baseline prior commit + signed sync commit.

    Returns (repo_path, sync_commit_sha, prior_commit_sha).
    """
    repo = tmp_dir / "mini-repo"
    (repo / "cli").mkdir(parents=True)

    ipc_bytes = b"# dummy ipc_proxy for verify-only tests\n"
    (repo / "cli" / "ipc_proxy.py").write_bytes(ipc_bytes)
    ipc_sha = hashlib.sha256(ipc_bytes).hexdigest()

    base_amdx = (REPO / "cli" / "amdx.py").read_text("utf-8")
    base_amdx = re.sub(r'^IPC_PROXY_SHA\s*=\s*"[0-9a-f]{64}"', f'IPC_PROXY_SHA = "{ipc_sha}"', base_amdx, count=1, flags=re.M)
    base_amdx = _inject_key_into_literal(base_amdx, key_id, pub_jwk)

    # Prior baseline commit on main (holds the trusted TRUSTED_RELEASE_KEYS before the push)
    prev_amdx = re.sub(r'^__version__\s*=\s*"[^"]+"', f'__version__ = "{prev_version}"', base_amdx, count=1, flags=re.M)
    (repo / "cli" / "amdx.py").write_text(prev_amdx, "utf-8")
    _git(repo, "init", "-b", "main")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", f"cli: sync {prev_version}")
    prior_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

    # Sync commit on main (same TRUSTED_RELEASE_KEYS, bumped version + signed manifests)
    next_amdx = re.sub(r'^__version__\s*=\s*"[^"]+"', f'__version__ = "{version}"', base_amdx, count=1, flags=re.M)
    (repo / "cli" / "amdx.py").write_text(next_amdx, "utf-8")
    _write_signed_release_files(
        repo,
        key_path=key_path,
        key_id=key_id,
        version=version,
        issued_at=issued_at,
        include_binaries=include_binaries,
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", f"cli: sync {version}")
    sync_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
    return repo, sync_sha, prior_sha


def _extract_yaml_block(text: str, header_prefix: str) -> str:
    """Extract a top-level or indented YAML block starting at header_prefix until a sibling/outdent."""
    lines = text.splitlines()
    start = None
    base_indent = 0
    for i, line in enumerate(lines):
        stripped = line.lstrip(" ")
        if stripped.startswith(header_prefix):
            start = i
            base_indent = len(line) - len(stripped)
            break
    if start is None:
        return ""
    out = [lines[start]]
    for line in lines[start + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            out.append(line)
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= base_indent:
            break
        out.append(line)
    return "\n".join(out)


class TestCliReleaseVerifyOnly(unittest.TestCase):
    def test_verify_commit_signed_release_and_binaries_pair(self):
        ci = _load_ci_tool()
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            key_path, pub_jwk = _make_test_rsa_keypair(tmp)
            repo, sha, prior_sha = _build_signed_mini_repo(
                tmp, key_path=key_path, pub_jwk=pub_jwk, include_binaries=True
            )
            summary_path = tmp / "summary.md"

            info = ci.verify_commit(
                repo, commit=sha, base_ref="main", keys_base_ref=prior_sha, summary_out=summary_path
            )
            self.assertTrue(info["verified"])
            self.assertEqual(info["version"], "0.59.192")
            self.assertEqual(info["issued_at"], "2026-12-19T09:15:11Z")
            self.assertEqual(info["keys_base_sha"], prior_sha)
            self.assertTrue(info["binaries_verified"])
            self.assertEqual(info["binary_keys"], ["linux-x64", "macos-arm64"])
            summary = summary_path.read_text("utf-8")
            self.assertIn("CLI 0.59.192", summary)
            self.assertIn(prior_sha, summary)
            self.assertIn(info["release_manifest_sha256"], summary)
            self.assertIn(info["binaries_manifest_sha256"], summary)

            # Default keys_base_ref (None / all-zeros) falls back to ^1 == prior_sha when no earlier .sig exists
            info_default = ci.verify_commit(repo, commit=sha, base_ref="main", keys_base_ref="0" * 40)
            self.assertEqual(info_default["keys_base_sha"], prior_sha)

    def test_verify_commit_release_only_without_binaries(self):
        ci = _load_ci_tool()
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            key_path, pub_jwk = _make_test_rsa_keypair(tmp)
            repo, sha, prior_sha = _build_signed_mini_repo(
                tmp, key_path=key_path, pub_jwk=pub_jwk, include_binaries=False
            )

            info = ci.verify_commit(repo, commit=sha, base_ref="main", keys_base_ref=prior_sha)
            self.assertTrue(info["verified"])
            self.assertFalse(info["binaries_verified"])
            self.assertEqual(info["binary_keys"], [])

    def test_commit_cannot_authorize_its_own_key_change(self):
        """A pushed commit that adds a new key, re-hashes amdx.py, and re-signs with that key MUST FAIL."""
        ci = _load_ci_tool()
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            key_path, pub_jwk = _make_test_rsa_keypair(tmp, "orig.pem")
            new_key_path, new_pub_jwk = _make_test_rsa_keypair(tmp, "new.pem")
            repo, c1_sha, _c0_sha = _build_signed_mini_repo(
                tmp, key_path=key_path, pub_jwk=pub_jwk, version="0.59.192", include_binaries=False
            )

            p = repo / "cli" / "amdx.py"
            text = _inject_key_into_literal(p.read_text("utf-8"), "new-key-self-auth", new_pub_jwk)
            text = re.sub(r'^__version__\s*=\s*"[^"]+"', '__version__ = "0.59.193"', text, count=1, flags=re.M)
            p.write_text(text, "utf-8")
            _write_signed_release_files(
                repo,
                key_path=new_key_path,
                key_id="new-key-self-auth",
                version="0.59.193",
                issued_at="2026-12-19T10:00:00Z",
                include_binaries=False,
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "cli: sync 0.59.193 with self-added key")
            c2_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            with self.assertRaisesRegex(SystemExit, "release key change detected.*confirmation by hand"):
                ci.verify_commit(repo, commit=c2_sha, base_ref="main", keys_base_ref=c1_sha)

            with self.assertRaisesRegex(SystemExit, "release key change detected.*confirmation by hand"):
                ci.verify_commit(repo, commit=c2_sha, base_ref="main")

            proc = subprocess.run(
                [
                    sys.executable, "-I", str(CI_TOOL), "verify-commit",
                    "--repo", str(repo),
                    "--base-ref", "main",
                    "--commit", c2_sha,
                    "--keys-base-ref", c1_sha,
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("release key change detected", proc.stderr)

            with self.assertRaisesRegex(SystemExit, "refusing self-comparison"):
                ci.verify_commit(repo, commit=c2_sha, base_ref="main", keys_base_ref=c2_sha)

    def test_two_commit_dispatch_catches_key_added_before_signing(self):
        """Two-commit dispatch: A adds attacker key without touching .sig, B signs with it; dispatch on B compares against P -> FAIL."""
        ci = _load_ci_tool()
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            orig_key, orig_jwk = _make_test_rsa_keypair(tmp, "orig.pem")
            atk_key, atk_jwk = _make_test_rsa_keypair(tmp, "atk.pem")
            repo, p_sha, _c0 = _build_signed_mini_repo(
                tmp, key_path=orig_key, pub_jwk=orig_jwk, version="0.59.192", include_binaries=False
            )

            # Commit A: adds attacker key to cli/amdx.py WITHOUT touching cli/a4sx-cli-release.json.sig
            p = repo / "cli" / "amdx.py"
            text = _inject_key_into_literal(p.read_text("utf-8"), "atk-two-commit", atk_jwk)
            text = re.sub(r'^__version__\s*=\s*"[^"]+"', '__version__ = "0.59.193"', text, count=1, flags=re.M)
            p.write_text(text, "utf-8")
            _git(repo, "add", "cli/amdx.py")
            _git(repo, "commit", "-m", "commit A: add attacker key only")
            a_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # Commit B (child of A): re-hashes amdx.py and validly signs with attacker key
            _write_signed_release_files(
                repo,
                key_path=atk_key,
                key_id="atk-two-commit",
                version="0.59.193",
                issued_at="2026-12-19T10:05:00Z",
                include_binaries=False,
            )
            _git(repo, "add", "cli/a4sx-cli-release.json", "cli/a4sx-cli-release.json.sig")
            _git(repo, "commit", "-m", "commit B: sign with attacker key")
            b_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # validate_commit resolves P == p_sha (NOT a_sha!)
            val = ci.validate_commit(repo, commit=b_sha, base_ref="main")
            self.assertEqual(val["keys_base_sha"], p_sha)
            self.assertNotEqual(val["keys_base_sha"], a_sha)

            # workflow_dispatch on B (keys_base_ref=None) MUST FAIL against P
            with self.assertRaisesRegex(SystemExit, f"release key change detected.*{p_sha}"):
                ci.verify_commit(repo, commit=b_sha, base_ref="main")

            proc = subprocess.run(
                [sys.executable, "-I", str(CI_TOOL), "verify-commit", "--repo", str(repo), "--base-ref", "main", "--commit", b_sha],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("release key change detected", proc.stderr)

    def test_skip_ci_split_on_push_caught_by_prior_sig_ancestor(self):
        """[skip ci] split: A adds attacker key without .sig, B touches .sig with before=A -> push check checks BOTH before and P -> FAIL."""
        ci = _load_ci_tool()
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            orig_key, orig_jwk = _make_test_rsa_keypair(tmp, "orig.pem")
            atk_key, atk_jwk = _make_test_rsa_keypair(tmp, "atk.pem")
            repo, p_sha, _c0 = _build_signed_mini_repo(
                tmp, key_path=orig_key, pub_jwk=orig_jwk, version="0.59.192", include_binaries=False
            )

            # Commit A pushed with [skip ci]: adds attacker key without touching .sig
            p = repo / "cli" / "amdx.py"
            text = _inject_key_into_literal(p.read_text("utf-8"), "atk-skip-ci", atk_jwk)
            text = re.sub(r'^__version__\s*=\s*"[^"]+"', '__version__ = "0.59.193"', text, count=1, flags=re.M)
            p.write_text(text, "utf-8")
            _git(repo, "add", "cli/amdx.py")
            _git(repo, "commit", "-m", "chore: prep [skip ci]")
            a_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # Commit B pushed afterwards (github.event.before == a_sha): signs with attacker key
            _write_signed_release_files(
                repo,
                key_path=atk_key,
                key_id="atk-skip-ci",
                version="0.59.193",
                issued_at="2026-12-19T10:10:00Z",
                include_binaries=False,
            )
            _git(repo, "add", "cli/a4sx-cli-release.json", "cli/a4sx-cli-release.json.sig")
            _git(repo, "commit", "-m", "cli: sync 0.59.193")
            b_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # Push check receives keys_base_ref=a_sha (github.event.before), MUST STILL check P=p_sha and FAIL!
            val = ci.validate_commit(repo, commit=b_sha, base_ref="main", keys_base_ref=a_sha)
            self.assertIn(p_sha, val["keys_base_shas"])
            self.assertIn(a_sha, val["keys_base_shas"])

            with self.assertRaisesRegex(SystemExit, f"release key change detected.*{p_sha}"):
                ci.verify_commit(repo, commit=b_sha, base_ref="main", keys_base_ref=a_sha)

            proc = subprocess.run(
                [
                    sys.executable, "-I", str(CI_TOOL), "verify-commit",
                    "--repo", str(repo),
                    "--base-ref", "main",
                    "--commit", b_sha,
                    "--keys-base-ref", a_sha,
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("release key change detected", proc.stderr)

    def test_reversed_merge_order_on_dispatch_caught(self):
        """Reversed merge commit (^1 = attacker commit A, ^2 = clean P) on dispatch MUST FAIL whether or not A touched .sig."""
        ci = _load_ci_tool()
        for attacker_touches_sig in (False, True):
            with self.subTest(attacker_touches_sig=attacker_touches_sig):
                with tempfile.TemporaryDirectory() as td:
                    tmp = pathlib.Path(td)
                    orig_key, orig_jwk = _make_test_rsa_keypair(tmp, "orig.pem")
                    atk_key, atk_jwk = _make_test_rsa_keypair(tmp, "atk.pem")
                    repo, p_sha, _c0 = _build_signed_mini_repo(
                        tmp, key_path=orig_key, pub_jwk=orig_jwk, version="0.59.192", include_binaries=False
                    )

                    # Clean advance on main (keeps orig keys)
                    (repo / "CLEAN.txt").write_text("clean commit on main\n", "utf-8")
                    _git(repo, "add", "CLEAN.txt")
                    _git(repo, "commit", "-m", "clean non-cli commit on main")
                    clean_main_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

                    # Attacker branch off p_sha: commit A adds attacker key (with newer timestamp)
                    _git(repo, "checkout", "-b", "attacker-pr", p_sha)
                    p = repo / "cli" / "amdx.py"
                    text = _inject_key_into_literal(p.read_text("utf-8"), "atk-rev-merge", atk_jwk)
                    text = re.sub(r'^__version__\s*=\s*"[^"]+"', '__version__ = "0.59.193"', text, count=1, flags=re.M)
                    p.write_text(text, "utf-8")
                    if attacker_touches_sig:
                        _write_signed_release_files(
                            repo,
                            key_path=atk_key,
                            key_id="atk-rev-merge",
                            version="0.59.193",
                            issued_at="2026-12-19T10:15:00Z",
                            include_binaries=False,
                        )
                    _git(repo, "add", ".")
                    future_env = {"GIT_AUTHOR_DATE": "1800000000 +0000", "GIT_COMMITTER_DATE": "1800000000 +0000"}
                    _git(repo, "commit", "-m", "attacker commit A", env=future_env)
                    a_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

                    # Reversed merge commit M on attacker-pr merging clean_main_sha: ^1 = A, ^2 = clean_main_sha
                    _git(repo, "merge", "--no-commit", "--no-ff", clean_main_sha)
                    _write_signed_release_files(
                        repo,
                        key_path=atk_key,
                        key_id="atk-rev-merge",
                        version="0.59.193",
                        issued_at="2026-12-19T10:20:00Z",
                        include_binaries=False,
                    )
                    _git(repo, "add", ".")
                    _git(repo, "commit", "-m", "reversed merge commit M")
                    m_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
                    # Fast-forward main to M
                    _git(repo, "checkout", "main")
                    _git(repo, "merge", "--ff-only", m_sha)

                    # Confirm reversed parent order: ^1 == a_sha, ^2 == clean_main_sha
                    parents = _git(repo, "rev-list", "--parents", "-n", "1", m_sha).stdout.strip().split()[1:]
                    self.assertEqual(parents, [a_sha, clean_main_sha])

                    # workflow_dispatch on M MUST FAIL against p_sha!
                    with self.assertRaisesRegex(SystemExit, f"release key change detected.*{p_sha}"):
                        ci.verify_commit(repo, commit=m_sha, base_ref="main")

    def test_rejects_bad_sha_format_and_non_ancestor_commits(self):
        ci = _load_ci_tool()
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            key_path, pub_jwk = _make_test_rsa_keypair(tmp)
            repo, sync_sha, _prior_sha = _build_signed_mini_repo(
                tmp, key_path=key_path, pub_jwk=pub_jwk, include_binaries=False
            )

            for bad in ("", "main", "deadbeef", "A" * 40, "g" * 40, "0" * 39, "0" * 40 + ";id"):
                with self.assertRaisesRegex(SystemExit, "invalid commit SHA"):
                    ci.validate_commit(repo, commit=bad, base_ref="main")

            for bad_kb in ("main", "HEAD", "deadbeef", "A" * 40, "0" * 40 + ";id"):
                with self.assertRaisesRegex(SystemExit, "invalid keys-base-ref"):
                    ci.validate_commit(repo, commit=sync_sha, base_ref="main", keys_base_ref=bad_kb)

            _git(repo, "checkout", "-b", "side-branch")
            (repo / "SIDE.txt").write_text("unmerged\n", "utf-8")
            _git(repo, "add", "SIDE.txt")
            _git(repo, "commit", "-m", "unmerged commit")
            side_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
            with self.assertRaisesRegex(SystemExit, "not an ancestor of main"):
                ci.validate_commit(repo, commit=side_sha, base_ref="main")
            with self.assertRaisesRegex(SystemExit, "not an ancestor of main"):
                ci.verify_commit(repo, commit=side_sha, base_ref="main")
            with self.assertRaisesRegex(SystemExit, "not a strict ancestor"):
                ci.validate_commit(repo, commit=sync_sha, base_ref="main", keys_base_ref=side_sha)

    def test_rejects_tampered_manifest_and_stale_ipc_proxy_sha(self):
        ci = _load_ci_tool()
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            key_path, pub_jwk = _make_test_rsa_keypair(tmp)
            repo, sync_sha, prior_sha = _build_signed_mini_repo(
                tmp, key_path=key_path, pub_jwk=pub_jwk, include_binaries=False
            )

            (repo / "cli" / "ipc_proxy.py").write_bytes(b"# dirty\n")
            with self.assertRaisesRegex(SystemExit, "tracked modifications"):
                ci.verify_commit(repo, commit=sync_sha, base_ref="main", keys_base_ref=prior_sha)
            _git(repo, "checkout", "--", "cli/ipc_proxy.py")

            rel_p = repo / "cli" / "a4sx-cli-release.json"
            rel_obj = json.loads(rel_p.read_text("ascii"))
            rel_obj["issued_at"] = "2026-12-19T09:15:12Z"
            rel_p.write_bytes(_canonical_json(rel_obj))
            _git(repo, "add", "cli/a4sx-cli-release.json")
            _git(repo, "commit", "-m", "tamper manifest")
            tampered_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
            with self.assertRaisesRegex(SystemExit, "RS256 verification"):
                ci.verify_commit(repo, commit=tampered_sha, base_ref="main", keys_base_ref=prior_sha)

            _git(repo, "reset", "--hard", "HEAD~1")
            (repo / "cli" / "ipc_proxy.py").write_bytes(b"# tampered ipc_proxy\n")
            _git(repo, "add", "cli/ipc_proxy.py")
            _git(repo, "commit", "-m", "tamper ipc_proxy")
            stale_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
            with self.assertRaisesRegex(SystemExit, "IPC_PROXY_SHA pin mismatch"):
                ci.verify_commit(repo, commit=stale_sha, base_ref="main", keys_base_ref=prior_sha)

    def test_rejects_bad_signature_and_defense_in_depth_rs256(self):
        ci = _load_ci_tool()
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            key_path, pub_jwk = _make_test_rsa_keypair(tmp, "k1.pem")
            other_key, other_jwk = _make_test_rsa_keypair(tmp, "k2.pem")

            msg = b"a4sx-cli-release/v1\n{}"
            sig = _sign_bytes_rs256(key_path, msg)
            self.assertTrue(ci._rs256_verify_jwk(pub_jwk, msg, sig))
            self.assertFalse(ci._rs256_verify_jwk(pub_jwk, msg + b"x", sig))
            self.assertFalse(ci._rs256_verify_jwk(other_jwk, msg, sig))
            self.assertFalse(ci._rs256_verify_jwk(pub_jwk, msg, base64.urlsafe_b64encode(b"short").rstrip(b"=").decode("ascii")))

            repo, _sha, prior_sha = _build_signed_mini_repo(
                tmp, key_path=key_path, pub_jwk=pub_jwk, include_binaries=False
            )
            rel_raw = (repo / "cli" / "a4sx-cli-release.json").read_bytes()
            (repo / "cli" / "a4sx-cli-release.json.sig").write_text(
                _sign_bytes_rs256(other_key, _SIG_DOMAIN + rel_raw) + "\n", encoding="ascii"
            )
            _git(repo, "add", "cli/a4sx-cli-release.json.sig")
            _git(repo, "commit", "-m", "wrong key signature")
            bad_sig_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            with self.assertRaisesRegex(SystemExit, "RS256 verification"):
                ci.verify_commit(repo, commit=bad_sig_sha, base_ref="main", keys_base_ref=prior_sha)

            with mock.patch.object(ci, "_rs256_verify_jwk", return_value=True):
                with self.assertRaisesRegex(SystemExit, "release-manifest --verify-sig failed"):
                    ci.verify_commit(repo, commit=bad_sig_sha, base_ref="main", keys_base_ref=prior_sha)

            real_run = ci._run

            def stub_verify_sig(cmd, **kwargs):
                if "--verify-sig" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                return real_run(cmd, **kwargs)

            with mock.patch.object(ci, "_run", side_effect=stub_verify_sig):
                with self.assertRaisesRegex(SystemExit, "RS256 verification"):
                    ci.verify_commit(repo, commit=bad_sig_sha, base_ref="main", keys_base_ref=prior_sha)

    def test_rejects_mismatched_binaries_binding_bad_binaries_sig_and_half_pair(self):
        ci = _load_ci_tool()
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            key_path, pub_jwk = _make_test_rsa_keypair(tmp, "k1.pem")
            other_key, _ = _make_test_rsa_keypair(tmp, "k2.pem")
            repo, _sha, prior_sha = _build_signed_mini_repo(
                tmp, key_path=key_path, pub_jwk=pub_jwk, include_binaries=True
            )

            bin_p = repo / "cli" / "a4sx-cli-binaries.json"
            bin_sig_p = repo / "cli" / "a4sx-cli-binaries.json.sig"
            bin_obj = json.loads(bin_p.read_text("ascii"))
            bin_obj["release_manifest_sha256"] = "0" * 64
            bad_bin_raw = _canonical_json(bin_obj)
            bin_p.write_bytes(bad_bin_raw)
            bin_sig_p.write_text(_sign_bytes_rs256(key_path, _BINARIES_SIG_DOMAIN + bad_bin_raw) + "\n", encoding="ascii")
            _git(repo, "add", "cli/a4sx-cli-binaries.json", "cli/a4sx-cli-binaries.json.sig")
            _git(repo, "commit", "-m", "wrong release_manifest_sha256 binding")
            bad_bind_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
            with self.assertRaisesRegex(SystemExit, "binding mismatch"):
                ci.verify_commit(repo, commit=bad_bind_sha, base_ref="main", keys_base_ref=prior_sha)

            _git(repo, "reset", "--hard", "HEAD~1")
            good_bin_raw = bin_p.read_bytes()
            bin_sig_p.write_text(_sign_bytes_rs256(other_key, _BINARIES_SIG_DOMAIN + good_bin_raw) + "\n", encoding="ascii")
            _git(repo, "add", "cli/a4sx-cli-binaries.json.sig")
            _git(repo, "commit", "-m", "bad binaries signature")
            bad_bsig_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
            with self.assertRaisesRegex(SystemExit, "binaries signature failed RS256 verification"):
                ci.verify_commit(repo, commit=bad_bsig_sha, base_ref="main", keys_base_ref=prior_sha)

            _git(repo, "reset", "--hard", "HEAD~1")
            bin_sig_p.unlink()
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "drop binaries sig")
            half_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
            with self.assertRaisesRegex(SystemExit, "incomplete binaries manifest pair"):
                ci.verify_commit(repo, commit=half_sha, base_ref="main", keys_base_ref=prior_sha)

    def test_rejects_all_trusted_release_keys_ast_mutations(self):
        ci = _load_ci_tool()
        base = 'TRUSTED_RELEASE_KEYS = {"k1": {"kty": "RSA", "alg": "RS256", "n": "AA", "e": "AQAB"}}\n'
        self.assertEqual(set(ci._extract_trusted_keys_ast(base, "clean.py").keys()), {"k1"})

        readonly = base + 'x = TRUSTED_RELEASE_KEYS.get("k1")\nfor k, v in TRUSTED_RELEASE_KEYS.items(): pass\n'
        self.assertEqual(set(ci._extract_trusted_keys_ast(readonly, "ro.py").keys()), {"k1"})

        bad_snippets = [
            base + 'TRUSTED_RELEASE_KEYS.update({"k2": {}})\n',
            base + 'TRUSTED_RELEASE_KEYS |= {"k2": {}}\n',
            base + 'if True:\n    TRUSTED_RELEASE_KEYS = {"k2": {}}\n',
            base + 'del TRUSTED_RELEASE_KEYS["k1"]\n',
            base + 'TRUSTED_RELEASE_KEYS["k2"] = {}\n',
            base + 'TRUSTED_RELEASE_KEYS.pop("k1")\n',
            base + 'TRUSTED_RELEASE_KEYS.setdefault("k2", {})\n',
            base + 'TRUSTED_RELEASE_KEYS.clear()\n',
            base + 'TRUSTED_RELEASE_KEYS = {"k2": {}}\n',
            'TRUSTED_RELEASE_KEYS: dict = {"k1": {}}\n',
            'TRUSTED_RELEASE_KEYS = {}\n',
        ]
        for snippet in bad_snippets:
            with self.assertRaises(SystemExit):
                ci._extract_trusted_keys_ast(snippet, "mutated.py")

    def test_verify_real_repo_signed_pair(self):
        """Verify the repository's real signed manifests against its prior strict ancestors."""
        if not (REPO / "cli" / "a4sx-cli-release.json").is_file():
            self.skipTest("no signed cli/a4sx-cli-release.json on HEAD")
        parent_res = subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "--verify", "HEAD^1^{commit}"],
            text=True,
            capture_output=True,
            check=False,
        )
        if parent_res.returncode != 0:
            self.skipTest("shallow checkout without HEAD^1")
        parent_sha = parent_res.stdout.strip()
        prior_amdx = subprocess.run(
            ["git", "-C", str(REPO), "cat-file", "-e", f"{parent_sha}:cli/amdx.py"],
            text=True,
            capture_output=True,
            check=False,
        )
        if prior_amdx.returncode != 0:
            self.skipTest("HEAD^1 does not contain cli/amdx.py")
        head_sha = subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "--verify", "HEAD^{commit}"],
            text=True,
            capture_output=True,
            check=True,
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "-C", str(REPO), "status", "--porcelain", "--untracked-files=no"],
            text=True,
            capture_output=True,
            check=True,
        ).stdout.strip()
        if dirty:
            self.skipTest("working tree has tracked modifications")

        # main is ahead of the last release most of the time; cli-release-manifests.yml checks the commit of each release tag
        signed = json.loads((REPO / "cli" / "a4sx-cli-release.json").read_text("utf-8"))["files"]
        if any(hashlib.sha256((REPO / "cli" / n).read_bytes()).hexdigest() != h for n, h in signed.items()):
            self.skipTest("cli/ has changed since the last signed release")

        ci = _load_ci_tool()
        info = ci.verify_commit(REPO, commit=head_sha, base_ref=head_sha, keys_base_ref=parent_sha)
        self.assertTrue(info["verified"])
        self.assertIn(parent_sha, info["keys_base_shas"])
        if (REPO / "cli" / "a4sx-cli-binaries.json").is_file():
            self.assertTrue(info["binaries_verified"])

    def test_workflow_structural_security_verify_only(self):
        text = WORKFLOW.read_text("utf-8")
        non_comment_lines = [l for l in text.splitlines() if not l.lstrip().startswith("#")]
        non_comment = "\n".join(non_comment_lines)

        self.assertIsNone(_SECRET_RX.search(non_comment), "workflow must not reference secret contexts")
        for forbidden in (
            "contents: write",
            "pull-requests:",
            "persist-credentials: true",
            "upload-artifact",
            "download-artifact",
            "push-pair-branch",
            "prepare-pair-branch",
            "build-unsigned",
            "intake-signed",
            "A4SX_RELEASE_KEY",
            "A4SX_RELEASE_SIGN",
            "git push",
            "git commit",
            "pip install",
            "sudo",
            "gh pr create",
        ):
            self.assertNotIn(forbidden, non_comment, f"verify-only workflow must not contain {forbidden!r}")

        on_block = _extract_yaml_block(text, "on:")
        top_triggers = re.findall(r"^  ([a-z_]+):", on_block, re.M)
        self.assertEqual(set(top_triggers), {"push", "workflow_dispatch"})
        self.assertIn('tags: ["v[0-9]*"]', on_block)   # v* would match vscode-v* too
        self.assertNotIn("branches:", on_block)

        perm_blocks = re.findall(r"permissions:\s*\n\s+contents:\s*(\w+)", non_comment)
        self.assertGreaterEqual(len(perm_blocks), 2)
        self.assertTrue(all(p == "read" for p in perm_blocks))

        jobs_block = _extract_yaml_block(text, "jobs:")
        job_names = re.findall(r"^  ([a-z0-9_-]+):", jobs_block, re.M)
        self.assertEqual(job_names, ["verify-manifests"])
        self.assertIn("github.ref == 'refs/heads/main'", jobs_block)
        self.assertIn("runs-on: ubuntu-latest", jobs_block)

        self.assertIn("persist-credentials: false", jobs_block)
        self.assertIn("fetch-depth: 0", jobs_block)

        uses_lines = [m.group(1).strip() for m in re.finditer(r"^\s*-?\s*uses:\s*(.+)$", text, re.M)]
        self.assertGreaterEqual(len(uses_lines), 2)
        for u in uses_lines:
            self.assertRegex(u, _PINNED_ACTION_WITH_VER_RX, f"action pin missing full SHA or exact version tag: {u!r}")

        run_blocks = re.findall(r"run:\s*\|\n((?:[ \t]+.*\n?)*)", non_comment)
        self.assertGreaterEqual(len(run_blocks), 3)
        for rb in run_blocks:
            self.assertNotIn("${{", rb, "run block must not interpolate expressions directly")

        stage_idx = text.index('git show origin/main:tools/cli_release_ci.py > "$RUNNER_TEMP/cli_release_ci.py"')
        checkout_idx = text.index('git checkout --detach "$INPUT_COMMIT"')
        self.assertLess(stage_idx, checkout_idx)
        self.assertIn('python3 -I "$RUNNER_TEMP/cli_release_ci.py" validate-commit', text)
        self.assertIn('python3 -I "$RUNNER_TEMP/cli_release_ci.py" verify-commit', text)

        self.assertIn("^[0-9a-f]{40}$", text)
        self.assertIn('"$TAG" != "v$version"', text)

        try:
            import yaml  # type: ignore
        except ImportError:
            yaml = None
        if yaml is not None:
            wf = yaml.safe_load(text)
            on_cfg = wf.get("on") or wf.get(True)
            self.assertEqual(set(on_cfg.keys()), {"push", "workflow_dispatch"})
            self.assertEqual(on_cfg["push"], {"tags": ["v[0-9]*"]})
            self.assertEqual(wf["permissions"], {"contents": "read"})
            self.assertEqual(list(wf["jobs"].keys()), ["verify-manifests"])
            self.assertEqual(wf["jobs"]["verify-manifests"]["permissions"], {"contents": "read"})

        ci_src = CI_TOOL.read_text("utf-8")
        ci_tree = ast.parse(ci_src, filename=str(CI_TOOL))
        for node in ast.walk(ci_tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_git":
                if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                    self.assertNotIn(
                        node.args[1].value,
                        {"push", "commit", "add", "checkout", "switch", "reset", "branch", "tag", "merge", "rebase"},
                        f"verify-only tool must not run git {node.args[1].value}",
                    )
        for forbidden in ("BOT_NAME", "BOT_EMAIL", "prepare_pair_branch", "--force-with-lease"):
            self.assertNotIn(forbidden, ci_src)

        main_ci_text = MAIN_CI_WORKFLOW.read_text("utf-8")
        self.assertIn("tests/test_cli_release_ci.py", main_ci_text)
        rel_ci_job = _extract_yaml_block(main_ci_text, "release-ci-tests:")
        self.assertIn("runs-on: ubuntu-latest", rel_ci_job)
        self.assertIn("fetch-depth: 0", rel_ci_job)
        self.assertIn("persist-credentials: false", rel_ci_job)


if __name__ == "__main__":
    unittest.main()
