#!/usr/bin/env python3
"""Verify-only keyless CI helper for signed a4sx CLI release and binaries manifests.

Keyless and read-only by design — NO signing, NO manifest generation for upload,
NO git commits, and NO git pushes ever happen here.

Security invariants:
  - Target commit (when explicitly specified) MUST match ^[0-9a-f]{40}$ and MUST
    be an ancestor of --base-ref (default origin/main).
  - Working tree HEAD MUST equal the target commit with zero tracked modifications.
  - TRUSTED_RELEASE_KEYS are extracted via full-module AST (never executing target
    code) from strict prior ancestors of the target commit:
      * P: the most recent strict ancestor that changed cli/a4sx-cli-release.json.sig
        (checked across all parents of the target commit, plus each parent's own
        most recent .sig ancestor so reversed merge orders are caught; falling back
        to <commit>^1 when no strict ancestor ever touched .sig), AND
      * --keys-base-ref when provided (github.event.before on push when non-zero).
    Self-comparison (base == target) and non-ancestors are always refused. Any
    assignment, annotation, augmentation, deletion, subscript mutation, nested
    override, or mutating method call outside the single top-level literal dict
    assignment is refused, and any change to TRUSTED_RELEASE_KEYS relative to
    EITHER P OR --keys-base-ref fails the check so a maintainer confirms release
    signing-key changes by hand.
  - IPC_PROXY_SHA in cli/amdx.py MUST match sha256(cli/ipc_proxy.py).
  - cli/a4sx-cli-release.json MUST match cli/amdx.py + cli/ipc_proxy.py byte-for-byte
    (preserving its synced issued_at, key_id, alg, next_keys, and runtime flag).
  - cli/a4sx-cli-release.json.sig MUST pass both direct pure-Python RS256 verification
    against the prior commit's AST-extracted TRUSTED_RELEASE_KEYS AND cli/amdx.py's
    own release_check in an isolated python3 -I child process.
  - When cli/a4sx-cli-binaries.json or its .sig is present, both MUST exist,
    release_manifest_sha256 MUST equal sha256(cli/a4sx-cli-release.json), version
    MUST match the release manifest, and cli/a4sx-cli-binaries.json.sig MUST pass
    both direct RS256 verification against the prior commit's keys and cli/amdx.py's
    release_check_binaries.

Subcommands:
  validate-commit   Validate commit SHA format (40 lowercase hex or HEAD),
                    ancestry on --base-ref, P (prior .sig ancestor), and optional
                    strict-ancestor --keys-base-ref.
  release-manifest  Check (--check) or verify signature (--verify-sig) of
                    a4sx-cli-release.json using cli/amdx.py rules.
  binaries-manifest Verify signature (--verify-sig) of a4sx-cli-binaries.json
                    against a4sx-cli-release.json using cli/amdx.py rules.
  verify-commit     Run all read-only verification checks for a checked-out commit.
"""
from __future__ import annotations

import argparse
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

ROOT = pathlib.Path(__file__).resolve().parents[1]
SELF_PATH = pathlib.Path(__file__).resolve()
DEFAULT_BASE_REF = "origin/main"
RELEASE_SIG_RELPATH = "cli/a4sx-cli-release.json.sig"

SHA40_RX = re.compile(r"^[0-9a-f]{40}$")
KEYS_BASE_RX = re.compile(r"^[0-9a-f]{40}(?:\^1)?$")
ZERO_SHA = "0" * 40
VERSION_RX = re.compile(r'^__version__\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"', re.M)
KEY_ID_RX = re.compile(r"^[a-z0-9-]{1,64}$")
SIG_B64U_RX = re.compile(r"^[A-Za-z0-9_-]{16,4096}$")

# RS256 verification constants (must match cli/amdx.py)
_SIG_DOMAIN = b"a4sx-cli-release/v1\n"
_BINARIES_SIG_DOMAIN = b"a4sx-cli-binaries/v1\n"
_SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")

_TRUSTED_KEYS_MUTATING_METHODS = frozenset({"update", "pop", "popitem", "clear", "setdefault"})


def _run(
    cmd: list[str],
    *,
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def _git(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return _run(["git", "-C", str(repo), *args])


def _clean_subprocess_env() -> dict[str, str]:
    """Return process env with any release-key variable stripped (Python -I isolates imports)."""
    return {k: v for k, v in os.environ.items() if k != "A4SX_RELEASE_KEY"}


def _load_cli(cli_dir: pathlib.Path):
    """Load cli/amdx.py so manifest byte format and validation match the client itself."""
    spec = importlib.util.spec_from_file_location("_a4sx_cli_for_release_verify", cli_dir / "amdx.py")
    if spec is None or spec.loader is None:
        raise SystemExit(f"could not load {cli_dir / 'amdx.py'}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _semver_tuple(v: str) -> tuple[int, int, int]:
    parts = v.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        raise SystemExit(f"invalid semantic version: {v!r}")
    return int(parts[0]), int(parts[1]), int(parts[2])


def _validate_key_id(key_id: str, trusted_keys: dict[str, dict] | None = None) -> str:
    if not KEY_ID_RX.fullmatch(key_id or ""):
        raise SystemExit(f"invalid key_id {key_id!r}: must match {KEY_ID_RX.pattern}")
    if trusted_keys is not None and key_id not in trusted_keys:
        raise SystemExit(
            f"key_id {key_id!r} is not in prior commit's TRUSTED_RELEASE_KEYS; "
            "a release key change requires manual owner/maintainer confirmation"
        )
    return key_id


def _validate_commit_arg(commit: str) -> str:
    cleaned = (commit or "").strip()
    if cleaned == "HEAD":
        return "HEAD"
    if not SHA40_RX.fullmatch(cleaned):
        raise SystemExit(f"invalid commit SHA {commit!r}: must match {SHA40_RX.pattern}")
    return cleaned


def _resolve_commit_on_base(repo: pathlib.Path, commit: str, base_ref: str) -> tuple[str, str]:
    validated = _validate_commit_arg(commit)
    sha_res = _git(repo, "rev-parse", "--verify", f"{validated}^{{commit}}")
    if sha_res.returncode != 0:
        raise SystemExit(f"invalid commit ref {validated!r}: {sha_res.stderr.strip()}")
    resolved_sha = sha_res.stdout.strip()
    if not SHA40_RX.fullmatch(resolved_sha):
        raise SystemExit(f"resolved commit {resolved_sha!r} is not a 40-hex SHA")

    base_res = _git(repo, "rev-parse", "--verify", f"{base_ref}^{{commit}}")
    if base_res.returncode != 0:
        raise SystemExit(f"base ref {base_ref!r} not found: {base_res.stderr.strip()}")
    base_sha = base_res.stdout.strip()

    anc = _git(repo, "merge-base", "--is-ancestor", resolved_sha, base_sha)
    if anc.returncode != 0:
        raise SystemExit(f"commit {resolved_sha} is not an ancestor of {base_ref} ({base_sha}): refusing")
    return resolved_sha, base_sha


def _verify_strict_ancestor(repo: pathlib.Path, candidate_sha: str, resolved_sha: str) -> str:
    if not SHA40_RX.fullmatch(candidate_sha):
        raise SystemExit(f"resolved keys base {candidate_sha!r} is not a 40-hex SHA")
    if candidate_sha == resolved_sha:
        raise SystemExit(f"keys base {candidate_sha} equals target commit {resolved_sha}: refusing self-comparison")
    anc = _git(repo, "merge-base", "--is-ancestor", candidate_sha, resolved_sha)
    if anc.returncode != 0:
        raise SystemExit(f"keys base {candidate_sha} is not a strict ancestor of {resolved_sha}: refusing")
    return candidate_sha


def _resolve_keys_bases(
    repo: pathlib.Path,
    resolved_sha: str,
    keys_base_ref: str | None,
) -> tuple[str, list[str], str]:
    """Resolve all strict-ancestor commits whose TRUSTED_RELEASE_KEYS must match target.

    Always includes:
      - P: most recent strict ancestor across all parents of resolved_sha that changed
        cli/a4sx-cli-release.json.sig (falling back to <resolved_sha>^1 when none exists),
      - each parent's own most recent .sig ancestor (or the parent itself if none exists),
        so reversed merge orders cannot hide a key change behind a second parent, and
      - keys_base_ref (e.g. github.event.before on push) when non-empty and non-zero.

    Returns (primary_p_sha, ordered_unique_base_shas, resolved_before_sha_or_empty).
    """
    rev_res = _git(repo, "rev-list", "--parents", "-n", "1", resolved_sha)
    if rev_res.returncode != 0:
        raise SystemExit(f"could not inspect parents of {resolved_sha}: {rev_res.stderr.strip()}")
    tokens = rev_res.stdout.strip().split()
    parents = tokens[1:]
    if not parents:
        raise SystemExit(f"commit {resolved_sha} has no parent commit for prior TRUSTED_RELEASE_KEYS: refusing")

    # Optional explicit keys_base_ref (e.g. github.event.before on push)
    before_sha = ""
    raw = (keys_base_ref or "").strip()
    if raw and raw != ZERO_SHA:
        if not KEYS_BASE_RX.fullmatch(raw):
            raise SystemExit(f"invalid keys-base-ref {keys_base_ref!r}: must match {KEYS_BASE_RX.pattern}")
        kb_res = _git(repo, "rev-parse", "--verify", f"{raw}^{{commit}}")
        if kb_res.returncode != 0:
            raise SystemExit(f"keys base ref {raw!r} not found: {kb_res.stderr.strip()}")
        before_sha = _verify_strict_ancestor(repo, kb_res.stdout.strip(), resolved_sha)

    # P: most recent strict ancestor across all parents that touched cli/a4sx-cli-release.json.sig
    p_res = _git(repo, "log", "-1", "--format=%H", *parents, "--", RELEASE_SIG_RELPATH)
    p_sha = p_res.stdout.strip() if p_res.returncode == 0 else ""
    if not p_sha:
        p_sha = parents[0]
    p_sha = _verify_strict_ancestor(repo, p_sha, resolved_sha)

    bases: list[str] = [p_sha]
    if before_sha and before_sha not in bases:
        bases.append(before_sha)

    # Also check each parent's own most recent .sig ancestor (or parent itself if none)
    # so reversed merge orders (^1 = attacker branch, ^2 = prior main) are always caught.
    for par in parents:
        par_res = _git(repo, "log", "-1", "--format=%H", par, "--", RELEASE_SIG_RELPATH)
        par_cand = par_res.stdout.strip() if par_res.returncode == 0 else ""
        if not par_cand:
            par_cand = par
        par_cand = _verify_strict_ancestor(repo, par_cand, resolved_sha)
        if par_cand not in bases:
            bases.append(par_cand)

    return p_sha, bases, before_sha


def _version_at_ref(repo: pathlib.Path, ref: str) -> str:
    res = _git(repo, "show", f"{ref}:cli/amdx.py")
    if res.returncode != 0:
        raise SystemExit(f"could not read cli/amdx.py at {ref}: {res.stderr.strip()}")
    m = VERSION_RX.search(res.stdout)
    if not m:
        raise SystemExit(f'no __version__ = "X.Y.Z" found in {ref}:cli/amdx.py')
    return m.group(1)


def _targets_trusted_keys(node: ast.AST) -> bool:
    if isinstance(node, ast.Name) and node.id == "TRUSTED_RELEASE_KEYS":
        return True
    if isinstance(node, ast.Subscript):
        return _targets_trusted_keys(node.value)
    if isinstance(node, (ast.Tuple, ast.List, ast.Starred)):
        elts = getattr(node, "elts", None)
        if elts is None:
            elts = [getattr(node, "value", None)]
        return any(_targets_trusted_keys(elt) for elt in elts if elt is not None)
    return False


def _extract_trusted_keys_ast(source: str, label: str) -> dict[str, dict]:
    """Extract TRUSTED_RELEASE_KEYS from cli/amdx.py via AST without executing any code.

    Refuses any assignment, annotated/augmented assignment, deletion, subscript mutation,
    nested override, or mutating method call (.update/.pop/.popitem/.clear/.setdefault) on
    TRUSTED_RELEASE_KEYS outside the single top-level literal dict assignment.
    """
    try:
        tree = ast.parse(source, filename=label)
    except SyntaxError as exc:
        raise SystemExit(f"could not parse {label}: {exc}") from exc

    top_assign: ast.Assign | None = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "TRUSTED_RELEASE_KEYS" for t in node.targets
        ):
            if top_assign is not None:
                raise SystemExit(f"multiple top-level TRUSTED_RELEASE_KEYS assignments in {label}: refusing")
            if len(node.targets) != 1:
                raise SystemExit(f"chained TRUSTED_RELEASE_KEYS assignment in {label}: refusing")
            top_assign = node

    if top_assign is None:
        raise SystemExit(f"TRUSTED_RELEASE_KEYS not found in {label}")

    try:
        val = ast.literal_eval(top_assign.value)
    except Exception as exc:
        raise SystemExit(f"TRUSTED_RELEASE_KEYS in {label} is not a pure literal: {exc}") from exc
    if not isinstance(val, dict) or not val:
        raise SystemExit(f"TRUSTED_RELEASE_KEYS in {label} must be a non-empty dict")

    for node in ast.walk(tree):
        if node is top_assign:
            continue
        if isinstance(node, ast.Assign):
            if any(_targets_trusted_keys(t) for t in node.targets):
                raise SystemExit(f"disallowed extra assignment to TRUSTED_RELEASE_KEYS in {label}: refusing")
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            if _targets_trusted_keys(node.target):
                raise SystemExit(f"disallowed mutation of TRUSTED_RELEASE_KEYS in {label}: refusing")
        elif isinstance(node, ast.Delete):
            if any(_targets_trusted_keys(t) for t in node.targets):
                raise SystemExit(f"disallowed deletion on TRUSTED_RELEASE_KEYS in {label}: refusing")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (
                node.func.attr in _TRUSTED_KEYS_MUTATING_METHODS
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "TRUSTED_RELEASE_KEYS"
            ):
                raise SystemExit(
                    f"disallowed TRUSTED_RELEASE_KEYS.{node.func.attr}() mutation in {label}: refusing"
                )

    return dict(val)


def _trusted_keys_at_ref(repo: pathlib.Path, ref: str) -> dict[str, dict]:
    res = _git(repo, "show", f"{ref}:cli/amdx.py")
    if res.returncode != 0:
        raise SystemExit(f"could not read cli/amdx.py at {ref}: {res.stderr.strip()}")
    return _extract_trusted_keys_ast(res.stdout, f"{ref}:cli/amdx.py")


def _require_key_pins_unchanged(repo: pathlib.Path, target_ref: str, keys_base_shas: list[str]) -> dict[str, dict]:
    target_keys = _trusted_keys_at_ref(repo, target_ref)
    trusted: dict[str, dict] | None = None
    for kb_sha in keys_base_shas:
        base_keys = _trusted_keys_at_ref(repo, kb_sha)
        if target_keys != base_keys:
            raise SystemExit(
                f"release key change detected: target commit {target_ref} modifies TRUSTED_RELEASE_KEYS "
                f"relative to prior commit {kb_sha}; a release signing-key change always fails "
                "the automated check by design and requires owner/maintainer confirmation by hand"
            )
        if trusted is None:
            trusted = base_keys
    assert trusted is not None
    return trusted


def _b64u_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _rs256_verify_jwk(jwk: dict, data: bytes, sig_b64u: str) -> bool:
    if jwk.get("kty") != "RSA" or jwk.get("alg") != "RS256":
        return False
    try:
        n = int.from_bytes(_b64u_decode(str(jwk["n"])), "big")
        e = int.from_bytes(_b64u_decode(str(jwk["e"])), "big")
        sig = _b64u_decode(sig_b64u.strip())
    except Exception:
        return False
    k = (n.bit_length() + 7) // 8
    if n.bit_length() < 2048 or e < 3 or e % 2 == 0 or len(sig) != k:
        return False
    t = _SHA256_DER_PREFIX + hashlib.sha256(data).digest()
    if k < len(t) + 11:
        return False
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return pow(int.from_bytes(sig, "big"), e, n) == int.from_bytes(em, "big")


def _write_github_output(path: pathlib.Path | None, values: dict[str, str]) -> None:
    if path is None:
        return
    with path.open("a", encoding="utf-8") as fh:
        for k, v in values.items():
            if "\n" in str(v):
                raise SystemExit(f"multiline value not allowed for github output {k!r}")
            fh.write(f"{k}={v}\n")


def _check_ipc_proxy_pin(cli_dir: pathlib.Path) -> str:
    amdx_path = cli_dir / "amdx.py"
    ipc_path = cli_dir / "ipc_proxy.py"
    if not amdx_path.is_file() or not ipc_path.is_file():
        raise SystemExit(f"expected cli/amdx.py and cli/ipc_proxy.py under {cli_dir}")
    amdx_text = amdx_path.read_text("utf-8")
    m = re.search(r'^IPC_PROXY_SHA\s*=\s*"([0-9a-f]{64})"', amdx_text, re.M)
    if not m:
        raise SystemExit("IPC_PROXY_SHA pin not found in cli/amdx.py")
    want = hashlib.sha256(ipc_path.read_bytes()).hexdigest()
    if m.group(1) != want:
        raise SystemExit(f"IPC_PROXY_SHA pin mismatch: amdx.py has {m.group(1)}, cli/ipc_proxy.py is {want}")
    return want


# ---- Isolated CLI-rule verification helpers -----------------------------------------------------------

def _expected_release_manifest_bytes(
    cli_dir: pathlib.Path,
    *,
    issued_at: str,
    key_id: str,
    alg: str,
    next_keys: list[dict] | None = None,
    with_runtime: bool = False,
) -> bytes:
    """Recompute the canonical a4sx-cli-release.json bytes keeping synced issued_at/key_id/alg."""
    cli = _load_cli(cli_dir)
    amdx = (cli_dir / "amdx.py").read_bytes()
    files: dict[str, str] = {}
    for name in cli.RELEASE_FILES:
        p = cli_dir / name
        if not p.is_file():
            raise SystemExit(f"{p} is missing: a release ships {', '.join(cli.RELEASE_FILES)}")
        files[name] = hashlib.sha256(p.read_bytes()).hexdigest()

    pin_match = re.search(cli.IPC_PROXY_PIN_RX.encode(), amdx, re.M)
    pin = pin_match.group(1).decode() if pin_match else ""
    if pin != files[cli.IPC_PROXY_FILE]:
        raise SystemExit(
            f"IPC_PROXY_SHA in amdx.py ({pin or 'none'}) does not match sha256 of {cli.IPC_PROXY_FILE}"
        )

    pinned = cli.TRUSTED_RELEASE_KEYS.get(key_id)
    if alg not in cli._RELEASE_VERIFIERS:
        raise SystemExit(
            f"alg {alg!r} is not one the CLI verifies ({', '.join(sorted(cli._RELEASE_VERIFIERS))})"
        )
    if pinned is not None and pinned.get("alg") != alg:
        raise SystemExit(f"alg {alg!r} does not match pinned key algorithm ({pinned.get('alg')!r})")

    manifest: dict[str, object] = {
        "version": cli.__version__,
        "files": files,
        "ipc_proxy_sha": pin,
        "issued_at": issued_at,
        "key_id": key_id,
        "alg": alg,
    }
    if next_keys:
        manifest["next_keys"] = sorted(next_keys, key=lambda k: k.get("key_id", ""))
    if with_runtime:
        if not hasattr(cli, "runtime_pins_from_text") or not hasattr(cli, "runtime_manifest_field"):
            raise SystemExit("cli/amdx.py does not support runtime pins")
        pins = cli.runtime_pins_from_text(amdx.decode("utf-8"))
        if pins is None or pins != (cli.RUNTIME_VERSION, cli.RUNTIME_SHA):
            raise SystemExit("amdx.py has no well-formed RUNTIME_VERSION / RUNTIME_SHA lines")
        manifest["runtime"] = cli.runtime_manifest_field(*pins)

    raw = cli.release_manifest_canonical(manifest)
    if cli.release_manifest_parse(raw) is None:
        raise SystemExit("manifest failed CLI canonical format validation")
    return raw


def _release_manifest_cmd(args: argparse.Namespace) -> int:
    cli_dir: pathlib.Path = args.cli_dir
    if args.verify_sig:
        cli = _load_cli(cli_dir)
        sig = args.verify_sig.with_name(args.verify_sig.name + ".sig")
        code, _info = cli.release_check(
            args.verify_sig.read_bytes(),
            sig.read_bytes() if sig.is_file() else None,
            (cli_dir / "amdx.py").read_bytes(),
            current="0.0.0",
        )
        if code != "ok":
            print(f"{args.verify_sig}: release check failed ({code})", file=sys.stderr)
            return 1
        return 0
    if args.check:
        raw = args.check.read_bytes()
        cli = _load_cli(cli_dir)
        old = cli.release_manifest_parse(raw)
        if old is None:
            print(f"{args.check}: not a canonical release manifest", file=sys.stderr)
            return 1
        want = _expected_release_manifest_bytes(
            cli_dir,
            issued_at=old["issued_at"],
            key_id=old["key_id"],
            alg=old["alg"],
            next_keys=old.get("next_keys"),
            with_runtime="runtime" in old,
        )
        if want != raw:
            print(f"{args.check}: stale: does not match {cli_dir}", file=sys.stderr)
            return 1
        return 0
    raise SystemExit("pass --check MANIFEST or --verify-sig MANIFEST")


def _binaries_manifest_cmd(args: argparse.Namespace) -> int:
    cli = _load_cli(args.cli_dir)
    for req_attr in ("binaries_parse", "release_check_binaries", "bin_name"):
        if not hasattr(cli, req_attr):
            raise SystemExit(f"cli/amdx.py does not support binaries manifests (missing {req_attr})")
    release_raw = args.release_manifest.read_bytes()
    raw = args.verify_sig.read_bytes()
    b = cli.binaries_parse(raw)
    if b is None:
        print(f"{args.verify_sig}: not a canonical binaries manifest", file=sys.stderr)
        return 1
    sig = args.verify_sig.with_name(args.verify_sig.name + ".sig")
    rsig = args.release_manifest.with_name(args.release_manifest.name + ".sig")
    rsig_raw = rsig.read_bytes() if rsig.is_file() else None
    sig_raw = sig.read_bytes() if sig.is_file() else None
    first = sorted(b["binaries"])[0]
    code, info = cli.release_check_binaries(
        release_raw, rsig_raw, raw, sig_raw, b"", first, current="0.0.0"
    )
    if code == "ok" or (code == "file_mismatch" and info.get("file") == cli.bin_name(first)):
        return 0
    print(f"{args.verify_sig}: verification failed ({code})", file=sys.stderr)
    return 1


# ---- Public verify-only entry points ------------------------------------------------------------------

def validate_commit(
    repo: pathlib.Path,
    *,
    commit: str = "HEAD",
    base_ref: str = DEFAULT_BASE_REF,
    keys_base_ref: str | None = None,
) -> dict[str, object]:
    resolved_sha, base_sha = _resolve_commit_on_base(repo, commit, base_ref)
    p_sha, keys_bases, before_sha = _resolve_keys_bases(repo, resolved_sha, keys_base_ref)
    return {
        "commit": resolved_sha,
        "base_sha": base_sha,
        "keys_base_sha": p_sha,
        "keys_base_shas": keys_bases,
        "before_sha": before_sha,
    }


def _render_summary_md(info: dict[str, object]) -> str:
    checked = ", ".join(f"`{s}`" for s in (info.get("keys_base_shas") or [info["keys_base_sha"]]))
    lines = [
        f"## CLI {info['version']} — Signed Manifest Verification",
        "",
        f"- **Status:** verified (`{info['commit']}`)",
        f"- **Ancestry base (`{info['base_ref']}`):** `{info['base_sha']}`",
        f"- **Trusted keys base (prior signed ancestor / before):** {checked}",
        f"- **Key ID:** `{info['key_id']}` (unchanged relative to prior `TRUSTED_RELEASE_KEYS`)",
        f"- **Issued at:** `{info['issued_at']}`",
        f"- **`IPC_PROXY_SHA`:** `{info['ipc_proxy_sha']}`",
        f"- **`cli/a4sx-cli-release.json` SHA-256:** `{info['release_manifest_sha256']}`",
        f"- **`cli/a4sx-cli-release.json.sig` SHA-256:** `{info['release_sig_sha256']}`",
    ]
    if info.get("binaries_verified"):
        keys = ", ".join(f"`{k}`" for k in info.get("binary_keys") or [])
        lines.extend([
            f"- **`cli/a4sx-cli-binaries.json` SHA-256:** `{info['binaries_manifest_sha256']}`",
            f"- **`cli/a4sx-cli-binaries.json.sig` SHA-256:** `{info['binaries_sig_sha256']}`",
            f"- **Binaries bound to release manifest SHA-256:** `{info['release_manifest_sha256']}` ({keys})",
        ])
    else:
        lines.append("- **Binaries manifest:** not present in this commit")
    lines.append("")
    return "\n".join(lines)


def verify_commit(
    repo: pathlib.Path,
    *,
    commit: str = "HEAD",
    base_ref: str = DEFAULT_BASE_REF,
    keys_base_ref: str | None = None,
    summary_out: pathlib.Path | None = None,
    python_exe: str = sys.executable,
) -> dict[str, object]:
    resolved_sha, base_sha = _resolve_commit_on_base(repo, commit, base_ref)
    p_sha, keys_bases, _before_sha = _resolve_keys_bases(repo, resolved_sha, keys_base_ref)

    head_sha = _git(repo, "rev-parse", "--verify", "HEAD^{commit}").stdout.strip()
    if head_sha != resolved_sha:
        raise SystemExit(f"working tree HEAD ({head_sha}) does not match --commit ({resolved_sha}): refusing")
    dirty = _git(repo, "status", "--porcelain", "--untracked-files=no").stdout.strip()
    if dirty:
        raise SystemExit(f"working tree has tracked modifications; refusing to verify:\n{dirty}")

    base_keys = _require_key_pins_unchanged(repo, resolved_sha, keys_bases)
    cli_version = _version_at_ref(repo, resolved_sha)

    cli_dir = repo / "cli"
    ipc_sha = _check_ipc_proxy_pin(cli_dir)

    rel_path = cli_dir / "a4sx-cli-release.json"
    rel_sig = cli_dir / "a4sx-cli-release.json.sig"
    if not rel_path.is_file():
        raise SystemExit(f"release manifest not found: {rel_path}")
    if not rel_sig.is_file():
        raise SystemExit(f"release signature not found: {rel_sig}")

    rel_raw = rel_path.read_bytes()
    try:
        rel_obj = json.loads(rel_raw.decode("ascii"))
    except Exception as exc:
        raise SystemExit(f"invalid release manifest JSON: {exc}") from exc
    if not isinstance(rel_obj, dict):
        raise SystemExit("release manifest must be a JSON object")

    rel_key_id = _validate_key_id(str(rel_obj.get("key_id", "")), base_keys)
    rel_version = str(rel_obj.get("version", ""))
    _semver_tuple(rel_version)
    if rel_version != cli_version:
        raise SystemExit(f"release manifest version {rel_version!r} != cli/amdx.py __version__ {cli_version!r}")

    rel_sig_text = rel_sig.read_text("ascii").strip()
    if not SIG_B64U_RX.fullmatch(rel_sig_text):
        raise SystemExit(f"invalid signature format in {rel_sig}")
    if not _rs256_verify_jwk(base_keys[rel_key_id], _SIG_DOMAIN + rel_raw, rel_sig_text):
        raise SystemExit(
            f"release signature failed RS256 verification against prior commit {p_sha}'s pinned key {rel_key_id!r}"
        )

    env = _clean_subprocess_env()
    chk = _run(
        [python_exe, "-I", str(SELF_PATH), "release-manifest", "--cli-dir", str(cli_dir), "--check", str(rel_path)],
        cwd=repo,
        env=env,
    )
    if chk.returncode != 0:
        raise SystemExit(f"release-manifest --check failed: {chk.stderr.strip() or chk.stdout.strip()}")

    vsig = _run(
        [python_exe, "-I", str(SELF_PATH), "release-manifest", "--cli-dir", str(cli_dir), "--verify-sig", str(rel_path)],
        cwd=repo,
        env=env,
    )
    if vsig.returncode != 0:
        raise SystemExit(f"release-manifest --verify-sig failed: {vsig.stderr.strip() or vsig.stdout.strip()}")

    rel_sha256 = hashlib.sha256(rel_raw).hexdigest()
    result: dict[str, object] = {
        "verified": True,
        "commit": resolved_sha,
        "base_ref": base_ref,
        "base_sha": base_sha,
        "keys_base_sha": p_sha,
        "keys_base_shas": keys_bases,
        "version": rel_version,
        "issued_at": str(rel_obj.get("issued_at", "")),
        "key_id": rel_key_id,
        "ipc_proxy_sha": ipc_sha,
        "release_manifest_sha256": rel_sha256,
        "release_sig_sha256": hashlib.sha256(rel_sig.read_bytes()).hexdigest(),
        "binaries_verified": False,
        "binary_keys": [],
    }

    bin_path = cli_dir / "a4sx-cli-binaries.json"
    bin_sig = cli_dir / "a4sx-cli-binaries.json.sig"
    if bin_path.is_file() != bin_sig.is_file():
        raise SystemExit("incomplete binaries manifest pair: both a4sx-cli-binaries.json and .sig must exist together")

    if bin_path.is_file():
        bin_raw = bin_path.read_bytes()
        try:
            bin_obj = json.loads(bin_raw.decode("ascii"))
        except Exception as exc:
            raise SystemExit(f"invalid binaries manifest JSON: {exc}") from exc
        if not isinstance(bin_obj, dict):
            raise SystemExit("binaries manifest must be a JSON object")

        bin_key_id = _validate_key_id(str(bin_obj.get("key_id", "")), base_keys)
        if str(bin_obj.get("version", "")) != rel_version:
            raise SystemExit(
                f"binaries manifest version {bin_obj.get('version')!r} != release manifest version {rel_version!r}"
            )
        bound_sha = str(bin_obj.get("release_manifest_sha256", ""))
        if bound_sha != rel_sha256:
            raise SystemExit(
                f"binaries manifest release_manifest_sha256 {bound_sha!r} != {rel_sha256!r}: binding mismatch"
            )

        bin_sig_text = bin_sig.read_text("ascii").strip()
        if not SIG_B64U_RX.fullmatch(bin_sig_text):
            raise SystemExit(f"invalid signature format in {bin_sig}")
        if not _rs256_verify_jwk(base_keys[bin_key_id], _BINARIES_SIG_DOMAIN + bin_raw, bin_sig_text):
            raise SystemExit(
                f"binaries signature failed RS256 verification against prior commit {p_sha}'s pinned key {bin_key_id!r}"
            )

        bvsig = _run(
            [
                python_exe, "-I", str(SELF_PATH), "binaries-manifest",
                "--cli-dir", str(cli_dir),
                "--release-manifest", str(rel_path),
                "--verify-sig", str(bin_path),
            ],
            cwd=repo,
            env=env,
        )
        if bvsig.returncode != 0:
            raise SystemExit(f"binaries-manifest --verify-sig failed: {bvsig.stderr.strip() or bvsig.stdout.strip()}")

        bins_map = bin_obj.get("binaries")
        result["binaries_verified"] = True
        result["binary_keys"] = sorted(bins_map.keys()) if isinstance(bins_map, dict) else []
        result["binaries_manifest_sha256"] = hashlib.sha256(bin_raw).hexdigest()
        result["binaries_sig_sha256"] = hashlib.sha256(bin_sig.read_bytes()).hexdigest()

    if summary_out is not None:
        summary_out.parent.mkdir(parents=True, exist_ok=True)
        summary_out.write_text(_render_summary_md(result), encoding="utf-8")

    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate-commit", help="Validate 40-hex commit SHA, ancestry on base-ref, and keys bases")
    p_val.add_argument("--repo", type=pathlib.Path, default=ROOT)
    p_val.add_argument("--base-ref", default=DEFAULT_BASE_REF)
    p_val.add_argument("--commit", default="HEAD")
    p_val.add_argument("--keys-base-ref", default="")
    p_val.add_argument("--github-output", type=pathlib.Path)

    p_rm = sub.add_parser("release-manifest", help="Check or verify signature of a4sx-cli-release.json")
    p_rm.add_argument("--cli-dir", type=pathlib.Path, default=ROOT / "cli")
    p_rm.add_argument("--check", type=pathlib.Path, metavar="MANIFEST")
    p_rm.add_argument("--verify-sig", type=pathlib.Path, metavar="MANIFEST")

    p_bm = sub.add_parser("binaries-manifest", help="Verify signature of a4sx-cli-binaries.json")
    p_bm.add_argument("--cli-dir", type=pathlib.Path, default=ROOT / "cli")
    p_bm.add_argument("--release-manifest", type=pathlib.Path, required=True)
    p_bm.add_argument("--verify-sig", type=pathlib.Path, required=True, metavar="FILE")

    p_ver = sub.add_parser("verify-commit", help="Run full verify-only checks on a checked-out commit")
    p_ver.add_argument("--repo", type=pathlib.Path, default=ROOT)
    p_ver.add_argument("--base-ref", default=DEFAULT_BASE_REF)
    p_ver.add_argument("--commit", default="HEAD")
    p_ver.add_argument("--keys-base-ref", default="")
    p_ver.add_argument("--summary-out", type=pathlib.Path)
    p_ver.add_argument("--python", default=sys.executable)

    a = ap.parse_args(argv)
    if a.cmd == "validate-commit":
        info = validate_commit(
            a.repo,
            commit=a.commit,
            base_ref=a.base_ref,
            keys_base_ref=a.keys_base_ref or None,
        )
        _write_github_output(
            a.github_output,
            {
                "commit": str(info["commit"]),
                "base_sha": str(info["base_sha"]),
                "keys_base_sha": str(info["keys_base_sha"]),
                "before_sha": str(info["before_sha"]),
            },
        )
        print(json.dumps(info, sort_keys=True))
        return 0
    if a.cmd == "release-manifest":
        return _release_manifest_cmd(a)
    if a.cmd == "binaries-manifest":
        return _binaries_manifest_cmd(a)
    if a.cmd == "verify-commit":
        info = verify_commit(
            a.repo,
            commit=a.commit,
            base_ref=a.base_ref,
            keys_base_ref=a.keys_base_ref or None,
            summary_out=a.summary_out,
            python_exe=a.python,
        )
        print(json.dumps(info, sort_keys=True))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
