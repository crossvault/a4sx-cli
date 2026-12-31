#!/usr/bin/env python3
"""Scan built desktop release binaries for forbidden dev/debug and test-only updater markers.

Exits 0 when all binaries are clean, 1 when any forbidden marker or pin mismatch
is found, and 2 on usage or unreadable-file errors. Stdlib only.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import sys

DEFAULT_FORBIDDEN_MARKERS: tuple[str, ...] = (
    "TestDesktopFeedURL",
    "TestDesktopFeedHost",
    "TestDesktopTrustKey",
    "TestDesktopCACert",
    "TestDesktopCAPath",
    "a4sx_testkeys",
    "127.0.0.1:18443",
    "localhost:18443",
    "FRONTEND_DEVSERVER_URL",
    "WAILS_MCP_PORT",
    "WAILS_SERVER_PORT",
)

WINDOWS_BUNDLED_FILES: frozenset[str] = frozenset({
    "a4sx-mesh.exe",
    "a4sx.exe",
    "a4sx-ipc-proxy.exe",
    "a4sx-watchdog.exe",
})
WINDOWS_COMPANIONS: tuple[str, ...] = (
    "a4sx.exe",
    "a4sx-ipc-proxy.exe",
    "a4sx-watchdog.exe",
)

LINUX_BUNDLED_FILES: frozenset[str] = frozenset({
    "a4sx-mesh",
    "a4sx",
    "a4sx-ipc-proxy",
    "a4sx-watchdog",
})
LINUX_COMPANIONS: tuple[str, ...] = (
    "a4sx",
    "a4sx-ipc-proxy",
    "a4sx-watchdog",
)

_MIN_FILE_LINE_LEN = 16
_PEM_BOUNDARY_PREFIXES = ("-----BEGIN ", "-----END ")


def _tokens_from_file(path: Path) -> list[bytes]:
    raw = path.read_bytes()
    tokens: list[bytes] = []
    stripped = raw.strip()
    if stripped:
        tokens.append(stripped)
    text = raw.decode("utf-8", errors="ignore")
    for line in text.splitlines():
        s = line.strip()
        if not s or any(s.startswith(p) for p in _PEM_BOUNDARY_PREFIXES):
            continue
        if len(s) >= _MIN_FILE_LINE_LEN:
            tokens.append(s.encode("utf-8"))
    # Deduplicate while preserving order.
    seen: set[bytes] = set()
    out: list[bytes] = []
    for tok in tokens:
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def scan_binary(path: Path, markers: list[tuple[str, bytes]]) -> list[tuple[str, int]]:
    """Return list of (marker_label, first_byte_offset) found in path."""
    data = path.read_bytes()
    hits: list[tuple[str, int]] = []
    for label, needle in markers:
        if not needle:
            continue
        idx = data.find(needle)
        if idx != -1:
            hits.append((label, idx))
    return hits


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_bundled_dir(bundle_dir: Path, markers: list[tuple[str, bytes]]) -> list[str]:
    """Verify an unpacked Windows/Linux desktop package directory:
    1. Top-level entries match the exact per-OS allowed 4-file list (no stray files/dirs/symlinks).
    2. a4sx-mesh(.exe) and all three companion binaries contain zero forbidden dev/debug or test-only markers.
    3. All three companion SHA-256 digests (a4sx, a4sx-ipc-proxy, a4sx-watchdog) are stamped
       as 64-char lowercase hex strings inside a4sx-mesh(.exe).
    4. On Windows, a4sx.exe has expectedWatchdogSHA256 stamped matching a4sx-watchdog.exe.
    """
    failures: list[str] = []
    entries = list(bundle_dir.iterdir())
    names = {e.name for e in entries}

    is_windows = "a4sx-mesh.exe" in names or any(n.lower().endswith(".exe") for n in names)
    if is_windows:
        allowed = WINDOWS_BUNDLED_FILES
        app_name = "a4sx-mesh.exe"
        companions = WINDOWS_COMPANIONS
    else:
        allowed = LINUX_BUNDLED_FILES
        app_name = "a4sx-mesh"
        companions = LINUX_COMPANIONS

    unexpected = sorted(names - allowed)
    if unexpected:
        failures.append(f"unexpected top-level file(s) outside allowlist: {', '.join(unexpected)}")
    missing = sorted(allowed - names)
    if missing:
        failures.append(f"missing required top-level file(s): {', '.join(missing)}")

    for entry in sorted(entries, key=lambda p: p.name):
        if entry.is_symlink() or not entry.is_file():
            failures.append(f"top-level entry must be a regular non-symlink file: {entry.name}")

    companion_digests: dict[str, str] = {}
    companion_bytes: dict[str, bytes] = {}
    for comp_name in companions:
        comp_path = bundle_dir / comp_name
        if comp_path.exists() and not comp_path.is_symlink() and comp_path.is_file():
            comp_data = comp_path.read_bytes()
            companion_bytes[comp_name] = comp_data
            companion_digests[comp_name] = hashlib.sha256(comp_data).hexdigest()
            for label, needle in markers:
                if not needle:
                    continue
                idx = comp_data.find(needle)
                if idx != -1:
                    failures.append(
                        f"{comp_name}: forbidden marker {label!r} found at byte offset {idx} (0x{idx:x})"
                    )

    app_path = bundle_dir / app_name
    if app_path.exists() and not app_path.is_symlink() and app_path.is_file():
        app_data = app_path.read_bytes()
        for label, needle in markers:
            if not needle:
                continue
            idx = app_data.find(needle)
            if idx != -1:
                failures.append(f"{app_name}: forbidden marker {label!r} found at byte offset {idx} (0x{idx:x})")

        for comp_name in companions:
            digest = companion_digests.get(comp_name)
            if digest is None:
                continue
            if digest.encode("ascii") not in app_data:
                failures.append(
                    f"bundled SHA-256 pin mismatch for {comp_name}: computed {digest} not stamped in {app_name}"
                )

    if is_windows:
        cli_data = companion_bytes.get("a4sx.exe")
        wd_digest = companion_digests.get("a4sx-watchdog.exe")
        if wd_digest is not None and cli_data is not None:
            if wd_digest.encode("ascii") not in cli_data:
                failures.append(
                    f"watchdog SHA-256 pin mismatch for a4sx-watchdog.exe: computed {wd_digest} "
                    f"not stamped in a4sx.exe (expectedWatchdogSHA256)"
                )

    return failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=(
            "Verify built desktop release binaries contain zero dev/debug or test-only markers "
            "and match bundled sibling and watchdog SHA-256 pins."
        )
    )
    ap.add_argument("binaries", nargs="*", help="Path(s) to built desktop release binaries to scan")
    ap.add_argument(
        "--verify-bundled-dir",
        action="append",
        default=[],
        help="Unpacked Windows/Linux desktop package directory to verify allowlist, sibling SHA-256 pins, and markers (repeatable)",
    )
    ap.add_argument(
        "--forbidden-token",
        action="append",
        default=[],
        help="Additional forbidden UTF-8 marker string (repeatable)",
    )
    ap.add_argument(
        "--forbidden-file",
        action="append",
        default=[],
        help="File whose contents / non-header lines (>=16 chars) are forbidden in release binaries",
    )
    args = ap.parse_args(argv)

    if not args.binaries and not args.verify_bundled_dir:
        print("ERROR: provide at least one binary path or --verify-bundled-dir", file=sys.stderr)
        return 2

    markers: list[tuple[str, bytes]] = [(m, m.encode("utf-8")) for m in DEFAULT_FORBIDDEN_MARKERS]
    for tok in args.forbidden_token:
        if tok:
            markers.append((tok, tok.encode("utf-8")))
    for fpath_str in args.forbidden_file:
        fpath = Path(fpath_str)
        if not fpath.is_file():
            print(f"ERROR: forbidden-file not found: {fpath}", file=sys.stderr)
            return 2
        for idx, tok in enumerate(_tokens_from_file(fpath)):
            label = f"{fpath.name}[{idx}]"
            markers.append((label, tok))

    any_hit = False
    for bin_str in args.binaries:
        bin_path = Path(bin_str)
        if not bin_path.is_file():
            print(f"ERROR: binary not found: {bin_path}", file=sys.stderr)
            return 2
        hits = scan_binary(bin_path, markers)
        if hits:
            any_hit = True
            for label, offset in hits:
                print(
                    f"FAIL: {bin_path}: forbidden marker {label!r} found at byte offset {offset} (0x{offset:x})",
                    file=sys.stderr,
                )
        else:
            print(f"OK: {bin_path} clean ({len(markers)} markers checked)")

    for dir_str in args.verify_bundled_dir:
        bundle_dir = Path(dir_str)
        if not bundle_dir.is_dir():
            print(f"ERROR: bundled directory not found: {bundle_dir}", file=sys.stderr)
            return 2
        failures = verify_bundled_dir(bundle_dir, markers)
        if failures:
            any_hit = True
            for msg in failures:
                print(f"FAIL: {bundle_dir}: {msg}", file=sys.stderr)
        else:
            print(f"OK: {bundle_dir} bundled package verified ({len(markers)} markers checked)")

    return 1 if any_hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
