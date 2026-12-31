#!/usr/bin/env python3
"""Reproducible builder and verifier for `a4sx-win-runtime-x64.zip`.

SECURITY & SIGNING NOTICE (READ BEFORE DISTRIBUTION):
- Both `a4sx-win-runtime-x64.zip` and its embedded `runtime/RUNTIME-MANIFEST.json` (`"signed": false`)
  are **UNSIGNED** development artifacts. `--verify` checks internal manifest consistency and pinned
  upstream metadata only — anyone who rebuilds the archive can rewrite the manifest.
- **This archive MUST NOT reach production until signed with the `#2817` release signing key** (and
  verified against that signature by the installer / bootstrap).
- **Privilege boundary:** on target hosts this runtime is unpacked into a user-writable directory
  (`%LOCALAPPDATA%\\a4sx\\versions\\<cli_ver>+<runtime_ver>\\runtime\\`) with `.` in `python312._pth`
  and DLLs loaded from next to `python.exe`. It **MUST NEVER be executed as `SYSTEM` or any account
  more privileged than the owner of that directory** (`a4sx cell deploy` on `feat/cell-deploy-windows`
  and the site bootstrap MUST enforce elevated-session refusal — not enforced in this packager).

Design:
- Pure self-contained Windows x64 runtime archive (no launcher shim inside the zip):
  - `runtime/python/...` — Official Python Software Foundation (PSF) Python 3.12.10 Windows
    embeddable x64 (`PSF-2.0`, PSF Authenticode-signed), with strict isolated `python312._pth`
    (`python312.zip` + `.` only; omits `import site`, so `PYTHONPATH`, `PYTHONHOME`, user
    site-packages, and CWD are all ignored even when child processes such as `ipc_proxy.py` are
    spawned without `-I`).
  - `runtime/openssl/...` — Allow-listed FireDaemon OpenSSL 3.5.10 LTS x64 (`openssl.exe`,
    `libcrypto-3-x64.dll`, `libssl-3-x64.dll`, `openssl.cnf`; Apache-2.0 license, FireDaemon KB
    4000121705 "free to use and redistribute", listed on the official OpenSSL Wiki Binaries page,
    EV Authenticode-signed by FireDaemon Technologies Limited, UCRT-only with zero VC++ redist).
  - `runtime/LICENSES/{PYTHON-PSF-2.0.txt, OPENSSL-APACHE-2.0.txt}`
  - `runtime/RUNTIME-MANIFEST.json` (`a4sx.win-runtime/1`)
- The stable launcher under `%LOCALAPPDATA%\\a4sx\\launcher\\` (written by `a4sx cell deploy`) is the
  sole entrypoint (both Task Scheduler target and person-facing `a4sx` shim). It resolves the `current`
  version pointer, invokes `versions\\<ver>\\runtime\\python\\python.exe -I versions\\<ver>\\bin\\a4sx.py`,
  sets `A4SX_OPENSSL` and `OPENSSL_CONF` as **absolute paths** resolved against the version folder
  (never relative paths, which resolve against CWD and are a planting risk), and clears
  `OPENSSL_MODULES` and `OPENSSL_ENGINES`.
- Keeps `a4sx.py` (`amdx.py`) and `ipc_proxy.py` as plain `.py` files under `versions\\<ver>\\bin\\`
  so `a4sx update` and `#2824` signed release manifests continue working unchanged (no frozen `.exe`).
- Determinism note: `ZipInfo` timestamps, permissions, `create_system` (`3`), and `create_version`
  (`20`) are pinned across OSes; `ZIP_DEFLATED` bitstream byte-identity also depends on the host
  `zlib` library version (reference Windows Python 3.12.10 build uses `zlib 1.3.1`; Ubuntu 24.04
  uses `zlib 1.3`).

Usage:
    python tools/build_win_runtime.py --out dist/a4sx-win-runtime-x64.zip [--cache-dir .cache] [--write-sha256]
    python tools/build_win_runtime.py --verify dist/a4sx-win-runtime-x64.zip
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import stat
import urllib.parse
import urllib.request
import zipfile
import zlib
from pathlib import Path

SCHEMA_VERSION = "a4sx.win-runtime/1"
RUNTIME_VERSION = "2026.12.09-py3.12.10-openssl3.5.10"
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)
FIXED_ZIP_CREATE_SYSTEM = 3  # UNIX — prevents Windows (0) vs Linux (3) header drift
FIXED_ZIP_CREATE_VERSION = 20

# Windows reserved DOS device names (invalid/dangerous as any path segment stem),
# including CONIN$, CONOUT$, and superscript COM¹/²/³ & LPT¹/²/³ aliases.
_WIN_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
    | {f"{p}{s}" for p in ("COM", "LPT") for s in ("\u00b9", "\u00b2", "\u00b3")}
)

PYTHON_COMPONENT = {
    "name": "python-embed-amd64",
    "version": "3.12.10",
    "arch": "x64",
    "filename": "python-3.12.10-embed-amd64.zip",
    "url": "https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip",
    "sha256": "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3",
    "license": "PSF-2.0",
    "license_file": "runtime/LICENSES/PYTHON-PSF-2.0.txt",
    "signer_expected": "Python Software Foundation",
}

OPENSSL_COMPONENT = {
    "name": "firedaemon-openssl-lts",
    "version": "3.5.10",
    "arch": "x64",
    "filename": "openssl-3.5.10.zip",
    "url": "https://download.firedaemon.com/FireDaemon-OpenSSL/openssl-3.5.10.zip",
    "sha256": "4526dede16e734b270873920ff5c49b3902bdc00c63dd8fb140e76d225553c98",
    "license": "Apache-2.0",
    "license_file": "runtime/LICENSES/OPENSSL-APACHE-2.0.txt",
    "license_sha256": "ed72ce2b51ee58f117e5a021e2e04af158857f40269fbc03491f0b2a99dbcc96",
    "redistribution_terms": (
        "FireDaemon KB 4000121705 ('free to use and redistribute'; OpenSSL 3.x Apache-2.0 license)"
    ),
    "signer_expected": "FireDaemon Technologies Limited",
    "upstream_wiki": "https://github.com/openssl/openssl/wiki/Binaries",
}

# Exact allow-list of files extracted from FireDaemon's multi-arch OpenSSL archive (no PDBs,
# no headers, no x86/ARM64 binaries, no sample projects).
OPENSSL_EXTRACT_MAP: dict[str, str] = {
    "x64/bin/openssl.exe": "runtime/openssl/openssl.exe",
    "x64/bin/libcrypto-3-x64.dll": "runtime/openssl/libcrypto-3-x64.dll",
    "x64/bin/libssl-3-x64.dll": "runtime/openssl/libssl-3-x64.dll",
    "ssl/openssl.cnf": "runtime/openssl/openssl.cnf",
    "LICENSE.txt": "runtime/LICENSES/OPENSSL-APACHE-2.0.txt",
}

# Strict isolated mode `python312._pth`: ONLY the bundled stdlib zip and the runtime/python dir.
# Omitting `import site` keeps embedded Python in isolated mode: PYTHONPATH, PYTHONHOME, user site,
# and current working directory are all ignored (mitigates CWD / env module hijacking).
STRICT_PTH = b"python312.zip\r\n.\r\n"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse any redirect whose target scheme is not HTTPS."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urljoin(req.full_url, newurl)
        if urllib.parse.urlsplit(target).scheme.lower() != "https":
            raise ValueError(f"refusing non-HTTPS redirect to {target!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_https_url(req: urllib.request.Request, *, timeout: int = 180):
    if urllib.parse.urlsplit(req.full_url).scheme.lower() != "https":
        raise ValueError(f"refusing non-HTTPS download URL: {req.full_url!r}")
    opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler)
    return opener.open(req, timeout=timeout)


def fetch_verified(spec: dict, cache_dir: Path, *, offline: bool = False) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    dest = cache_dir / spec["filename"]
    want = spec["sha256"].lower()
    if dest.exists():
        got = _sha256_file(dest).lower()
        if got == want:
            return dest
        if offline:
            raise RuntimeError(f"cached {dest} sha256 mismatch: got {got}, expected {want}")
        dest.unlink()
    if offline:
        raise FileNotFoundError(f"offline mode: missing cached {dest}")
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(spec["url"], headers={"User-Agent": "a4sx-win-runtime-builder/1.0"})
    try:
        with _open_https_url(req, timeout=180) as resp, tmp.open("wb") as out:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                out.write(chunk)
        got = _sha256_file(tmp).lower()
        if got != want:
            raise RuntimeError(f"downloaded {spec['url']} sha256 mismatch: got {got}, expected {want}")
        tmp.replace(dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return dest


def _validate_zip_member(name: str, info: zipfile.ZipInfo | None = None) -> None:
    if (
        not name
        or "\x00" in name
        or name.startswith("/")
        or name.startswith("\\")
        or ":" in name
    ):
        raise ValueError(f"unsafe zip member path: {name!r}")
    norm = name.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"path traversal zip member refused: {name!r}")
    for part in parts:
        if part.endswith(" ") or part.endswith("."):
            raise ValueError(f"trailing dot or space in Windows zip member: {name!r}")
        stem = part.split(".", 1)[0].rstrip(" ").upper()
        if stem in _WIN_RESERVED_NAMES:
            raise ValueError(f"Windows reserved zip member name: {name!r}")
    if info is not None:
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise ValueError(f"symlink zip member refused: {name!r}")


def _read_verified_zip_bytes(path: Path, expected_sha256: str, label: str) -> bytes:
    """Read upstream archive bytes ONCE and verify SHA-256 on the exact bytes to avoid TOCTOU."""
    raw = path.read_bytes()
    got = _sha256_bytes(raw).lower()
    if got != expected_sha256.lower():
        raise RuntimeError(f"{label} zip sha256 mismatch: {got}")
    return raw


def build_runtime_zip(
    python_zip: Path,
    openssl_zip: Path,
    out_zip: Path,
    *,
    python_component: dict | None = None,
    openssl_component: dict | None = None,
) -> dict:
    """Assemble deterministic, UNSIGNED `a4sx-win-runtime-x64.zip` from verified upstream archives."""
    py_spec = PYTHON_COMPONENT if python_component is None else python_component
    ossl_spec = OPENSSL_COMPONENT if openssl_component is None else openssl_component

    py_raw = _read_verified_zip_bytes(python_zip, py_spec["sha256"], "python")
    ossl_raw = _read_verified_zip_bytes(openssl_zip, ossl_spec["sha256"], "openssl")

    entries: dict[str, bytes] = {}
    seen_lower: set[str] = set()

    def _add_entry(rel_path: str, data: bytes) -> None:
        key = rel_path.lower()
        if key in seen_lower:
            raise ValueError(f"case-duplicate output entry: {rel_path!r}")
        seen_lower.add(key)
        entries[rel_path] = data

    # 1. Embeddable Python 3.12.10 (every file, replacing python312._pth with strict isolated one,
    #    and copying LICENSE.txt into runtime/LICENSES/PYTHON-PSF-2.0.txt as well).
    saw_pth = False
    saw_py_license = False
    with zipfile.ZipFile(io.BytesIO(py_raw), "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            _validate_zip_member(info.filename, info)
            data = zf.read(info.filename)
            base = info.filename.replace("\\", "/")
            if base == "python312._pth":
                saw_pth = True
                _add_entry("runtime/python/python312._pth", STRICT_PTH)
            else:
                _add_entry(f"runtime/python/{base}", data)
                if base == "LICENSE.txt":
                    saw_py_license = True
                    _add_entry("runtime/LICENSES/PYTHON-PSF-2.0.txt", data)
    if not saw_pth:
        raise RuntimeError("python embeddable zip missing python312._pth")
    if not saw_py_license:
        raise RuntimeError("python embeddable zip missing LICENSE.txt")

    # 2. Allow-listed x64 OpenSSL 3.5.10 LTS runtime files + Apache-2.0 LICENSE.txt.
    with zipfile.ZipFile(io.BytesIO(ossl_raw), "r") as zf:
        available: dict[str, zipfile.ZipInfo] = {}
        available_lower: set[str] = set()
        for info in zf.infolist():
            if info.is_dir():
                continue
            _validate_zip_member(info.filename, info)
            norm = info.filename.replace("\\", "/")
            if norm.lower() in available_lower:
                raise ValueError(f"case-duplicate entry in openssl zip: {info.filename!r}")
            available_lower.add(norm.lower())
            available[norm] = info
        for src_rel, dst_rel in OPENSSL_EXTRACT_MAP.items():
            if src_rel not in available:
                raise RuntimeError(f"openssl zip missing required entry: {src_rel}")
            data = zf.read(available[src_rel])
            if src_rel == "LICENSE.txt":
                want_lic_sha = ossl_spec.get("license_sha256", "").lower()
                got_lic_sha = _sha256_bytes(data).lower()
                if not want_lic_sha or got_lic_sha != want_lic_sha:
                    raise RuntimeError(
                        f"openssl LICENSE.txt sha256 mismatch: got {got_lic_sha}, expected {want_lic_sha}"
                    )
            _add_entry(dst_rel, data)

    # 3. Deterministic manifest with per-file SHA-256 checksums and explicit unsigned status.
    file_hashes = {path: _sha256_bytes(data) for path, data in sorted(entries.items())}
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "runtime_version": RUNTIME_VERSION,
        "platform": "windows-x64",
        "signed": False,
        "signing_note": (
            "UNSIGNED development artifact; MUST be signed with the #2817 release key before "
            "production distribution. --verify checks internal manifest consistency only."
        ),
        "privilege_boundary": (
            "Unpacked into a user-writable directory (%LOCALAPPDATA%\\a4sx\\versions\\<ver>\\runtime\\) "
            "with '.' in python312._pth and DLLs next to python.exe; MUST NEVER execute as SYSTEM "
            "or any account more privileged than the directory owner."
        ),
        "build_notes": {
            "zip_create_system": FIXED_ZIP_CREATE_SYSTEM,
            "zip_create_version": FIXED_ZIP_CREATE_VERSION,
            "deflate_determinism": (
                "Bit-identical across rebuilds with matching zlib version (reference Windows "
                "Python 3.12.10 build uses zlib 1.3.1; Ubuntu 24.04 uses zlib 1.3)."
            ),
        },
        "components": {
            "python": py_spec,
            "openssl": ossl_spec,
        },
        "layout": {
            "version_dir_pattern": "%LOCALAPPDATA%\\a4sx\\versions\\<cli_version>+<runtime_version>",
            "python_exe": "runtime/python/python.exe",
            "openssl_exe": "runtime/openssl/openssl.exe",
            "openssl_cnf": "runtime/openssl/openssl.cnf",
            "expected_bin_dir": "bin",
            "expected_cli_py": "bin/a4sx.py",
            "expected_ipc_proxy_py": "bin/ipc_proxy.py",
            "direct_invocation": {
                "exe": "runtime/python/python.exe",
                "flags": ["-I"],
                "must_resolve_absolute": True,
                "env": {
                    "A4SX_OPENSSL": "runtime/openssl/openssl.exe",
                    "OPENSSL_CONF": "runtime/openssl/openssl.cnf",
                },
                "env_clear": ["OPENSSL_MODULES", "OPENSSL_ENGINES"],
                "notes": (
                    "All paths above are relative to the version folder "
                    "(%LOCALAPPDATA%\\a4sx\\versions\\<ver>\\). The stable launcher under "
                    "%LOCALAPPDATA%\\a4sx\\launcher\\ MUST resolve A4SX_OPENSSL and OPENSSL_CONF "
                    "to absolute paths against the active version folder (never pass relative "
                    "paths, which resolve against CWD and are a planting risk) and MUST clear "
                    "OPENSSL_MODULES and OPENSSL_ENGINES."
                ),
            },
        },
        "files": file_hashes,
    }
    _add_entry(
        "runtime/RUNTIME-MANIFEST.json",
        (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )

    # Write deterministic zip (sorted paths, fixed mtime, fixed create_system/version, deflate-9).
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = out_zip.with_suffix(out_zip.suffix + ".tmp")
    with zipfile.ZipFile(tmp_out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zout:
        for rel_path in sorted(entries):
            zi = zipfile.ZipInfo(filename=rel_path, date_time=FIXED_ZIP_DATE)
            zi.create_system = FIXED_ZIP_CREATE_SYSTEM
            zi.create_version = FIXED_ZIP_CREATE_VERSION
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zout.writestr(zi, entries[rel_path])
    tmp_out.replace(out_zip)

    out_sha = _sha256_file(out_zip)
    out_size = out_zip.stat().st_size
    unpacked_size = sum(len(b) for b in entries.values())
    return {
        "out": str(out_zip),
        "sha256": out_sha,
        "zip_bytes": out_size,
        "unpacked_bytes": unpacked_size,
        "file_count": len(entries),
        "runtime_version": RUNTIME_VERSION,
        "signed": False,
        "zlib_version": zlib.ZLIB_VERSION,
    }


def verify_runtime_zip(
    zip_path: Path,
    *,
    python_component: dict | None = None,
    openssl_component: dict | None = None,
) -> dict:
    """Verify internal integrity, safe paths, strict `_pth`, licenses, pinned components, and hashes.

    NOTE: Does NOT verify a cryptographic signature (`signed: false` until signed with `#2817`).
    """
    py_spec = PYTHON_COMPONENT if python_component is None else python_component
    ossl_spec = OPENSSL_COMPONENT if openssl_component is None else openssl_component

    required = {
        "runtime/python/python312._pth",
        "runtime/openssl/openssl.exe",
        "runtime/openssl/libcrypto-3-x64.dll",
        "runtime/openssl/libssl-3-x64.dll",
        "runtime/openssl/openssl.cnf",
        "runtime/LICENSES/PYTHON-PSF-2.0.txt",
        "runtime/LICENSES/OPENSSL-APACHE-2.0.txt",
        "runtime/RUNTIME-MANIFEST.json",
    }
    raw = zip_path.read_bytes()
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        seen: set[str] = set()
        seen_lower: set[str] = set()
        for info in zf.infolist():
            n = info.filename
            _validate_zip_member(n, info)
            if "\\" in n:
                raise ValueError(f"backslash in zip member path: {n!r}")
            if not n.startswith("runtime/"):
                raise ValueError(f"entry outside runtime/ prefix: {n!r}")
            if n in seen or n.lower() in seen_lower:
                raise ValueError(f"duplicate zip member: {n!r}")
            seen.add(n)
            seen_lower.add(n.lower())
        if "runtime/a4sx.cmd" in seen_lower:
            raise ValueError("pure runtime zip must not bundle runtime/a4sx.cmd (launcher owns shims)")
        missing = sorted(required - seen)
        if missing:
            raise ValueError(f"runtime zip missing required entries: {missing}")

        manifest = json.loads(zf.read("runtime/RUNTIME-MANIFEST.json").decode("utf-8"))
        if manifest.get("schema_version") != SCHEMA_VERSION:
            raise ValueError(f"unexpected schema_version: {manifest.get('schema_version')!r}")
        if manifest.get("runtime_version") != RUNTIME_VERSION:
            raise ValueError(
                f"unexpected runtime_version: {manifest.get('runtime_version')!r} != {RUNTIME_VERSION!r}"
            )
        if manifest.get("signed") is not False:
            raise ValueError(
                "unsigned verifier requires manifest signed=false (signature verification not implemented yet)"
            )

        comps = manifest.get("components")
        if not isinstance(comps, dict):
            raise ValueError("manifest missing components map")
        if comps.get("python") != py_spec:
            raise ValueError("manifest python component does not match pinned PYTHON_COMPONENT")
        if comps.get("openssl") != ossl_spec:
            raise ValueError("manifest openssl component does not match pinned OPENSSL_COMPONENT")

        expected_files = manifest.get("files")
        if not isinstance(expected_files, dict):
            raise ValueError("manifest missing files map")
        actual_non_manifest = seen - {"runtime/RUNTIME-MANIFEST.json"}
        if set(expected_files.keys()) != actual_non_manifest:
            raise ValueError("manifest files set does not match archive entries")

        for rel, want_sha in expected_files.items():
            got_sha = _sha256_bytes(zf.read(rel))
            if got_sha != want_sha:
                raise ValueError(f"checksum mismatch for {rel}: got {got_sha}, want {want_sha}")

        pth = zf.read("runtime/python/python312._pth")
        if pth != STRICT_PTH:
            raise ValueError(f"python312._pth is not strict isolated mode: {pth!r}")

    return {
        "zip": str(zip_path),
        "sha256": _sha256_bytes(raw),
        "file_count": len(seen),
        "runtime_version": manifest.get("runtime_version"),
        "signed": manifest.get("signed"),
        "verified": True,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build or verify deterministic a4sx-win-runtime-x64.zip")
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--out", help="Build output zip path")
    group.add_argument("--verify", help="Verify an existing runtime zip path")
    ap.add_argument("--cache-dir", default=".cache/win-runtime", help="Cache directory for upstream zips")
    ap.add_argument("--offline", action="store_true", help="Require upstream zips to exist in --cache-dir")
    ap.add_argument("--write-sha256", action="store_true", help="Write <out>.sha256 alongside --out")
    args = ap.parse_args(argv)

    if args.verify:
        res = verify_runtime_zip(Path(args.verify))
        print(json.dumps(res, indent=2))
        return 0

    cache_dir = Path(args.cache_dir)
    py_zip = fetch_verified(PYTHON_COMPONENT, cache_dir, offline=args.offline)
    ossl_zip = fetch_verified(OPENSSL_COMPONENT, cache_dir, offline=args.offline)
    out_path = Path(args.out)
    res = build_runtime_zip(py_zip, ossl_zip, out_path)
    verify_runtime_zip(out_path)
    if args.write_sha256:
        sha_file = out_path.with_suffix(out_path.suffix + ".sha256")
        sha_file.write_text(f"{res['sha256']}  {out_path.name}\n", encoding="ascii")
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
