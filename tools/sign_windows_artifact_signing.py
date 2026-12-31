#!/usr/bin/env python3
"""Fail-closed wrapper for Microsoft Artifact Signing (Trusted Signing) of Windows PE binaries.

Wraps Microsoft's `sign` CLI (`sign code trusted-signing`, recommended for live OIDC/Managed
Identity signing) or `jsign` (`--storetype TRUSTEDSIGNING`, dry-run / env-only without
`--storepass`) with strict input validation, PE header & post-sign Certificate Table verification,
zero secrets in argv, and a `--dry-run` mode that validates all inputs and target binaries against
a dummy profile without contacting Azure.

Design & security invariants:
- STANDALONE AND STDLIB-ONLY: safe to run under `python3 -I tools/sign_windows_artifact_signing.py`.
- ZERO SECRETS IN ARGV: never accepts or passes client secrets, tokens, or passwords on the command
  line. Authentication in live mode is exclusively via Azure OIDC / Workload Identity / Managed
  Identity / Azure environment credentials handled by the underlying tool.
- KEY-BOUNDARY ISOLATION: refuses to run if `A4SX_RELEASE_KEY` (the #2817 manifest RS256 key) is
  present in the environment, and refuses `--dry-run` if live Azure secret env vars are present.
- BATBADBUT & CWD-HIJACK PREVENTION (B1): on Windows, only `.exe` executables are allowed (never
  `.bat`, `.cmd`, `.com`, `.ps1`, etc.), `PATHEXT` is never consulted for script extensions, CWD
  and relative PATH entries are excluded, and the resolved absolute path is passed as `argv[0]`.
- UNC / DEVICE / SYMLINK / ROOT BOUNDARY (M1, M2): refuses UNC/device paths (`\\\\`, `//`,
  `\\\\?\\`, `\\\\.\\`, `\\??\\`, `/??/`) before any stat/open, enforces `--allowed-root` (required
  in live mode; `--dry-run` defaults to CWD; a filesystem root is refused), walks every path
  component from `--allowed-root` down to each target rejecting symlinks and Windows reparse
  points, and verifies `realpath(target)` stays strictly inside `realpath(allowed_root)`.
- POST-SIGN PE CERTIFICATE TABLE CHECK (B2): after live signing returns 0, re-opens each file
  safely, verifies PE32 (`0x10b`) / PE32+ (`0x20b`) Data Directory entry #4 (Certificate Table)
  has non-zero `VirtualAddress` and `Size`, and requires `sha256_after != sha256_before`.
- FAIL-CLOSED VALIDATION:
  - `--endpoint` must be `https://<region>.codesigning.azure.net` (HTTPS only, no userinfo/query/
    fragment/path/port).
  - `--account` and `--cert-profile` must match strict alphanumeric/hyphen identifiers.
  - `--timestamp-url` must be `http(s)://timestamp.acs.microsoft.com`.
  - `--description` must not start with `@` or `-` (M3 response-file / option injection guard).
- SAFE SUBPROCESS: always invokes `subprocess.run(argv, shell=False, timeout=..., ...)` with an
  explicit argv list, bounded timeout (`1..600` seconds, default `120`), and sanitized environment.

Example (dry run with dummy profile):
    python3 -I tools/sign_windows_artifact_signing.py \\
        --tool sign \\
        --endpoint https://weu.codesigning.azure.net \\
        --account a4sx-dryrun \\
        --cert-profile a4sx-win-dryrun \\
        --allowed-root dist \\
        --file dist/a4sx.exe \\
        --dry-run
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import struct
import subprocess
import sys
import urllib.parse
from typing import Mapping, Sequence

SCHEMA_VERSION = "a4sx.win-artifact-signing/1"
DEFAULT_TIMESTAMP_URL = "http://timestamp.acs.microsoft.com"
DEFAULT_DIGEST = "SHA256"
DEFAULT_TIMEOUT_SECONDS = 120
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 600

ALLOWED_TOOLS = ("sign", "jsign")
ALLOWED_DIGESTS = ("SHA256", "SHA384", "SHA512")
JSIGN_DIGEST_MAP = {
    "SHA256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA512": "SHA-512",
}

ENV_ENDPOINT = "AZURE_ARTIFACT_SIGNING_ENDPOINT"
ENV_ACCOUNT = "AZURE_ARTIFACT_SIGNING_ACCOUNT"
ENV_CERT_PROFILE = "AZURE_ARTIFACT_SIGNING_CERT_PROFILE"

# Strict patterns
_ENDPOINT_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.codesigning\.azure\.net$"
)
_TIMESTAMP_HOSTS = frozenset({"timestamp.acs.microsoft.com"})
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{1,62}[A-Za-z0-9]$")
# M3: starts with alphanumeric (never '@' response-file or '-' option flag), excludes shell metachars
_DESCRIPTION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .,:_+/@-]{0,127}$")
# B1: includes %, ^, ", (, ) for BatBadBut / cmd.exe metacharacter defense
_SHELL_META_RE = re.compile(r'[;|&$`<>!%^"()\n\r\t\x00]')

_FORBIDDEN_WIN_SCRIPT_EXTS = (
    ".bat",
    ".cmd",
    ".com",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".msi",
    ".scr",
)

# Secret-like value / flag guards (B3: full PEM block + truncated PEM fallback + Azure 8Q~ secret)
_SECRET_VALUE_PATTERNS = (
    re.compile(
        r"-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----.*?-----END\s+[A-Z0-9 ]*PRIVATE KEY-----",
        re.DOTALL,
    ),
    re.compile(r"-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----.*", re.DOTALL),
    re.compile(r"[A-Za-z0-9._~-]{2,8}8Q~[A-Za-z0-9._~-]{20,}"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bSharedAccessSignature\b", re.IGNORECASE),
)

_FORBIDDEN_ARGV_FLAGS = frozenset({
    "--storepass",
    "-storepass",
    "--keypass",
    "-keypass",
    "--password",
    "--client-secret",
    "--secret",
    "--token",
    "--access-token",
    "--key",
    "--private-key",
})

# Environment variables that MUST NEVER be present in any run (key-isolation boundary)
_ALWAYS_FORBIDDEN_ENV = frozenset({
    "A4SX_RELEASE_KEY",
    "A4SX_RELEASE_SIGN",
})

# Live secret env vars that MUST NOT be present during --dry-run (and whose values must never
# leak into argv or stdout/stderr in live mode)
_SENSITIVE_AZURE_SECRET_ENV = frozenset({
    "AZURE_CLIENT_SECRET",
    "AZURE_CLIENT_CERTIFICATE_PATH",
    "AZURE_CLIENT_CERTIFICATE_PASSWORD",
    "AZURE_ACCESS_TOKEN",
    "JSIGN_STOREPASS",
})

# Non-secret Azure identity/OIDC env var names reported (names only, never values) in plan JSON
_REPORTED_AUTH_ENV_NAMES = (
    "AZURE_TENANT_ID",
    "AZURE_CLIENT_ID",
    "AZURE_FEDERATED_TOKEN_FILE",
    "AZURE_AUTHORITY_HOST",
    "AZURE_CLIENT_SECRET",
    "AZURE_CLIENT_CERTIFICATE_PATH",
    "MSI_ENDPOINT",
    "IDENTITY_ENDPOINT",
    "IMDS_ENDPOINT",
)

# Minimum PE size: 64-byte DOS header + 4-byte "PE\0\0" signature
MIN_PE_SIZE = 68
MAX_PE_SIZE = 512 * 1024 * 1024  # 512 MiB sanity cap
_PE32_MAGIC = 0x010B
_PE32_PLUS_MAGIC = 0x020B
_WIN_REPARSE_POINT_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


class SigningRefused(SystemExit):
    """Fail-closed validation or security refusal with fixed prefix."""

    def __init__(self, msg: str) -> None:
        super().__init__(f"sign_windows_artifact_signing: refused: {msg}")


def _check_no_shell_meta(value: str, label: str) -> None:
    if not value or _SHELL_META_RE.search(value):
        raise SigningRefused(f"{label} contains forbidden control or shell metacharacters")


def _check_no_unc_or_device_path(raw_path: str, label: str) -> None:
    """M1: Refuse UNC, NT object (\\??\\), and Windows device paths before any lstat/open/realpath."""
    if "\x00" in raw_path:
        raise SigningRefused(f"{label} contains NUL byte")
    if raw_path.startswith(("\\\\", "//", "\\??\\", "/??/")):
        raise SigningRefused(f"{label} must not be a UNC or Windows device path")


def _check_no_secret_value(value: str, label: str, env: Mapping[str, str]) -> None:
    for pat in _SECRET_VALUE_PATTERNS:
        if pat.search(value):
            raise SigningRefused(
                f"{label} matches a secret/credential pattern; secrets are forbidden in argv"
            )
    for var in _SENSITIVE_AZURE_SECRET_ENV | _ALWAYS_FORBIDDEN_ENV:
        secret = env.get(var, "")
        if secret and len(secret) >= 6 and secret in value:
            raise SigningRefused(f"{label} contains value from sensitive env var {var}")


def validate_environment(env: Mapping[str, str], *, dry_run: bool) -> list[str]:
    """Validate environment boundaries and return sorted names of present Azure auth env vars."""
    for forbidden in sorted(_ALWAYS_FORBIDDEN_ENV):
        if env.get(forbidden):
            raise SigningRefused(
                f"environment variable {forbidden} is set; keep #2817 manifest keys isolated from Windows Artifact Signing"
            )
    if dry_run:
        for secret_var in sorted(_SENSITIVE_AZURE_SECRET_ENV):
            if env.get(secret_var):
                raise SigningRefused(
                    f"sensitive credential env var {secret_var} must not be set during --dry-run"
                )
    return sorted(name for name in _REPORTED_AUTH_ENV_NAMES if env.get(name))


def validate_endpoint(raw: str, env: Mapping[str, str]) -> str:
    """Validate Azure Artifact Signing HTTPS endpoint against `*.codesigning.azure.net`."""
    if not raw or not raw.strip():
        raise SigningRefused(f"missing --endpoint (or {ENV_ENDPOINT})")
    val = raw.strip()
    _check_no_shell_meta(val, "--endpoint")
    _check_no_secret_value(val, "--endpoint", env)

    parts = urllib.parse.urlsplit(val)
    if parts.scheme.lower() != "https":
        raise SigningRefused("--endpoint must use https://")
    if parts.username is not None or parts.password is not None:
        raise SigningRefused("--endpoint must not contain embedded credentials")
    if parts.query or parts.fragment:
        raise SigningRefused("--endpoint must not contain query or fragment")
    if parts.path not in ("", "/"):
        raise SigningRefused("--endpoint must not contain a path")
    if parts.port is not None:
        raise SigningRefused("--endpoint must not specify an explicit port")

    host = (parts.hostname or "").lower()
    if not _ENDPOINT_HOST_RE.fullmatch(host):
        raise SigningRefused("--endpoint host is not in allowlist '*.codesigning.azure.net'")
    return f"https://{host}"


def validate_timestamp_url(raw: str, env: Mapping[str, str]) -> str:
    """Validate RFC 3161 timestamp server URL."""
    if not raw or not raw.strip():
        raise SigningRefused("missing --timestamp-url")
    val = raw.strip()
    _check_no_shell_meta(val, "--timestamp-url")
    _check_no_secret_value(val, "--timestamp-url", env)

    parts = urllib.parse.urlsplit(val)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise SigningRefused("--timestamp-url must use http:// or https://")
    if parts.username is not None or parts.password is not None:
        raise SigningRefused("--timestamp-url must not contain embedded credentials")
    if parts.query or parts.fragment:
        raise SigningRefused("--timestamp-url must not contain query or fragment")
    if parts.path not in ("", "/"):
        raise SigningRefused("--timestamp-url must not contain a path")
    if parts.port is not None:
        raise SigningRefused("--timestamp-url must not specify an explicit port")

    host = (parts.hostname or "").lower()
    if host not in _TIMESTAMP_HOSTS:
        raise SigningRefused(
            f"--timestamp-url host is not in allowlist ({', '.join(sorted(_TIMESTAMP_HOSTS))})"
        )
    return f"{scheme}://{host}"


def validate_identifier(raw: str, label: str, env: Mapping[str, str]) -> str:
    """Validate Artifact Signing account or certificate profile name without echoing raw value."""
    if not raw or not raw.strip():
        raise SigningRefused(f"missing {label}")
    val = raw.strip()
    _check_no_shell_meta(val, label)
    _check_no_secret_value(val, label, env)
    if not _IDENTIFIER_RE.fullmatch(val):
        raise SigningRefused(
            f"{label} is invalid (must be 3-64 alphanumeric/hyphen chars, starting and ending with alphanumeric)"
        )
    return val


def validate_description(raw: str | None, env: Mapping[str, str]) -> str | None:
    if raw is None:
        return None
    val = raw.strip()
    if not val:
        raise SigningRefused("--description must not be empty when provided")
    if val.startswith(("@", "-")):
        raise SigningRefused("--description must not start with '@' or '-'")
    _check_no_shell_meta(val, "--description")
    _check_no_secret_value(val, "--description", env)
    if not _DESCRIPTION_RE.fullmatch(val):
        raise SigningRefused("--description contains disallowed characters or exceeds 128 chars")
    return val


def validate_description_url(raw: str | None, env: Mapping[str, str]) -> str | None:
    if raw is None:
        return None
    val = raw.strip()
    if not val:
        raise SigningRefused("--description-url must not be empty when provided")
    _check_no_shell_meta(val, "--description-url")
    _check_no_secret_value(val, "--description-url", env)
    parts = urllib.parse.urlsplit(val)
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise SigningRefused("--description-url must be a valid https:// URL")
    if parts.username is not None or parts.password is not None:
        raise SigningRefused("--description-url must not contain embedded credentials")
    return val


def validate_timeout(raw: int) -> int:
    if not (MIN_TIMEOUT_SECONDS <= raw <= MAX_TIMEOUT_SECONDS):
        raise SigningRefused(
            f"--timeout must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS} seconds"
        )
    return int(raw)


def validate_tool_bin(tool: str, raw_bin: str | None, env: Mapping[str, str]) -> str:
    val = tool if raw_bin is None else raw_bin.strip()
    if not val:
        raise SigningRefused("--tool-bin must not be empty")
    _check_no_unc_or_device_path(val, "--tool-bin")
    _check_no_shell_meta(val, "--tool-bin")
    _check_no_secret_value(val, "--tool-bin", env)
    if val.startswith("-"):
        raise SigningRefused("--tool-bin must not start with '-'")
    low = val.lower()
    if any(low.endswith(ext) for ext in _FORBIDDEN_WIN_SCRIPT_EXTS):
        raise SigningRefused("--tool-bin must not reference a Windows script/batch extension")
    if os.name == "nt":
        base = os.path.basename(val)
        if "." in base and not base.lower().endswith(".exe"):
            raise SigningRefused("--tool-bin on Windows must be an .exe executable")
    return val


def validate_allowed_root(raw_root: str | None, env: Mapping[str, str], *, dry_run: bool) -> str:
    """Validate --allowed-root (required in live mode; defaults to CWD in --dry-run; never FS root)."""
    if raw_root is None:
        if not dry_run:
            raise SigningRefused("--allowed-root is required in live signing mode")
        raw = os.getcwd()
    else:
        raw = raw_root.strip()
    if not raw:
        raise SigningRefused("--allowed-root must not be empty")
    _check_no_unc_or_device_path(raw, "--allowed-root")
    _check_no_shell_meta(raw, "--allowed-root")
    _check_no_secret_value(raw, "--allowed-root", env)
    if not os.path.isdir(raw):
        raise SigningRefused("--allowed-root does not exist or is not a directory")
    real_root = os.path.realpath(raw)
    _check_no_unc_or_device_path(real_root, "resolved --allowed-root")
    _check_no_shell_meta(real_root, "resolved --allowed-root")
    if os.path.dirname(real_root) == real_root:
        raise SigningRefused("--allowed-root must not be a filesystem root")
    return real_root


def _is_symlink_or_reparse(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == "nt":
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & _WIN_REPARSE_POINT_ATTR:
            return True
    return False


def _is_strictly_within(child_real: str, root_real: str) -> bool:
    c = os.path.normcase(os.path.abspath(child_real))
    r = os.path.normcase(os.path.abspath(root_real))
    try:
        common = os.path.commonpath([r, c])
    except ValueError:
        return False
    return common == r and c != r


def _check_no_parent_symlinks_within_root(raw_path: str, allowed_root_real: str) -> str:
    """M2/R1: Resolve relative --file against CWD, walk every component under allowed_root."""
    if os.path.isabs(raw_path):
        candidate = os.path.normpath(raw_path)
    else:
        candidate = os.path.normpath(os.path.join(os.path.realpath(os.getcwd()), raw_path))

    root_norm = os.path.normcase(os.path.abspath(allowed_root_real))
    cand_abs = os.path.abspath(candidate)
    cand_norm = os.path.normcase(cand_abs)

    # Try matching against allowed_root_real directly; if raw_path was constructed using an
    # un-resolved alias for allowed_root (e.g. /var vs /private/var), check parent realpath only
    # after verifying the suffix components.
    rel: str | None = None
    try:
        if os.path.commonpath([root_norm, cand_norm]) == root_norm and cand_norm != root_norm:
            rel = os.path.relpath(cand_abs, allowed_root_real)
    except ValueError:
        rel = None

    if rel is None:
        # Target is not even syntactically under allowed_root_real; check if its realpath is
        # outside allowed_root_real so we give a clear boundary refusal.
        real_cand = os.path.realpath(cand_abs)
        if not _is_strictly_within(real_cand, allowed_root_real):
            raise SigningRefused("target file is outside --allowed-root")
        # If realpath is inside allowed_root_real despite non-matching prefix, a parent component
        # above/in raw_path must be a symlink/junction — refuse fail-closed.
        raise SigningRefused("target file traverses a symlink or path alias outside --allowed-root")

    parts = pathlib.PurePath(rel).parts
    if not parts or any(part in ("..", "") for part in parts):
        raise SigningRefused("target file escapes --allowed-root")

    cur = allowed_root_real
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except OSError:
            raise SigningRefused("target file does not exist or cannot be stat'd") from None
        if _is_symlink_or_reparse(st):
            if idx < len(parts) - 1:
                raise SigningRefused("target file parent directory must not be a symlink or junction")
            raise SigningRefused("target file must not be a symlink or junction")

    real_target = os.path.realpath(cur)
    if not _is_strictly_within(real_target, allowed_root_real):
        raise SigningRefused("resolved target file escapes --allowed-root")
    return cur


def _parse_pe_cert_table(fd: int, size: int, e_lfanew: int) -> tuple[int, int]:
    """Parse PE32 (0x10b) / PE32+ (0x20b) Optional Header Certificate Table (Data Directory #4)."""
    coff_off = e_lfanew + 4
    if coff_off + 20 > size:
        raise SigningRefused("target file has truncated PE COFF header")

    os.lseek(fd, coff_off, os.SEEK_SET)
    coff = os.read(fd, 20)
    if len(coff) < 20:
        raise SigningRefused("target file has truncated PE COFF header")

    (_machine, _num_sec, _ts, _sym_ptr, _num_sym, opt_size, _chars) = struct.unpack("<HHIIIHH", coff)
    opt_off = coff_off + 20
    if opt_size < 2 or opt_off + opt_size > size:
        raise SigningRefused("target file has missing or truncated PE Optional Header")

    os.lseek(fd, opt_off, os.SEEK_SET)
    opt = os.read(fd, opt_size)
    if len(opt) < opt_size:
        raise SigningRefused("target file has truncated PE Optional Header")

    (magic,) = struct.unpack_from("<H", opt, 0)
    if magic == _PE32_MAGIC:
        num_rva_off = 92
        data_dir_off = 96
    elif magic == _PE32_PLUS_MAGIC:
        num_rva_off = 108
        data_dir_off = 112
    else:
        raise SigningRefused("target file has unsupported PE Optional Header magic")

    # Data Directory entry #4 (IMAGE_DIRECTORY_ENTRY_SECURITY) is at data_dir_off + 4 * 8 (8 bytes)
    cert_entry_off = data_dir_off + 4 * 8
    if opt_size < cert_entry_off + 8:
        raise SigningRefused("target file PE Optional Header has no Certificate Table directory entry")

    (num_rva_and_sizes,) = struct.unpack_from("<I", opt, num_rva_off)
    if num_rva_and_sizes <= 4:
        raise SigningRefused("target file PE Data Directory omits Certificate Table (index 4)")

    cert_va, cert_size = struct.unpack_from("<II", opt, cert_entry_off)
    if cert_va == 0 or cert_size == 0:
        raise SigningRefused("signed target file has empty PE Certificate Table (unsigned)")
    if cert_va + cert_size > size:
        raise SigningRefused("signed target file PE Certificate Table extends past end of file")
    return cert_va, cert_size


def _hash_and_verify_pe(
    fd: int,
    size: int,
    *,
    require_cert_table: bool = False,
) -> tuple[str, tuple[int, int] | None]:
    """Verify Windows PE header (MZ + PE\\0\\0 at e_lfanew) and compute SHA-256 from open fd."""
    if size < MIN_PE_SIZE:
        raise SigningRefused(f"target file is too small to be a Windows PE binary ({size} bytes)")
    if size > MAX_PE_SIZE:
        raise SigningRefused(f"target file exceeds maximum allowed size ({MAX_PE_SIZE} bytes)")

    os.lseek(fd, 0, os.SEEK_SET)
    dos_header = os.read(fd, 64)
    if len(dos_header) < 64 or dos_header[:2] != b"MZ":
        raise SigningRefused("target file is not a Windows PE binary (missing MZ magic)")

    (e_lfanew,) = struct.unpack_from("<I", dos_header, 0x3C)
    if e_lfanew < 0x40 or e_lfanew + 4 > size:
        raise SigningRefused("target file has invalid PE header offset")

    os.lseek(fd, e_lfanew, os.SEEK_SET)
    pe_sig = os.read(fd, 4)
    if pe_sig != b"PE\x00\x00":
        raise SigningRefused("target file is not a valid Windows PE binary (missing PE\\0\\0 signature)")

    cert_info: tuple[int, int] | None = None
    if require_cert_table:
        cert_info = _parse_pe_cert_table(fd, size, e_lfanew)

    os.lseek(fd, 0, os.SEEK_SET)
    hasher = hashlib.sha256()
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        hasher.update(chunk)
    return hasher.hexdigest(), cert_info


def validate_target_file(
    raw_path: str,
    env: Mapping[str, str],
    *,
    allowed_root: str,
    require_cert_table: bool = False,
) -> dict[str, object]:
    """Strictly validate one target PE file: no UNC/device, no metachars, no symlinks, in allowed_root."""
    if not raw_path or not raw_path.strip():
        raise SigningRefused("empty --file path")
    _check_no_unc_or_device_path(raw_path, "--file")
    _check_no_shell_meta(raw_path, "--file")
    _check_no_secret_value(raw_path, "--file", env)
    if raw_path.startswith("-"):
        raise SigningRefused("--file path must not start with '-'")

    checked_path = _check_no_parent_symlinks_within_root(raw_path, allowed_root)

    try:
        lst = os.lstat(checked_path)
    except OSError:
        raise SigningRefused("target file does not exist or cannot be stat'd") from None

    if _is_symlink_or_reparse(lst):
        raise SigningRefused("target file must not be a symlink or junction")
    if not stat.S_ISREG(lst.st_mode):
        raise SigningRefused("target file must be a regular file")

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(checked_path, open_flags)
    except OSError:
        raise SigningRefused("cannot open target file safely") from None

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise SigningRefused("opened target is not a regular file")
        if (fst.st_ino, fst.st_dev) != (lst.st_ino, lst.st_dev):
            raise SigningRefused("target file changed during open (TOCTOU)")
        sha256_hex, cert_info = _hash_and_verify_pe(
            fd,
            fst.st_size,
            require_cert_table=require_cert_table,
        )
        size = fst.st_size
    finally:
        os.close(fd)

    resolved = os.path.realpath(checked_path)
    _check_no_unc_or_device_path(resolved, "resolved --file")
    _check_no_shell_meta(resolved, "resolved --file")
    if resolved.startswith("-"):
        raise SigningRefused("resolved --file path must not start with '-'")
    if not _is_strictly_within(resolved, allowed_root):
        raise SigningRefused("resolved target file escapes --allowed-root")

    info: dict[str, object] = {
        "path": resolved,
        "pe_valid": True,
        "sha256": sha256_hex,
        "size": size,
    }
    if cert_info is not None:
        info["cert_table_present"] = True
        info["cert_table_offset"] = cert_info[0]
        info["cert_table_size"] = cert_info[1]
    return info


def build_signing_argv(
    *,
    tool: str,
    tool_bin: str,
    endpoint: str,
    account: str,
    cert_profile: str,
    timestamp_url: str,
    file_digest: str,
    timestamp_digest: str,
    files: Sequence[str],
    description: str | None = None,
    description_url: str | None = None,
) -> list[str]:
    """Construct the exact subprocess argv list (zero secrets)."""
    if tool == "sign":
        argv = [
            tool_bin,
            "code",
            "trusted-signing",
            "--trusted-signing-endpoint",
            endpoint,
            "--trusted-signing-account",
            account,
            "--trusted-signing-certificate-profile",
            cert_profile,
            "--file-digest",
            file_digest,
            "--timestamp-url",
            timestamp_url,
            "--timestamp-digest",
            timestamp_digest,
        ]
        if description is not None:
            argv.extend(["--description", description])
        if description_url is not None:
            argv.extend(["--description-url", description_url])
        argv.extend(files)
        return argv

    if tool == "jsign":
        endpoint_host = urllib.parse.urlsplit(endpoint).hostname or ""
        argv = [
            tool_bin,
            "--storetype",
            "TRUSTEDSIGNING",
            "--keystore",
            endpoint_host,
            "--alias",
            f"{account}/{cert_profile}",
            "--alg",
            JSIGN_DIGEST_MAP[file_digest],
            "--tsaurl",
            timestamp_url,
            "--tsmode",
            "RFC3161",
        ]
        if description is not None:
            argv.extend(["--name", description])
        if description_url is not None:
            argv.extend(["--url", description_url])
        argv.extend(files)
        return argv

    raise SigningRefused("unsupported --tool")


def verify_argv_no_secrets(argv: Sequence[str], env: Mapping[str, str]) -> None:
    """Final defense-in-depth check that no secret flag or secret value appears in argv."""
    for item in argv:
        low = item.lower()
        flag_name = low.split("=", 1)[0]
        if flag_name in _FORBIDDEN_ARGV_FLAGS:
            raise SigningRefused(f"forbidden credential flag in argv: {flag_name!r}")
        _check_no_secret_value(item, "argv element", env)


def _sanitized_child_env(env: Mapping[str, str]) -> dict[str, str]:
    """Strip PYTHON* and #2817 manifest key vars before invoking external signing CLI."""
    return {
        k: v
        for k, v in env.items()
        if not k.startswith("PYTHON") and k not in _ALWAYS_FORBIDDEN_ENV
    }


def _scrub_secrets(text: str, env: Mapping[str, str]) -> str:
    """Scrub sensitive env var values and secret-like patterns (incl. PEM body & Azure 8Q~)."""
    out = text
    for var in _SENSITIVE_AZURE_SECRET_ENV | _ALWAYS_FORBIDDEN_ENV:
        val = env.get(var, "")
        if val and len(val) >= 6:
            out = out.replace(val, "[REDACTED]")
    for pat in _SECRET_VALUE_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


def resolve_tool_executable(
    tool_bin: str,
    env: Mapping[str, str],
    *,
    which=None,
) -> str:
    """Resolve `tool_bin` to an absolute executable path without ever searching CWD.

    B1 (BatBadBut & CWD-hijack prevention):
    - On Windows, ONLY `.exe` executables are allowed (never `.bat`, `.cmd`, `.com`, `.ps1`, etc.),
      and `PATHEXT` is never consulted for script/batch extensions.
    - Explicitly splits `PATH`, skips empty / relative / `.` entries (and excludes CWD on Windows),
      and returns an absolute path so `argv[0]` is never a bare name subject to CWD hijacking.
    """
    _check_no_unc_or_device_path(tool_bin, "--tool-bin")
    _check_no_shell_meta(tool_bin, "--tool-bin")

    if which is not None:
        found = which(tool_bin)
        if not found:
            raise SigningRefused(
                "signing tool executable not found in PATH; install Microsoft.SignCLI or jsign"
            )
        _check_no_unc_or_device_path(found, "resolved --tool-bin")
        if not os.path.isabs(found):
            raise SigningRefused("resolved signing tool path must be absolute")
        if os.name == "nt" and not found.lower().endswith(".exe"):
            raise SigningRefused("resolved signing tool on Windows must be an .exe executable")
        return os.path.abspath(found)

    has_sep = (
        os.sep in tool_bin
        or (os.altsep is not None and os.altsep in tool_bin)
        or (os.name == "nt" and ":" in tool_bin)
    )
    if has_sep:
        if not os.path.isabs(tool_bin):
            raise SigningRefused("--tool-bin must be a bare executable name or an absolute path")
        if os.name == "nt" and not tool_bin.lower().endswith(".exe"):
            raise SigningRefused("--tool-bin on Windows must be an .exe executable")
        abs_bin = os.path.abspath(tool_bin)
        if os.path.isfile(abs_bin) and os.access(abs_bin, os.X_OK):
            return abs_bin
        raise SigningRefused("signing tool executable does not exist or is not executable")

    raw_path = env.get("PATH", "")
    cwd_norm = os.path.normcase(os.path.abspath(os.getcwd())) if os.name == "nt" else None

    safe_dirs: list[str] = []
    for entry in raw_path.split(os.pathsep):
        cleaned = entry.strip().strip('"')
        if not cleaned or cleaned in (".", ".."):
            continue
        if cleaned.startswith(("\\\\", "//")):
            continue
        if not os.path.isabs(cleaned):
            continue
        abs_dir = os.path.abspath(cleaned)
        if cwd_norm is not None and os.path.normcase(abs_dir) == cwd_norm:
            continue
        if os.path.isdir(abs_dir):
            safe_dirs.append(abs_dir)

    if os.name == "nt":
        # B1: STRICTLY .exe only on Windows — never consult PATHEXT for .BAT/.CMD/.COM
        if tool_bin.lower().endswith(".exe"):
            candidates = [tool_bin]
        elif "." in tool_bin:
            raise SigningRefused("--tool-bin on Windows must be an .exe executable")
        else:
            candidates = [f"{tool_bin}.exe"]
    else:
        candidates = [tool_bin]

    for directory in safe_dirs:
        for name in candidates:
            cand = os.path.join(directory, name)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return os.path.abspath(cand)

    raise SigningRefused(
        "signing tool executable not found in PATH; install Microsoft.SignCLI or jsign"
    )


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sign_windows_artifact_signing.py",
        description=(
            "Fail-closed wrapper for Microsoft Artifact Signing (sign CLI / jsign) "
            "with PE validation, allowed-root confinement, post-sign Certificate Table check, "
            "and --dry-run mode."
        ),
    )
    p.add_argument(
        "--tool",
        choices=ALLOWED_TOOLS,
        default="sign",
        help="Underlying signing tool: 'sign' (recommended for live OIDC) or 'jsign' (env-only/dry-run).",
    )
    p.add_argument(
        "--tool-bin",
        default=None,
        help="Optional explicit executable name or absolute path (.exe only on Windows).",
    )
    p.add_argument(
        "--endpoint",
        default=None,
        help=f"Azure Artifact Signing HTTPS endpoint (https://<region>.codesigning.azure.net; env: {ENV_ENDPOINT}).",
    )
    p.add_argument(
        "--account",
        default=None,
        help=f"Azure Artifact Signing account name (env: {ENV_ACCOUNT}).",
    )
    p.add_argument(
        "--cert-profile",
        default=None,
        help=f"Azure Artifact Signing certificate profile name (env: {ENV_CERT_PROFILE}).",
    )
    p.add_argument(
        "--timestamp-url",
        default=DEFAULT_TIMESTAMP_URL,
        help=f"RFC 3161 timestamp server URL (default: {DEFAULT_TIMESTAMP_URL}).",
    )
    p.add_argument(
        "--file-digest",
        choices=ALLOWED_DIGESTS,
        default=DEFAULT_DIGEST,
        help=f"File digest algorithm (default: {DEFAULT_DIGEST}).",
    )
    p.add_argument(
        "--timestamp-digest",
        choices=ALLOWED_DIGESTS,
        default=DEFAULT_DIGEST,
        help=f"Timestamp digest algorithm (default: {DEFAULT_DIGEST}).",
    )
    p.add_argument(
        "--description",
        default=None,
        help="Optional Authenticode description string (must not start with '@' or '-').",
    )
    p.add_argument(
        "--description-url",
        default=None,
        help="Optional Authenticode description HTTPS URL.",
    )
    p.add_argument(
        "--allowed-root",
        default=None,
        help="Directory boundary confining all --file targets (required in live mode; --dry-run defaults to the current working directory; a filesystem root is refused).",
    )
    p.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Subprocess timeout in seconds ({MIN_TIMEOUT_SECONDS}..{MAX_TIMEOUT_SECONDS}, default: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    p.add_argument(
        "--file",
        dest="files",
        action="append",
        required=True,
        help="Target Windows PE binary to sign (repeatable; regular file inside --allowed-root, no symlinks).",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate all inputs & PE targets, emit redacted signing plan JSON + argv, and exit 0 without calling Azure.",
    )
    return p


def _precheck_raw_argv(raw_argv: Sequence[str], env: Mapping[str, str]) -> None:
    """Reject secret-like flags or credential values before argparse even parses."""
    for token in raw_argv:
        low = token.lower()
        flag_name = low.split("=", 1)[0]
        if flag_name in _FORBIDDEN_ARGV_FLAGS:
            raise SigningRefused(
                f"secret/credential flag {flag_name!r} is forbidden; authenticate via Azure env/OIDC/Managed Identity"
            )
        _check_no_secret_value(token, "CLI argument", env)


def run(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    runner=subprocess.run,
    which=None,
) -> int:
    effective_env: Mapping[str, str] = os.environ if env is None else env
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    _precheck_raw_argv(raw_argv, effective_env)

    parser = _build_parser()
    args = parser.parse_args(raw_argv)

    auth_env_present = validate_environment(effective_env, dry_run=args.dry_run)
    timeout_s = validate_timeout(args.timeout)
    allowed_root = validate_allowed_root(args.allowed_root, effective_env, dry_run=args.dry_run)

    endpoint = validate_endpoint(
        args.endpoint if args.endpoint is not None else effective_env.get(ENV_ENDPOINT, ""),
        effective_env,
    )
    account = validate_identifier(
        args.account if args.account is not None else effective_env.get(ENV_ACCOUNT, ""),
        "--account",
        effective_env,
    )
    cert_profile = validate_identifier(
        args.cert_profile if args.cert_profile is not None else effective_env.get(ENV_CERT_PROFILE, ""),
        "--cert-profile",
        effective_env,
    )
    timestamp_url = validate_timestamp_url(args.timestamp_url, effective_env)
    description = validate_description(args.description, effective_env)
    description_url = validate_description_url(args.description_url, effective_env)
    tool_bin = validate_tool_bin(args.tool, args.tool_bin, effective_env)

    validated_files: list[dict[str, object]] = []
    seen_paths: set[str] = set()
    for fpath in args.files:
        info = validate_target_file(fpath, effective_env, allowed_root=allowed_root)
        resolved = str(info["path"])
        norm_key = os.path.normcase(resolved)
        if norm_key in seen_paths:
            raise SigningRefused("duplicate --file target")
        seen_paths.add(norm_key)
        validated_files.append(info)

    file_paths = [str(item["path"]) for item in validated_files]
    signing_argv = build_signing_argv(
        tool=args.tool,
        tool_bin=tool_bin,
        endpoint=endpoint,
        account=account,
        cert_profile=cert_profile,
        timestamp_url=timestamp_url,
        file_digest=args.file_digest,
        timestamp_digest=args.timestamp_digest,
        files=file_paths,
        description=description,
        description_url=description_url,
    )
    verify_argv_no_secrets(signing_argv, effective_env)

    plan: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "status": "dry_run_ok" if args.dry_run else "pending",
        "dry_run": bool(args.dry_run),
        "tool": args.tool,
        "endpoint": endpoint,
        "account": account,
        "cert_profile": cert_profile,
        "timestamp_url": timestamp_url,
        "file_digest": args.file_digest,
        "timestamp_digest": args.timestamp_digest,
        "allowed_root": allowed_root,
        "timeout_seconds": timeout_s,
        "auth_env_present": auth_env_present,
        "files": validated_files,
        "argv": signing_argv,
    }
    if description is not None:
        plan["description"] = description
    if description_url is not None:
        plan["description_url"] = description_url

    if args.dry_run:
        sys.stdout.write(json.dumps(plan, indent=2, sort_keys=True) + "\n")
        return 0

    child_env = _sanitized_child_env(effective_env)
    resolved_bin = resolve_tool_executable(tool_bin, child_env, which=which)
    _check_no_shell_meta(resolved_bin, "resolved --tool-bin")
    live_argv = [resolved_bin, *signing_argv[1:]]
    verify_argv_no_secrets(live_argv, effective_env)
    plan["argv"] = live_argv

    try:
        proc = runner(
            live_argv,
            shell=False,
            capture_output=True,
            text=True,
            check=False,
            env=child_env,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        raise SigningRefused(f"{args.tool} timed out after {timeout_s}s") from None

    if proc.returncode != 0:
        err_detail = _scrub_secrets((proc.stderr or proc.stdout or "").strip(), effective_env)
        if err_detail:
            sys.stderr.write(
                f"sign_windows_artifact_signing: {args.tool} failed (exit {proc.returncode}): {err_detail}\n"
            )
        else:
            sys.stderr.write(
                f"sign_windows_artifact_signing: {args.tool} failed (exit {proc.returncode})\n"
            )
        return int(proc.returncode)

    # B2: Post-signing verification — re-open safely, verify PE Certificate Table & hash changed
    post_files: list[dict[str, object]] = []
    for pre in validated_files:
        target_path = str(pre["path"])
        pre_sha = str(pre["sha256"])
        pre_size = int(pre["size"])
        post = validate_target_file(
            target_path,
            effective_env,
            allowed_root=allowed_root,
            require_cert_table=True,
        )
        post_sha = str(post["sha256"])
        post_size = int(post["size"])
        if post_sha == pre_sha:
            raise SigningRefused(
                "signing tool exited 0 but target file SHA-256 did not change (binary was not signed)"
            )
        post["sha256_before"] = pre_sha
        post["sha256_after"] = post_sha
        post["size_before"] = pre_size
        post["size_after"] = post_size
        post_files.append(post)

    plan["files"] = post_files
    plan["status"] = "signed"
    plan["returncode"] = 0
    sys.stdout.write(json.dumps(plan, indent=2, sort_keys=True) + "\n")
    return 0


def main() -> int:
    return run()


if __name__ == "__main__":
    raise SystemExit(main())
