#!/usr/bin/env python3
"""Fail-closed Windows Authenticode verifier for the a4sx release trust chain (decision #3438-C).

Verifies that an Authenticode-signed Windows PE binary (PE32 or PE32+):
  (a) Has an exact Authenticode PE image hash matching the embedded SpcIndirectDataContent
      digest (excluding the 4-byte CheckSum, the 8-byte Certificate Table Data Directory entry,
      and the trailing Certificate Table bytes, while hashing all headers, sections,
      inter-section alignment gaps, and any padding/overlay bytes up to the Certificate Table).
  (b) Matches the Authenticode PE image hash of an independently reproduced unsigned PE build
      (--unsigned). IMPORTANT: this tool verifies digest equality against a caller-supplied
      unsigned binary; callers such as a signing script MUST build the unsigned binary
      independently from a clean checkout (never by stripping the signed file).
  (c) Passes OS Authenticode / chain trust verification terminating at the expected root CA
      (default: Microsoft Identity Verification Root Certificate Authority 2020), with leaf
      Code Signing EKU (1.3.6.1.5.5.7.3.3), exact-once leaf Subject RDN pin, exact-once leaf
      Issuer RDN pin (Microsoft ID Verified CS EOC/AOC CA), and a verified Microsoft RFC 3161
      timestamp.
  (d) Contains strictly one PKCS#7 SignerInfo (refuses 0 or >1), strong digest/signature
      algorithms across SignedData.digestAlgorithms, SpcIndirectDataContent.digestAlgorithm,
      SignerInfo.digestAlgorithm, and SignerInfo.signatureAlgorithm, and zero unauthenticated
      attributes beyond the RFC 3161 timestamp OID (1.3.6.1.4.1.311.3.3.1; legacy PKCS#9
      countersignature 1.2.840.113549.1.9.6 is refused).

Design invariants:
- STANDALONE AND STDLIB-ONLY: safe to run under `python3 -I tools/verify_authenticode.py`.
- FAIL-CLOSED: refuses UNC/device/NT-namespace paths (`\\\\`, `//`, `\\??\\`, `/??/`),
  symlinks/reparse points, non-regular files, non-PE files, truncated/overlapping PE structures,
  trailing data after the Certificate Table, non-minimal DER lengths, duplicate SignedData
  certificates fields, weak hash/signature algorithms (MD5/SHA-1/sha1RSA), nested signatures,
  and missing OS trust verification.
- SINGLE-READ IN-MEMORY I/O: reads each PE binary ONCE via low-level `os.open` (`O_NOFOLLOW`
  on POSIX) + `os.fstat(fd)` (`S_ISREG`, bounded size), computes `verified_sha256` over the
  exact in-memory bytes, and performs all PE parsing, PKCS#7 extraction, and Authenticode
  hashing on that in-memory buffer (zero re-reads of the original path).
- SAFE SUBPROCESS: on Windows, resolves PowerShell via `kernel32.GetSystemDirectoryW` (never
  `SystemRoot`/`WINDIR` or PATH/CWD), writes the verified in-memory bytes to a private `0600`
  temp file (cleaned up in `finally`), passes that temp copy and extra PKCS#7 certs via
  environment variables (no shell interpolation), loads PKCS#7 certs into `ChainPolicy.ExtraStore`,
  and enforces a timeout. Even an in-place same-size rewrite with restored mtime on the original
  file cannot affect the verified bytes or `verified_sha256`. Note: revocation is not enforced
  (Offline, result discarded); trust = WinVerifyTrust Valid + root/identity pins.
- NO CLI PIN OVERRIDES: the CLI exposes no pin-override flags; `DEFAULT_EXPECTED_SUBJECT_RDNS`
  starts empty and fails closed until the first real Artifact Signing leaf certificate subject
  readback is pinned in code. Any programmatic pin/verifier override emits `TEST-ONLY-PASS`
  (never `PASS`) with `test_overrides_used: true`.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import io
import json
import os
import pathlib
import re
import stat
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Any, BinaryIO, Callable, Mapping, Sequence

SCHEMA_VERSION = "a4sx.verify-authenticode/1"

# PE constants
PE32_MAGIC = 0x10B
PE32PLUS_MAGIC = 0x20B
CERT_TABLE_DIR_INDEX = 4
WIN_CERT_REVISION_2_0 = 0x0200
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002

# ASN.1 / PKCS#7 / Authenticode OIDs
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
OID_RFC3161_COUNTERSIGN = "1.3.6.1.4.1.311.3.3.1"
OID_PKCS9_COUNTERSIGN = "1.2.840.113549.1.9.6"  # Refused per B1 (legacy countersignature)
OID_NESTED_SIGNATURE = "1.3.6.1.4.1.311.2.4.1"  # Refused per (d)
OID_EXT_KEY_USAGE = "2.5.29.37"
OID_EKU_CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
OID_EKU_TIME_STAMPING = "1.3.6.1.5.5.7.3.8"

# Strictly RFC 3161 Authenticode timestamp OID only (B1)
ALLOWED_UNAUTH_ATTR_OIDS = frozenset({OID_RFC3161_COUNTERSIGN})

# Strong digest OIDs allowed across SignedData, SpcIndirectDataContent, and SignerInfo (B2)
STRONG_DIGEST_OIDS: Mapping[str, tuple[str, int]] = {
    "2.16.840.1.101.3.4.2.1": ("sha256", 32),
    "2.16.840.1.101.3.4.2.2": ("sha384", 48),
    "2.16.840.1.101.3.4.2.3": ("sha512", 64),
}

WEAK_DIGEST_OIDS: Mapping[str, str] = {
    "1.2.840.113549.2.5": "md5",
    "1.3.14.3.2.26": "sha1",
}

# Strong signature algorithm OIDs allowed in SignerInfo.signatureAlgorithm (B2).
# Note: in CMS/PKCS#7, rsaEncryption (1.2.840.113549.1.1.1) is standard when paired with a
# strong SignerInfo.digestAlgorithm (SHA-256/384/512), which is independently enforced.
STRONG_SIGNATURE_OIDS: Mapping[str, str] = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
}

WEAK_SIGNATURE_OIDS: Mapping[str, str] = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.3.14.3.2.29": "sha1WithRSASignature",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10040.4.3": "dsa-with-sha1",
}

# Standard X.500 Subject/Issuer RDN OIDs -> short names
RDN_OID_TO_NAME: Mapping[str, str] = {
    "2.5.4.3": "CN",
    "2.5.4.5": "SERIALNUMBER",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "S",
    "2.5.4.9": "STREET",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.15": "BUSINESSCATEGORY",
    "1.2.840.113549.1.9.1": "E",
    "0.9.2342.19200300.100.1.25": "DC",
}

# Microsoft Identity Verification Root Certificate Authority 2020 (Microsoft Artifact Signing root)
MS_ARTIFACT_SIGNING_ROOT_SHA256 = (
    "5367f20c7ade0e2bca790915056d086b720c33c1fa2a2661acf787e3292e1270"
)

# Microsoft RFC 3161 Timestamp Service trusted roots:
# - Microsoft Identity Verification Root Certificate Authority 2020
# - Microsoft Root Certificate Authority 2010
# - Microsoft Root Certificate Authority 2011
MS_TSA_ROOT_SHA256S = frozenset({
    "5367f20c7ade0e2bca790915056d086b720c33c1fa2a2661acf787e3292e1270",
    "df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e",
    "847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61",
})

# Exact-once leaf Subject RDN pin (N3).
# Intentionally EMPTY (fail-closed) until the first real production Microsoft Artifact Signing
# leaf certificate subject readback is pinned in code (CN, O, L, S, C).
DEFAULT_EXPECTED_SUBJECT_RDNS: Mapping[str, str] = {}

# Exact-once leaf Issuer RDN pin (N3): Microsoft Artifact Signing Public Trust issuing CAs
DEFAULT_EXPECTED_ISSUER_RDNS: Mapping[str, str] = {
    "O": "Microsoft Corporation",
    "C": "US",
}
DEFAULT_EXPECTED_ISSUER_CN_REGEX = r"^Microsoft ID Verified CS (EOC|AOC) CA \d{2}\Z"

# Microsoft RFC 3161 TSA leaf Subject RDN pin (B1) — fully anchored with \Z
MS_TSA_EXPECTED_SUBJECT_RDNS: Mapping[str, str] = {
    "O": "Microsoft Corporation",
    "C": "US",
}
MS_TSA_CN_REGEX = re.compile(
    r"^Microsoft (?:Public RSA Time Stamping Authority|Time-Stamp Service)\Z",
    re.ASCII,
)

DEFAULT_TIMEOUT_SECONDS = 60
MAX_DER_DEPTH = 64
MAX_CERT_TABLE_BYTES = 16 * 1024 * 1024  # 16 MiB sanity cap for WIN_CERTIFICATE
MAX_PE_FILE_BYTES = 512 * 1024 * 1024  # 512 MiB sanity cap for single-read PE buffer
HASH_CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming chunk size

# Sentinel for detecting programmatic pin overrides on verify_authenticode()
_UNSET: Any = object()

# Windows FILE_ATTRIBUTE_REPARSE_POINT bit
_WIN_FILE_ATTR_REPARSE_POINT = 0x0400


class VerificationError(Exception):
    """Base error for fail-closed verification rejections."""


class PathSecurityError(VerificationError):
    """Raised when a file path violates path/symlink/UNC/NT-prefix safety rules."""


class PEFormatError(VerificationError):
    """Raised when a PE binary is malformed or unsupported."""


class ASN1Error(VerificationError):
    """Raised when ASN.1 DER / PKCS#7 / X.509 data is malformed."""


# ---------------------------------------------------------------------------
# Path & Single-FD File Safety (N7, N8)
# ---------------------------------------------------------------------------


def _reject_forbidden_path_prefix(raw_path: str, label: str) -> None:
    if not raw_path or "\x00" in raw_path:
        raise PathSecurityError(f"{label}: empty path or NUL byte")
    # Refuse UNC (\\server\share, //server/share), Windows device (\\?\, \\.\),
    # and NT object-manager (\??\, /??/) path prefixes before any lstat/open (N8).
    if (
        raw_path.startswith("\\\\")
        or raw_path.startswith("//")
        or raw_path.startswith("\\??\\")
        or raw_path.startswith("/??/")
    ):
        raise PathSecurityError(
            f"{label}: UNC, device, or NT namespace path is refused: {raw_path!r}"
        )


def validate_safe_file_path(
    raw_path: str,
    *,
    label: str = "file",
    allowed_root: str | None = None,
) -> pathlib.Path:
    """Validate that raw_path is a safe, existing regular file (no UNC/device/NT-prefix/symlink)."""
    _reject_forbidden_path_prefix(raw_path, label)
    path = pathlib.Path(raw_path)

    try:
        st = os.lstat(path)
    except OSError as exc:
        raise PathSecurityError(f"{label}: cannot stat {raw_path!r}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise PathSecurityError(f"{label}: symlink is refused: {raw_path!r}")

    win_attrs = getattr(st, "st_file_attributes", 0)
    if win_attrs & _WIN_FILE_ATTR_REPARSE_POINT:
        raise PathSecurityError(f"{label}: Windows reparse point is refused: {raw_path!r}")

    if not stat.S_ISREG(st.st_mode):
        raise PathSecurityError(f"{label}: not a regular file: {raw_path!r}")

    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise PathSecurityError(f"{label}: cannot resolve {raw_path!r}: {exc}") from exc

    if allowed_root is not None:
        _reject_forbidden_path_prefix(allowed_root, "allowed_root")
        try:
            root_resolved = pathlib.Path(allowed_root).resolve(strict=True)
        except OSError as exc:
            raise PathSecurityError(
                f"allowed_root: cannot resolve {allowed_root!r}: {exc}"
            ) from exc
        try:
            rel = resolved.relative_to(root_resolved)
        except ValueError as exc:
            raise PathSecurityError(
                f"{label}: path {resolved} escapes allowed root {root_resolved}"
            ) from exc
        cur = root_resolved
        for part in rel.parts:
            cur = cur / part
            try:
                cst = os.lstat(cur)
            except OSError as exc:
                raise PathSecurityError(f"{label}: cannot lstat component {cur}: {exc}") from exc
            if stat.S_ISLNK(cst.st_mode) or (
                getattr(cst, "st_file_attributes", 0) & _WIN_FILE_ATTR_REPARSE_POINT
            ):
                raise PathSecurityError(f"{label}: symlink/reparse point component refused: {cur}")

    return resolved


def _open_regular_file_fd(path: pathlib.Path, *, label: str) -> tuple[BinaryIO, os.stat_result]:
    """Open a regular file once via os.open + fstat (N7 single-fd anti-TOCTOU)."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise PathSecurityError(f"{label}: cannot open {str(path)!r}: {exc}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            os.close(fd)
            raise PathSecurityError(f"{label}: opened file is not a regular file: {str(path)!r}")
        fh = os.fdopen(fd, "rb")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return fh, fst


def _read_regular_file_once(
    path: pathlib.Path,
    *,
    label: str,
    max_bytes: int = MAX_PE_FILE_BYTES,
) -> bytes:
    """Read a regular file ONCE into memory from a single open fd (bounded size, anti-TOCTOU)."""
    fh, fst = _open_regular_file_fd(path, label=label)
    with fh:
        if fst.st_size > max_bytes:
            raise PEFormatError(
                f"{label}: file size ({fst.st_size} bytes) exceeds maximum allowed "
                f"({max_bytes} bytes)"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = fh.read(HASH_CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise PEFormatError(
                    f"{label}: file grew past maximum allowed size ({max_bytes} bytes) during read"
                )
            chunks.append(chunk)
        return b"".join(chunks)


def _write_private_temp_file(tmp_dir: str, data: bytes, *, suffix: str) -> pathlib.Path:
    """Write bytes to a newly created 0600 temp file inside tmp_dir and close it before return."""
    temp_path = pathlib.Path(tmp_dir) / f"target{suffix}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(str(temp_path), flags, 0o600)
    try:
        fh = os.fdopen(fd, "wb")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    with fh:
        fh.write(data)
        fh.flush()
    return temp_path


# ---------------------------------------------------------------------------
# PE32 / PE32+ Parsing & Exact Authenticode PE Image Hashing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PESection:
    name: str
    pointer_to_raw_data: int
    size_of_raw_data: int


@dataclass(frozen=True)
class PEInfo:
    pe_format: str  # "PE32" or "PE32+"
    file_size: int
    e_lfanew: int
    checksum_offset: int
    size_of_headers: int
    cert_dir_entry_offset: int | None
    cert_table_offset: int
    cert_table_size: int
    sections: tuple[PESection, ...]
    sum_of_bytes_hashed: int
    extra_data_size: int


def _read_exact(fh: BinaryIO, offset: int, length: int) -> bytes:
    fh.seek(offset)
    data = fh.read(length)
    if len(data) != length:
        raise PEFormatError(
            f"unexpected EOF reading {length} bytes at offset {offset} (got {len(data)})"
        )
    return data


def _hash_range(fh: BinaryIO, hasher: Any, offset: int, length: int) -> None:
    if length <= 0:
        return
    fh.seek(offset)
    remaining = length
    while remaining > 0:
        chunk = fh.read(min(HASH_CHUNK_SIZE, remaining))
        if not chunk:
            raise PEFormatError(f"unexpected EOF while hashing at offset {offset}")
        hasher.update(chunk)
        remaining -= len(chunk)


def parse_pe_stream(fh: BinaryIO) -> PEInfo:
    """Parse and strictly validate a PE32 or PE32+ file from an already-open binary stream."""
    fh.seek(0, os.SEEK_END)
    file_size = fh.tell()
    if file_size < 64:
        raise PEFormatError(f"file too small to be a PE binary ({file_size} bytes)")

    dos_header = _read_exact(fh, 0, 64)
    if dos_header[:2] != b"MZ":
        raise PEFormatError("missing MZ DOS signature")

    (e_lfanew,) = struct.unpack_from("<I", dos_header, 0x3C)
    if e_lfanew < 64 or e_lfanew + 24 > file_size:
        raise PEFormatError(f"invalid e_lfanew={e_lfanew} for file_size={file_size}")

    pe_sig_and_coff = _read_exact(fh, e_lfanew, 24)
    if pe_sig_and_coff[:4] != b"PE\x00\x00":
        raise PEFormatError("missing PE\\0\\0 signature")

    (num_sections,) = struct.unpack_from("<H", pe_sig_and_coff, 6)
    (size_of_opt_header,) = struct.unpack_from("<H", pe_sig_and_coff, 20)

    opt_off = e_lfanew + 24
    if opt_off + size_of_opt_header > file_size:
        raise PEFormatError("Optional Header extends past EOF")
    if size_of_opt_header < 96:
        raise PEFormatError(f"Optional Header too small ({size_of_opt_header} bytes)")

    opt_header = _read_exact(fh, opt_off, size_of_opt_header)
    (magic,) = struct.unpack_from("<H", opt_header, 0)
    if magic == PE32_MAGIC:
        pe_format = "PE32"
        num_rva_off = 92
        dd_rel_off = 96
    elif magic == PE32PLUS_MAGIC:
        pe_format = "PE32+"
        if size_of_opt_header < 112:
            raise PEFormatError(f"PE32+ Optional Header too small ({size_of_opt_header} bytes)")
        num_rva_off = 108
        dd_rel_off = 112
    else:
        raise PEFormatError(f"unsupported PE Optional Header magic: 0x{magic:04x}")

    (size_of_headers,) = struct.unpack_from("<I", opt_header, 60)
    checksum_offset = opt_off + 64
    (num_rva_and_sizes,) = struct.unpack_from("<I", opt_header, num_rva_off)

    sec_table_off = opt_off + size_of_opt_header
    sec_table_size = num_sections * 40
    if sec_table_off + sec_table_size > file_size:
        raise PEFormatError("Section table extends past EOF")
    if size_of_headers < sec_table_off + sec_table_size:
        raise PEFormatError(
            f"SizeOfHeaders ({size_of_headers}) smaller than headers end "
            f"({sec_table_off + sec_table_size})"
        )
    if size_of_headers > file_size:
        raise PEFormatError(f"SizeOfHeaders ({size_of_headers}) exceeds file_size ({file_size})")

    cert_dir_entry_offset: int | None = None
    cert_table_offset = 0
    cert_table_size = 0

    if num_rva_and_sizes > CERT_TABLE_DIR_INDEX:
        cert_dir_rel = dd_rel_off + CERT_TABLE_DIR_INDEX * 8
        if cert_dir_rel + 8 > size_of_opt_header:
            raise PEFormatError(
                "Certificate Table Data Directory entry extends past Optional Header"
            )
        cert_dir_entry_offset = opt_off + cert_dir_rel
        cert_table_offset, cert_table_size = struct.unpack_from("<II", opt_header, cert_dir_rel)
        if (cert_table_offset == 0) != (cert_table_size == 0):
            raise PEFormatError(
                f"inconsistent Certificate Table entry: offset={cert_table_offset}, "
                f"size={cert_table_size}"
            )
        if cert_table_size > 0:
            if cert_table_offset < size_of_headers:
                raise PEFormatError("Certificate Table overlaps PE headers")
            if cert_table_offset + cert_table_size > file_size:
                raise PEFormatError("Certificate Table extends past EOF")
            if cert_table_offset + cert_table_size != file_size:
                raise PEFormatError(
                    "unauthenticated trailing bytes present after Certificate Table "
                    f"(cert_end={cert_table_offset + cert_table_size}, file_size={file_size})"
                )
            if cert_table_size > MAX_CERT_TABLE_BYTES:
                raise PEFormatError(f"Certificate Table exceeds cap ({cert_table_size} bytes)")

    effective_end = file_size - cert_table_size
    sec_table_bytes = _read_exact(fh, sec_table_off, sec_table_size)
    raw_sections: list[PESection] = []
    for i in range(num_sections):
        entry_off = i * 40
        raw_name = sec_table_bytes[entry_off : entry_off + 8]
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        (size_of_raw_data, ptr_to_raw_data) = struct.unpack_from(
            "<II", sec_table_bytes, entry_off + 16
        )
        if size_of_raw_data == 0:
            continue
        if ptr_to_raw_data < size_of_headers:
            raise PEFormatError(
                f"section {name!r} overlaps PE headers "
                f"(PointerToRawData={ptr_to_raw_data} < SizeOfHeaders={size_of_headers})"
            )
        if ptr_to_raw_data + size_of_raw_data > effective_end:
            raise PEFormatError(
                f"section {name!r} extends past image/Certificate Table boundary "
                f"({ptr_to_raw_data + size_of_raw_data} > {effective_end})"
            )
        raw_sections.append(PESection(name, ptr_to_raw_data, size_of_raw_data))

    raw_sections.sort(key=lambda s: s.pointer_to_raw_data)
    prev_end = size_of_headers
    sum_of_bytes_hashed = size_of_headers
    for sec in raw_sections:
        if sec.pointer_to_raw_data < prev_end:
            raise PEFormatError(
                f"overlapping PE sections at offset {sec.pointer_to_raw_data} "
                f"(previous ended at {prev_end})"
            )
        prev_end = sec.pointer_to_raw_data + sec.size_of_raw_data
        sum_of_bytes_hashed += sec.size_of_raw_data

    extra_data_size = effective_end - sum_of_bytes_hashed
    if extra_data_size < 0:
        raise PEFormatError(
            f"computed Authenticode extra_data_size is negative ({extra_data_size})"
        )

    return PEInfo(
        pe_format=pe_format,
        file_size=file_size,
        e_lfanew=e_lfanew,
        checksum_offset=checksum_offset,
        size_of_headers=size_of_headers,
        cert_dir_entry_offset=cert_dir_entry_offset,
        cert_table_offset=cert_table_offset,
        cert_table_size=cert_table_size,
        sections=tuple(raw_sections),
        sum_of_bytes_hashed=sum_of_bytes_hashed,
        extra_data_size=extra_data_size,
    )


def parse_pe(path: pathlib.Path) -> PEInfo:
    """Parse and strictly validate a PE32 or PE32+ file."""
    fh, _ = _open_regular_file_fd(path, label="pe")
    with fh:
        return parse_pe_stream(fh)


def compute_authenticode_pe_hash_stream(
    fh: BinaryIO,
    pe: PEInfo,
    algorithm: str = "sha256",
    *,
    pad_unsigned_to_8: bool = False,
) -> str:
    """Compute the exact Microsoft Authenticode PE image hash on an open binary stream."""
    if algorithm not in ("sha256", "sha384", "sha512"):
        raise ValueError(f"unsupported or weak hash algorithm: {algorithm!r}")

    effective_end = pe.file_size - pe.cert_table_size
    hasher = hashlib.new(algorithm)

    # 1. Hash from start of file up to CheckSum
    _hash_range(fh, hasher, 0, pe.checksum_offset)

    # 2. Skip 4-byte CheckSum; skip 8-byte Certificate Table directory entry if present;
    #    then hash every remaining byte up to effective_end (cert_table_offset or EOF).
    after_checksum = pe.checksum_offset + 4
    if pe.cert_dir_entry_offset is not None:
        _hash_range(fh, hasher, after_checksum, pe.cert_dir_entry_offset - after_checksum)
        after_cert_dir = pe.cert_dir_entry_offset + 8
        _hash_range(fh, hasher, after_cert_dir, effective_end - after_cert_dir)
    else:
        _hash_range(fh, hasher, after_checksum, effective_end - after_checksum)

    if pad_unsigned_to_8 and pe.cert_table_size == 0:
        rem = effective_end % 8
        if rem != 0:
            hasher.update(b"\x00" * (8 - rem))

    return hasher.hexdigest()


def compute_authenticode_pe_hash(
    path: pathlib.Path,
    algorithm: str = "sha256",
    *,
    pad_unsigned_to_8: bool = False,
) -> tuple[str, PEInfo]:
    """Compute the exact Microsoft Authenticode PE image hash from a single open fd."""
    fh, _ = _open_regular_file_fd(path, label="pe")
    with fh:
        pe = parse_pe_stream(fh)
        digest = compute_authenticode_pe_hash_stream(
            fh, pe, algorithm=algorithm, pad_unsigned_to_8=pad_unsigned_to_8
        )
    return digest, pe


def extract_pkcs7_from_stream(fh: BinaryIO, pe: PEInfo) -> bytes:
    """Extract the single WIN_CERTIFICATE PKCS#7 SignedData DER blob from an open stream."""
    if pe.cert_table_offset == 0 or pe.cert_table_size == 0:
        raise PEFormatError("PE binary has no Authenticode Certificate Table")
    if pe.cert_table_size < 8:
        raise PEFormatError("Certificate Table smaller than WIN_CERTIFICATE header")

    cert_table = _read_exact(fh, pe.cert_table_offset, pe.cert_table_size)
    dw_length, w_revision, w_cert_type = struct.unpack_from("<IHH", cert_table, 0)
    if w_revision != WIN_CERT_REVISION_2_0:
        raise PEFormatError(f"unsupported WIN_CERTIFICATE revision: 0x{w_revision:04x}")
    if w_cert_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA:
        raise PEFormatError(f"unsupported WIN_CERTIFICATE type: 0x{w_cert_type:04x}")
    if dw_length <= 8 or dw_length > pe.cert_table_size:
        raise PEFormatError(
            f"invalid WIN_CERTIFICATE dwLength={dw_length} for cert_table_size={pe.cert_table_size}"
        )

    trailing = cert_table[dw_length:]
    if len(trailing) >= 8 or any(b != 0 for b in trailing):
        raise PEFormatError(
            "unexpected trailing bytes or second WIN_CERTIFICATE entry in Certificate Table"
        )

    return cert_table[8:dw_length]


def extract_pkcs7_from_pe(path: pathlib.Path, pe: PEInfo) -> bytes:
    """Extract the single WIN_CERTIFICATE PKCS#7 SignedData DER blob from a signed PE."""
    fh, _ = _open_regular_file_fd(path, label="pe")
    with fh:
        return extract_pkcs7_from_stream(fh, pe)


# ---------------------------------------------------------------------------
# Pure-Python Strict ASN.1 DER / PKCS#7 SignedData / X.509 Parser (B2, B3, N1, N2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DERElement:
    tag: int
    constructed: bool
    value: bytes
    raw: bytes


def decode_der(data: bytes, offset: int = 0, depth: int = 0) -> tuple[DERElement, int]:
    """Decode one strict DER TLV element starting at offset (enforces minimal DER lengths)."""
    if depth > MAX_DER_DEPTH:
        raise ASN1Error("ASN.1 DER nesting depth exceeded")
    if offset >= len(data):
        raise ASN1Error("unexpected end of DER data")

    start = offset
    tag = data[offset]
    offset += 1
    if (tag & 0x1F) == 0x1F:
        raise ASN1Error("high-tag-number form not supported in strict Authenticode parser")
    constructed = bool(tag & 0x20)

    if offset >= len(data):
        raise ASN1Error("truncated DER length")
    first_len = data[offset]
    offset += 1
    if first_len == 0x80:
        raise ASN1Error("indefinite-length BER encoding is refused (DER required)")
    if first_len < 0x80:
        length = first_len
    else:
        num_len_bytes = first_len & 0x7F
        if num_len_bytes == 0 or num_len_bytes > 4 or offset + num_len_bytes > len(data):
            raise ASN1Error("invalid DER length octets")
        len_octets = data[offset : offset + num_len_bytes]
        if len_octets[0] == 0x00:
            raise ASN1Error("non-minimal DER length encoding (leading zero byte refused)")
        length = int.from_bytes(len_octets, "big")
        if length < 0x80:
            raise ASN1Error("non-minimal DER length encoding (long form used for length < 128)")
        offset += num_len_bytes

    end = offset + length
    if end > len(data):
        raise ASN1Error("DER value extends past buffer")

    return DERElement(tag=tag, constructed=constructed, value=data[offset:end], raw=data[start:end]), end


def decode_der_children(data: bytes, depth: int = 0) -> list[DERElement]:
    """Decode all DER children inside a constructed element's value bytes."""
    children: list[DERElement] = []
    off = 0
    while off < len(data):
        elem, off = decode_der(data, off, depth + 1)
        children.append(elem)
    return children


def decode_oid(value: bytes) -> str:
    """Decode DER OBJECT IDENTIFIER content bytes into dotted decimal string."""
    if not value:
        raise ASN1Error("empty OID")
    first = value[0]
    arc0 = min(first // 40, 2)
    arc1 = first - arc0 * 40
    arcs = [str(arc0), str(arc1)]
    acc = 0
    in_arc = False
    for b in value[1:]:
        if not in_arc and b == 0x80:
            raise ASN1Error("non-canonical OID subidentifier")
        in_arc = True
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(str(acc))
            acc = 0
            in_arc = False
    if in_arc:
        raise ASN1Error("truncated OID subidentifier")
    return ".".join(arcs)


def _decode_asn1_string(elem: DERElement) -> str:
    """Decode ASN.1 string strictly, converting UnicodeDecodeError to ASN1Error (B3)."""
    try:
        if elem.tag == 0x0C:  # UTF8String
            return elem.value.decode("utf-8")
        if elem.tag in (0x13, 0x16, 0x14):  # PrintableString, IA5String, T61String
            return elem.value.decode("latin-1")
        if elem.tag == 0x1E:  # BMPString
            return elem.value.decode("utf-16-be")
        return elem.value.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ASN1Error(f"invalid encoded ASN.1 string (tag 0x{elem.tag:02x}): {exc}") from exc


def _parse_x500_name(name_elem: DERElement) -> dict[str, list[str]]:
    """Parse X.500 Name SEQUENCE OF RelativeDistinguishedName into {RDN_NAME: [values]}."""
    if name_elem.tag != 0x30:
        raise ASN1Error("X.500 Name must be a SEQUENCE")
    rdns: dict[str, list[str]] = {}
    for rdn_set in decode_der_children(name_elem.value):
        if rdn_set.tag != 0x31:
            raise ASN1Error("RDN must be a SET")
        for atv in decode_der_children(rdn_set.value):
            if atv.tag != 0x30:
                raise ASN1Error("AttributeTypeAndValue must be a SEQUENCE")
            parts = decode_der_children(atv.value)
            if len(parts) != 2 or parts[0].tag != 0x06:
                raise ASN1Error("malformed AttributeTypeAndValue")
            oid = decode_oid(parts[0].value)
            key = RDN_OID_TO_NAME.get(oid, oid)
            val = _decode_asn1_string(parts[1])
            rdns.setdefault(key, []).append(val)
    return rdns


def _extract_alg_oid(alg_elem: DERElement, *, context: str) -> str:
    if alg_elem.tag != 0x30:
        raise ASN1Error(f"{context}: AlgorithmIdentifier must be SEQUENCE")
    parts = decode_der_children(alg_elem.value)
    if not parts or parts[0].tag != 0x06:
        raise ASN1Error(f"{context}: malformed AlgorithmIdentifier")
    return decode_oid(parts[0].value)


def _validate_strong_digest_oid(oid: str, *, context: str) -> tuple[str, int]:
    if oid in WEAK_DIGEST_OIDS:
        raise ASN1Error(
            f"{context}: weak digest algorithm refused: {WEAK_DIGEST_OIDS[oid]} ({oid})"
        )
    if oid not in STRONG_DIGEST_OIDS:
        raise ASN1Error(f"{context}: unsupported digest algorithm OID: {oid}")
    return STRONG_DIGEST_OIDS[oid]


def _validate_strong_signature_oid(oid: str, *, context: str) -> str:
    if oid in WEAK_SIGNATURE_OIDS:
        raise ASN1Error(
            f"{context}: weak signature algorithm refused: {WEAK_SIGNATURE_OIDS[oid]} ({oid})"
        )
    if oid not in STRONG_SIGNATURE_OIDS:
        raise ASN1Error(f"{context}: unsupported signature algorithm OID: {oid}")
    return STRONG_SIGNATURE_OIDS[oid]


@dataclass(frozen=True)
class ParsedX509Cert:
    raw_der: bytes
    sha256: str
    serial_bytes: bytes
    issuer_der: bytes
    issuer_rdns: dict[str, list[str]]
    subject_rdns: dict[str, list[str]]
    ekus: tuple[str, ...]


def parse_x509_cert(cert_elem: DERElement) -> ParsedX509Cert:
    """Parse an X.509 certificate for serial, issuer RDNs, subject RDNs, and EKU OIDs."""
    if cert_elem.tag != 0x30:
        raise ASN1Error("X.509 Certificate must be a SEQUENCE")
    cert_children = decode_der_children(cert_elem.value)
    if len(cert_children) < 3 or cert_children[0].tag != 0x30:
        raise ASN1Error("malformed X.509 Certificate")

    tbs_children = decode_der_children(cert_children[0].value)
    idx = 0
    if tbs_children and tbs_children[0].tag == 0xA0:
        idx += 1  # optional [0] EXPLICIT version
    if len(tbs_children) < idx + 6:
        raise ASN1Error("truncated TBSCertificate")

    serial_elem = tbs_children[idx]
    if serial_elem.tag != 0x02:
        raise ASN1Error("X.509 serialNumber must be INTEGER")
    issuer_elem = tbs_children[idx + 2]
    subject_elem = tbs_children[idx + 4]
    issuer_rdns = _parse_x500_name(issuer_elem)
    subject_rdns = _parse_x500_name(subject_elem)

    ekus: list[str] = []
    for elem in tbs_children[idx + 6 :]:
        if elem.tag == 0xA3:  # [3] EXPLICIT Extensions
            ext_seq_list = decode_der_children(elem.value)
            if len(ext_seq_list) != 1 or ext_seq_list[0].tag != 0x30:
                raise ASN1Error("malformed X.509 Extensions wrapper")
            for ext in decode_der_children(ext_seq_list[0].value):
                if ext.tag != 0x30:
                    raise ASN1Error("X.509 Extension must be SEQUENCE")
                ext_parts = decode_der_children(ext.value)
                if len(ext_parts) < 2 or ext_parts[0].tag != 0x06:
                    raise ASN1Error("malformed X.509 Extension")
                ext_oid = decode_oid(ext_parts[0].value)
                if ext_oid == OID_EXT_KEY_USAGE:
                    ext_val_elem = ext_parts[-1]
                    if ext_val_elem.tag != 0x04:
                        raise ASN1Error("EKU extnValue must be OCTET STRING")
                    eku_seq, end = decode_der(ext_val_elem.value, 0)
                    if end != len(ext_val_elem.value) or eku_seq.tag != 0x30:
                        raise ASN1Error("malformed EKU KeyPurposeId SEQUENCE")
                    for oid_elem in decode_der_children(eku_seq.value):
                        if oid_elem.tag != 0x06:
                            raise ASN1Error("EKU entry must be OID")
                        ekus.append(decode_oid(oid_elem.value))

    return ParsedX509Cert(
        raw_der=cert_elem.raw,
        sha256=hashlib.sha256(cert_elem.raw).hexdigest(),
        serial_bytes=serial_elem.value,
        issuer_der=issuer_elem.raw,
        issuer_rdns=issuer_rdns,
        subject_rdns=subject_rdns,
        ekus=tuple(ekus),
    )


def parse_x509_cert_bytes(der_bytes: bytes) -> ParsedX509Cert:
    elem, end = decode_der(der_bytes, 0)
    if end != len(der_bytes):
        raise ASN1Error("trailing bytes after X.509 certificate DER")
    return parse_x509_cert(elem)


@dataclass(frozen=True)
class ParsedAuthenticodePKCS7:
    digest_algorithm: str
    embedded_digest: str
    signed_data_digest_algorithms: tuple[str, ...]
    signer_info_digest_algorithm: str | None
    signer_info_signature_algorithm: str | None
    signer_info_count: int
    unauthenticated_attr_oids: tuple[str, ...]
    leaf_cert: ParsedX509Cert | None
    certs: tuple[ParsedX509Cert, ...]


def parse_authenticode_pkcs7(pkcs7_bytes: bytes) -> ParsedAuthenticodePKCS7:
    """Parse Authenticode PKCS#7 SignedData and enforce strict structural & algorithm rules."""
    content_info, end = decode_der(pkcs7_bytes, 0)
    if end < len(pkcs7_bytes):
        pad = pkcs7_bytes[end:]
        if len(pad) >= 8 or any(b != 0 for b in pad):
            raise ASN1Error("trailing non-zero bytes after PKCS#7 ContentInfo")

    if content_info.tag != 0x30:
        raise ASN1Error("PKCS#7 ContentInfo must be SEQUENCE")
    ci_parts = decode_der_children(content_info.value)
    if len(ci_parts) != 2 or ci_parts[0].tag != 0x06 or ci_parts[1].tag != 0xA0:
        raise ASN1Error("malformed PKCS#7 ContentInfo")
    if decode_oid(ci_parts[0].value) != OID_SIGNED_DATA:
        raise ASN1Error(f"unexpected PKCS#7 contentType: {decode_oid(ci_parts[0].value)}")

    sd_children = decode_der_children(ci_parts[1].value)
    if len(sd_children) != 1 or sd_children[0].tag != 0x30:
        raise ASN1Error("malformed PKCS#7 SignedData wrapper")
    sd_fields = decode_der_children(sd_children[0].value)
    if len(sd_fields) < 4:
        raise ASN1Error("truncated PKCS#7 SignedData")

    # B2: Validate SignedData.digestAlgorithms SET (field index 1)
    sd_digest_algs_elem = sd_fields[1]
    if sd_digest_algs_elem.tag != 0x31:
        raise ASN1Error("SignedData.digestAlgorithms must be a SET")
    sd_digest_algs: list[str] = []
    for alg_elem in decode_der_children(sd_digest_algs_elem.value):
        oid = _extract_alg_oid(alg_elem, context="SignedData.digestAlgorithms")
        alg_name, _ = _validate_strong_digest_oid(oid, context="SignedData.digestAlgorithms")
        sd_digest_algs.append(alg_name)
    if not sd_digest_algs:
        raise ASN1Error("SignedData.digestAlgorithms SET is empty")

    # encapContentInfo is field index 2
    encap = sd_fields[2]
    if encap.tag != 0x30:
        raise ASN1Error("encapContentInfo must be SEQUENCE")
    encap_parts = decode_der_children(encap.value)
    if len(encap_parts) != 2 or encap_parts[0].tag != 0x06 or encap_parts[1].tag != 0xA0:
        raise ASN1Error("malformed encapContentInfo")
    encap_oid = decode_oid(encap_parts[0].value)
    if encap_oid != OID_SPC_INDIRECT_DATA:
        raise ASN1Error(f"unexpected Authenticode encapContentInfo OID: {encap_oid}")

    spc_list = decode_der_children(encap_parts[1].value)
    if len(spc_list) != 1 or spc_list[0].tag != 0x30:
        raise ASN1Error("malformed SpcIndirectDataContent")
    spc_fields = decode_der_children(spc_list[0].value)
    if len(spc_fields) != 2 or spc_fields[1].tag != 0x30:
        raise ASN1Error("malformed SpcIndirectDataContent fields")

    digest_info = decode_der_children(spc_fields[1].value)
    if len(digest_info) != 2 or digest_info[0].tag != 0x30 or digest_info[1].tag != 0x04:
        raise ASN1Error("malformed DigestInfo")
    digest_oid = _extract_alg_oid(digest_info[0], context="SpcIndirectDataContent.digestAlgorithm")
    digest_name, expected_len = _validate_strong_digest_oid(
        digest_oid, context="SpcIndirectDataContent.digestAlgorithm"
    )
    digest_bytes = digest_info[1].value
    if len(digest_bytes) != expected_len:
        raise ASN1Error(
            f"Authenticode digest length mismatch for {digest_name}: "
            f"got {len(digest_bytes)}, expected {expected_len}"
        )

    # Optional certificates [0] IMPLICIT (0xA0), optional crls [1] IMPLICIT (0xA1), then signerInfos SET (0x31)
    # N1: Refuse duplicate [0] certificates fields or duplicate signerInfos SETs in SignedData.
    certs: list[ParsedX509Cert] = []
    seen_certs_field = False
    seen_crls_field = False
    signer_infos_elem: DERElement | None = None
    for field in sd_fields[3:]:
        if field.tag == 0xA0:
            if seen_certs_field:
                raise ASN1Error("duplicate certificates [0] field in SignedData")
            seen_certs_field = True
            for cert_elem in decode_der_children(field.value):
                certs.append(parse_x509_cert(cert_elem))
        elif field.tag == 0xA1:
            if seen_crls_field:
                raise ASN1Error("duplicate crls [1] field in SignedData")
            seen_crls_field = True
        elif field.tag == 0x31:
            if signer_infos_elem is not None:
                raise ASN1Error("duplicate signerInfos SET in SignedData")
            signer_infos_elem = field
        else:
            raise ASN1Error(f"unexpected tag 0x{field.tag:02x} in SignedData")

    if signer_infos_elem is None:
        raise ASN1Error("missing signerInfos SET in SignedData")

    signer_infos = decode_der_children(signer_infos_elem.value)
    signer_info_count = len(signer_infos)

    unauth_oids: list[str] = []
    leaf_cert: ParsedX509Cert | None = None
    si_digest_name: str | None = None
    si_sig_name: str | None = None

    if signer_info_count == 1:
        si = signer_infos[0]
        if si.tag != 0x30:
            raise ASN1Error("SignerInfo must be SEQUENCE")
        si_fields = decode_der_children(si.value)
        if len(si_fields) < 5:
            raise ASN1Error("truncated SignerInfo")

        # Match leaf cert via SignerIdentifier (IssuerAndSerialNumber SEQUENCE)
        sid = si_fields[1]
        if sid.tag == 0x30:
            sid_parts = decode_der_children(sid.value)
            if len(sid_parts) == 2 and sid_parts[1].tag == 0x02:
                target_issuer_der = sid_parts[0].raw
                target_serial = sid_parts[1].value
                for cert in certs:
                    if cert.issuer_der == target_issuer_der and cert.serial_bytes == target_serial:
                        leaf_cert = cert
                        break

        # B2: Validate SignerInfo.digestAlgorithm (field index 2)
        si_digest_oid = _extract_alg_oid(si_fields[2], context="SignerInfo.digestAlgorithm")
        si_digest_name, _ = _validate_strong_digest_oid(
            si_digest_oid, context="SignerInfo.digestAlgorithm"
        )

        # Optional signedAttrs [0] IMPLICIT (0xA0), then signatureAlgorithm SEQUENCE (0x30),
        # then signature OCTET STRING (0x04), then optional unsignedAttrs [1] IMPLICIT (0xA1).
        pos = 3
        if pos < len(si_fields) and si_fields[pos].tag == 0xA0:
            pos += 1
        if pos >= len(si_fields):
            raise ASN1Error("SignerInfo missing signatureAlgorithm")
        si_sig_oid = _extract_alg_oid(si_fields[pos], context="SignerInfo.signatureAlgorithm")
        si_sig_name = _validate_strong_signature_oid(
            si_sig_oid, context="SignerInfo.signatureAlgorithm"
        )
        pos += 1
        if pos >= len(si_fields) or si_fields[pos].tag != 0x04:
            raise ASN1Error("SignerInfo missing signature OCTET STRING")
        pos += 1

        seen_unauth = False
        for field in si_fields[pos:]:
            if field.tag == 0xA1:
                if seen_unauth:
                    raise ASN1Error("duplicate unsignedAttrs [1] field in SignerInfo")
                seen_unauth = True
                for attr in decode_der_children(field.value):
                    if attr.tag != 0x30:
                        raise ASN1Error("unauthenticated attribute must be SEQUENCE")
                    attr_parts = decode_der_children(attr.value)
                    if not attr_parts or attr_parts[0].tag != 0x06:
                        raise ASN1Error("malformed unauthenticated attribute")
                    unauth_oids.append(decode_oid(attr_parts[0].value))
            else:
                raise ASN1Error(f"unexpected tag 0x{field.tag:02x} in SignerInfo")

    return ParsedAuthenticodePKCS7(
        digest_algorithm=digest_name,
        embedded_digest=digest_bytes.hex(),
        signed_data_digest_algorithms=tuple(sd_digest_algs),
        signer_info_digest_algorithm=si_digest_name,
        signer_info_signature_algorithm=si_sig_name,
        signer_info_count=signer_info_count,
        unauthenticated_attr_oids=tuple(unauth_oids),
        leaf_cert=leaf_cert,
        certs=tuple(certs),
    )


# ---------------------------------------------------------------------------
# OS Trust / Chain Verification (Windows WinVerifyTrust via PowerShell + Seam)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainCertInfo:
    subject: str
    issuer: str
    sha256: str
    ekus: tuple[str, ...]


@dataclass(frozen=True)
class OSTrustResult:
    valid: bool
    status: str
    status_message: str
    chain: tuple[ChainCertInfo, ...]  # leaf -> ... -> root
    timestamp_present: bool
    timestamper_subject: str | None
    timestamper_subject_rdns: Mapping[str, Sequence[str]] | None = None
    timestamper_root_sha256: str | None = None
    timestamper_ekus: tuple[str, ...] = ()


ChainVerifier = Callable[[pathlib.Path, int, tuple[bytes, ...]], OSTrustResult]


def _get_windows_system32_dir() -> pathlib.Path:
    """Resolve Windows System32 directory via kernel32.GetSystemDirectoryW (N6)."""
    if sys.platform != "win32":
        raise VerificationError("GetSystemDirectoryW is only available on Windows")
    buf_len = 260
    buf = ctypes.create_unicode_buffer(buf_len)
    kernel32 = getattr(ctypes, "windll", None)
    if kernel32 is None:
        raise VerificationError("ctypes.windll unavailable on this Python runtime")
    n = kernel32.kernel32.GetSystemDirectoryW(buf, buf_len)
    if n == 0:
        raise VerificationError("kernel32.GetSystemDirectoryW failed")
    if n >= buf_len:
        buf = ctypes.create_unicode_buffer(n + 1)
        n = kernel32.kernel32.GetSystemDirectoryW(buf, n + 1)
        if n == 0:
            raise VerificationError("kernel32.GetSystemDirectoryW failed on resized buffer")
    return pathlib.Path(buf.value)


def _resolve_windows_powershell() -> pathlib.Path:
    """Resolve Windows PowerShell strictly under System32 from GetSystemDirectoryW (N6)."""
    sys32 = _get_windows_system32_dir()
    ps_path = sys32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not ps_path.is_file():
        raise VerificationError(f"Windows PowerShell not found at expected system path: {ps_path}")
    return ps_path.resolve(strict=True)


# N4: Uses Offline revocation so offline release hosts never time out on CRL/OCSP fetches,
# and populates ChainPolicy.ExtraStore with the PKCS#7 embedded certificates so intermediate
# CA resolution succeeds completely offline.
_POWERSHELL_VERIFY_SCRIPT = r"""
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
$target = $env:A4SX_VERIFY_TARGET
if (-not $target) { throw 'A4SX_VERIFY_TARGET is empty' }
$sig = Get-AuthenticodeSignature -LiteralPath $target

$extraCerts = @()
if ($env:A4SX_VERIFY_EXTRA_CERTS_B64) {
    foreach ($line in ($env:A4SX_VERIFY_EXTRA_CERTS_B64 -split "`n")) {
        $trimmed = $line.Trim()
        if ($trimmed) {
            $raw = [System.Convert]::FromBase64String($trimmed)
            $extraCerts += (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,$raw))
        }
    }
}

$sha256 = [System.Security.Cryptography.SHA256]::Create()

function Build-ChainInfo($cert, $extras) {
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    # Offline revocation avoids network stalls on air-gapped / offline release hosts.
    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Offline
    $chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
    foreach ($ec in $extras) {
        $null = $chain.ChainPolicy.ExtraStore.Add($ec)
    }
    $null = $chain.Build($cert)
    $list = @()
    foreach ($el in $chain.ChainElements) {
        $c = $el.Certificate
        $hashBytes = $sha256.ComputeHash($c.RawData)
        $hex = ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
        $ekus = @()
        if ($null -ne $c.EnhancedKeyUsageList) {
            foreach ($e in $c.EnhancedKeyUsageList) {
                if ($e.ObjectId) { $ekus += [string]$e.ObjectId }
            }
        }
        $list += [ordered]@{
            subject = [string]$c.Subject
            issuer  = [string]$c.Issuer
            sha256  = $hex
            ekus    = $ekus
        }
    }
    return ,$list
}

$chainList = @()
if ($null -ne $sig.SignerCertificate) {
    $chainList = Build-ChainInfo $sig.SignerCertificate $extraCerts
}

$tsPresent = ($null -ne $sig.TimeStamperCertificate)
$tsSubject = $null
$tsCertB64 = $null
$tsRootSha256 = $null
if ($tsPresent) {
    $tsSubject = [string]$sig.TimeStamperCertificate.Subject
    $tsCertB64 = [System.Convert]::ToBase64String($sig.TimeStamperCertificate.RawData)
    $tsChain = Build-ChainInfo $sig.TimeStamperCertificate $extraCerts
    if ($tsChain.Count -gt 0) {
        $tsRootSha256 = [string]$tsChain[$tsChain.Count - 1].sha256
    }
}

$out = [ordered]@{
    status                  = [string]$sig.Status
    status_message          = [string]$sig.StatusMessage
    chain                   = $chainList
    timestamp_present       = $tsPresent
    timestamper_subject     = $tsSubject
    timestamper_cert_b64    = $tsCertB64
    timestamper_root_sha256 = $tsRootSha256
}
$out | ConvertTo-Json -Depth 6 -Compress
"""


def verify_os_trust_windows(
    path: pathlib.Path,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    extra_cert_ders: tuple[bytes, ...] = (),
) -> OSTrustResult:
    """Verify Authenticode signature and certificate chain using Windows WinVerifyTrust."""
    if sys.platform != "win32":
        raise VerificationError(
            "OS Authenticode trust verification requires Windows WinVerifyTrust "
            f"(current platform: {sys.platform})"
        )

    ps_exe = _resolve_windows_powershell()
    win_dir = ps_exe.parents[3] if len(ps_exe.parents) > 3 else ps_exe.parent
    extra_b64 = "\n".join(base64.b64encode(der).decode("ascii") for der in extra_cert_ders)
    env = {
        "SystemRoot": str(win_dir),
        "WINDIR": str(win_dir),
        "TEMP": os.environ.get("TEMP", ""),
        "TMP": os.environ.get("TMP", ""),
        "A4SX_VERIFY_TARGET": str(path),
        "A4SX_VERIFY_EXTRA_CERTS_B64": extra_b64,
    }

    try:
        proc = subprocess.run(
            [str(ps_exe), "-NoProfile", "-NonInteractive", "-Command", _POWERSHELL_VERIFY_SCRIPT],
            capture_output=True,
            text=False,
            shell=False,
            timeout=timeout_seconds,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise VerificationError(
            f"Windows PowerShell trust verifier timed out after {timeout_seconds}s"
        ) from exc
    except OSError as exc:
        raise VerificationError(
            f"failed to execute Windows PowerShell trust verifier: {exc}"
        ) from exc

    if proc.returncode != 0:
        stderr_text = (proc.stderr or b"").decode("utf-8", errors="replace").strip()[:300]
        raise VerificationError(
            f"Windows PowerShell trust verifier failed (exit {proc.returncode}): {stderr_text}"
        )

    try:
        stdout_text = (proc.stdout or b"").decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VerificationError(
            f"Windows trust verifier emitted non-UTF-8 stdout: {exc}"
        ) from exc

    try:
        payload = json.loads(stdout_text.strip())
    except json.JSONDecodeError as exc:
        raise VerificationError(f"invalid JSON from Windows trust verifier: {exc}") from exc

    # B3: Validate JSON root is an object (dict), never list/str/int/None
    if not isinstance(payload, dict):
        raise VerificationError(
            f"Windows trust verifier returned non-object JSON ({type(payload).__name__})"
        )

    raw_chain = payload.get("chain") or []
    if isinstance(raw_chain, dict):
        raw_chain = [raw_chain]
    if not isinstance(raw_chain, list):
        raise VerificationError("Windows trust verifier returned malformed chain field")

    chain: list[ChainCertInfo] = []
    for item in raw_chain:
        if not isinstance(item, dict):
            raise VerificationError("Windows trust verifier returned non-object chain element")
        raw_ekus = item.get("ekus") or []
        if isinstance(raw_ekus, str):
            raw_ekus = [raw_ekus]
        if not isinstance(raw_ekus, list):
            raise VerificationError("Windows trust verifier returned malformed ekus field")
        chain.append(
            ChainCertInfo(
                subject=str(item.get("subject", "")),
                issuer=str(item.get("issuer", "")),
                sha256=str(item.get("sha256", "")).lower(),
                ekus=tuple(str(e) for e in raw_ekus),
            )
        )

    ts_rdns: dict[str, list[str]] | None = None
    ts_ekus: tuple[str, ...] = ()
    ts_cert_b64 = payload.get("timestamper_cert_b64")
    if isinstance(ts_cert_b64, str) and ts_cert_b64:
        try:
            ts_der = base64.b64decode(ts_cert_b64, validate=True)
            ts_cert = parse_x509_cert_bytes(ts_der)
            ts_rdns = ts_cert.subject_rdns
            ts_ekus = ts_cert.ekus
        except (ValueError, ASN1Error) as exc:
            raise VerificationError(f"failed to parse TSA certificate DER: {exc}") from exc

    ts_root = payload.get("timestamper_root_sha256")
    ts_root_str = str(ts_root).lower() if isinstance(ts_root, str) and ts_root else None

    status_str = str(payload.get("status", "Unknown"))
    return OSTrustResult(
        valid=(status_str == "Valid"),
        status=status_str,
        status_message=str(payload.get("status_message", "")),
        chain=tuple(chain),
        timestamp_present=bool(payload.get("timestamp_present", False)),
        timestamper_subject=(
            str(payload["timestamper_subject"])
            if payload.get("timestamper_subject") is not None
            else None
        ),
        timestamper_subject_rdns=ts_rdns,
        timestamper_root_sha256=ts_root_str,
        timestamper_ekus=ts_ekus,
    )


# ---------------------------------------------------------------------------
# Core Verification Policy
# ---------------------------------------------------------------------------


def _match_rdns_exact_once(
    actual_rdns: Mapping[str, Sequence[str]],
    expected_rdns: Mapping[str, str],
    *,
    label: str,
) -> tuple[bool, list[str]]:
    """Require exact-once RDN field value matches (no substring matching, no multi-value)."""
    mismatches: list[str] = []
    for key, expected_val in expected_rdns.items():
        norm_key = key.strip().upper()
        actual_vals = actual_rdns.get(norm_key) or actual_rdns.get(key.strip())
        if not actual_vals:
            mismatches.append(f"missing expected {label} RDN {norm_key}={expected_val!r}")
        elif len(actual_vals) != 1 or actual_vals[0] != expected_val:
            mismatches.append(
                f"{label} RDN {norm_key} mismatch: got {list(actual_vals)!r}, "
                f"expected [{expected_val!r}]"
            )
    return (len(mismatches) == 0), mismatches


def _match_cn_regex_exact_once(
    actual_rdns: Mapping[str, Sequence[str]],
    pattern: re.Pattern[str],
    *,
    label: str,
) -> tuple[bool, list[str]]:
    cn_vals = actual_rdns.get("CN")
    if not cn_vals or len(cn_vals) != 1:
        return False, [f"{label} CN must appear exactly once, got {list(cn_vals or [])!r}"]
    if not pattern.search(cn_vals[0]):
        return False, [f"{label} CN {cn_vals[0]!r} does not match pinned pattern {pattern.pattern!r}"]
    return True, []


def verify_authenticode(
    signed_path: str,
    unsigned_path: str,
    *,
    expected_root_sha256: str | Any = _UNSET,
    expected_subject_rdns: Mapping[str, str] | Any = _UNSET,
    expected_issuer_rdns: Mapping[str, str] | Any = _UNSET,
    expected_issuer_cn_regex: str | Any = _UNSET,
    expected_tsa_root_sha256s: frozenset[str] | Any = _UNSET,
    allowed_root: str | None = None,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    chain_verifier: ChainVerifier | None = None,
) -> dict[str, Any]:
    """Run all decision #3438-C checks and return a machine-readable result dict."""
    overrides_used = (
        chain_verifier is not None
        or os.environ.get("A4SX_VERIFY_ALLOW_TEST_OVERRIDES") == "1"
    )

    if expected_root_sha256 is _UNSET:
        eff_expected_root = MS_ARTIFACT_SIGNING_ROOT_SHA256
    else:
        eff_expected_root = expected_root_sha256
        if str(eff_expected_root).strip().lower() != MS_ARTIFACT_SIGNING_ROOT_SHA256:
            overrides_used = True

    if expected_subject_rdns is _UNSET:
        eff_expected_subject_rdns = DEFAULT_EXPECTED_SUBJECT_RDNS
    else:
        eff_expected_subject_rdns = expected_subject_rdns
        if dict(eff_expected_subject_rdns) != dict(DEFAULT_EXPECTED_SUBJECT_RDNS):
            overrides_used = True

    if expected_issuer_rdns is _UNSET:
        eff_expected_issuer_rdns = DEFAULT_EXPECTED_ISSUER_RDNS
    else:
        eff_expected_issuer_rdns = expected_issuer_rdns
        if dict(eff_expected_issuer_rdns) != dict(DEFAULT_EXPECTED_ISSUER_RDNS):
            overrides_used = True

    if expected_issuer_cn_regex is _UNSET:
        eff_expected_issuer_cn_regex = DEFAULT_EXPECTED_ISSUER_CN_REGEX
    else:
        eff_expected_issuer_cn_regex = expected_issuer_cn_regex
        if eff_expected_issuer_cn_regex != DEFAULT_EXPECTED_ISSUER_CN_REGEX:
            overrides_used = True

    if expected_tsa_root_sha256s is _UNSET:
        eff_expected_tsa_root_sha256s = MS_TSA_ROOT_SHA256S
    else:
        eff_expected_tsa_root_sha256s = frozenset(
            str(s).strip().lower() for s in expected_tsa_root_sha256s
        )
        if eff_expected_tsa_root_sha256s != MS_TSA_ROOT_SHA256S:
            overrides_used = True

    errors: list[str] = []
    checks: dict[str, bool] = {
        "pe_hash_matches_embedded": False,
        "unsigned_matches_embedded": False,
        "single_signer_info": False,
        "unauthenticated_attrs_strict": False,
        "timestamp_present": False,
        "tsa_pinned": False,
        "os_trust_valid": False,
        "root_matches_expected": False,
        "leaf_eku_code_signing": False,
        "leaf_subject_matches": False,
        "leaf_issuer_matches": False,
    }
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "status": "FAIL",
        "test_overrides_used": overrides_used,
        "signed_path": signed_path,
        "unsigned_path": unsigned_path,
        "verified_sha256": None,
        "pe_format": None,
        "digest_algorithm": None,
        "embedded_digest": None,
        "signed_pe_hash": None,
        "unsigned_pe_hash": None,
        "signer_info_count": None,
        "unauthenticated_attribute_oids": [],
        "leaf_sha256": None,
        "leaf_subject_rdns": {},
        "leaf_issuer_rdns": {},
        "leaf_ekus": [],
        "root_sha256": None,
        "timestamp_present": False,
        "timestamper_subject_rdns": {},
        "timestamper_root_sha256": None,
        "checks": checks,
        "errors": errors,
    }

    if not eff_expected_subject_rdns:
        errors.append("leaf identity pin not configured")
        return result

    try:
        issuer_cn_re = re.compile(eff_expected_issuer_cn_regex, re.ASCII)
    except re.error as exc:
        errors.append(
            f"invalid expected_issuer_cn_regex: got {eff_expected_issuer_cn_regex!r} ({exc})"
        )
        return result

    norm_expected_root = str(eff_expected_root).strip().lower()
    if len(norm_expected_root) != 64 or any(c not in "0123456789abcdef" for c in norm_expected_root):
        errors.append(
            f"invalid expected_root_sha256: got {eff_expected_root!r}, "
            "expected 64 hex characters"
        )
        return result

    # 1. Path safety (N8)
    try:
        signed_resolved = validate_safe_file_path(
            signed_path, label="signed", allowed_root=allowed_root
        )
        unsigned_resolved = validate_safe_file_path(
            unsigned_path, label="unsigned", allowed_root=allowed_root
        )
    except PathSecurityError as exc:
        errors.append(str(exc))
        return result

    result["signed_path"] = str(signed_resolved)
    result["unsigned_path"] = str(unsigned_resolved)

    try:
        if os.path.samefile(signed_resolved, unsigned_resolved):
            errors.append(
                "--signed and --unsigned must be distinct files "
                "(never compare a signed binary against itself)"
            )
            return result
    except OSError:
        pass

    # 2. Single-read into memory (closes in-place rewrite TOCTOU).
    # All PE parsing, PKCS#7 extraction, Authenticode hashing, and OS trust verification
    # operate exclusively on this exact byte snapshot (bound by verified_sha256).
    try:
        signed_bytes = _read_regular_file_once(signed_resolved, label="signed")
        verified_sha256 = hashlib.sha256(signed_bytes).hexdigest()
        result["verified_sha256"] = verified_sha256

        signed_buf = io.BytesIO(signed_bytes)
        signed_pe = parse_pe_stream(signed_buf)
        result["pe_format"] = signed_pe.pe_format
        pkcs7_bytes = extract_pkcs7_from_stream(signed_buf, signed_pe)
        pkcs7 = parse_authenticode_pkcs7(pkcs7_bytes)
        signed_pe_hash = compute_authenticode_pe_hash_stream(
            signed_buf, signed_pe, algorithm=pkcs7.digest_algorithm
        )
    except (VerificationError, OSError) as exc:
        errors.append(str(exc))
        return result

    result["digest_algorithm"] = pkcs7.digest_algorithm
    result["embedded_digest"] = pkcs7.embedded_digest
    result["signed_pe_hash"] = signed_pe_hash
    result["signer_info_count"] = pkcs7.signer_info_count
    result["unauthenticated_attribute_oids"] = list(pkcs7.unauthenticated_attr_oids)

    # 3. Requirement (d) & (B1): strictly one SignerInfo & strictly RFC 3161 timestamp OID only
    if pkcs7.signer_info_count == 1:
        checks["single_signer_info"] = True
    else:
        errors.append(
            f"refused: expected exactly 1 PKCS#7 SignerInfo, found {pkcs7.signer_info_count}"
        )

    unexpected_unauth = [
        oid for oid in pkcs7.unauthenticated_attr_oids if oid not in ALLOWED_UNAUTH_ATTR_OIDS
    ]
    ts_attrs = [oid for oid in pkcs7.unauthenticated_attr_oids if oid in ALLOWED_UNAUTH_ATTR_OIDS]
    if unexpected_unauth:
        errors.append(
            "refused: unexpected unauthenticated attribute OID(s) in SignerInfo: "
            f"got {unexpected_unauth!r}, expected only {sorted(ALLOWED_UNAUTH_ATTR_OIDS)!r}"
        )
    elif len(ts_attrs) > 1:
        errors.append(
            "refused: multiple RFC 3161 timestamp unauthenticated attributes: "
            f"got {len(ts_attrs)}, expected 1"
        )
    else:
        checks["unauthenticated_attrs_strict"] = True

    if len(ts_attrs) != 1:
        errors.append(
            f"refused: missing RFC 3161 timestamp attribute ({OID_RFC3161_COUNTERSIGN}) "
            f"in SignerInfo: got {len(ts_attrs)}, expected 1"
        )

    # 4. Requirement (a): exact Authenticode PE image hash of signed binary
    if signed_pe_hash == pkcs7.embedded_digest:
        checks["pe_hash_matches_embedded"] = True
    else:
        errors.append(
            f"signed PE Authenticode hash mismatch: computed {signed_pe_hash}, "
            f"embedded {pkcs7.embedded_digest}"
        )

    # 5. Requirement (b): single-fd hash of independently reproduced unsigned PE (N7)
    try:
        unsigned_fh, _ = _open_regular_file_fd(unsigned_resolved, label="unsigned")
        with unsigned_fh:
            unsigned_pe = parse_pe_stream(unsigned_fh)
            unsigned_pe_hash = compute_authenticode_pe_hash_stream(
                unsigned_fh,
                unsigned_pe,
                algorithm=pkcs7.digest_algorithm,
                pad_unsigned_to_8=True,
            )
        result["unsigned_pe_hash"] = unsigned_pe_hash
        if unsigned_pe.cert_table_offset != 0 or unsigned_pe.cert_table_size != 0:
            errors.append(
                "refused: --unsigned binary already contains a Certificate Table "
                f"(got cert_table_size={unsigned_pe.cert_table_size}, expected 0; "
                "must be an independently reproduced unsigned build)"
            )
        elif unsigned_pe_hash == pkcs7.embedded_digest:
            checks["unsigned_matches_embedded"] = True
        else:
            errors.append(
                f"unsigned reproduction PE hash mismatch: unsigned={unsigned_pe_hash}, "
                f"signed embedded={pkcs7.embedded_digest}"
            )
    except (VerificationError, OSError) as exc:
        errors.append(f"failed to hash unsigned PE: {exc}")

    # 6. Leaf cert details from PKCS#7 ASN.1
    if pkcs7.leaf_cert is None:
        errors.append("could not match leaf X.509 certificate in PKCS#7 SignedData")
    else:
        result["leaf_sha256"] = pkcs7.leaf_cert.sha256
        result["leaf_subject_rdns"] = pkcs7.leaf_cert.subject_rdns
        result["leaf_issuer_rdns"] = pkcs7.leaf_cert.issuer_rdns
        result["leaf_ekus"] = list(pkcs7.leaf_cert.ekus)

    # 7. Requirement (c) & (B1): OS trust, chain, and TSA verification on a private temp copy
    # of signed_bytes (never re-reading signed_resolved from disk).
    verifier = chain_verifier if chain_verifier is not None else verify_os_trust_windows
    extra_cert_ders = tuple(c.raw_der for c in pkcs7.certs)
    orig_suffix = signed_resolved.suffix.lower()
    temp_suffix = orig_suffix if re.fullmatch(r"\.[a-z0-9]{1,8}", orig_suffix) else ".exe"
    os_trust: OSTrustResult | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="a4sx-verify-") as tmp_dir:
            temp_signed = _write_private_temp_file(tmp_dir, signed_bytes, suffix=temp_suffix)
            os_trust = verifier(temp_signed, timeout_seconds, extra_cert_ders)
    except (VerificationError, OSError) as exc:
        os_trust = None
        errors.append(str(exc))

    if os_trust is not None:
        if os_trust.valid:
            checks["os_trust_valid"] = True
        else:
            errors.append(
                f"OS Authenticode verification failed: status={os_trust.status} "
                f"({os_trust.status_message}), expected Valid"
            )

        result["timestamp_present"] = bool(os_trust.timestamp_present and len(ts_attrs) == 1)
        if result["timestamp_present"]:
            checks["timestamp_present"] = True
        else:
            errors.append(
                "verified RFC 3161 timestamp is missing: "
                f"os_timestamp_present={os_trust.timestamp_present}, "
                f"pkcs7_rfc3161_attr_count={len(ts_attrs)}, "
                "expected os_timestamp_present=True and pkcs7_rfc3161_attr_count=1"
            )

        # B1: Pin Microsoft RFC 3161 TSA leaf Subject RDNs + timeStamping EKU + TSA chain root
        tsa_errors: list[str] = []
        if os_trust.timestamper_subject_rdns is not None:
            result["timestamper_subject_rdns"] = {
                k: list(v) for k, v in os_trust.timestamper_subject_rdns.items()
            }
            tsa_rdn_ok, tsa_rdn_errs = _match_rdns_exact_once(
                os_trust.timestamper_subject_rdns,
                MS_TSA_EXPECTED_SUBJECT_RDNS,
                label="TSA subject",
            )
            if not tsa_rdn_ok:
                tsa_errors.extend(tsa_rdn_errs)
            tsa_cn_ok, tsa_cn_errs = _match_cn_regex_exact_once(
                os_trust.timestamper_subject_rdns,
                MS_TSA_CN_REGEX,
                label="TSA subject",
            )
            if not tsa_cn_ok:
                tsa_errors.extend(tsa_cn_errs)
        else:
            tsa_errors.append(
                "missing parsed TSA certificate Subject RDNs: got None, "
                f"expected RDNs {dict(MS_TSA_EXPECTED_SUBJECT_RDNS)!r}"
            )

        if OID_EKU_TIME_STAMPING not in os_trust.timestamper_ekus:
            tsa_errors.append(
                f"TSA certificate missing timeStamping EKU ({OID_EKU_TIME_STAMPING}): "
                f"got {list(os_trust.timestamper_ekus)!r}, "
                f"expected to include {OID_EKU_TIME_STAMPING!r}"
            )

        result["timestamper_root_sha256"] = os_trust.timestamper_root_sha256
        pinned_tsa_roots = sorted(eff_expected_tsa_root_sha256s)
        if not os_trust.timestamper_root_sha256:
            tsa_errors.append(
                f"missing verified TSA chain root SHA-256: got {os_trust.timestamper_root_sha256!r}, "
                f"expected one of {pinned_tsa_roots!r}"
            )
        elif os_trust.timestamper_root_sha256.lower() not in eff_expected_tsa_root_sha256s:
            tsa_errors.append(
                f"TSA chain root mismatch: got {os_trust.timestamper_root_sha256}, "
                f"expected one of {pinned_tsa_roots!r}"
            )

        if not tsa_errors:
            checks["tsa_pinned"] = True
        else:
            errors.extend(tsa_errors)

        if not os_trust.chain:
            errors.append("OS trust verifier returned an empty certificate chain")
        else:
            chain_leaf = os_trust.chain[0]
            chain_root = os_trust.chain[-1]
            result["root_sha256"] = chain_root.sha256

            if pkcs7.leaf_cert is not None and chain_leaf.sha256 != pkcs7.leaf_cert.sha256:
                errors.append(
                    f"leaf certificate mismatch between PKCS#7 ({pkcs7.leaf_cert.sha256}) "
                    f"and OS verified chain ({chain_leaf.sha256})"
                )

            if chain_root.sha256 == norm_expected_root:
                checks["root_matches_expected"] = True
            else:
                errors.append(
                    f"chain root mismatch: got {chain_root.sha256} ({chain_root.subject}), "
                    f"expected {norm_expected_root}"
                )

            eku_in_chain = OID_EKU_CODE_SIGNING in chain_leaf.ekus
            eku_in_pkcs7 = (
                pkcs7.leaf_cert is not None and OID_EKU_CODE_SIGNING in pkcs7.leaf_cert.ekus
            )
            if eku_in_chain and eku_in_pkcs7:
                checks["leaf_eku_code_signing"] = True
            else:
                errors.append(
                    f"leaf certificate missing Code Signing EKU ({OID_EKU_CODE_SIGNING}): "
                    f"pkcs7_ekus={list(pkcs7.leaf_cert.ekus) if pkcs7.leaf_cert else []}, "
                    f"chain_ekus={list(chain_leaf.ekus)}"
                )

    # N3: Exact-once leaf Subject RDN pin AND exact-once leaf Issuer RDN + CN regex pin
    if pkcs7.leaf_cert is not None:
        rdn_ok, rdn_errors = _match_rdns_exact_once(
            pkcs7.leaf_cert.subject_rdns, eff_expected_subject_rdns, label="leaf subject"
        )
        if rdn_ok:
            checks["leaf_subject_matches"] = True
        else:
            errors.extend(rdn_errors)

        iss_rdn_ok, iss_rdn_errors = _match_rdns_exact_once(
            pkcs7.leaf_cert.issuer_rdns, eff_expected_issuer_rdns, label="leaf issuer"
        )
        iss_cn_ok, iss_cn_errors = _match_cn_regex_exact_once(
            pkcs7.leaf_cert.issuer_rdns, issuer_cn_re, label="leaf issuer"
        )
        if iss_rdn_ok and iss_cn_ok:
            checks["leaf_issuer_matches"] = True
        else:
            errors.extend(iss_rdn_errors)
            errors.extend(iss_cn_errors)

    if all(checks.values()) and not errors:
        if overrides_used:
            result["status"] = "TEST-ONLY-PASS"
            result["test_overrides_used"] = True
        else:
            result["status"] = "PASS"
    else:
        result["status"] = "FAIL"

    return result


# ---------------------------------------------------------------------------
# CLI Entrypoint (N9: no CLI pin-override flags)
#  (category-wide errors[] for internal verify_authenticode.py)
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="verify_authenticode.py",
        description=(
            "Verify Windows Authenticode signature, exact PE image hash against an independently "
            "reproduced unsigned build, Microsoft Artifact Signing chain, RFC 3161 TSA, and "
            "strict PKCS#7 rules."
        ),
    )
    p.add_argument("--signed", required=True, help="Path to the Authenticode-signed PE binary.")
    p.add_argument(
        "--unsigned",
        required=True,
        help="Path to the independently reproduced unsigned PE binary.",
    )
    p.add_argument(
        "--allowed-root",
        default=None,
        help="Optional directory boundary that both --signed and --unsigned must stay inside.",
    )
    p.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Subprocess timeout in seconds (1..600, default: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.timeout < 1 or args.timeout > 600:
        err_out = {
            "schema_version": SCHEMA_VERSION,
            "status": "FAIL",
            "errors": [f"--timeout must be between 1 and 600 seconds (got {args.timeout})"],
        }
        print(json.dumps(err_out, indent=2))
        return 2

    result = verify_authenticode(
        args.signed,
        args.unsigned,
        allowed_root=args.allowed_root,
        timeout_seconds=args.timeout,
    )
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
