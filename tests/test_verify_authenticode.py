"""Unit tests for tools/verify_authenticode.py (decision #3438-C)."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import stat
import struct
import subprocess
import sys
from types import SimpleNamespace
from unittest import mock

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import verify_authenticode as va  # noqa: E402

_TEST_SUBJECT_PIN = {
    "CN": "crossVault GmbH",
    "O": "crossVault GmbH",
    "C": "DE",
}


def _verify(signed: str, unsigned: str, **kwargs: object) -> dict[str, object]:
    kwargs.setdefault("expected_subject_rdns", _TEST_SUBJECT_PIN)
    return va.verify_authenticode(signed, unsigned, **kwargs)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Pure-Python DER & Synthetic PE Builders for Deterministic Tests
# ---------------------------------------------------------------------------


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _der_seq(*items: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def _der_set(*items: bytes) -> bytes:
    return _der_tlv(0x31, b"".join(items))


def _der_oid(dotted: str) -> bytes:
    arcs = [int(x) for x in dotted.split(".")]
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        if arc == 0:
            out.append(0)
            continue
        chunks = []
        v = arc
        while v > 0:
            chunks.append(v & 0x7F)
            v >>= 7
        chunks.reverse()
        for idx, ch in enumerate(chunks):
            out.append(ch | (0x80 if idx < len(chunks) - 1 else 0))
    return _der_tlv(0x06, bytes(out))


def _der_int(val: int) -> bytes:
    raw = val.to_bytes(max(1, (val.bit_length() + 8) // 8), "big", signed=False)
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _der_utf8(s: str) -> bytes:
    return _der_tlv(0x0C, s.encode("utf-8"))


def _der_x500_name(rdns: list[tuple[str, str]]) -> bytes:
    name_to_oid = {v: k for k, v in va.RDN_OID_TO_NAME.items()}
    sets = []
    for k, v in rdns:
        oid = name_to_oid.get(k, k)
        sets.append(_der_set(_der_seq(_der_oid(oid), _der_utf8(v))))
    return _der_seq(*sets)


def _build_synthetic_cert(
    *,
    subject_rdns: list[tuple[str, str]] | None = None,
    issuer_rdns: list[tuple[str, str]] | None = None,
    serial: int = 0x123456,
    ekus: tuple[str, ...] = (va.OID_EKU_CODE_SIGNING,),
) -> tuple[bytes, bytes, bytes]:
    """Return (cert_der, issuer_der, serial_value_bytes)."""
    if subject_rdns is None:
        subject_rdns = [("CN", "crossVault GmbH"), ("O", "crossVault GmbH"), ("C", "DE")]
    if issuer_rdns is None:
        issuer_rdns = [
            ("CN", "Microsoft ID Verified CS EOC CA 01"),
            ("O", "Microsoft Corporation"),
            ("C", "US"),
        ]

    issuer_der = _der_x500_name(issuer_rdns)
    subject_der = _der_x500_name(subject_rdns)
    serial_tlv = _der_int(serial)
    serial_elem, _ = va.decode_der(serial_tlv, 0)

    extensions = []
    if ekus:
        eku_seq = _der_seq(*(_der_oid(e) for e in ekus))
        extensions.append(_der_seq(_der_oid(va.OID_EXT_KEY_USAGE), _der_tlv(0x04, eku_seq)))

    tbs_items = [
        _der_tlv(0xA0, _der_int(2)),  # v3
        serial_tlv,
        _der_seq(_der_oid("1.2.840.113549.1.1.11"), _der_tlv(0x05, b"")),
        issuer_der,
        _der_seq(_der_tlv(0x17, b"260101000000Z"), _der_tlv(0x17, b"270101000000Z")),
        subject_der,
        _der_seq(_der_seq(_der_oid("1.2.840.113549.1.1.1")), _der_tlv(0x03, b"\x00\x01")),
    ]
    if extensions:
        tbs_items.append(_der_tlv(0xA3, _der_seq(*extensions)))

    tbs = _der_seq(*tbs_items)
    cert_der = _der_seq(
        tbs,
        _der_seq(_der_oid("1.2.840.113549.1.1.11"), _der_tlv(0x05, b"")),
        _der_tlv(0x03, b"\x00\xab\xcd"),
    )
    return cert_der, issuer_der, serial_elem.value


def _build_synthetic_pkcs7(
    *,
    embedded_digest_bytes: bytes,
    digest_oid: str = "2.16.840.1.101.3.4.2.1",  # sha256
    signed_data_digest_oids: tuple[str, ...] | None = None,
    signer_info_digest_oid: str | None = None,
    signer_info_sig_oid: str = "1.2.840.113549.1.1.11",  # sha256WithRSAEncryption
    cert_der: bytes,
    issuer_der: bytes,
    serial_bytes: bytes,
    signer_info_count: int = 1,
    unauth_attr_oids: tuple[str, ...] = (va.OID_RFC3161_COUNTERSIGN,),
    duplicate_certs_field: bool = False,
) -> bytes:
    """Build a DER-encoded Authenticode PKCS#7 ContentInfo (SignedData)."""
    sd_oids = signed_data_digest_oids if signed_data_digest_oids is not None else (digest_oid,)
    si_dig_oid = signer_info_digest_oid if signer_info_digest_oid is not None else digest_oid

    spc_data = _der_seq(_der_oid("1.3.6.1.4.1.311.2.1.15"), _der_seq())
    digest_info = _der_seq(
        _der_seq(_der_oid(digest_oid), _der_tlv(0x05, b"")),
        _der_tlv(0x04, embedded_digest_bytes),
    )
    spc_indirect = _der_seq(spc_data, digest_info)
    encap = _der_seq(_der_oid(va.OID_SPC_INDIRECT_DATA), _der_tlv(0xA0, spc_indirect))

    def _make_signer_info() -> bytes:
        sid = _der_seq(issuer_der, _der_tlv(0x02, serial_bytes))
        fields = [
            _der_int(1),
            sid,
            _der_seq(_der_oid(si_dig_oid), _der_tlv(0x05, b"")),
            _der_seq(_der_oid(signer_info_sig_oid), _der_tlv(0x05, b"")),
            _der_tlv(0x04, b"\xde\xad\xbe\xef"),
        ]
        if unauth_attr_oids:
            attrs = [
                _der_seq(_der_oid(oid), _der_set(_der_tlv(0x04, b"ts-token")))
                for oid in unauth_attr_oids
            ]
            fields.append(_der_tlv(0xA1, b"".join(attrs)))
        return _der_seq(*fields)

    signer_infos = _der_set(*(_make_signer_info() for _ in range(signer_info_count)))
    sd_items = [
        _der_int(1),
        _der_set(*(_der_seq(_der_oid(oid), _der_tlv(0x05, b"")) for oid in sd_oids)),
        encap,
        _der_tlv(0xA0, cert_der),
    ]
    if duplicate_certs_field:
        sd_items.append(_der_tlv(0xA0, cert_der))
    sd_items.append(signer_infos)
    signed_data = _der_seq(*sd_items)
    return _der_seq(_der_oid(va.OID_SIGNED_DATA), _der_tlv(0xA0, signed_data))


def _build_synthetic_pe(
    *,
    pe32_plus: bool = True,
    sections: list[tuple[bytes, bytes]] | None = None,
    inter_section_gap: bytes = b"",
    overlay: bytes = b"",
    checksum: int = 0,
    cert_pkcs7: bytes | None = None,
    trailing_after_cert: bytes = b"",
) -> bytes:
    """Build a valid minimal PE32 or PE32+ binary with optional overlay and WIN_CERTIFICATE."""
    if sections is None:
        sections = [(b".text", b"\x90" * 512), (b".rdata", b"hello-a4sx" + b"\x00" * 502)]

    e_lfanew = 0x80
    size_of_opt = 240 if pe32_plus else 224
    num_sections = len(sections)
    raw_headers_end = e_lfanew + 24 + size_of_opt + num_sections * 40
    size_of_headers = ((raw_headers_end + 511) // 512) * 512

    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)

    pe_coff = bytearray(24)
    pe_coff[0:4] = b"PE\x00\x00"
    struct.pack_into("<H", pe_coff, 6, num_sections)
    struct.pack_into("<H", pe_coff, 20, size_of_opt)

    opt = bytearray(size_of_opt)
    struct.pack_into("<H", opt, 0, va.PE32PLUS_MAGIC if pe32_plus else va.PE32_MAGIC)
    struct.pack_into("<I", opt, 60, size_of_headers)
    struct.pack_into("<I", opt, 64, checksum)
    num_rva_off = 108 if pe32_plus else 92
    dd_off = 112 if pe32_plus else 96
    struct.pack_into("<I", opt, num_rva_off, 16)

    sec_table = bytearray(num_sections * 40)
    body = bytearray()
    cur_off = size_of_headers
    for idx, (sec_name, sec_data) in enumerate(sections):
        if idx > 0 and inter_section_gap:
            body.extend(inter_section_gap)
            cur_off += len(inter_section_gap)
        name_padded = sec_name[:8].ljust(8, b"\x00")
        sec_table[idx * 40 : idx * 40 + 8] = name_padded
        struct.pack_into("<II", sec_table, idx * 40 + 16, len(sec_data), cur_off)
        body.extend(sec_data)
        cur_off += len(sec_data)

    if overlay:
        body.extend(overlay)
        cur_off += len(overlay)

    cert_blob = bytearray()
    if cert_pkcs7 is not None:
        pad_before = (-cur_off) % 8
        if pad_before:
            body.extend(b"\x00" * pad_before)
            cur_off += pad_before
        dw_length = 8 + len(cert_pkcs7)
        cert_header = struct.pack(
            "<IHH", dw_length, va.WIN_CERT_REVISION_2_0, va.WIN_CERT_TYPE_PKCS_SIGNED_DATA
        )
        cert_blob.extend(cert_header)
        cert_blob.extend(cert_pkcs7)
        pad_after = (-len(cert_blob)) % 8
        if pad_after:
            cert_blob.extend(b"\x00" * pad_after)
        cert_dir_rel = dd_off + va.CERT_TABLE_DIR_INDEX * 8
        struct.pack_into("<II", opt, cert_dir_rel, cur_off, len(cert_blob))

    header_blob = bytes(dos) + bytes(pe_coff) + bytes(opt) + bytes(sec_table)
    header_blob = header_blob.ljust(size_of_headers, b"\x00")
    return header_blob + bytes(body) + bytes(cert_blob) + trailing_after_cert


def _sign_synthetic_pair(
    tmp_path: pathlib.Path,
    *,
    pe32_plus: bool = True,
    overlay: bytes = b"",
    inter_section_gap: bytes = b"",
    subject_rdns: list[tuple[str, str]] | None = None,
    issuer_rdns: list[tuple[str, str]] | None = None,
    ekus: tuple[str, ...] = (va.OID_EKU_CODE_SIGNING,),
    signer_info_count: int = 1,
    unauth_attr_oids: tuple[str, ...] = (va.OID_RFC3161_COUNTERSIGN,),
    digest_oid: str = "2.16.840.1.101.3.4.2.1",
    digest_name: str = "sha256",
    signed_data_digest_oids: tuple[str, ...] | None = None,
    signer_info_digest_oid: str | None = None,
    signer_info_sig_oid: str = "1.2.840.113549.1.1.11",
    tamper_unsigned: bool = False,
    tamper_embedded_digest: bool = False,
    duplicate_certs_field: bool = False,
) -> tuple[pathlib.Path, pathlib.Path, str]:
    """Create (signed_path, unsigned_path, leaf_sha256) in tmp_path."""
    unsigned_bytes = _build_synthetic_pe(
        pe32_plus=pe32_plus,
        overlay=overlay,
        inter_section_gap=inter_section_gap,
        checksum=0,
        cert_pkcs7=None,
    )
    unsigned_path = tmp_path / "app-unsigned.exe"
    unsigned_path.write_bytes(unsigned_bytes)

    expected_hex, _ = va.compute_authenticode_pe_hash(
        unsigned_path, algorithm=digest_name, pad_unsigned_to_8=True
    )
    digest_bytes = bytes.fromhex(expected_hex)
    if tamper_embedded_digest:
        digest_bytes = bytes([digest_bytes[0] ^ 0xFF]) + digest_bytes[1:]

    cert_der, issuer_der, serial_bytes = _build_synthetic_cert(
        subject_rdns=subject_rdns,
        issuer_rdns=issuer_rdns,
        ekus=ekus,
    )
    leaf_sha256 = hashlib.sha256(cert_der).hexdigest()
    pkcs7 = _build_synthetic_pkcs7(
        embedded_digest_bytes=digest_bytes,
        digest_oid=digest_oid,
        signed_data_digest_oids=signed_data_digest_oids,
        signer_info_digest_oid=signer_info_digest_oid,
        signer_info_sig_oid=signer_info_sig_oid,
        cert_der=cert_der,
        issuer_der=issuer_der,
        serial_bytes=serial_bytes,
        signer_info_count=signer_info_count,
        unauth_attr_oids=unauth_attr_oids,
        duplicate_certs_field=duplicate_certs_field,
    )
    signed_bytes = _build_synthetic_pe(
        pe32_plus=pe32_plus,
        overlay=overlay,
        inter_section_gap=inter_section_gap,
        checksum=0xDEADBEEF,
        cert_pkcs7=pkcs7,
    )
    signed_path = tmp_path / "app-signed.exe"
    signed_path.write_bytes(signed_bytes)

    if tamper_unsigned:
        mutated = bytearray(unsigned_bytes)
        mutated[-1] ^= 0x01
        unsigned_path.write_bytes(bytes(mutated))

    return signed_path, unsigned_path, leaf_sha256


def _make_chain_verifier(
    leaf_sha256: str,
    *,
    root_sha256: str = va.MS_ARTIFACT_SIGNING_ROOT_SHA256,
    ekus: tuple[str, ...] = (va.OID_EKU_CODE_SIGNING,),
    valid: bool = True,
    status: str = "Valid",
    timestamp_present: bool = True,
    tsa_subject_rdns: dict[str, list[str]] | None = None,
    tsa_root_sha256: str | None = va.MS_ARTIFACT_SIGNING_ROOT_SHA256,
    tsa_ekus: tuple[str, ...] = (va.OID_EKU_TIME_STAMPING,),
) -> va.ChainVerifier:
    if tsa_subject_rdns is None:
        tsa_subject_rdns = {
            "CN": ["Microsoft Public RSA Time Stamping Authority"],
            "O": ["Microsoft Corporation"],
            "C": ["US"],
        }

    def _verifier(
        _path: pathlib.Path, _timeout: int, _extra_certs: tuple[bytes, ...]
    ) -> va.OSTrustResult:
        return va.OSTrustResult(
            valid=valid,
            status=status,
            status_message="Signature verified." if valid else "Signature invalid.",
            chain=(
                va.ChainCertInfo(
                    subject="CN=crossVault GmbH, O=crossVault GmbH, C=DE",
                    issuer="CN=Microsoft ID Verified CS EOC CA 01, O=Microsoft Corporation, C=US",
                    sha256=leaf_sha256,
                    ekus=ekus,
                ),
                va.ChainCertInfo(
                    subject="CN=Microsoft Identity Verification Root Certificate Authority 2020",
                    issuer="CN=Microsoft Identity Verification Root Certificate Authority 2020",
                    sha256=root_sha256,
                    ekus=(),
                ),
            ),
            timestamp_present=timestamp_present,
            timestamper_subject="CN=Microsoft Public RSA Time Stamping Authority"
            if timestamp_present
            else None,
            timestamper_subject_rdns=tsa_subject_rdns if timestamp_present else None,
            timestamper_root_sha256=tsa_root_sha256 if timestamp_present else None,
            timestamper_ekus=tsa_ekus if timestamp_present else (),
        )

    return _verifier


# ---------------------------------------------------------------------------
# (a) Exact PE32 & PE32+ Authenticode PE Image Hashing Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("pe32_plus", [False, True], ids=["PE32", "PE32+"])
def test_pe_authenticode_hash_excludes_checksum_and_cert_table(
    tmp_path: pathlib.Path, pe32_plus: bool
) -> None:
    p1 = tmp_path / "a.exe"
    p2 = tmp_path / "b.exe"
    p1.write_bytes(_build_synthetic_pe(pe32_plus=pe32_plus, checksum=0x00000000, cert_pkcs7=None))
    p2.write_bytes(
        _build_synthetic_pe(pe32_plus=pe32_plus, checksum=0x12345678, cert_pkcs7=b"\x30\x00" * 16)
    )
    h1, info1 = va.compute_authenticode_pe_hash(p1, "sha256")
    h2, info2 = va.compute_authenticode_pe_hash(p2, "sha256")
    assert info1.pe_format == ("PE32+" if pe32_plus else "PE32")
    assert info2.pe_format == info1.pe_format
    assert h1 == h2


def test_pe_authenticode_hash_includes_trailing_overlay_and_padding(tmp_path: pathlib.Path) -> None:
    overlay_a = b"OVERLAY-PAYLOAD-123"  # 19 bytes (19 % 8 == 3 -> 5 bytes zero-pad when signed)
    overlay_b = b"OVERLAY-PAYLOAD-124"
    p_unsigned = tmp_path / "u.exe"
    p_signed = tmp_path / "s.exe"
    p_diff = tmp_path / "d.exe"

    p_unsigned.write_bytes(_build_synthetic_pe(overlay=overlay_a, cert_pkcs7=None))
    p_signed.write_bytes(_build_synthetic_pe(overlay=overlay_a, checksum=0x42, cert_pkcs7=b"\x30\x00"))
    p_diff.write_bytes(_build_synthetic_pe(overlay=overlay_b, cert_pkcs7=None))

    h_u, _ = va.compute_authenticode_pe_hash(p_unsigned, "sha256", pad_unsigned_to_8=True)
    h_s, _ = va.compute_authenticode_pe_hash(p_signed, "sha256")
    h_d, _ = va.compute_authenticode_pe_hash(p_diff, "sha256", pad_unsigned_to_8=True)

    assert h_u == h_s
    assert h_u != h_d


def test_pe_authenticode_hash_includes_inter_section_gap(tmp_path: pathlib.Path) -> None:
    p1 = tmp_path / "gap1.exe"
    p2 = tmp_path / "gap2.exe"
    p1.write_bytes(_build_synthetic_pe(inter_section_gap=b"\x00" * 64))
    p2.write_bytes(_build_synthetic_pe(inter_section_gap=b"\xAA" * 64))
    h1, _ = va.compute_authenticode_pe_hash(p1, "sha256")
    h2, _ = va.compute_authenticode_pe_hash(p2, "sha256")
    assert h1 != h2


def test_pe_refuses_trailing_bytes_after_certificate_table(tmp_path: pathlib.Path) -> None:
    p = tmp_path / "trailing.exe"
    p.write_bytes(_build_synthetic_pe(cert_pkcs7=b"\x30\x00", trailing_after_cert=b"EVIL"))
    with pytest.raises(va.PEFormatError, match="unauthenticated trailing bytes"):
        va.parse_pe(p)


# ---------------------------------------------------------------------------
# (b) Full Pass & Unsigned Reproduction Match / Mismatch Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("pe32_plus", [False, True], ids=["PE32", "PE32+"])
@pytest.mark.parametrize(
    "issuer_cn",
    [
        "Microsoft ID Verified CS EOC CA 01",
        "Microsoft ID Verified CS AOC CA 02",
    ],
)
def test_verify_authenticode_pass_end_to_end(
    tmp_path: pathlib.Path, pe32_plus: bool, issuer_cn: str
) -> None:
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(
        tmp_path,
        pe32_plus=pe32_plus,
        overlay=b"trail-pad-7",
        issuer_rdns=[("CN", issuer_cn), ("O", "Microsoft Corporation"), ("C", "US")],
    )
    res = _verify(
        str(signed),
        str(unsigned),
        allowed_root=str(tmp_path),
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    # Any pin override or injected chain_verifier emits TEST-ONLY-PASS (never PASS)
    assert res["status"] == "TEST-ONLY-PASS", res
    assert res["test_overrides_used"] is True
    assert res["errors"] == []
    assert all(res["checks"].values())
    assert res["pe_format"] == ("PE32+" if pe32_plus else "PE32")
    assert res["signed_pe_hash"] == res["embedded_digest"] == res["unsigned_pe_hash"]
    assert res["verified_sha256"] == hashlib.sha256(signed.read_bytes()).hexdigest()


def test_verify_authenticode_refuses_unsigned_mismatch(tmp_path: pathlib.Path) -> None:
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path, tamper_unsigned=True)
    res = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    assert res["status"] == "FAIL"
    assert res["checks"]["pe_hash_matches_embedded"] is True
    assert res["checks"]["unsigned_matches_embedded"] is False
    assert any("unsigned reproduction PE hash mismatch" in e for e in res["errors"])


def test_verify_authenticode_refuses_tampered_embedded_digest(tmp_path: pathlib.Path) -> None:
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path, tamper_embedded_digest=True)
    res = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    assert res["status"] == "FAIL"
    assert res["checks"]["pe_hash_matches_embedded"] is False
    assert res["checks"]["unsigned_matches_embedded"] is False


def test_verify_authenticode_refuses_signed_file_as_unsigned(tmp_path: pathlib.Path) -> None:
    signed, _unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path)
    signed_copy = tmp_path / "signed-copy.exe"
    signed_copy.write_bytes(signed.read_bytes())
    res = _verify(
        str(signed),
        str(signed_copy),
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    assert res["status"] == "FAIL"
    assert any("already contains a Certificate Table" in e for e in res["errors"])


def test_verify_authenticode_refuses_same_file_for_signed_and_unsigned(
    tmp_path: pathlib.Path,
) -> None:
    signed, _unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path)
    res = _verify(
        str(signed),
        str(signed),
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    assert res["status"] == "FAIL"
    assert any("distinct files" in e for e in res["errors"])


# ---------------------------------------------------------------------------
# (B1, B2, d, N1, N2) Strict PKCS#7 / DER / TSA / Algorithm Rules
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("count", [0, 2, 3])
def test_refuses_non_single_signer_info(tmp_path: pathlib.Path, count: int) -> None:
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path, signer_info_count=count)
    res = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    assert res["status"] == "FAIL"
    assert res["checks"]["single_signer_info"] is False
    assert res["signer_info_count"] == count


def test_refuses_duplicate_certificates_field_in_signed_data(tmp_path: pathlib.Path) -> None:
    """N1: duplicate [0] certificates field in SignedData must be refused."""
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path, duplicate_certs_field=True)
    res = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    assert res["status"] == "FAIL"
    assert any("duplicate certificates" in e for e in res["errors"])


@pytest.mark.parametrize(
    "bad_der",
    [
        b"\x04\x81\x01\x00",  # long-form length for length < 128
        b"\x04\x82\x00\x80" + b"\x00" * 128,  # leading zero byte in length
        b"\x30\x80\x00\x00",  # indefinite-length BER
    ],
)
def test_refuses_non_minimal_and_indefinite_der_lengths(bad_der: bytes) -> None:
    """N2: non-minimal DER lengths and indefinite BER lengths must be refused."""
    with pytest.raises(va.ASN1Error):
        va.decode_der(bad_der, 0)


def test_refuses_unexpected_unauthenticated_attribute_nested_sig(tmp_path: pathlib.Path) -> None:
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(
        tmp_path,
        unauth_attr_oids=(va.OID_RFC3161_COUNTERSIGN, va.OID_NESTED_SIGNATURE),
    )
    res = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    assert res["status"] == "FAIL"
    assert res["checks"]["unauthenticated_attrs_strict"] is False
    assert any(va.OID_NESTED_SIGNATURE in e for e in res["errors"])


def test_refuses_legacy_pkcs9_countersignature_only(tmp_path: pathlib.Path) -> None:
    """B1: legacy PKCS#9 countersignature (1.2.840.113549.1.9.6) must be refused."""
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(
        tmp_path, unauth_attr_oids=(va.OID_PKCS9_COUNTERSIGN,)
    )
    res = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    assert res["status"] == "FAIL"
    assert res["checks"]["unauthenticated_attrs_strict"] is False
    assert any(va.OID_PKCS9_COUNTERSIGN in e for e in res["errors"])


def test_refuses_evil_tsa_subject_and_untrusted_tsa_root(tmp_path: pathlib.Path) -> None:
    """B1: CN=Evil TSA and non-Microsoft TSA root must both return FAIL."""
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path)
    res_evil_tsa = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(
            leaf_sha256,
            tsa_subject_rdns={"CN": ["Evil TSA"], "O": ["Evil Corp"], "C": ["US"]},
        ),
    )
    assert res_evil_tsa["status"] == "FAIL"
    assert res_evil_tsa["checks"]["tsa_pinned"] is False

    res_bad_tsa_root = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256, tsa_root_sha256="f" * 64),
    )
    assert res_bad_tsa_root["status"] == "FAIL"
    assert res_bad_tsa_root["checks"]["tsa_pinned"] is False
    tsa_root_errs = [e for e in res_bad_tsa_root["errors"] if "TSA chain root mismatch" in e]
    assert len(tsa_root_errs) == 1
    assert "f" * 64 in tsa_root_errs[0]
    for pinned_root in va.MS_TSA_ROOT_SHA256S:
        assert pinned_root in tsa_root_errs[0]


def test_refuses_missing_timestamp_unauthenticated_attribute(tmp_path: pathlib.Path) -> None:
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path, unauth_attr_oids=())
    res = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    assert res["status"] == "FAIL"
    assert res["checks"]["timestamp_present"] is False
    assert any("missing RFC 3161" in e for e in res["errors"])


def test_refuses_weak_algorithms_across_signed_data_and_signer_info(
    tmp_path: pathlib.Path,
) -> None:
    """B2: SHA-1 in SignedData.digestAlgorithms, SignerInfo.digestAlgorithm, or sha1RSA must fail."""
    # 1. Weak SignedData.digestAlgorithms (SHA-1)
    s1, u1, leaf1 = _sign_synthetic_pair(
        tmp_path, signed_data_digest_oids=("1.3.14.3.2.26",)
    )
    r1 = _verify(str(s1), str(u1), chain_verifier=_make_chain_verifier(leaf1))
    assert r1["status"] == "FAIL"
    assert any("SignedData.digestAlgorithms" in e and "sha1" in e for e in r1["errors"])

    # 2. Weak SignerInfo.digestAlgorithm (SHA-1)
    s2, u2, leaf2 = _sign_synthetic_pair(
        tmp_path, signer_info_digest_oid="1.3.14.3.2.26"
    )
    r2 = _verify(str(s2), str(u2), chain_verifier=_make_chain_verifier(leaf2))
    assert r2["status"] == "FAIL"
    assert any("SignerInfo.digestAlgorithm" in e and "sha1" in e for e in r2["errors"])

    # 3. Weak SignerInfo.signatureAlgorithm (sha1WithRSAEncryption)
    s3, u3, leaf3 = _sign_synthetic_pair(
        tmp_path, signer_info_sig_oid="1.2.840.113549.1.1.5"
    )
    r3 = _verify(str(s3), str(u3), chain_verifier=_make_chain_verifier(leaf3))
    assert r3["status"] == "FAIL"
    assert any("SignerInfo.signatureAlgorithm" in e and "sha1WithRSAEncryption" in e for e in r3["errors"])


def test_refuses_weak_sha1_embedded_digest() -> None:
    cert_der, issuer_der, serial_bytes = _build_synthetic_cert()
    pkcs7 = _build_synthetic_pkcs7(
        embedded_digest_bytes=b"\x11" * 20,
        digest_oid="1.3.14.3.2.26",
        signed_data_digest_oids=("2.16.840.1.101.3.4.2.1",),
        signer_info_digest_oid="2.16.840.1.101.3.4.2.1",
        cert_der=cert_der,
        issuer_der=issuer_der,
        serial_bytes=serial_bytes,
    )
    with pytest.raises(va.ASN1Error, match="weak digest algorithm"):
        va.parse_authenticode_pkcs7(pkcs7)


# ---------------------------------------------------------------------------
# (c, N3) Chain, Root, EKU, Leaf Subject RDN, and Leaf Issuer RDN Tests
# ---------------------------------------------------------------------------


def test_refuses_wrong_root_ca(tmp_path: pathlib.Path) -> None:
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path)
    res = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256, root_sha256="0" * 64),
    )
    assert res["status"] == "FAIL"
    assert res["checks"]["root_matches_expected"] is False
    assert any("chain root mismatch" in e for e in res["errors"])


def test_refuses_missing_code_signing_eku(tmp_path: pathlib.Path) -> None:
    tls_eku = ("1.3.6.1.5.5.7.3.1",)
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path, ekus=tls_eku)
    res = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256, ekus=tls_eku),
    )
    assert res["status"] == "FAIL"
    assert res["checks"]["leaf_eku_code_signing"] is False
    assert any(va.OID_EKU_CODE_SIGNING in e for e in res["errors"])


def test_refuses_partial_or_spoofed_leaf_subject_rdns(tmp_path: pathlib.Path) -> None:
    """N3: CN=Evil Ltd, O=crossVault GmbH, C=US must FAIL."""
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(
        tmp_path,
        subject_rdns=[("CN", "Evil Ltd"), ("O", "crossVault GmbH"), ("C", "US")],
    )
    res = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    assert res["status"] == "FAIL"
    assert res["checks"]["leaf_subject_matches"] is False
    assert any("leaf subject RDN CN mismatch" in e for e in res["errors"])
    assert any("leaf subject RDN C mismatch" in e for e in res["errors"])


def test_refuses_wrong_leaf_issuer_rdns(tmp_path: pathlib.Path) -> None:
    """N3: non-Microsoft Artifact Signing issuer must FAIL."""
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(
        tmp_path,
        issuer_rdns=[("CN", "Evil Intermediate CA 01"), ("O", "Evil Corp"), ("C", "US")],
    )
    res = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    assert res["status"] == "FAIL"
    assert res["checks"]["leaf_issuer_matches"] is False
    assert any("leaf issuer" in e for e in res["errors"])


def test_refuses_invalid_os_trust_status(tmp_path: pathlib.Path) -> None:
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path)
    res = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256, valid=False, status="NotTrusted"),
    )
    assert res["status"] == "FAIL"
    assert res["checks"]["os_trust_valid"] is False


def test_refuses_missing_os_verified_timestamp(tmp_path: pathlib.Path) -> None:
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path)
    res = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256, timestamp_present=False),
    )
    assert res["status"] == "FAIL"
    assert res["checks"]["timestamp_present"] is False


# ---------------------------------------------------------------------------
# (B3) Clean VerificationError -> JSON FAIL (Zero Tracebacks)
# ---------------------------------------------------------------------------


def test_powershell_timeout_converts_to_verification_error(tmp_path: pathlib.Path) -> None:
    fake_pe = tmp_path / "a.exe"
    fake_pe.write_bytes(_build_synthetic_pe())
    with (
        mock.patch.object(sys, "platform", "win32"),
        mock.patch.object(
            va,
            "_resolve_windows_powershell",
            return_value=pathlib.Path("/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"),
        ),
        mock.patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["ps"], timeout=5),
        ),
    ):
        with pytest.raises(va.VerificationError, match="timed out"):
            va.verify_os_trust_windows(fake_pe, timeout_seconds=5)


@pytest.mark.parametrize("bad_json", ["[]", '"just-a-string"', "123", "null"])
def test_powershell_non_object_json_converts_to_verification_error(
    tmp_path: pathlib.Path, bad_json: str
) -> None:
    fake_pe = tmp_path / "a.exe"
    fake_pe.write_bytes(_build_synthetic_pe())
    fake_proc = SimpleNamespace(returncode=0, stdout=bad_json.encode("utf-8"), stderr=b"")
    with (
        mock.patch.object(sys, "platform", "win32"),
        mock.patch.object(
            va,
            "_resolve_windows_powershell",
            return_value=pathlib.Path("/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"),
        ),
        mock.patch("subprocess.run", return_value=fake_proc),
    ):
        with pytest.raises(va.VerificationError, match="non-object JSON"):
            va.verify_os_trust_windows(fake_pe)


def test_bad_utf8_and_utf16_asn1_strings_convert_to_asn1_error() -> None:
    bad_utf8 = va.DERElement(tag=0x0C, constructed=False, value=b"\xff\xfe", raw=b"\x0c\x02\xff\xfe")
    with pytest.raises(va.ASN1Error, match="invalid encoded ASN.1 string"):
        va._decode_asn1_string(bad_utf8)

    # Odd-length UTF-16BE BMPString triggers UnicodeDecodeError
    bad_bmp = va.DERElement(tag=0x1E, constructed=False, value=b"\x00A\x00", raw=b"\x1e\x03\x00A\x00")
    with pytest.raises(va.ASN1Error, match="invalid encoded ASN.1 string"):
        va._decode_asn1_string(bad_bmp)


def test_powershell_non_utf8_stdout_converts_to_verification_error(tmp_path: pathlib.Path) -> None:
    fake_pe = tmp_path / "a.exe"
    fake_pe.write_bytes(_build_synthetic_pe())
    fake_proc = SimpleNamespace(returncode=0, stdout=b"\xff\xfe\xfd", stderr=b"")
    with (
        mock.patch.object(sys, "platform", "win32"),
        mock.patch.object(
            va,
            "_resolve_windows_powershell",
            return_value=pathlib.Path("/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"),
        ),
        mock.patch("subprocess.run", return_value=fake_proc),
    ):
        with pytest.raises(va.VerificationError, match="non-UTF-8"):
            va.verify_os_trust_windows(fake_pe)


def test_fails_closed_when_leaf_identity_pin_unconfigured(tmp_path: pathlib.Path) -> None:
    """BLOCK (N3): correctly signed binary MUST fail closed when default subject pin is empty."""
    assert va.DEFAULT_EXPECTED_SUBJECT_RDNS == {}
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path)
    res = va.verify_authenticode(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    assert res["status"] == "FAIL"
    assert res["errors"] == ["leaf identity pin not configured"]


def test_refuses_tsa_cn_suffix_spoof_and_missing_timestamping_eku(tmp_path: pathlib.Path) -> None:
    """B1: TSA CN must be anchored with \\Z and TSA cert must have timeStamping EKU."""
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path)
    res_suffix = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(
            leaf_sha256,
            tsa_subject_rdns={
                "CN": ["Microsoft Time-Stamp Service EVIL"],
                "O": ["Microsoft Corporation"],
                "C": ["US"],
            },
        ),
    )
    assert res_suffix["status"] == "FAIL"
    assert res_suffix["checks"]["tsa_pinned"] is False

    res_no_eku = _verify(
        str(signed),
        str(unsigned),
        chain_verifier=_make_chain_verifier(leaf_sha256, tsa_ekus=(va.OID_EKU_CODE_SIGNING,)),
    )
    assert res_no_eku["status"] == "FAIL"
    assert res_no_eku["checks"]["tsa_pinned"] is False
    assert any(va.OID_EKU_TIME_STAMPING in e for e in res_no_eku["errors"])


def test_single_read_verified_sha256_and_inplace_rewrite_toctou_isolation(
    tmp_path: pathlib.Path,
) -> None:
    """Single in-memory read + private temp copy closes in-place rewrite + mtime-restore TOCTOU."""
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path)
    original_bytes = signed.read_bytes()
    expected_sha256 = hashlib.sha256(original_bytes).hexdigest()
    orig_st = os.stat(signed)
    base_verifier = _make_chain_verifier(leaf_sha256)
    seen_temp_paths: list[pathlib.Path] = []
    seen_temp_bytes: list[bytes] = []

    def _toctou_verifier(
        path: pathlib.Path, timeout: int, extra: tuple[bytes, ...]
    ) -> va.OSTrustResult:
        # Verifier must receive a private temp copy, never the original signed path
        assert path.resolve() != signed.resolve()
        seen_temp_paths.append(path)

        # Simulate hostile in-place same-size rewrite + mtime restoration on original signed path
        mutated = bytearray(original_bytes)
        mutated[-1] ^= 0xFF
        signed.write_bytes(bytes(mutated))
        os.utime(signed, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))

        # The temp copy must still hold the exact original snapshot bytes
        temp_bytes = path.read_bytes()
        seen_temp_bytes.append(temp_bytes)
        assert temp_bytes == original_bytes
        return base_verifier(path, timeout, extra)

    res = _verify(str(signed), str(unsigned), chain_verifier=_toctou_verifier)
    assert res["status"] == "TEST-ONLY-PASS", res
    assert res["verified_sha256"] == expected_sha256
    assert len(seen_temp_paths) == 1
    assert seen_temp_bytes == [original_bytes]
    # Private temp file and directory must be cleaned up after verification
    assert not seen_temp_paths[0].exists()
    assert not seen_temp_paths[0].parent.exists()


def test_api_override_emits_test_only_pass_without_env_var(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any programmatic pin override or injected chain_verifier emits TEST-ONLY-PASS even without env var."""
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path)
    monkeypatch.delenv("A4SX_VERIFY_ALLOW_TEST_OVERRIDES", raising=False)

    # 1. With expected_subject_rdns override + chain_verifier (no env var)
    res_override = va.verify_authenticode(
        str(signed),
        str(unsigned),
        expected_subject_rdns=_TEST_SUBJECT_PIN,
        chain_verifier=_make_chain_verifier(leaf_sha256),
    )
    assert res_override["status"] == "TEST-ONLY-PASS"
    assert res_override["test_overrides_used"] is True

    # 2. With only chain_verifier injected (even when default subject pin is configured)
    with mock.patch.object(va, "DEFAULT_EXPECTED_SUBJECT_RDNS", _TEST_SUBJECT_PIN):
        res_cv = va.verify_authenticode(
            str(signed),
            str(unsigned),
            chain_verifier=_make_chain_verifier(leaf_sha256),
        )
    assert res_cv["status"] == "TEST-ONLY-PASS"
    assert res_cv["test_overrides_used"] is True

    # 3. With only expected_root_sha256 overridden (no chain_verifier kwarg, no env var)
    custom_root = "a" * 64
    with (
        mock.patch.object(va, "DEFAULT_EXPECTED_SUBJECT_RDNS", _TEST_SUBJECT_PIN),
        mock.patch.object(
            va,
            "verify_os_trust_windows",
            side_effect=_make_chain_verifier(leaf_sha256, root_sha256=custom_root),
        ),
    ):
        res_root = va.verify_authenticode(
            str(signed),
            str(unsigned),
            expected_root_sha256=custom_root,
        )
    assert res_root["status"] == "TEST-ONLY-PASS"
    assert res_root["test_overrides_used"] is True

    # 4. Production path (zero overrides, no chain_verifier kwarg, no env var) emits PASS
    with (
        mock.patch.object(va, "DEFAULT_EXPECTED_SUBJECT_RDNS", _TEST_SUBJECT_PIN),
        mock.patch.object(
            va,
            "verify_os_trust_windows",
            side_effect=_make_chain_verifier(leaf_sha256),
        ),
    ):
        res_prod = va.verify_authenticode(str(signed), str(unsigned))
    assert res_prod["status"] == "PASS"
    assert res_prod["test_overrides_used"] is False


def test_test_overrides_env_emits_test_only_pass_never_pass(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When A4SX_VERIFY_ALLOW_TEST_OVERRIDES=1, emit TEST-ONLY-PASS (never PASS)."""
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path)
    monkeypatch.setenv("A4SX_VERIFY_ALLOW_TEST_OVERRIDES", "1")
    with (
        mock.patch.object(va, "DEFAULT_EXPECTED_SUBJECT_RDNS", _TEST_SUBJECT_PIN),
        mock.patch.object(
            va,
            "verify_os_trust_windows",
            side_effect=_make_chain_verifier(leaf_sha256),
        ),
    ):
        res = va.verify_authenticode(str(signed), str(unsigned))
    assert res["status"] == "TEST-ONLY-PASS"
    assert res["test_overrides_used"] is True


# ---------------------------------------------------------------------------
# Fail-Closed Path (N8), Symlink, Non-PE & CLI Override Guard (N9) Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_path",
    [
        r"\\evil-server\share\a4sx.exe",
        "//evil-server/share/a4sx.exe",
        r"\\?\C:\Windows\System32\notepad.exe",
        r"\\.\PhysicalDrive0",
        r"\??\C:\Windows\System32\notepad.exe",
        "/??/C:/Windows/System32/notepad.exe",
        "",
        "foo\x00bar.exe",
    ],
)
def test_refuses_unc_device_nt_namespace_and_invalid_paths(
    tmp_path: pathlib.Path, bad_path: str
) -> None:
    unsigned = tmp_path / "u.exe"
    unsigned.write_bytes(_build_synthetic_pe())
    res = _verify(bad_path, str(unsigned))
    assert res["status"] == "FAIL"
    assert res["errors"]


def test_refuses_missing_and_non_pe_files(tmp_path: pathlib.Path) -> None:
    missing = tmp_path / "missing.exe"
    non_pe = tmp_path / "not_a_pe.exe"
    non_pe.write_bytes(b"THIS IS NOT A PE BINARY" * 10)

    res_missing = _verify(str(missing), str(non_pe))
    assert res_missing["status"] == "FAIL"
    assert any("cannot stat" in e for e in res_missing["errors"])

    other_non_pe = tmp_path / "other.exe"
    other_non_pe.write_bytes(b"ALSO NOT PE" * 10)
    res_bad_pe = _verify(str(non_pe), str(other_non_pe))
    assert res_bad_pe["status"] == "FAIL"
    assert any("MZ" in e for e in res_bad_pe["errors"])


def test_refuses_real_symlink(tmp_path: pathlib.Path) -> None:
    target = tmp_path / "real.exe"
    target.write_bytes(_build_synthetic_pe())
    link = tmp_path / "link.exe"
    try:
        os.symlink(target, link)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip("Windows symlink privilege (WinError 1314) unavailable")
        raise

    with pytest.raises(va.PathSecurityError, match="symlink"):
        va.validate_safe_file_path(str(link), label="signed")


def test_refuses_symlink_via_mocked_lstat_unconditional(tmp_path: pathlib.Path) -> None:
    fake = tmp_path / "fake-link.exe"
    fake.write_bytes(_build_synthetic_pe())
    fake_st = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
    with mock.patch("os.lstat", return_value=fake_st):
        with pytest.raises(va.PathSecurityError, match="symlink"):
            va.validate_safe_file_path(str(fake), label="signed")


def test_refuses_windows_reparse_point_via_mocked_lstat(tmp_path: pathlib.Path) -> None:
    fake = tmp_path / "reparse.exe"
    fake.write_bytes(_build_synthetic_pe())
    fake_st = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_file_attributes=0x0400)
    with mock.patch("os.lstat", return_value=fake_st):
        with pytest.raises(va.PathSecurityError, match="reparse point"):
            va.validate_safe_file_path(str(fake), label="signed")


def test_refuses_allowed_root_escape(tmp_path: pathlib.Path) -> None:
    sub = tmp_path / "allowed"
    sub.mkdir()
    outside = tmp_path / "outside.exe"
    outside.write_bytes(_build_synthetic_pe())
    with pytest.raises(va.PathSecurityError, match="escapes allowed root"):
        va.validate_safe_file_path(str(outside), label="signed", allowed_root=str(sub))


def test_cli_fails_closed_by_default_and_has_no_override_flags(
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """N3 + N9: CLI fails closed with empty default pin and exposes no pin-override flags."""
    signed, unsigned, leaf_sha256 = _sign_synthetic_pair(tmp_path)
    monkeypatch.delenv("A4SX_VERIFY_ALLOW_TEST_OVERRIDES", raising=False)

    # Default CLI invocation fails closed because DEFAULT_EXPECTED_SUBJECT_RDNS is empty
    with mock.patch.object(
        va, "verify_os_trust_windows", side_effect=_make_chain_verifier(leaf_sha256)
    ):
        rc_default = va.main(["--signed", str(signed), "--unsigned", str(unsigned)])
    assert rc_default == 1
    out_default = json.loads(capsys.readouterr().out)
    assert out_default["status"] == "FAIL"
    assert out_default["errors"] == ["leaf identity pin not configured"]

    # CLI must NOT expose --expected-root-sha256 or --expected-subject-rdn override flags
    with pytest.raises(SystemExit) as exc_root:
        va.main(["--signed", str(signed), "--unsigned", str(unsigned), "--expected-root-sha256", "0" * 64])
    assert exc_root.value.code == 2
    capsys.readouterr()

    with pytest.raises(SystemExit) as exc_subj:
        va.main(["--signed", str(signed), "--unsigned", str(unsigned), "--expected-subject-rdn", "O=X"])
    assert exc_subj.value.code == 2
    capsys.readouterr()

    # Out-of-range --timeout -> exit 2 JSON FAIL
    rc_to = va.main(["--signed", str(signed), "--unsigned", str(unsigned), "--timeout", "999"])
    assert rc_to == 2
    out_to = json.loads(capsys.readouterr().out)
    assert out_to["status"] == "FAIL"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows real signed PE cross-check")
def test_real_windows_signed_pe_authenticode_hash_matches_embedded() -> None:
    """B4: discover signed Windows binaries dynamically (no personal paths)."""
    candidates: list[pathlib.Path] = []
    env_pe = os.environ.get("A4SX_TEST_SIGNED_PE")
    if env_pe:
        candidates.append(pathlib.Path(env_pe))
    for prog in ("git", "claude"):
        found_bin = shutil.which(prog)
        if found_bin:
            candidates.append(pathlib.Path(found_bin))

    checked = 0
    for pe_path in candidates:
        if not pe_path.is_file() or pe_path.suffix.lower() != ".exe":
            continue
        pe = va.parse_pe(pe_path)
        if pe.cert_table_size == 0:
            continue
        pkcs7 = va.parse_authenticode_pkcs7(va.extract_pkcs7_from_pe(pe_path, pe))
        computed, _ = va.compute_authenticode_pe_hash(pe_path, pkcs7.digest_algorithm)
        assert computed == pkcs7.embedded_digest, f"Authenticode hash mismatch on {pe_path}"
        checked += 1

    if checked == 0:
        pytest.skip("no real embedded-signed PE binary discovered on host")
