"""Unit tests for tools/build_win_runtime.py (Windows x64 self-contained runtime packager)."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import urllib.request
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_win_runtime as bwr  # noqa: E402


def _make_zip(
    path: Path,
    files: dict[str, bytes],
    *,
    date_time=(2025, 6, 15, 12, 0, 0),
    external_attrs: dict[str, int] | None = None,
) -> str:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zi = zipfile.ZipInfo(filename=name, date_time=date_time)
            if external_attrs and name in external_attrs:
                zi.external_attr = external_attrs[name]
            zf.writestr(zi, data)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fixture_zips(
    tmp_path: Path,
    *,
    py_extra=None,
    ossl_extra=None,
    py_dt=(2025, 1, 1, 0, 0, 0),
    reverse_order: bool = False,
    py_attrs: dict[str, int] | None = None,
    ossl_license: bytes = b"Apache License\nVersion 2.0, January 2004\n",
):
    py_files = {
        "python.exe": b"MZ-fake-python",
        "python312.dll": b"MZ-fake-py312dll",
        "python312.zip": b"PK-fake-stdlib",
        "python312._pth": b"python312.zip\r\n.\r\nimport site\r\n",
        "LICENSE.txt": b"PSF License Version 2\n",
    }
    if py_extra:
        py_files.update(py_extra)

    ossl_files = {
        "x64/bin/openssl.exe": b"MZ-fake-openssl",
        "x64/bin/libcrypto-3-x64.dll": b"MZ-fake-libcrypto",
        "x64/bin/libssl-3-x64.dll": b"MZ-fake-libssl",
        "ssl/openssl.cnf": b"openssl_conf = openssl_init\n",
        "LICENSE.txt": ossl_license,
        # Unwanted files that must be excluded by OPENSSL_EXTRACT_MAP allow-list:
        "x64/bin/openssl.pdb": b"PDB-debug-symbols",
        "x86/bin/openssl.exe": b"MZ-x86-unwanted",
        "arm64/bin/openssl.exe": b"MZ-arm64-unwanted",
        "include/openssl/evp.h": b"/* header */",
    }
    if ossl_extra:
        ossl_files.update(ossl_extra)

    if reverse_order:
        py_files = dict(reversed(list(py_files.items())))
        ossl_files = dict(reversed(list(ossl_files.items())))

    py_zip = tmp_path / "python-embed.zip"
    ossl_zip = tmp_path / "openssl.zip"
    py_sha = _make_zip(py_zip, py_files, date_time=py_dt, external_attrs=py_attrs)
    ossl_sha = _make_zip(ossl_zip, ossl_files, date_time=py_dt)

    py_spec = {**bwr.PYTHON_COMPONENT, "filename": py_zip.name, "sha256": py_sha}
    ossl_spec = {
        **bwr.OPENSSL_COMPONENT,
        "filename": ossl_zip.name,
        "sha256": ossl_sha,
        "license_sha256": hashlib.sha256(ossl_license).hexdigest(),
    }
    return py_zip, ossl_zip, py_spec, ossl_spec


def test_deterministic_build_and_verify(tmp_path: Path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    py1, ossl1, py_spec1, ossl_spec1 = _fixture_zips(tmp_path / "a", py_dt=(2024, 2, 3, 4, 5, 6))
    # Second fixture set has identical unpacked contents but different upstream zip timestamps & order
    py2, ossl2, py_spec2, ossl_spec2 = _fixture_zips(
        tmp_path / "b", py_dt=(2026, 11, 20, 9, 8, 7), reverse_order=True
    )
    assert py_spec1["sha256"] != py_spec2["sha256"]

    out1 = tmp_path / "out1.zip"
    out1_b = tmp_path / "out1_b.zip"
    out2 = tmp_path / "out2.zip"
    res1 = bwr.build_runtime_zip(py1, ossl1, out1, python_component=py_spec1, openssl_component=ossl_spec1)
    res1_b = bwr.build_runtime_zip(py1, ossl1, out1_b, python_component=py_spec1, openssl_component=ossl_spec1)
    res2 = bwr.build_runtime_zip(py2, ossl2, out2, python_component=py_spec2, openssl_component=ossl_spec2)

    # Identical inputs -> byte-for-byte identical zip
    assert res1["sha256"] == res1_b["sha256"]
    assert out1.read_bytes() == out1_b.read_bytes()
    assert res1["signed"] is False

    # Different upstream zip mtimes & entry order -> identical output member list, metadata, and file hashes
    with zipfile.ZipFile(out1, "r") as z1, zipfile.ZipFile(out2, "r") as z2:
        assert z1.namelist() == z2.namelist()
        for info in z1.infolist():
            assert info.date_time == bwr.FIXED_ZIP_DATE
            assert info.create_system == bwr.FIXED_ZIP_CREATE_SYSTEM
            assert info.create_version == bwr.FIXED_ZIP_CREATE_VERSION
        m1 = json.loads(z1.read("runtime/RUNTIME-MANIFEST.json").decode("utf-8"))
        m2 = json.loads(z2.read("runtime/RUNTIME-MANIFEST.json").decode("utf-8"))
        assert m1["files"] == m2["files"]
        assert res2["file_count"] == res1["file_count"]

        names = set(z1.namelist())
        # Pure runtime zip: no a4sx.cmd, no PDBs, no headers, no x86/arm64
        assert "runtime/a4sx.cmd" not in names
        assert not any(n.endswith(".pdb") or "x86" in n or "arm64" in n or "evp.h" in n for n in names)
        assert "runtime/LICENSES/PYTHON-PSF-2.0.txt" in names
        assert "runtime/LICENSES/OPENSSL-APACHE-2.0.txt" in names

        # Manifest contract & unsigned disclosure
        assert m1["schema_version"] == bwr.SCHEMA_VERSION
        assert m1["runtime_version"] == bwr.RUNTIME_VERSION
        assert m1["platform"] == "windows-x64"
        assert m1["signed"] is False
        assert "#2817" in m1["signing_note"]
        assert "SYSTEM" in m1["privilege_boundary"]
        assert "4000121705" in m1["components"]["openssl"]["redistribution_terms"]
        di = m1["layout"]["direct_invocation"]
        assert di["flags"] == ["-I"]
        assert di["must_resolve_absolute"] is True
        assert di["env"] == {
            "A4SX_OPENSSL": "runtime/openssl/openssl.exe",
            "OPENSSL_CONF": "runtime/openssl/openssl.cnf",
        }
        assert di["env_clear"] == ["OPENSSL_MODULES", "OPENSSL_ENGINES"]

    v = bwr.verify_runtime_zip(out1, python_component=py_spec1, openssl_component=ossl_spec1)
    assert v["verified"] is True
    assert v["signed"] is False
    assert v["sha256"] == res1["sha256"]
    assert v["file_count"] == res1["file_count"]


def test_create_system_pinned_under_simulated_win32(tmp_path: Path, monkeypatch):
    """Faking sys.platform='win32' must still emit create_system=3 and match a linux build byte-for-byte."""
    (tmp_path / "src").mkdir()
    py_zip, ossl_zip, py_spec, ossl_spec = _fixture_zips(tmp_path / "src")
    out_linux = tmp_path / "linux.zip"
    out_win = tmp_path / "win32.zip"

    monkeypatch.setattr(sys, "platform", "linux")
    bwr.build_runtime_zip(py_zip, ossl_zip, out_linux, python_component=py_spec, openssl_component=ossl_spec)

    monkeypatch.setattr(sys, "platform", "win32")
    bwr.build_runtime_zip(py_zip, ossl_zip, out_win, python_component=py_spec, openssl_component=ossl_spec)

    assert out_linux.read_bytes() == out_win.read_bytes()
    with zipfile.ZipFile(out_win, "r") as zf:
        for info in zf.infolist():
            assert info.create_system == bwr.FIXED_ZIP_CREATE_SYSTEM


def test_strict_pth_replaces_upstream_import_site(tmp_path: Path):
    (tmp_path / "src").mkdir()
    py_zip, ossl_zip, py_spec, ossl_spec = _fixture_zips(tmp_path / "src")
    out = tmp_path / "rt.zip"
    bwr.build_runtime_zip(py_zip, ossl_zip, out, python_component=py_spec, openssl_component=ossl_spec)

    with zipfile.ZipFile(out, "r") as zf:
        pth = zf.read("runtime/python/python312._pth")
    assert pth == bwr.STRICT_PTH
    assert b"import site" not in pth


def test_fetch_verified_download_sha_mismatch_and_part_cleanup(tmp_path: Path, monkeypatch):
    cache = tmp_path / "cache"
    good_payload = b"verified-upstream-archive-bytes"
    good_sha = hashlib.sha256(good_payload).hexdigest()
    spec = {
        "filename": "upstream.zip",
        "url": "https://example.test/upstream.zip",
        "sha256": good_sha,
    }

    # 1. Tampered download -> raises RuntimeError AND cleans up .part file
    monkeypatch.setattr(bwr, "_open_https_url", lambda req, timeout=180: io.BytesIO(b"tampered-bytes"))
    with pytest.raises(RuntimeError, match="sha256 mismatch"):
        bwr.fetch_verified(spec, cache, offline=False)
    assert not (cache / "upstream.zip").exists()
    assert not (cache / "upstream.zip.part").exists()

    # 2. Network error mid-download -> raises AND cleans up .part file
    class _BrokenStream:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=-1):
            raise OSError("connection reset")

    monkeypatch.setattr(bwr, "_open_https_url", lambda req, timeout=180: _BrokenStream())
    with pytest.raises(OSError, match="connection reset"):
        bwr.fetch_verified(spec, cache, offline=False)
    assert not (cache / "upstream.zip").exists()
    assert not (cache / "upstream.zip.part").exists()

    # 3. Matching download -> succeeds, persists dest, no leftover .part
    monkeypatch.setattr(bwr, "_open_https_url", lambda req, timeout=180: io.BytesIO(good_payload))
    dest = bwr.fetch_verified(spec, cache, offline=False)
    assert dest == cache / "upstream.zip"
    assert dest.read_bytes() == good_payload
    assert not (cache / "upstream.zip.part").exists()


def test_https_only_url_and_redirect_refused(tmp_path: Path):
    bad_spec = {
        "filename": "plain.zip",
        "url": "http://example.test/plain.zip",
        "sha256": "0" * 64,
    }
    with pytest.raises(ValueError, match="non-HTTPS download URL"):
        bwr.fetch_verified(bad_spec, tmp_path / "cache", offline=False)

    handler = bwr._HttpsOnlyRedirectHandler()
    req = urllib.request.Request("https://example.test/a.zip")
    with pytest.raises(ValueError, match="non-HTTPS redirect"):
        handler.redirect_request(req, None, 302, "Found", {}, "http://downgrade.test/a.zip")


def test_rejects_sha256_mismatch(tmp_path: Path):
    (tmp_path / "src").mkdir()
    py_zip, ossl_zip, py_spec, ossl_spec = _fixture_zips(tmp_path / "src")
    bad_py_spec = {**py_spec, "sha256": "0" * 64}
    bad_ossl_spec = {**ossl_spec, "sha256": "f" * 64}

    with pytest.raises(RuntimeError, match="python zip sha256 mismatch"):
        bwr.build_runtime_zip(py_zip, ossl_zip, tmp_path / "o1.zip", python_component=bad_py_spec, openssl_component=ossl_spec)
    with pytest.raises(RuntimeError, match="openssl zip sha256 mismatch"):
        bwr.build_runtime_zip(py_zip, ossl_zip, tmp_path / "o2.zip", python_component=py_spec, openssl_component=bad_ossl_spec)

    with pytest.raises(RuntimeError, match="sha256 mismatch"):
        bwr.fetch_verified(bad_py_spec, tmp_path / "src", offline=True)
    with pytest.raises(FileNotFoundError, match="offline mode"):
        bwr.fetch_verified({**py_spec, "filename": "missing.zip"}, tmp_path / "src", offline=True)


@pytest.mark.parametrize(
    ("bad_name", "expected_match"),
    [
        ("../escape.dll", "path traversal"),
        ("sub/../escape.dll", "path traversal"),
        ("/etc/passwd", "unsafe zip member path"),
        ("\\\\server\\share\\x", "unsafe zip member path"),
        ("C:evil.dll", "unsafe zip member path"),
        ("CON", "Windows reserved"),
        ("CONIN$", "Windows reserved"),
        ("CONOUT$", "Windows reserved"),
        ("sub/NUL.txt", "Windows reserved"),
        ("COM1.dll", "Windows reserved"),
        ("COM\u00b9.txt", "Windows reserved"),
        ("LPT9", "Windows reserved"),
        ("LPT\u00b3", "Windows reserved"),
        ("trailing. ", "trailing dot or space"),
        ("trailing.", "trailing dot or space"),
    ],
)
def test_rejects_unsafe_zip_member_paths(tmp_path: Path, bad_name: str, expected_match: str):
    (tmp_path / "src").mkdir()
    py_zip, ossl_zip, py_spec, ossl_spec = _fixture_zips(tmp_path / "src", py_extra={bad_name: b"evil"})
    with pytest.raises(ValueError, match=expected_match):
        bwr.build_runtime_zip(py_zip, ossl_zip, tmp_path / "o.zip", python_component=py_spec, openssl_component=ossl_spec)


def test_validate_zip_member_rejects_empty_and_nul():
    with pytest.raises(ValueError, match="unsafe zip member path"):
        bwr._validate_zip_member("")
    with pytest.raises(ValueError, match="unsafe zip member path"):
        bwr._validate_zip_member("a\x00b")


def test_rejects_symlink_and_case_duplicate_entries(tmp_path: Path):
    (tmp_path / "sym").mkdir()
    py_zip, ossl_zip, py_spec, ossl_spec = _fixture_zips(
        tmp_path / "sym",
        py_extra={"link.dll": b"/etc/passwd"},
        py_attrs={"link.dll": 0o120777 << 16},
    )
    with pytest.raises(ValueError, match="symlink zip member refused"):
        bwr.build_runtime_zip(py_zip, ossl_zip, tmp_path / "o1.zip", python_component=py_spec, openssl_component=ossl_spec)

    (tmp_path / "dup").mkdir()
    py_dup, ossl_dup, py_dup_spec, ossl_dup_spec = _fixture_zips(
        tmp_path / "dup",
        py_extra={"Extra.dll": b"A", "extra.dll": b"B"},
    )
    with pytest.raises(ValueError, match="case-duplicate"):
        bwr.build_runtime_zip(py_dup, ossl_dup, tmp_path / "o2.zip", python_component=py_dup_spec, openssl_component=ossl_dup_spec)


def test_rejects_missing_required_entries_and_non_apache_license(tmp_path: Path):
    py_no_pth = tmp_path / "py_nopth.zip"
    py_sha = _make_zip(py_no_pth, {"python.exe": b"MZ", "LICENSE.txt": b"PSF"})
    (tmp_path / "ok").mkdir()
    _, ossl_zip, _, ossl_spec = _fixture_zips(tmp_path / "ok")
    with pytest.raises(RuntimeError, match="missing python312._pth"):
        bwr.build_runtime_zip(
            py_no_pth,
            ossl_zip,
            tmp_path / "o1.zip",
            python_component={**bwr.PYTHON_COMPONENT, "sha256": py_sha},
            openssl_component=ossl_spec,
        )

    py_zip, _, py_spec, _ = _fixture_zips(tmp_path / "ok")
    ossl_incomplete = tmp_path / "ossl_inc.zip"
    ossl_sha = _make_zip(
        ossl_incomplete,
        {
            "x64/bin/openssl.exe": b"MZ",
            "x64/bin/libcrypto-3-x64.dll": b"MZ",
            "x64/bin/libssl-3-x64.dll": b"MZ",
            "LICENSE.txt": b"Apache License Version 2.0",
        },
    )
    with pytest.raises(RuntimeError, match="missing required entry: ssl/openssl.cnf"):
        bwr.build_runtime_zip(
            py_zip,
            ossl_incomplete,
            tmp_path / "o2.zip",
            python_component=py_spec,
            openssl_component={**bwr.OPENSSL_COMPONENT, "sha256": ossl_sha},
        )

    # Non-pinned OpenSSL LICENSE.txt SHA-256 rejected
    (tmp_path / "badlic").mkdir()
    py_l, ossl_l, py_l_spec, ossl_l_spec = _fixture_zips(tmp_path / "badlic", ossl_license=b"Proprietary EULA")
    ossl_l_spec_wrong_pin = {**ossl_l_spec, "license_sha256": bwr.OPENSSL_COMPONENT["license_sha256"]}
    with pytest.raises(RuntimeError, match="LICENSE.txt sha256 mismatch"):
        bwr.build_runtime_zip(py_l, ossl_l, tmp_path / "o3.zip", python_component=py_l_spec, openssl_component=ossl_l_spec_wrong_pin)


def _rewrite_zip(src: Path, dst: Path, mutate) -> None:
    with zipfile.ZipFile(src, "r") as zin:
        entries = {n: zin.read(n) for n in zin.namelist()}
    mutate(entries)
    with zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for k, v in entries.items():
            zout.writestr(k, v)


def test_verify_runtime_zip_detects_tampering(tmp_path: Path):
    (tmp_path / "src").mkdir()
    py_zip, ossl_zip, py_spec, ossl_spec = _fixture_zips(tmp_path / "src")
    good = tmp_path / "good.zip"
    bwr.build_runtime_zip(py_zip, ossl_zip, good, python_component=py_spec, openssl_component=ossl_spec)

    # 1. File byte tamper (checksum mismatch)
    t1 = tmp_path / "t1.zip"
    _rewrite_zip(good, t1, lambda e: e.__setitem__("runtime/openssl/openssl.exe", b"TAMPERED"))
    with pytest.raises(ValueError, match="checksum mismatch"):
        bwr.verify_runtime_zip(t1, python_component=py_spec, openssl_component=ossl_spec)

    # 2. Entry outside runtime/
    t2 = tmp_path / "t2.zip"
    _rewrite_zip(good, t2, lambda e: e.__setitem__("evil.exe", b"MZ"))
    with pytest.raises(ValueError, match="outside runtime/"):
        bwr.verify_runtime_zip(t2, python_component=py_spec, openssl_component=ossl_spec)

    # 3. Weakened python312._pth (even if manifest hash is rewritten)
    t3 = tmp_path / "t3.zip"

    def weaken_pth(e: dict[str, bytes]) -> None:
        e["runtime/python/python312._pth"] = b"python312.zip\r\n.\r\nimport site\r\n"
        m = json.loads(e["runtime/RUNTIME-MANIFEST.json"].decode("utf-8"))
        m["files"]["runtime/python/python312._pth"] = hashlib.sha256(e["runtime/python/python312._pth"]).hexdigest()
        e["runtime/RUNTIME-MANIFEST.json"] = json.dumps(m).encode("utf-8")

    _rewrite_zip(good, t3, weaken_pth)
    with pytest.raises(ValueError, match="not strict isolated mode"):
        bwr.verify_runtime_zip(t3, python_component=py_spec, openssl_component=ossl_spec)

    # 4. Bundled runtime/a4sx.cmd refused in pure runtime zip
    t4 = tmp_path / "t4.zip"
    _rewrite_zip(good, t4, lambda e: e.__setitem__("runtime/a4sx.cmd", b"@echo hi\r\n"))
    with pytest.raises(ValueError, match="must not bundle runtime/a4sx.cmd"):
        bwr.verify_runtime_zip(t4, python_component=py_spec, openssl_component=ossl_spec)

    # 5. Unpinned component mismatch refused (S2)
    with pytest.raises(ValueError, match="python component does not match"):
        bwr.verify_runtime_zip(good, python_component={**py_spec, "sha256": "0" * 64}, openssl_component=ossl_spec)
    with pytest.raises(ValueError, match="openssl component does not match"):
        bwr.verify_runtime_zip(good, python_component=py_spec, openssl_component={**ossl_spec, "sha256": "f" * 64})

    # 6. Tampered runtime_version refused (S2)
    t6 = tmp_path / "t6.zip"

    def bad_rt_ver(e: dict[str, bytes]) -> None:
        m = json.loads(e["runtime/RUNTIME-MANIFEST.json"].decode("utf-8"))
        m["runtime_version"] = "2099.01.01-fake"
        e["runtime/RUNTIME-MANIFEST.json"] = json.dumps(m).encode("utf-8")

    _rewrite_zip(good, t6, bad_rt_ver)
    with pytest.raises(ValueError, match="unexpected runtime_version"):
        bwr.verify_runtime_zip(t6, python_component=py_spec, openssl_component=ossl_spec)

    # 7. Missing 'signed' field OR tampered signed=true refused (unsigned verifier requires signed=false)
    t7 = tmp_path / "t7.zip"

    def drop_signed(e: dict[str, bytes]) -> None:
        m = json.loads(e["runtime/RUNTIME-MANIFEST.json"].decode("utf-8"))
        del m["signed"]
        e["runtime/RUNTIME-MANIFEST.json"] = json.dumps(m).encode("utf-8")

    _rewrite_zip(good, t7, drop_signed)
    with pytest.raises(ValueError, match="signed=false"):
        bwr.verify_runtime_zip(t7, python_component=py_spec, openssl_component=ossl_spec)

    t8 = tmp_path / "t8.zip"

    def forge_signed_true(e: dict[str, bytes]) -> None:
        m = json.loads(e["runtime/RUNTIME-MANIFEST.json"].decode("utf-8"))
        m["signed"] = True
        e["runtime/RUNTIME-MANIFEST.json"] = json.dumps(m).encode("utf-8")

    _rewrite_zip(good, t8, forge_signed_true)
    with pytest.raises(ValueError, match="signed=false"):
        bwr.verify_runtime_zip(t8, python_component=py_spec, openssl_component=ossl_spec)


def test_cli_verify_and_write_sha256(tmp_path: Path, monkeypatch, capsys):
    cache = tmp_path / "cache"
    cache.mkdir()
    _, _, py_spec, ossl_spec = _fixture_zips(cache)
    monkeypatch.setattr(bwr, "PYTHON_COMPONENT", py_spec)
    monkeypatch.setattr(bwr, "OPENSSL_COMPONENT", ossl_spec)

    out = tmp_path / "dist" / "a4sx-win-runtime-x64.zip"
    rc = bwr.main(["--out", str(out), "--cache-dir", str(cache), "--offline", "--write-sha256"])
    assert rc == 0
    built = json.loads(capsys.readouterr().out)
    sha_file = out.with_suffix(".zip.sha256")
    assert sha_file.exists()
    assert sha_file.read_text(encoding="ascii").strip() == f"{built['sha256']}  a4sx-win-runtime-x64.zip"

    rc2 = bwr.main(["--verify", str(out)])
    assert rc2 == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["verified"] is True
    assert verified["signed"] is False
    assert verified["sha256"] == built["sha256"]
