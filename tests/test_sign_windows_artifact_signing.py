"""Unit tests for tools/sign_windows_artifact_signing.py."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pathlib
import stat
import struct
import subprocess
import sys

import pytest

from tests._netguard import guarded_env

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "tools" / "sign_windows_artifact_signing.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("sign_windows_artifact_signing", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


def _make_pe_bytes(payload: bytes = b"a4sx-pe-fixture", *, pe32_plus: bool = True) -> bytes:
    """Build a minimal valid Windows PE32 / PE32+ binary with an empty Certificate Table."""
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    pe_sig = b"PE\x00\x00"

    if pe32_plus:
        machine = 0x8664  # AMD64
        opt_size = 240
        opt = bytearray(opt_size)
        struct.pack_into("<H", opt, 0, 0x020B)  # PE32+
        struct.pack_into("<I", opt, 108, 16)    # NumberOfRvaAndSizes
    else:
        machine = 0x014C  # x86
        opt_size = 224
        opt = bytearray(opt_size)
        struct.pack_into("<H", opt, 0, 0x010B)  # PE32
        struct.pack_into("<I", opt, 92, 16)     # NumberOfRvaAndSizes

    coff = struct.pack("<HHIIIHH", machine, 0, 0, 0, 0, opt_size, 0x0002)
    return bytes(dos) + pe_sig + coff + bytes(opt) + payload


def _append_pe_cert_table(path: pathlib.Path, cert_blob: bytes = b"\x30\x82\x01\x00" + b"\xaa" * 64) -> None:
    """Append a WIN_CERTIFICATE blob and populate PE32/PE32+ Data Directory #4."""
    data = bytearray(path.read_bytes())
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    opt_off = e_lfanew + 24
    (magic,) = struct.unpack_from("<H", data, opt_off)
    data_dir_off = opt_off + (112 if magic == 0x020B else 96)
    cert_entry_off = data_dir_off + 4 * 8

    cert_offset = len(data)
    cert_size = len(cert_blob)
    data.extend(cert_blob)
    struct.pack_into("<II", data, cert_entry_off, cert_offset, cert_size)
    path.write_bytes(bytes(data))


def _fake_tool_path(tmp_path: pathlib.Path, name: str) -> str:
    ext = ".exe" if os.name == "nt" else ""
    return str((tmp_path / "bin" / f"{name}{ext}").resolve())


@pytest.fixture()
def pe_file(tmp_path: pathlib.Path) -> pathlib.Path:
    p = tmp_path / "a4sx.exe"
    p.write_bytes(_make_pe_bytes())
    return p


@pytest.fixture()
def second_pe_file(tmp_path: pathlib.Path) -> pathlib.Path:
    p = tmp_path / "a4sx-ipc-proxy.exe"
    p.write_bytes(_make_pe_bytes(b"ipc-proxy-fixture"))
    return p


# ---- Dry-run happy paths ---------------------------------------------------------------------


def test_dry_run_dummy_profile_sign_cli_zero_external_calls(
    pe_file: pathlib.Path, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    called = False

    def _forbid_runner(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("runner must never be invoked in --dry-run mode")

    rc = MOD.run(
        [
            "--tool",
            "sign",
            "--endpoint",
            "https://weu.codesigning.azure.net",
            "--account",
            "a4sx-dryrun",
            "--cert-profile",
            "a4sx-win-dryrun",
            "--allowed-root",
            str(tmp_path),
            "--file",
            str(pe_file),
            "--dry-run",
        ],
        env={"PATH": os.environ.get("PATH", "")},
        runner=_forbid_runner,
    )
    assert rc == 0
    assert called is False

    out = json.loads(capsys.readouterr().out)
    assert out["schema_version"] == "a4sx.win-artifact-signing/1"
    assert out["status"] == "dry_run_ok"
    assert out["dry_run"] is True
    assert out["tool"] == "sign"
    assert out["endpoint"] == "https://weu.codesigning.azure.net"
    assert out["account"] == "a4sx-dryrun"
    assert out["cert_profile"] == "a4sx-win-dryrun"
    assert out["timestamp_url"] == "http://timestamp.acs.microsoft.com"
    assert out["timeout_seconds"] == 120
    assert out["auth_env_present"] == []
    assert len(out["files"]) == 1
    assert out["files"][0]["pe_valid"] is True
    assert out["files"][0]["path"] == os.path.realpath(pe_file)
    assert out["files"][0]["sha256"] == hashlib.sha256(pe_file.read_bytes()).hexdigest()
    assert out["argv"] == [
        "sign",
        "code",
        "trusted-signing",
        "--trusted-signing-endpoint",
        "https://weu.codesigning.azure.net",
        "--trusted-signing-account",
        "a4sx-dryrun",
        "--trusted-signing-certificate-profile",
        "a4sx-win-dryrun",
        "--file-digest",
        "SHA256",
        "--timestamp-url",
        "http://timestamp.acs.microsoft.com",
        "--timestamp-digest",
        "SHA256",
        os.path.realpath(pe_file),
    ]


def test_dry_run_jsign_multiple_files_and_metadata(
    pe_file: pathlib.Path,
    second_pe_file: pathlib.Path,
    tmp_path: pathlib.Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = MOD.run(
        [
            "--tool",
            "jsign",
            "--endpoint",
            "https://weu.codesigning.azure.net",
            "--account",
            "a4sx-dryrun",
            "--cert-profile",
            "a4sx-win-dryrun",
            "--allowed-root",
            str(tmp_path),
            "--description",
            "a4sx",
            "--description-url",
            "https://session-exchange.com",
            "--file",
            str(pe_file),
            "--file",
            str(second_pe_file),
            "--dry-run",
        ],
        env={},
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["tool"] == "jsign"
    assert len(out["files"]) == 2
    assert out["argv"] == [
        "jsign",
        "--storetype",
        "TRUSTEDSIGNING",
        "--keystore",
        "weu.codesigning.azure.net",
        "--alias",
        "a4sx-dryrun/a4sx-win-dryrun",
        "--alg",
        "SHA-256",
        "--tsaurl",
        "http://timestamp.acs.microsoft.com",
        "--tsmode",
        "RFC3161",
        "--name",
        "a4sx",
        "--url",
        "https://session-exchange.com",
        os.path.realpath(pe_file),
        os.path.realpath(second_pe_file),
    ]


def test_dry_run_isolated_python_subprocess_with_env_fallback(
    pe_file: pathlib.Path, tmp_path: pathlib.Path
) -> None:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "AZURE_ARTIFACT_SIGNING_ENDPOINT": "https://weu.codesigning.azure.net",
        "AZURE_ARTIFACT_SIGNING_ACCOUNT": "a4sx-dryrun",
        "AZURE_ARTIFACT_SIGNING_CERT_PROFILE": "a4sx-win-dryrun",
        "AZURE_TENANT_ID": "00000000-0000-0000-0000-000000000001",
    }
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            str(SCRIPT_PATH),
            "--tool",
            "sign",
            "--allowed-root",
            str(tmp_path),
            "--file",
            str(pe_file),
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=False,
        env=guarded_env(env),
    )
    assert proc.returncode == 0, proc.stderr
    plan = json.loads(proc.stdout)
    assert plan["status"] == "dry_run_ok"
    assert plan["auth_env_present"] == ["AZURE_TENANT_ID"]
    assert "00000000-0000-0000-0000-000000000001" not in proc.stdout


# ---- Fail-closed refusals --------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_endpoint",
    [
        "http://weu.codesigning.azure.net",
        "https://evil.example.com",
        "https://weu.codesigning.azure.net.evil.com",
        "https://codesigning.azure.net",
        "https://a.b.codesigning.azure.net",
        "https://user:pass@weu.codesigning.azure.net",
        "https://weu.codesigning.azure.net:8443",
        "https://weu.codesigning.azure.net/v1",
        "https://weu.codesigning.azure.net?x=1",
        "https://weu.codesigning.azure.net#frag",
        "ftp://weu.codesigning.azure.net",
    ],
)
def test_refuses_bad_endpoint(
    pe_file: pathlib.Path, tmp_path: pathlib.Path, bad_endpoint: str
) -> None:
    with pytest.raises(MOD.SigningRefused):
        MOD.run(
            [
                "--endpoint",
                bad_endpoint,
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
                "--dry-run",
            ],
            env={},
        )


@pytest.mark.parametrize(
    "bad_id",
    [
        "ab",
        "-leading",
        "trailing-",
        "has space",
        "has_underscore",
        "semi;colon",
        "slash/path",
        "dot.name",
        "a" * 65,
    ],
)
def test_refuses_bad_account_and_cert_profile_without_echoing(
    pe_file: pathlib.Path, tmp_path: pathlib.Path, bad_id: str
) -> None:
    with pytest.raises(MOD.SigningRefused) as exc_acc:
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                f"--account={bad_id}",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
                "--dry-run",
            ],
            env={},
        )
    if len(bad_id) >= 4:
        assert bad_id not in str(exc_acc.value)

    with pytest.raises(MOD.SigningRefused) as exc_prof:
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                f"--cert-profile={bad_id}",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
                "--dry-run",
            ],
            env={},
        )
    if len(bad_id) >= 4:
        assert bad_id not in str(exc_prof.value)


def test_refuses_bad_timestamp_url(pe_file: pathlib.Path, tmp_path: pathlib.Path) -> None:
    with pytest.raises(MOD.SigningRefused, match="timestamp-url"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--timestamp-url",
                "http://evil-tsa.example.com",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
                "--dry-run",
            ],
            env={},
        )


def test_refuses_non_pe_files(tmp_path: pathlib.Path) -> None:
    elf_file = tmp_path / "linux-bin"
    elf_file.write_bytes(b"\x7fELF" + b"\x00" * 128)

    fake_mz = tmp_path / "fake-mz.exe"
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    fake_mz.write_bytes(bytes(dos) + b"NOPE" + b"\x00" * 32)

    tiny = tmp_path / "tiny.exe"
    tiny.write_bytes(b"MZ123")

    for target in (elf_file, fake_mz, tiny):
        with pytest.raises(MOD.SigningRefused, match="PE"):
            MOD.run(
                [
                    "--endpoint",
                    "https://weu.codesigning.azure.net",
                    "--account",
                    "a4sx-dryrun",
                    "--cert-profile",
                    "a4sx-win-dryrun",
                    "--allowed-root",
                    str(tmp_path),
                    "--file",
                    str(target),
                    "--dry-run",
                ],
                env={},
            )


def test_refuses_symlink_target(pe_file: pathlib.Path, tmp_path: pathlib.Path) -> None:
    link = tmp_path / "link.exe"
    try:
        link.symlink_to(pe_file)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip(
                "creating symlinks requires Developer Mode or elevation on Windows (WinError 1314)"
            )
        raise
    with pytest.raises(MOD.SigningRefused, match="symlink"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(link),
                "--dry-run",
            ],
            env={},
        )


def test_refuses_symlink_target_mocked_lstat(
    pe_file: pathlib.Path, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_lstat = os.lstat
    target_norm = os.path.normcase(os.path.realpath(pe_file))

    def _fake_lstat(path, *args, **kwargs):
        st = real_lstat(path, *args, **kwargs)
        if os.path.normcase(os.path.abspath(path)) == target_norm:
            return os.stat_result((stat.S_IFLNK | 0o777, *st[1:]))
        return st

    monkeypatch.setattr(MOD.os, "lstat", _fake_lstat)
    with pytest.raises(MOD.SigningRefused, match="symlink"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
                "--dry-run",
            ],
            env={},
        )


def test_refuses_parent_directory_symlink_and_outside_allowed_root(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    outside_pe = outside / "escape.exe"
    outside_pe.write_bytes(_make_pe_bytes())

    # Direct file outside --allowed-root is refused
    with pytest.raises(MOD.SigningRefused, match="allowed-root"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(allowed),
                "--file",
                str(outside_pe),
                "--dry-run",
            ],
            env={},
        )

    # Mocked parent directory symlink inside --allowed-root is refused unconditionally
    sub = allowed / "sub"
    sub.mkdir()
    nested_pe = sub / "app.exe"
    nested_pe.write_bytes(_make_pe_bytes())

    real_lstat = os.lstat
    sub_norm = os.path.normcase(os.path.realpath(sub))

    def _fake_parent_symlink(path, *args, **kwargs):
        st = real_lstat(path, *args, **kwargs)
        if os.path.normcase(os.path.abspath(path)) == sub_norm:
            return os.stat_result((stat.S_IFLNK | 0o777, *st[1:]))
        return st

    monkeypatch.setattr(MOD.os, "lstat", _fake_parent_symlink)
    with pytest.raises(MOD.SigningRefused, match="parent directory"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(allowed),
                "--file",
                str(nested_pe),
                "--dry-run",
            ],
            env={},
        )


@pytest.mark.parametrize(
    "bad_unc",
    [
        r"\\attacker\share\a4sx.exe",
        "//attacker/share/a4sx.exe",
        r"\\?\C:\Windows\System32\cmd.exe",
        r"\\.\PhysicalDrive0",
        r"\??\UNC\host\share\a.exe",
        "/??/C:/Windows/System32/cmd.exe",
    ],
)
def test_refuses_unc_and_windows_device_paths_before_stat(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, bad_unc: str
) -> None:
    allowed_root = os.path.realpath(tmp_path)

    def _forbid_lstat(*args, **kwargs):
        raise AssertionError("os.lstat must never be called on UNC/device paths")

    with monkeypatch.context() as mp:
        mp.setattr(MOD.os, "lstat", _forbid_lstat)
        with pytest.raises(MOD.SigningRefused, match="UNC or Windows device"):
            MOD.validate_target_file(bad_unc, {}, allowed_root=allowed_root)


def test_relative_file_resolves_against_cwd_with_distinct_allowed_root(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    dist_dir = tmp_path / "dist"
    other_dir = tmp_path / "other"
    dist_dir.mkdir()
    other_dir.mkdir()
    target = dist_dir / "x.exe"
    other = other_dir / "x.exe"
    target.write_bytes(_make_pe_bytes())
    other.write_bytes(_make_pe_bytes())

    monkeypatch.chdir(tmp_path)

    rc = MOD.run(
        [
            "--tool",
            "sign",
            "--endpoint",
            "https://weu.codesigning.azure.net",
            "--account",
            "a4sx-dryrun",
            "--cert-profile",
            "a4sx-win-dryrun",
            "--allowed-root",
            "dist",
            "--file",
            os.path.join("dist", "x.exe"),
            "--dry-run",
        ],
        env={},
    )
    assert rc == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["files"][0]["path"] == os.path.realpath(target)

    with pytest.raises(MOD.SigningRefused, match="allowed-root"):
        MOD.run(
            [
                "--tool",
                "sign",
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                "dist",
                "--file",
                os.path.join("other", "x.exe"),
                "--dry-run",
            ],
            env={},
        )


def test_refuses_real_parent_directory_symlink_outside_allowed_root(
    tmp_path: pathlib.Path,
) -> None:
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    outside_pe = outside / "escape.exe"
    outside_pe.write_bytes(_make_pe_bytes())

    link_dir = allowed / "escape_dir"
    try:
        link_dir.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            pytest.skip(
                "creating directory symlinks requires Developer Mode or elevation on Windows (WinError 1314)"
            )
        raise

    with pytest.raises(MOD.SigningRefused, match="parent directory"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(allowed),
                "--file",
                str(link_dir / "escape.exe"),
                "--dry-run",
            ],
            env={},
        )


def test_refuses_filesystem_root_and_missing_allowed_root_in_live_mode(
    pe_file: pathlib.Path, tmp_path: pathlib.Path
) -> None:
    fs_root = tmp_path.anchor  # "/" on POSIX, "C:\\" on Windows
    with pytest.raises(MOD.SigningRefused, match="filesystem root"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                fs_root,
                "--file",
                str(pe_file),
                "--dry-run",
            ],
            env={},
        )

    with pytest.raises(MOD.SigningRefused, match="--allowed-root is required in live"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-prod",
                "--cert-profile",
                "a4sx-win-prod",
                "--file",
                str(pe_file),
            ],
            env={},
            which=lambda name: _fake_tool_path(tmp_path, name),
        )


def test_refuses_missing_file_and_directory_and_duplicates(
    pe_file: pathlib.Path, tmp_path: pathlib.Path
) -> None:
    missing = tmp_path / "does-not-exist.exe"
    with pytest.raises(MOD.SigningRefused, match="does not exist"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(missing),
                "--dry-run",
            ],
            env={},
        )

    sub_dir = tmp_path / "subdir"
    sub_dir.mkdir()
    with pytest.raises(MOD.SigningRefused, match="regular file"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(sub_dir),
                "--dry-run",
            ],
            env={},
        )

    with pytest.raises(MOD.SigningRefused, match="duplicate"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
                "--file",
                str(pe_file),
                "--dry-run",
            ],
            env={},
        )


@pytest.mark.parametrize(
    "bad_path",
    [
        "foo.exe;whoami",
        "%AZURE_CLIENT_SECRET%.exe",
        "foo^bar.exe",
        'foo"bar.exe',
        "(foo).exe",
    ],
)
def test_refuses_shell_and_batbadbut_metacharacters_in_file_path(
    tmp_path: pathlib.Path, bad_path: str
) -> None:
    with pytest.raises(MOD.SigningRefused, match="metacharacters"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(tmp_path),
                "--file",
                bad_path,
                "--dry-run",
            ],
            env={},
        )


@pytest.mark.parametrize(
    "bad_desc",
    [
        "@C:/tmp/evil.rsp",
        "@response.txt",
        "--timestamp-url",
        "-x",
    ],
)
def test_refuses_leading_at_or_dash_in_description(
    pe_file: pathlib.Path, tmp_path: pathlib.Path, bad_desc: str
) -> None:
    with pytest.raises(MOD.SigningRefused, match="description"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(tmp_path),
                f"--description={bad_desc}",
                "--file",
                str(pe_file),
                "--dry-run",
            ],
            env={},
        )


@pytest.mark.parametrize("bad_bin", ["sign.cmd", "sign.bat", "jsign.ps1", "sign.com"])
def test_refuses_windows_script_extensions_in_tool_bin(
    pe_file: pathlib.Path, tmp_path: pathlib.Path, bad_bin: str
) -> None:
    with pytest.raises(MOD.SigningRefused, match="script/batch"):
        MOD.run(
            [
                "--tool",
                "sign",
                "--tool-bin",
                bad_bin,
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
                "--dry-run",
            ],
            env={},
        )


def test_refuses_out_of_range_timeout(pe_file: pathlib.Path, tmp_path: pathlib.Path) -> None:
    for bad_timeout in ("0", "601"):
        with pytest.raises(MOD.SigningRefused, match="timeout"):
            MOD.run(
                [
                    "--endpoint",
                    "https://weu.codesigning.azure.net",
                    "--account",
                    "a4sx-dryrun",
                    "--cert-profile",
                    "a4sx-win-dryrun",
                    "--allowed-root",
                    str(tmp_path),
                    "--timeout",
                    bad_timeout,
                    "--file",
                    str(pe_file),
                    "--dry-run",
                ],
                env={},
            )


# ---- Secret-like env / arg guards ------------------------------------------------------------


def test_refuses_forbidden_secret_flags_in_argv(
    pe_file: pathlib.Path, tmp_path: pathlib.Path
) -> None:
    for bad_flag in ("--storepass=supersecret", "--client-secret", "--token", "--password"):
        with pytest.raises(MOD.SigningRefused, match="forbidden"):
            MOD.run(
                [
                    "--endpoint",
                    "https://weu.codesigning.azure.net",
                    "--account",
                    "a4sx-dryrun",
                    "--cert-profile",
                    "a4sx-win-dryrun",
                    "--allowed-root",
                    str(tmp_path),
                    "--file",
                    str(pe_file),
                    bad_flag,
                    "--dry-run",
                ],
                env={},
            )


def test_refuses_secret_patterns_in_args(pe_file: pathlib.Path, tmp_path: pathlib.Path) -> None:
    fake_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlMTIz"
    with pytest.raises(MOD.SigningRefused, match="secret/credential"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(tmp_path),
                "--description",
                fake_jwt,
                "--file",
                str(pe_file),
                "--dry-run",
            ],
            env={},
        )


def test_refuses_a4sx_release_key_and_dry_run_azure_client_secret(
    pe_file: pathlib.Path, tmp_path: pathlib.Path
) -> None:
    with pytest.raises(MOD.SigningRefused, match="A4SX_RELEASE_KEY"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
                "--dry-run",
            ],
            env={"A4SX_RELEASE_KEY": "-----BEGIN PRIVATE KEY-----dummy"},
        )

    with pytest.raises(MOD.SigningRefused, match="AZURE_CLIENT_SECRET"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-dryrun",
                "--cert-profile",
                "a4sx-win-dryrun",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
                "--dry-run",
            ],
            env={"AZURE_CLIENT_SECRET": "live-secret-should-fail-dry-run"},
        )


def test_refuses_env_secret_leaked_into_argv_in_live_mode(
    pe_file: pathlib.Path, tmp_path: pathlib.Path
) -> None:
    secret_val = "SuperSecretValue12345"
    with pytest.raises(MOD.SigningRefused, match="AZURE_CLIENT_SECRET"):
        MOD.run(
            [
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-prod",
                "--cert-profile",
                "a4sx-win-prod",
                "--allowed-root",
                str(tmp_path),
                "--description",
                f"build {secret_val}",
                "--file",
                str(pe_file),
            ],
            env={"AZURE_CLIENT_SECRET": secret_val},
            which=lambda name: _fake_tool_path(tmp_path, name),
        )


# ---- Mocked live invocation & B2 post-sign verification --------------------------------------


@pytest.mark.parametrize("pe32_plus", [True, False])
def test_live_sign_cli_argv_env_sanitization_and_post_sign_cert_table(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str], pe32_plus: bool
) -> None:
    target = tmp_path / ("a4sx-x64.exe" if pe32_plus else "a4sx-x86.exe")
    target.write_bytes(_make_pe_bytes(pe32_plus=pe32_plus))
    pre_sha = hashlib.sha256(target.read_bytes()).hexdigest()

    captured: dict[str, object] = {}
    fake_bin = _fake_tool_path(tmp_path, "sign")

    def _fake_runner(argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        _append_pe_cert_table(target)
        return subprocess.CompletedProcess(argv, 0, stdout="Signed successfully\n", stderr="")

    secret_val = "live-azure-sp-secret-99999"
    rc = MOD.run(
        [
            "--tool",
            "sign",
            "--endpoint",
            "https://weu.codesigning.azure.net",
            "--account",
            "a4sx-prod",
            "--cert-profile",
            "a4sx-win-public",
            "--allowed-root",
            str(tmp_path),
            "--timeout",
            "45",
            "--file",
            str(target),
        ],
        env={
            "PATH": str((tmp_path / "bin").resolve()),
            "PYTHONPATH": "/tmp/hijack",
            "AZURE_TENANT_ID": "tenant-1",
            "AZURE_CLIENT_ID": "client-1",
            "AZURE_CLIENT_SECRET": secret_val,
        },
        runner=_fake_runner,
        which=lambda _name: fake_bin,
    )
    assert rc == 0
    argv = captured["argv"]
    kwargs = captured["kwargs"]
    assert isinstance(argv, list)
    assert os.path.isabs(argv[0])
    assert argv == [
        fake_bin,
        "code",
        "trusted-signing",
        "--trusted-signing-endpoint",
        "https://weu.codesigning.azure.net",
        "--trusted-signing-account",
        "a4sx-prod",
        "--trusted-signing-certificate-profile",
        "a4sx-win-public",
        "--file-digest",
        "SHA256",
        "--timestamp-url",
        "http://timestamp.acs.microsoft.com",
        "--timestamp-digest",
        "SHA256",
        os.path.realpath(target),
    ]
    assert all(secret_val not in item for item in argv)
    assert kwargs["shell"] is False
    assert kwargs["timeout"] == 45
    child_env = kwargs["env"]
    assert "PYTHONPATH" not in child_env
    assert child_env["AZURE_TENANT_ID"] == "tenant-1"
    assert child_env["AZURE_CLIENT_SECRET"] == secret_val

    stdout = capsys.readouterr().out
    assert secret_val not in stdout
    result = json.loads(stdout)
    post_sha = hashlib.sha256(target.read_bytes()).hexdigest()
    assert result["status"] == "signed"
    assert result["dry_run"] is False
    assert result["returncode"] == 0
    assert result["argv"][0] == fake_bin
    assert result["files"][0]["sha256_before"] == pre_sha
    assert result["files"][0]["sha256_after"] == post_sha
    assert result["files"][0]["sha256"] == post_sha
    assert result["files"][0]["cert_table_present"] is True
    assert result["files"][0]["cert_table_size"] > 0
    assert "AZURE_CLIENT_SECRET" in result["auth_env_present"]


def test_live_fails_closed_when_runner_leaves_file_unchanged(
    pe_file: pathlib.Path, tmp_path: pathlib.Path
) -> None:
    fake_bin = _fake_tool_path(tmp_path, "sign")

    def _noop_runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    with pytest.raises(MOD.SigningRefused, match="Certificate Table"):
        MOD.run(
            [
                "--tool",
                "sign",
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-prod",
                "--cert-profile",
                "a4sx-win-public",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
            ],
            env={},
            runner=_noop_runner,
            which=lambda _name: fake_bin,
        )


def test_live_fails_closed_when_runner_modifies_file_without_cert_table(
    pe_file: pathlib.Path, tmp_path: pathlib.Path
) -> None:
    fake_bin = _fake_tool_path(tmp_path, "sign")

    def _unsigned_modifier(argv, **kwargs):
        # Appends bytes without populating PE Certificate Table entry #4
        pe_file.write_bytes(pe_file.read_bytes() + b"unsigned-padding")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    with pytest.raises(MOD.SigningRefused, match="Certificate Table"):
        MOD.run(
            [
                "--tool",
                "sign",
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-prod",
                "--cert-profile",
                "a4sx-win-public",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
            ],
            env={},
            runner=_unsigned_modifier,
            which=lambda _name: fake_bin,
        )


def test_live_fails_closed_when_presigned_file_is_unchanged(
    pe_file: pathlib.Path, tmp_path: pathlib.Path
) -> None:
    # Even if file already had a Certificate Table, runner leaving SHA-256 unchanged must fail
    _append_pe_cert_table(pe_file)
    fake_bin = _fake_tool_path(tmp_path, "sign")

    def _noop_runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    with pytest.raises(MOD.SigningRefused, match="SHA-256 did not change"):
        MOD.run(
            [
                "--tool",
                "sign",
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-prod",
                "--cert-profile",
                "a4sx-win-public",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
            ],
            env={},
            runner=_noop_runner,
            which=lambda _name: fake_bin,
        )


def test_live_jsign_argv_and_nonzero_exit_propagation_with_scrubbing(
    pe_file: pathlib.Path, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    captured: dict[str, object] = {}
    secret_val = "TopSecretTokenValue9876"
    fake_bin = _fake_tool_path(tmp_path, "jsign")

    def _failing_runner(argv, **kwargs):
        captured["argv"] = argv
        return subprocess.CompletedProcess(
            argv,
            7,
            stdout="",
            stderr=f"auth failed with token={secret_val}",
        )

    rc = MOD.run(
        [
            "--tool",
            "jsign",
            "--endpoint",
            "https://eus.codesigning.azure.net",
            "--account",
            "a4sx-prod",
            "--cert-profile",
            "a4sx-win-public",
            "--file-digest",
            "SHA384",
            "--allowed-root",
            str(tmp_path),
            "--file",
            str(pe_file),
        ],
        env={"AZURE_CLIENT_SECRET": secret_val},
        runner=_failing_runner,
        which=lambda _name: fake_bin,
    )
    assert rc == 7
    argv = captured["argv"]
    assert os.path.isabs(argv[0])
    assert argv == [
        fake_bin,
        "--storetype",
        "TRUSTEDSIGNING",
        "--keystore",
        "eus.codesigning.azure.net",
        "--alias",
        "a4sx-prod/a4sx-win-public",
        "--alg",
        "SHA-384",
        "--tsaurl",
        "http://timestamp.acs.microsoft.com",
        "--tsmode",
        "RFC3161",
        os.path.realpath(pe_file),
    ]
    assert all(secret_val not in item for item in argv)
    err = capsys.readouterr().err
    assert "exit 7" in err
    assert secret_val not in err
    assert "[REDACTED]" in err


def test_live_resolves_absolute_argv0_never_uses_cwd_or_cmd_bat(
    pe_file: pathlib.Path, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cwd_trap = tmp_path / "cwd_trap"
    cmd_only_dir = tmp_path / "cmd_only"
    safe_bin = tmp_path / "safe_bin"
    cwd_trap.mkdir()
    cmd_only_dir.mkdir()
    safe_bin.mkdir()

    # Plant trojan sign binaries in CWD and .cmd/.bat in cmd_only_dir
    for name in ("sign", "sign.exe", "sign.cmd", "sign.bat"):
        planted = cwd_trap / name
        planted.write_bytes(b"#!/bin/sh\necho hijacked\n")
        if os.name != "nt":
            planted.chmod(0o755)
    for name in ("sign.cmd", "sign.bat"):
        (cmd_only_dir / name).write_bytes(b"@echo hijacked\r\n")

    expected_name = "sign.exe" if os.name == "nt" else "sign"
    legit_bin = safe_bin / expected_name
    legit_bin.write_bytes(b"#!/bin/sh\necho legit\n")
    if os.name != "nt":
        legit_bin.chmod(0o755)

    monkeypatch.chdir(cwd_trap)

    captured: dict[str, object] = {}

    def _fake_runner(argv, **kwargs):
        captured["argv"] = argv
        _append_pe_cert_table(pe_file)
        return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")

    # Even with ".", relative dir, and cmd_only_dir ahead of safe_bin (and PATHEXT=.CMD;.BAT;.EXE),
    # ONLY safe_bin/sign(.exe) is resolved!
    path_val = os.pathsep.join([".", "relative/dir", str(cmd_only_dir), str(safe_bin)])
    rc = MOD.run(
        [
            "--tool",
            "sign",
            "--endpoint",
            "https://weu.codesigning.azure.net",
            "--account",
            "a4sx-prod",
            "--cert-profile",
            "a4sx-win-public",
            "--allowed-root",
            str(tmp_path),
            "--file",
            str(pe_file),
        ],
        env={"PATH": path_val, "PATHEXT": ".CMD;.BAT;.EXE"},
        runner=_fake_runner,
    )
    assert rc == 0
    argv = captured["argv"]
    assert isinstance(argv, list)
    assert os.path.isabs(argv[0])
    assert os.path.normcase(os.path.realpath(argv[0])) == os.path.normcase(
        os.path.realpath(legit_bin)
    )
    assert os.path.normcase(os.path.realpath(cwd_trap)) not in os.path.normcase(
        os.path.realpath(argv[0])
    )

    # With only "." / cmd_only_dir (and on Windows cwd_trap) in PATH, signing tool is refused
    bad_path = (
        os.pathsep.join([".", str(cwd_trap), str(cmd_only_dir)])
        if os.name == "nt"
        else os.pathsep.join([".", str(cmd_only_dir)])
    )
    with pytest.raises(MOD.SigningRefused, match="not found in PATH"):
        MOD.run(
            [
                "--tool",
                "sign",
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-prod",
                "--cert-profile",
                "a4sx-win-public",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
            ],
            env={"PATH": bad_path, "PATHEXT": ".CMD;.BAT;.EXE"},
            runner=_fake_runner,
        )


def test_live_stderr_scrubs_pem_body_and_azure_8q_and_tokens(
    pe_file: pathlib.Path, tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlMTIz"
    fake_ghp = "ghp_1234567890abcdef1234567890abcdef1234"
    fake_az_secret = "abc128Q~abcdefghijklmnopqrstuvwxyz012345"
    fake_az_short_prefix = "ab8Q~zyxwvutsrqponmlkjihgfedcba987654"
    pem_body_marker = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj"
    fake_bin = _fake_tool_path(tmp_path, "sign")

    def _failing_runner(argv, **kwargs):
        return subprocess.CompletedProcess(
            argv,
            2,
            stdout="",
            stderr=(
                f"Authorization: Bearer {fake_jwt}\n"
                f"pat={fake_ghp} az={fake_az_secret} az2={fake_az_short_prefix}\n"
                f"-----BEGIN RSA PRIVATE KEY-----\n{pem_body_marker}\n"
                f"-----END RSA PRIVATE KEY-----\n"
                f"-----BEGIN PRIVATE KEY-----\nTRUNCATEDBODYSECRET999"
            ),
        )

    rc = MOD.run(
        [
            "--tool",
            "sign",
            "--endpoint",
            "https://weu.codesigning.azure.net",
            "--account",
            "a4sx-prod",
            "--cert-profile",
            "a4sx-win-public",
            "--allowed-root",
            str(tmp_path),
            "--file",
            str(pe_file),
        ],
        env={},
        runner=_failing_runner,
        which=lambda _name: fake_bin,
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert fake_jwt not in err
    assert fake_ghp not in err
    assert fake_az_secret not in err
    assert fake_az_short_prefix not in err
    assert pem_body_marker not in err
    assert "TRUNCATEDBODYSECRET999" not in err
    assert "BEGIN RSA PRIVATE KEY" not in err
    assert "[REDACTED]" in err


def test_live_timeout_expired_fails_closed(
    pe_file: pathlib.Path, tmp_path: pathlib.Path
) -> None:
    fake_bin = _fake_tool_path(tmp_path, "sign")

    def _timeout_runner(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs.get("timeout", 120))

    with pytest.raises(MOD.SigningRefused, match="timed out"):
        MOD.run(
            [
                "--tool",
                "sign",
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-prod",
                "--cert-profile",
                "a4sx-win-public",
                "--allowed-root",
                str(tmp_path),
                "--timeout",
                "10",
                "--file",
                str(pe_file),
            ],
            env={},
            runner=_timeout_runner,
            which=lambda _name: fake_bin,
        )


def test_live_mode_refuses_missing_tool_binary(
    pe_file: pathlib.Path, tmp_path: pathlib.Path
) -> None:
    with pytest.raises(MOD.SigningRefused, match="not found in PATH"):
        MOD.run(
            [
                "--tool",
                "sign",
                "--endpoint",
                "https://weu.codesigning.azure.net",
                "--account",
                "a4sx-prod",
                "--cert-profile",
                "a4sx-win-public",
                "--allowed-root",
                str(tmp_path),
                "--file",
                str(pe_file),
            ],
            env={},
            which=lambda _name: None,
        )
