"""Tests for Apple-account-independent macOS .app bundle packaging and notarisation prep."""
from __future__ import annotations

import json
import os
import plistlib
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "tools" / "package_macos_app.py"
INFO_PLIST_TMPL = ROOT / "packaging" / "macos" / "Info.plist.tmpl"
ENTITLEMENTS_PLIST = ROOT / "packaging" / "macos" / "entitlements.plist"


def _run_packager(*args: str, env: dict[str, str | None] | None = None) -> subprocess.CompletedProcess[str]:
    run_env = os.environ.copy()
    if env is not None:
        for key, value in env.items():
            if value is None:
                run_env.pop(key, None)
            else:
                run_env[key] = value
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=str(ROOT),
        env=run_env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_info_plist_template_is_valid_apple_plist_xml() -> None:
    assert INFO_PLIST_TMPL.is_file()
    raw = INFO_PLIST_TMPL.read_bytes()
    assert b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"' in raw
    parsed = plistlib.loads(raw)
    assert isinstance(parsed, dict)
    expected_keys = {
        "CFBundleDevelopmentRegion",
        "CFBundleDisplayName",
        "CFBundleExecutable",
        "CFBundleIconFile",
        "CFBundleIdentifier",
        "CFBundleInfoDictionaryVersion",
        "CFBundleName",
        "CFBundlePackageType",
        "CFBundleShortVersionString",
        "CFBundleVersion",
        "LSMinimumSystemVersion",
        "LSUIElement",
        "NSHighResolutionCapable",
        "NSHumanReadableCopyright",
    }
    assert expected_keys.issubset(parsed.keys())
    assert parsed["CFBundlePackageType"] == "APPL"
    assert parsed["LSUIElement"] is False
    assert parsed["NSHighResolutionCapable"] is True


def test_entitlements_plist_is_valid_hardened_runtime_minimal() -> None:
    assert ENTITLEMENTS_PLIST.is_file()
    raw = ENTITLEMENTS_PLIST.read_bytes()
    assert b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"' in raw
    parsed = plistlib.loads(raw)
    assert isinstance(parsed, dict)
    assert parsed.get("com.apple.security.network.client") is True
    assert parsed.get("com.apple.security.network.server") is True

    forbidden = {
        "com.apple.security.cs.allow-jit",
        "com.apple.security.cs.allow-unsigned-executable-memory",
        "com.apple.security.cs.allow-dyld-environment-variables",
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.disable-executable-page-protection",
        "com.apple.security.get-task-allow",
    }
    assert forbidden.isdisjoint(parsed.keys())


def test_zero_hardcoded_apple_credentials_or_team_ids() -> None:
    files_to_scan = [
        INFO_PLIST_TMPL,
        ENTITLEMENTS_PLIST,
        SCRIPT,
        ROOT / "ipcproxy-go" / "internal" / "install" / "macos_bundle.go",
        ROOT / "ipcproxy-go" / "internal" / "install" / "launchagent.go",
        ROOT / "ipcproxy-go" / "internal" / "install" / "launchagent_darwin.go",
    ]
    forbidden_patterns = [
        # Concrete Apple Developer ID certificate strings with Team ID suffix
        re.compile(r"Developer ID Application:\s*[^$\n]+\([A-Z0-9]{10}\)"),
        re.compile(r"Developer ID Installer:\s*[^$\n]+\([A-Z0-9]{10}\)"),
        # App-specific password format (xxxx-xxxx-xxxx-xxxx)
        re.compile(r"\b[a-z]{4}-[a-z]{4}-[a-z]{4}-[a-z]{4}\b"),
        # Hardcoded Apple private key PEM block
        re.compile(r"-----BEGIN PRIVATE KEY-----"),
        # Concrete Team ID assignment
        re.compile(r"APPLE_TEAM_ID\s*=\s*['\"][A-Z0-9]{10}['\"]"),
    ]
    for path in files_to_scan:
        assert path.is_file(), f"expected file to exist: {path}"
        content = path.read_text(encoding="utf-8")
        for pat in forbidden_patterns:
            match = pat.search(content)
            assert match is None, f"forbidden credential/Team ID pattern in {path}: {match.group(0)!r}"


def test_dry_run_builds_valid_app_bundle_and_notarize_plan(tmp_path: Path) -> None:
    out_dir = tmp_path / "dist"
    plan_file = tmp_path / "plan.json"
    proc = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--out",
        str(out_dir),
        "--plan-out",
        str(plan_file),
        "--json",
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    report = json.loads(proc.stdout)
    assert report["mode"] == "dry_run"
    assert report["dry_run_stub"] is True
    assert plan_file.is_file()
    assert json.loads(plan_file.read_text(encoding="utf-8")) == report

    app_dir = out_dir / "a4sx Mesh.app"
    info_plist = app_dir / "Contents" / "Info.plist"
    pkginfo = app_dir / "Contents" / "PkgInfo"
    main_bin = app_dir / "Contents" / "MacOS" / "a4sx-mesh"
    icon_file = app_dir / "Contents" / "Resources" / "AppIcon.icns"

    assert info_plist.is_file()
    assert pkginfo.read_bytes() == b"APPL????"
    assert main_bin.is_file()
    if os.name != "nt":
        assert main_bin.stat().st_mode & stat.S_IXUSR
    assert icon_file.is_file()
    assert icon_file.read_bytes()[:4] == b"icns"

    parsed = plistlib.loads(info_plist.read_bytes())
    assert parsed["CFBundleIdentifier"] == "com.crossvault.a4sx.mesh"
    assert parsed["CFBundleName"] == "a4sx Mesh"
    assert parsed["CFBundleExecutable"] == "a4sx-mesh"
    assert parsed["CFBundleShortVersionString"] == "0.12.30"
    assert parsed["CFBundleVersion"] == "0.12.30"
    assert parsed["LSMinimumSystemVersion"] == "13.0"
    assert parsed["LSUIElement"] is False
    assert parsed["NSHighResolutionCapable"] is True
    assert "${" not in info_plist.read_text(encoding="utf-8")

    stages = [step["stage"] for step in report["pipeline_plan"]]
    assert stages == [
        "codesign_bundle",
        "codesign_verify",
        "archive_for_notarization",
        "notarize_submit",
        "staple_ticket",
        "staple_validate",
        "gatekeeper_assess",
    ]
    # Verify hardened runtime, absolute macOS tool paths, & env-var placeholders (never concrete credentials)
    sign_argv = report["pipeline_plan"][0]["argv"]
    assert sign_argv[0] == "/usr/bin/codesign"
    assert "--options" in sign_argv and "runtime" in sign_argv
    assert "--timestamp" in sign_argv
    assert "${APPLE_SIGNING_IDENTITY}" in sign_argv
    assert report["pipeline_plan"][1]["argv"][0] == "/usr/bin/codesign"
    assert report["pipeline_plan"][2]["argv"][0] == "/usr/bin/ditto"
    notary_argv = report["pipeline_plan"][3]["argv"]
    assert notary_argv[:3] == ["/usr/bin/xcrun", "notarytool", "submit"]
    assert "${APPLE_NOTARY_PROFILE}" in notary_argv
    assert report["pipeline_plan"][4]["argv"][0] == "/usr/bin/xcrun"
    assert report["pipeline_plan"][5]["argv"][0] == "/usr/bin/xcrun"
    assert report["pipeline_plan"][6]["argv"][0] == "/usr/sbin/spctl"


def test_dry_run_with_helpers_enforces_inside_out_signing_order(tmp_path: Path) -> None:
    stub_main = tmp_path / "a4sx-mesh-bin"
    stub_cli = tmp_path / "a4sx-bin"
    stub_proxy = tmp_path / "a4sx-ipc-proxy-bin"
    for p in (stub_main, stub_cli, stub_proxy):
        p.write_bytes(b"#!/bin/sh\nexit 0\n")

    out_dir = tmp_path / "out"
    proc = _run_packager(
        "--dry-run",
        "--version",
        "1.2.3",
        "--main-binary",
        str(stub_main),
        "--helper",
        f"a4sx={stub_cli}",
        "--helper",
        f"a4sx-ipc-proxy={stub_proxy}",
        "--out",
        str(out_dir),
        "--json",
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout)
    assert report["dry_run_stub"] is False
    assert report["bundle"]["helpers"] == ["a4sx", "a4sx-ipc-proxy"]

    stages = [step["stage"] for step in report["pipeline_plan"]]
    # Inside-out: both helper codesign steps MUST precede codesign_bundle.
    assert stages[:3] == ["codesign_helper", "codesign_helper", "codesign_bundle"]


def test_validate_bundle_passes_and_fails_closed_on_tampering(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    proc = _run_packager("--dry-run", "--version", "0.12.30", "--out", str(out_dir))
    assert proc.returncode == 0, proc.stderr
    app_dir = out_dir / "a4sx Mesh.app"

    ok = _run_packager("--validate-bundle", str(app_dir), "--json")
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["valid"] is True

    # Corrupt PkgInfo -> must fail closed
    (app_dir / "Contents" / "PkgInfo").write_bytes(b"BAD!????")
    bad_pkg = _run_packager("--validate-bundle", str(app_dir))
    assert bad_pkg.returncode != 0
    assert "PkgInfo" in bad_pkg.stderr

    # Restore PkgInfo, remove main executable -> must fail closed
    (app_dir / "Contents" / "PkgInfo").write_bytes(b"APPL????")
    (app_dir / "Contents" / "MacOS" / "a4sx-mesh").unlink()
    bad_bin = _run_packager("--validate-bundle", str(app_dir))
    assert bad_bin.returncode != 0
    assert "main executable" in bad_bin.stderr


def test_live_sign_fails_closed_without_apple_identity_or_macos(tmp_path: Path) -> None:
    stub_main = tmp_path / "a4sx-mesh"
    stub_main.write_bytes(b"#!/bin/sh\nexit 0\n")
    env = {"APPLE_SIGNING_IDENTITY": ""}
    proc = _run_packager(
        "--sign",
        "--version",
        "0.12.30",
        "--main-binary",
        str(stub_main),
        "--out",
        str(tmp_path / "out"),
        env=env,
    )
    assert proc.returncode != 0
    assert "APPLE_SIGNING_IDENTITY" in proc.stderr or "require macOS" in proc.stderr


@pytest.mark.parametrize(
    ("extra_args", "err_substr"),
    [
        (["--dry-run", "--version", "0.0.0"], "placeholder"),
        (["--dry-run", "--version", "0.12.30", "--bundle-id", "not-reverse-dns"], "reverse-DNS"),
        (["--dry-run", "--version", "0.12.30", "--executable", "../evil"], "invalid --executable"),
    ],
)
def test_rejects_invalid_inputs(tmp_path: Path, extra_args: list[str], err_substr: str) -> None:
    proc = _run_packager(*extra_args, "--out", str(tmp_path / "out"))
    assert proc.returncode != 0
    assert err_substr in proc.stderr


def test_rejects_forbidden_hardened_runtime_entitlements(tmp_path: Path) -> None:
    bad_entitlements = tmp_path / "bad_entitlements.plist"
    bad_entitlements.write_bytes(
        plistlib.dumps(
            {
                "com.apple.security.network.client": True,
                "com.apple.security.cs.disable-library-validation": True,
                "com.apple.security.get-task-allow": True,
            }
        )
    )
    proc = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--entitlements",
        str(bad_entitlements),
        "--out",
        str(tmp_path / "out"),
    )
    assert proc.returncode != 0
    assert "forbidden hardened-runtime entitlements" in proc.stderr
    assert "com.apple.security.cs.disable-library-validation" in proc.stderr
    assert "com.apple.security.get-task-allow" in proc.stderr


def test_run_stage_does_not_leak_credentials_on_subprocess_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import package_macos_app as pkg

    secret_identity = "Developer ID " + "Application: Test Fixture (ZZZZZ99999)"
    secret_profile = "super-secret-notary-profile"

    def fake_run(argv: list[str], *, check: bool = False, **_kwargs: object) -> None:
        raise subprocess.CalledProcessError(returncode=42, cmd=argv)

    monkeypatch.setattr(pkg.subprocess, "run", fake_run)
    with pytest.raises(pkg.PackagingError) as exc_info:
        pkg._run_stage(
            "notarize_submit",
            ["/usr/bin/xcrun", "notarytool", "submit", "a.zip", "--sign", secret_identity, "--keychain-profile", secret_profile],
        )
    msg = str(exc_info.value)
    assert "notarize_submit" in msg
    assert "42" in msg
    assert secret_identity not in msg
    assert secret_profile not in msg
    assert "ZZZZZ99999" not in msg


def test_dry_run_dmg_records_exact_ordered_app_and_dmg_pipeline(tmp_path: Path) -> None:
    out_dir = tmp_path / "dist"
    dmg_out = tmp_path / "a4sx-mesh-0.12.30-arm64.dmg"
    plan_file = tmp_path / "dmg-plan.json"
    proc = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--out",
        str(out_dir),
        "--dmg",
        str(dmg_out),
        "--plan-out",
        str(plan_file),
        "--json",
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    assert not dmg_out.exists(), "dry-run must not execute hdiutil or create .dmg on disk"

    report = json.loads(proc.stdout)
    assert report["mode"] == "dry_run"
    assert report["codesign_enabled"] is False
    assert report["signed"] is False
    assert report["notarized"] is False
    assert report["dmg"] == {
        "path": str(dmg_out.resolve()),
        "volname": "a4sx Mesh",
        "format": "UDZO",
        "created": False,
        "signed": False,
        "notarized": False,
        "sha256": None,
    }
    assert all(step["planned_only"] is True and step["executed"] is False for step in report["pipeline_plan"])

    stages = [step["stage"] for step in report["pipeline_plan"]]
    assert stages == [
        "codesign_bundle",
        "codesign_verify",
        "archive_for_notarization",
        "notarize_submit",
        "staple_ticket",
        "staple_validate",
        "gatekeeper_assess",
        "create_dmg",
        "codesign_dmg",
        "codesign_verify_dmg",
        "notarize_submit_dmg",
        "staple_ticket_dmg",
        "staple_validate_dmg",
        "gatekeeper_assess_dmg",
    ]
    by_stage = {step["stage"]: step["argv"] for step in report["pipeline_plan"]}
    hdiutil_argv = by_stage["create_dmg"]
    assert hdiutil_argv[0] == "/usr/bin/hdiutil"
    assert hdiutil_argv[1] == "create"
    assert "-volname" in hdiutil_argv and hdiutil_argv[hdiutil_argv.index("-volname") + 1] == "a4sx Mesh"
    assert "-srcfolder" in hdiutil_argv
    assert "-ov" not in hdiutil_argv, "-ov must only be passed when --overwrite is explicitly set"
    assert "-format" in hdiutil_argv and hdiutil_argv[hdiutil_argv.index("-format") + 1] == "UDZO"
    assert hdiutil_argv[-1] == str(dmg_out.resolve())

    assert by_stage["notarize_submit"][-2:] == ["--timeout", "30m"]
    assert by_stage["codesign_dmg"][0] == "/usr/bin/codesign"
    assert "${APPLE_SIGNING_IDENTITY}" in by_stage["codesign_dmg"]
    assert by_stage["codesign_verify_dmg"][0] == "/usr/bin/codesign"
    assert by_stage["notarize_submit_dmg"][:3] == ["/usr/bin/xcrun", "notarytool", "submit"]
    assert by_stage["notarize_submit_dmg"][3] == str(dmg_out.resolve())
    assert by_stage["notarize_submit_dmg"][-2:] == ["--timeout", "30m"]
    assert by_stage["staple_ticket_dmg"] == ["/usr/bin/xcrun", "stapler", "staple", str(dmg_out.resolve())]
    assert by_stage["staple_validate_dmg"] == ["/usr/bin/xcrun", "stapler", "validate", str(dmg_out.resolve())]
    assert by_stage["gatekeeper_assess_dmg"][:2] == ["/usr/sbin/spctl", "--assess"]

    # With --overwrite, -ov MUST be included in hdiutil create
    proc_ov = _run_packager(
        "--dry-run",
        "--overwrite",
        "--version",
        "0.12.30",
        "--out",
        str(out_dir),
        "--dmg",
        str(dmg_out),
        "--json",
    )
    assert proc_ov.returncode == 0, proc_ov.stderr
    ov_by_stage = {step["stage"]: step["argv"] for step in json.loads(proc_ov.stdout)["pipeline_plan"]}
    assert "-ov" in ov_by_stage["create_dmg"]


def test_dmg_rejects_non_dmg_extension(tmp_path: Path) -> None:
    proc = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--out",
        str(tmp_path / "dist"),
        "--dmg",
        str(tmp_path / "not-a-dmg.zip"),
    )
    assert proc.returncode != 0
    assert ".dmg" in proc.stderr


def test_arch_universal_plans_lipo_before_codesign_and_validates_pairs(tmp_path: Path) -> None:
    arm64_main = tmp_path / "a4sx-mesh-arm64"
    amd64_main = tmp_path / "a4sx-mesh-amd64"
    arm64_cli = tmp_path / "a4sx-arm64"
    amd64_cli = tmp_path / "a4sx-amd64"
    for p in (arm64_main, amd64_main, arm64_cli, amd64_cli):
        p.write_bytes(b"#!/bin/sh\nexit 0\n")

    out_dir = tmp_path / "dist"
    proc = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--arch",
        "universal",
        "--arm64-bin",
        str(arm64_main),
        "--amd64-bin",
        str(amd64_main),
        "--helper-arm64",
        f"a4sx={arm64_cli}",
        "--helper-amd64",
        f"a4sx={amd64_cli}",
        "--out",
        str(out_dir),
        "--json",
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    report = json.loads(proc.stdout)
    assert report["arch"] == "universal"
    assert report["planned_arch"] == "universal"
    assert report["bundle_arch_assembled"] == "arm64"
    assert report["bundle"]["helpers"] == ["a4sx"]

    stages = [step["stage"] for step in report["pipeline_plan"]]
    assert stages[:8] == [
        "lipo_main",
        "lipo_verify_main",
        "lipo_verify_main",
        "lipo_helper",
        "lipo_verify_helper",
        "lipo_verify_helper",
        "codesign_helper",
        "codesign_bundle",
    ]

    lipo_main_argv = report["pipeline_plan"][0]["argv"]
    assert lipo_main_argv[:4] == [
        "/usr/bin/lipo",
        "-create",
        str(arm64_main.resolve()),
        str(amd64_main.resolve()),
    ]
    assert lipo_main_argv[4] == "-output"
    assert lipo_main_argv[5].endswith("a4sx-mesh")

    lipo_verify_main_arm64_argv = report["pipeline_plan"][1]["argv"]
    assert lipo_verify_main_arm64_argv == ["/usr/bin/lipo", lipo_main_argv[5], "-verify_arch", "arm64"]

    lipo_verify_main_x86_64_argv = report["pipeline_plan"][2]["argv"]
    assert lipo_verify_main_x86_64_argv == ["/usr/bin/lipo", lipo_main_argv[5], "-verify_arch", "x86_64"]

    lipo_helper_argv = report["pipeline_plan"][3]["argv"]
    assert lipo_helper_argv[:4] == [
        "/usr/bin/lipo",
        "-create",
        str(arm64_cli.resolve()),
        str(amd64_cli.resolve()),
    ]
    assert lipo_helper_argv[4] == "-output"
    assert lipo_helper_argv[5].endswith("a4sx")

    lipo_verify_helper_arm64_argv = report["pipeline_plan"][4]["argv"]
    assert lipo_verify_helper_arm64_argv == ["/usr/bin/lipo", lipo_helper_argv[5], "-verify_arch", "arm64"]

    lipo_verify_helper_x86_64_argv = report["pipeline_plan"][5]["argv"]
    assert lipo_verify_helper_x86_64_argv == ["/usr/bin/lipo", lipo_helper_argv[5], "-verify_arch", "x86_64"]

    # Missing --amd64-bin must fail closed
    missing_amd64 = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--arch",
        "universal",
        "--arm64-bin",
        str(arm64_main),
        "--out",
        str(tmp_path / "dist2"),
    )
    assert missing_amd64.returncode != 0
    assert "--arm64-bin and --amd64-bin" in missing_amd64.stderr

    # Unmatched helper pair must fail closed
    unmatched_helper = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--arch",
        "universal",
        "--arm64-bin",
        str(arm64_main),
        "--amd64-bin",
        str(amd64_main),
        "--helper-arm64",
        f"a4sx={arm64_cli}",
        "--out",
        str(tmp_path / "dist3"),
    )
    assert unmatched_helper.returncode != 0
    assert "unmatched universal helper pairs" in unmatched_helper.stderr

    # Universal flags with single-arch must fail closed
    wrong_arch = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--arch",
        "arm64",
        "--arm64-bin",
        str(arm64_main),
        "--out",
        str(tmp_path / "dist4"),
    )
    assert wrong_arch.returncode != 0
    assert "require --arch universal" in wrong_arch.stderr


def test_arch_universal_live_lipo_verify_one_arch_per_call_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import package_macos_app as pkg

    arm64_main = tmp_path / "a4sx-mesh-arm64"
    amd64_main = tmp_path / "a4sx-mesh-amd64"
    arm64_cli = tmp_path / "a4sx-arm64"
    amd64_cli = tmp_path / "a4sx-amd64"
    for p in (arm64_main, amd64_main, arm64_cli, amd64_cli):
        p.write_bytes(b"#!/bin/sh\nexit 0\n")

    monkeypatch.setattr(pkg.sys, "platform", "darwin")
    monkeypatch.setattr(pkg, "_require_abs_tool", lambda _p: None)
    monkeypatch.delenv("MACOS_CODESIGN_ENABLED", raising=False)

    def _run_universal(out_dir: Path, fail_on: tuple[str, str] | None = None) -> tuple[dict[str, object], list[list[str]]]:
        seen: list[list[str]] = []

        def fake_run(argv: list[str], *, check: bool = False, **_kwargs: object) -> None:
            seen.append(list(argv))
            assert argv[0] == "/usr/bin/lipo"
            if argv[1] == "-create":
                out_file = Path(argv[argv.index("-output") + 1])
                out_file.write_bytes(b"#!/bin/sh\nexit 0\n")
                return
            assert len(argv) == 4 and argv[2] == "-verify_arch", (
                f"lipo -verify_arch must be invoked with exactly one arch per call, got {argv!r}"
            )
            target_name = Path(argv[1]).name
            arch = argv[3]
            if fail_on == (target_name, arch):
                raise subprocess.CalledProcessError(returncode=1, cmd=argv)

        monkeypatch.setattr(pkg.subprocess, "run", fake_run)
        parser = pkg.build_parser()
        args = parser.parse_args(
            [
                "--version",
                "0.12.30",
                "--arch",
                "universal",
                "--arm64-bin",
                str(arm64_main),
                "--amd64-bin",
                str(amd64_main),
                "--helper-arm64",
                f"a4sx={arm64_cli}",
                "--helper-amd64",
                f"a4sx={amd64_cli}",
                "--out",
                str(out_dir),
            ]
        )
        return pkg.assemble_bundle(args), seen

    report, seen = _run_universal(tmp_path / "dist-ok")
    assert report["arch"] == "universal"
    assert report["bundle_arch_assembled"] == "universal"
    verify_calls = [(Path(argv[1]).name, argv[3]) for argv in seen if len(argv) >= 3 and argv[2] == "-verify_arch"]
    assert verify_calls == [
        ("a4sx-mesh", "arm64"),
        ("a4sx-mesh", "x86_64"),
        ("a4sx", "arm64"),
        ("a4sx", "x86_64"),
    ]
    lipo_plan_steps = [step for step in report["pipeline_plan"] if step["stage"].startswith("lipo_")]
    assert len(lipo_plan_steps) == 6
    assert all(step["executed"] is True and step["planned_only"] is False for step in lipo_plan_steps)

    # Missing either arch on main binary or helper binary must fail closed.
    for target_name, missing_arch, expected_stage in (
        ("a4sx-mesh", "arm64", "lipo_verify_main"),
        ("a4sx-mesh", "x86_64", "lipo_verify_main"),
        ("a4sx", "arm64", "lipo_verify_helper"),
        ("a4sx", "x86_64", "lipo_verify_helper"),
    ):
        with pytest.raises(pkg.PackagingError, match=expected_stage):
            _run_universal(tmp_path / f"dist-fail-{target_name}-{missing_arch}", fail_on=(target_name, missing_arch))


@pytest.mark.parametrize("toggle_value", [None, "", "false", "0", "no"])
def test_macos_codesign_disabled_stays_unsigned_bundle_only(tmp_path: Path, toggle_value: str | None) -> None:
    stub_main = tmp_path / "a4sx-mesh"
    stub_main.write_bytes(b"#!/bin/sh\nexit 0\n")
    proc = _run_packager(
        "--version",
        "0.12.30",
        "--main-binary",
        str(stub_main),
        "--out",
        str(tmp_path / "out"),
        "--json",
        env={
            "MACOS_CODESIGN_ENABLED": toggle_value,
            "APPLE_SIGNING_IDENTITY": None,
            "APPLE_NOTARY_PROFILE": None,
            "APPLE_API_KEY_PATH": None,
            "APPLE_API_KEY_ID": None,
            "APPLE_API_ISSUER": None,
        },
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    report = json.loads(proc.stdout)
    assert report["mode"] == "bundle_only"
    assert report["codesign_enabled"] is False


@pytest.mark.parametrize("toggle_value", ["true", "1", "TRUE"])
def test_macos_codesign_enabled_fails_closed_when_secrets_missing(tmp_path: Path, toggle_value: str) -> None:
    stub_main = tmp_path / "a4sx-mesh"
    stub_main.write_bytes(b"#!/bin/sh\nexit 0\n")

    # Missing APPLE_SIGNING_IDENTITY -> fail closed
    missing_id = _run_packager(
        "--version",
        "0.12.30",
        "--main-binary",
        str(stub_main),
        "--out",
        str(tmp_path / "out1"),
        env={
            "MACOS_CODESIGN_ENABLED": toggle_value,
            "APPLE_SIGNING_IDENTITY": None,
            "APPLE_NOTARY_PROFILE": None,
            "APPLE_API_KEY_PATH": None,
            "APPLE_API_KEY_ID": None,
            "APPLE_API_ISSUER": None,
        },
    )
    assert missing_id.returncode != 0
    assert "APPLE_SIGNING_IDENTITY" in missing_id.stderr

    # APPLE_SIGNING_IDENTITY set, but notary credentials missing -> fail closed
    missing_notary = _run_packager(
        "--version",
        "0.12.30",
        "--main-binary",
        str(stub_main),
        "--out",
        str(tmp_path / "out2"),
        env={
            "MACOS_CODESIGN_ENABLED": toggle_value,
            "APPLE_SIGNING_IDENTITY": "Test-Identity-Placeholder",
            "APPLE_NOTARY_PROFILE": None,
            "APPLE_API_KEY_PATH": None,
            "APPLE_API_KEY_ID": None,
            "APPLE_API_ISSUER": None,
        },
    )
    assert missing_notary.returncode != 0
    assert "APPLE_NOTARY_PROFILE" in missing_notary.stderr
    assert "APPLE_API_KEY_PATH" in missing_notary.stderr
    assert "Test-Identity-Placeholder" not in missing_notary.stderr


def test_secrets_never_leak_into_json_plan_or_stdout(tmp_path: Path) -> None:
    plan_file = tmp_path / "plan.json"
    dmg_out = tmp_path / "out.dmg"
    secret_identity = "SECRET-SIGNING-ID-DO-NOT-LEAK-98765"
    secret_profile = "SECRET-NOTARY-PROFILE-DO-NOT-LEAK"
    secret_key_id = "SECRET-KEY-ID-DO-NOT-LEAK"
    secret_issuer = "SECRET-ISSUER-UUID-DO-NOT-LEAK"

    proc = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--out",
        str(tmp_path / "dist"),
        "--dmg",
        str(dmg_out),
        "--plan-out",
        str(plan_file),
        "--json",
        env={
            "MACOS_CODESIGN_ENABLED": "true",
            "APPLE_SIGNING_IDENTITY": secret_identity,
            "APPLE_NOTARY_PROFILE": secret_profile,
            "APPLE_API_KEY_ID": secret_key_id,
            "APPLE_API_ISSUER": secret_issuer,
        },
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    plan_text = plan_file.read_text(encoding="utf-8")
    combined = proc.stdout + "\n" + proc.stderr + "\n" + plan_text
    for secret in (secret_identity, secret_profile, secret_key_id, secret_issuer):
        assert secret not in combined


def test_create_dmg_stages_app_and_applications_symlink_and_cleans_up_in_finally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import package_macos_app as pkg

    bundle_dir = tmp_path / "a4sx Mesh.app"
    (bundle_dir / "Contents" / "MacOS").mkdir(parents=True)
    (bundle_dir / "Contents" / "MacOS" / "a4sx-mesh").write_bytes(b"#!/bin/sh\nexit 0\n")
    dmg_path = tmp_path / "out" / "a4sx-mesh.dmg"

    seen_stage_dirs: list[Path] = []

    def fake_run(argv: list[str], *, check: bool = False, **_kwargs: object) -> None:
        assert argv[0] == "/usr/bin/hdiutil"
        assert argv[1] == "create"
        srcfolder = Path(argv[argv.index("-srcfolder") + 1])
        seen_stage_dirs.append(srcfolder)
        assert (srcfolder / "a4sx Mesh.app" / "Contents" / "MacOS" / "a4sx-mesh").is_file()
        apps_link = srcfolder / "Applications"
        assert apps_link.is_symlink()
        assert os.readlink(apps_link) == "/Applications"
        raise subprocess.CalledProcessError(returncode=7, cmd=argv)

    monkeypatch.setattr(pkg.sys, "platform", "darwin")
    monkeypatch.setattr(pkg, "_require_abs_tool", lambda _p: None)
    monkeypatch.setattr(pkg.subprocess, "run", fake_run)

    if os.name == "nt":
        pytest.skip("POSIX symlink creation in temp dir tested on POSIX/WSL and macOS")

    with pytest.raises(pkg.PackagingError, match="create_dmg"):
        pkg._create_dmg(bundle_path=bundle_dir, dmg_path=dmg_path, volname="a4sx Mesh")

    assert len(seen_stage_dirs) == 1
    assert not seen_stage_dirs[0].exists(), "stage_dir must be cleaned up in finally even on hdiutil failure"


def test_dmg_refuses_symlinks_on_target_and_parent_dirs(tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("POSIX symlink refusal tested on POSIX/WSL and macOS")

    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_dmg = real_dir / "real.dmg"
    real_dmg.write_bytes(b"")

    # Target symlink -> refused fail-closed
    target_link = tmp_path / "link.dmg"
    target_link.symlink_to(real_dmg)
    proc_target = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--out",
        str(tmp_path / "dist1"),
        "--dmg",
        str(target_link),
    )
    assert proc_target.returncode != 0
    assert "symlink" in proc_target.stderr.lower()

    # Parent directory symlink -> refused fail-closed
    dir_link = tmp_path / "symdir"
    dir_link.symlink_to(real_dir)
    proc_parent = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--out",
        str(tmp_path / "dist2"),
        "--dmg",
        str(dir_link / "sub" / "out.dmg"),
    )
    assert proc_parent.returncode != 0
    assert "symlink" in proc_parent.stderr.lower()


def test_create_dmg_refuses_overwrite_without_flag_and_passes_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name == "nt":
        pytest.skip("POSIX symlink staging tested on POSIX/WSL and macOS")

    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import package_macos_app as pkg

    bundle_dir = tmp_path / "a4sx Mesh.app"
    (bundle_dir / "Contents" / "MacOS").mkdir(parents=True)
    (bundle_dir / "Contents" / "MacOS" / "a4sx-mesh").write_bytes(b"#!/bin/sh\nexit 0\n")
    dmg_path = tmp_path / "existing.dmg"
    dmg_path.write_bytes(b"existing")

    monkeypatch.setattr(pkg.sys, "platform", "darwin")
    monkeypatch.setattr(pkg, "_require_abs_tool", lambda _p: None)

    with pytest.raises(pkg.PackagingError, match="already exists"):
        pkg._create_dmg(bundle_path=bundle_dir, dmg_path=dmg_path, volname="a4sx Mesh", overwrite=False)

    seen_calls: list[tuple[list[str], int | None]] = []

    def fake_run(argv: list[str], *, check: bool = False, timeout: int | None = None, **_kwargs: object) -> None:
        seen_calls.append((argv, timeout))

    monkeypatch.setattr(pkg.subprocess, "run", fake_run)
    pkg._create_dmg(bundle_path=bundle_dir, dmg_path=dmg_path, volname="a4sx Mesh", overwrite=True)
    assert len(seen_calls) == 1
    assert "-ov" in seen_calls[0][0]
    assert seen_calls[0][1] == pkg.HDIUTIL_STAGE_TIMEOUT_SECONDS


def test_run_stage_sanitizes_timeout_expired_without_leaking_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import package_macos_app as pkg

    secret_identity = "SECRET-TIMEOUT-ID-99999"
    secret_profile = "SECRET-TIMEOUT-PROFILE"

    def fake_run(argv: list[str], *, check: bool = False, timeout: int | None = None, **_kwargs: object) -> None:
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout or 120)

    monkeypatch.setattr(pkg.subprocess, "run", fake_run)
    with pytest.raises(pkg.PackagingError) as exc_info:
        pkg._run_stage(
            "notarize_submit",
            ["/usr/bin/xcrun", "notarytool", "submit", "a.zip", "--sign", secret_identity, "--keychain-profile", secret_profile],
            timeout=1800,
        )
    msg = str(exc_info.value)
    assert "notarize_submit" in msg
    assert "timed out after 1800s" in msg
    assert secret_identity not in msg
    assert secret_profile not in msg


def test_require_notarized_fails_closed_when_unsigned_or_dry_run(tmp_path: Path) -> None:
    stub_main = tmp_path / "a4sx-mesh"
    stub_main.write_bytes(b"#!/bin/sh\nexit 0\n")

    # Unsigned (MACOS_CODESIGN_ENABLED off) -> fail closed
    proc_unsigned = _run_packager(
        "--version",
        "0.12.30",
        "--main-binary",
        str(stub_main),
        "--out",
        str(tmp_path / "out1"),
        "--require-notarized",
        env={"MACOS_CODESIGN_ENABLED": "false"},
    )
    assert proc_unsigned.returncode != 0
    assert "--require-notarized" in proc_unsigned.stderr

    # --dry-run -> fail closed even if MACOS_CODESIGN_ENABLED=true
    proc_dry = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--out",
        str(tmp_path / "out2"),
        "--require-notarized",
        env={"MACOS_CODESIGN_ENABLED": "true"},
    )
    assert proc_dry.returncode != 0
    assert "--require-notarized" in proc_dry.stderr

    # --sign alone (without notarization) -> fail closed
    proc_sign_only = _run_packager(
        "--sign",
        "--version",
        "0.12.30",
        "--main-binary",
        str(stub_main),
        "--out",
        str(tmp_path / "out3"),
        "--require-notarized",
        env={"MACOS_CODESIGN_ENABLED": "false", "APPLE_SIGNING_IDENTITY": "Test-Id"},
    )
    assert proc_sign_only.returncode != 0
    assert "--require-notarized" in proc_sign_only.stderr


@pytest.mark.parametrize(
    "bad_bundle_name",
    [".", "..", ".hidden", "-leading-dash", "bad:colon", "bad/slash", "bad\\backslash", " trailing ", ""],
)
def test_bundle_name_strict_validation_rejects_unsafe_values(tmp_path: Path, bad_bundle_name: str) -> None:
    proc = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        f"--bundle-name={bad_bundle_name}",
        "--out",
        str(tmp_path / "out"),
    )
    assert proc.returncode != 0
    assert "invalid --bundle-name" in proc.stderr


@pytest.mark.parametrize(
    ("size", "expected_ostype"),
    [
        (64, "icp6"),
        (128, "ic07"),
        (256, "ic08"),
        (512, "ic09"),
        (1024, "ic10"),
    ],
)
def test_build_icns_from_png_bytes_maps_supported_sizes_deterministically(
    monkeypatch: pytest.MonkeyPatch, size: int, expected_ostype: str
) -> None:
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import package_macos_app as pkg

    png_bytes = pkg.make_minimal_png(size, size, rgba=(17, 114, 232, 255))
    icns_a = pkg.build_icns_from_png_bytes(png_bytes, multi_res=False)
    icns_b = pkg.build_icns_from_png_bytes(png_bytes, multi_res=False)
    assert icns_a == icns_b, "PNG-to-ICNS output must be byte-for-byte deterministic"
    assert icns_a[:4] == b"icns"
    assert int.from_bytes(icns_a[4:8], "big") == len(icns_a)
    assert icns_a[8:12] == expected_ostype.encode("ascii")
    assert int.from_bytes(icns_a[12:16], "big") == 8 + len(png_bytes)
    assert icns_a[16:] == png_bytes

    chunks = pkg.validate_icns_bytes(icns_a)
    assert chunks == [{"type": expected_ostype, "length": 8 + len(png_bytes), "is_png": True}]


def test_build_icns_from_png_bytes_emits_multi_resolution_ic07_to_ic10(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import package_macos_app as pkg

    png_512 = pkg.make_minimal_png(512, 512, rgba=(17, 114, 232, 255))
    icns_a = pkg.build_icns_from_png_bytes(png_512)
    icns_b = pkg.build_icns_from_png_bytes(png_512)
    assert icns_a == icns_b, "multi-res PNG-to-ICNS output must be byte-for-byte deterministic"

    chunks = pkg.validate_icns_bytes(icns_a)
    assert [c["type"] for c in chunks] == ["ic07", "ic08", "ic09", "ic10"]
    assert all(c["is_png"] is True for c in chunks)

    # Real repo icon (512x512 RGB PNG) must also produce valid deterministic ic07-ic10 chunks.
    if pkg.DEFAULT_ICON_PNG.is_file():
        real_icns = pkg.build_icns_from_png(pkg.DEFAULT_ICON_PNG)
        real_chunks = pkg.validate_icns_bytes(real_icns)
        assert [c["type"] for c in real_chunks] == ["ic07", "ic08", "ic09", "ic10"]
        assert all(c["is_png"] is True for c in real_chunks)


def test_icon_png_cli_builds_deterministic_icns_and_rejects_conflicting_icon_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import package_macos_app as pkg

    png_512 = pkg.make_minimal_png(512, 512, rgba=(35, 90, 210, 255))
    png_path = tmp_path / "icon-512.png"
    png_path.write_bytes(png_512)

    out1 = tmp_path / "dist1"
    out2 = tmp_path / "dist2"
    proc1 = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--icon-png",
        str(png_path),
        "--out",
        str(out1),
        "--json",
    )
    proc2 = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--icon-png",
        str(png_path),
        "--out",
        str(out2),
        "--json",
    )
    assert proc1.returncode == 0, f"stderr={proc1.stderr}\nstdout={proc1.stdout}"
    assert proc2.returncode == 0, f"stderr={proc2.stderr}\nstdout={proc2.stdout}"

    icns1 = (out1 / "a4sx Mesh.app" / "Contents" / "Resources" / "AppIcon.icns").read_bytes()
    icns2 = (out2 / "a4sx Mesh.app" / "Contents" / "Resources" / "AppIcon.icns").read_bytes()
    assert icns1 == icns2
    assert icns1 == pkg.build_icns_from_png_bytes(png_512)

    report1 = json.loads(proc1.stdout)
    assert [c["type"] for c in report1["bundle"]["icns_chunks"]] == ["ic07", "ic08", "ic09", "ic10"]
    assert all(c["is_png"] is True for c in report1["bundle"]["icns_chunks"])

    # Passing both --icon and --icon-png must fail closed.
    icns_file = tmp_path / "prebuilt.icns"
    icns_file.write_bytes(pkg.make_minimal_icns())
    both = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--icon",
        str(icns_file),
        "--icon-png",
        str(png_path),
        "--out",
        str(tmp_path / "dist3"),
    )
    assert both.returncode != 0
    assert "--icon and --icon-png" in both.stderr


def test_default_repo_icon_png_auto_pick_override_and_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import package_macos_app as pkg

    parser = pkg.build_parser()

    # 1. When DEFAULT_ICON_PNG exists, neither --icon nor --icon-png auto-picks it.
    fake_repo_icon = tmp_path / "ui-spike" / "icon.png"
    fake_repo_icon.parent.mkdir(parents=True)
    png_512 = pkg.make_minimal_png(512, 512, rgba=(12, 160, 90, 255))
    fake_repo_icon.write_bytes(png_512)
    monkeypatch.setattr(pkg, "DEFAULT_ICON_PNG", fake_repo_icon)

    out_auto = tmp_path / "dist-auto"
    args_auto = parser.parse_args(["--dry-run", "--version", "0.12.30", "--out", str(out_auto)])
    report_auto = pkg.assemble_bundle(args_auto)
    auto_icns = (out_auto / "a4sx Mesh.app" / "Contents" / "Resources" / "AppIcon.icns").read_bytes()
    assert auto_icns == pkg.build_icns_from_png_bytes(png_512)
    assert [c["type"] for c in report_auto["bundle"]["icns_chunks"]] == ["ic07", "ic08", "ic09", "ic10"]

    # 2. Explicit --icon overrides DEFAULT_ICON_PNG.
    custom_icns_bytes = pkg.build_icns_from_png_bytes(pkg.make_minimal_png(256, 256, rgba=(200, 30, 30, 255)))
    custom_icns_path = tmp_path / "custom.icns"
    custom_icns_path.write_bytes(custom_icns_bytes)
    out_override = tmp_path / "dist-override"
    args_override = parser.parse_args(
        ["--dry-run", "--version", "0.12.30", "--icon", str(custom_icns_path), "--out", str(out_override)]
    )
    pkg.assemble_bundle(args_override)
    override_icns = (out_override / "a4sx Mesh.app" / "Contents" / "Resources" / "AppIcon.icns").read_bytes()
    assert override_icns == custom_icns_bytes

    # 3. When DEFAULT_ICON_PNG is missing, fall back to deterministic minimal ICNS.
    monkeypatch.setattr(pkg, "DEFAULT_ICON_PNG", tmp_path / "does-not-exist" / "icon.png")
    out_fallback = tmp_path / "dist-fallback"
    args_fallback = parser.parse_args(["--dry-run", "--version", "0.12.30", "--out", str(out_fallback)])
    report_fallback = pkg.assemble_bundle(args_fallback)
    fallback_icns = (out_fallback / "a4sx Mesh.app" / "Contents" / "Resources" / "AppIcon.icns").read_bytes()
    assert fallback_icns == pkg.make_minimal_icns()
    assert report_fallback["bundle"]["icns_chunks"][0]["type"] == "ic07"

    # 4. If DEFAULT_ICON_PNG is a symlink, refuse fail-closed (POSIX).
    if os.name != "nt":
        sym_default = tmp_path / "symlink-default.png"
        sym_default.symlink_to(fake_repo_icon)
        monkeypatch.setattr(pkg, "DEFAULT_ICON_PNG", sym_default)
        args_sym = parser.parse_args(["--dry-run", "--version", "0.12.30", "--out", str(tmp_path / "dist-sym")])
        with pytest.raises(pkg.PackagingError, match="symlink"):
            pkg.assemble_bundle(args_sym)


def test_icon_png_rejects_invalid_png_oversized_and_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import package_macos_app as pkg

    # Missing file -> fail closed
    missing = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--icon-png",
        str(tmp_path / "missing.png"),
        "--out",
        str(tmp_path / "dist-missing"),
    )
    assert missing.returncode != 0
    assert "not found" in missing.stderr

    # Non-PNG bytes -> fail closed
    not_png = tmp_path / "not.png"
    not_png.write_bytes(b"not a png at all")
    proc_magic = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--icon-png",
        str(not_png),
        "--out",
        str(tmp_path / "dist-magic"),
    )
    assert proc_magic.returncode != 0
    assert "PNG magic" in proc_magic.stderr

    # Non-square PNG (256x128) -> fail closed
    non_square = tmp_path / "rect.png"
    non_square.write_bytes(pkg.make_minimal_png(256, 128))
    proc_rect = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--icon-png",
        str(non_square),
        "--out",
        str(tmp_path / "dist-rect"),
    )
    assert proc_rect.returncode != 0
    assert "must be square" in proc_rect.stderr

    # Unsupported square dimension (100x100) -> fail closed
    unsupported = tmp_path / "100x100.png"
    unsupported.write_bytes(pkg.make_minimal_png(100, 100))
    proc_size = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--icon-png",
        str(unsupported),
        "--out",
        str(tmp_path / "dist-size"),
    )
    assert proc_size.returncode != 0
    assert "unsupported size 100x100" in proc_size.stderr

    # Corrupt CRC -> fail closed
    valid_png = bytearray(pkg.make_minimal_png(256, 256))
    valid_png[30] ^= 0xFF  # flip byte in IHDR CRC
    corrupt_crc = tmp_path / "corrupt-crc.png"
    corrupt_crc.write_bytes(bytes(valid_png))
    proc_crc = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--icon-png",
        str(corrupt_crc),
        "--out",
        str(tmp_path / "dist-crc"),
    )
    assert proc_crc.returncode != 0
    assert "CRC" in proc_crc.stderr

    # Trailing bytes after IEND -> fail closed
    trailing = tmp_path / "trailing.png"
    trailing.write_bytes(pkg.make_minimal_png(128, 128) + b"JUNK")
    proc_trailing = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--icon-png",
        str(trailing),
        "--out",
        str(tmp_path / "dist-trailing"),
    )
    assert proc_trailing.returncode != 0
    assert "trailing bytes" in proc_trailing.stderr

    # Oversized file (> 4 MiB) -> fail closed
    oversized = tmp_path / "oversized.png"
    oversized.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * (pkg.MAX_ICON_PNG_BYTES))
    proc_big = _run_packager(
        "--dry-run",
        "--version",
        "0.12.30",
        "--icon-png",
        str(oversized),
        "--out",
        str(tmp_path / "dist-big"),
    )
    assert proc_big.returncode != 0
    assert "limit" in proc_big.stderr

    # Direct symlink and parent-dir symlink -> fail closed (POSIX)
    if os.name != "nt":
        real_dir = tmp_path / "real-icons"
        real_dir.mkdir()
        real_png = real_dir / "icon.png"
        real_png.write_bytes(pkg.make_minimal_png(256, 256))

        file_link = tmp_path / "link.png"
        file_link.symlink_to(real_png)
        proc_link = _run_packager(
            "--dry-run",
            "--version",
            "0.12.30",
            "--icon-png",
            str(file_link),
            "--out",
            str(tmp_path / "dist-link"),
        )
        assert proc_link.returncode != 0
        assert "symlink" in proc_link.stderr.lower()

        dir_link = tmp_path / "sym-icons"
        dir_link.symlink_to(real_dir)
        proc_dir_link = _run_packager(
            "--dry-run",
            "--version",
            "0.12.30",
            "--icon-png",
            str(dir_link / "icon.png"),
            "--out",
            str(tmp_path / "dist-dir-link"),
        )
        assert proc_dir_link.returncode != 0
        assert "symlink" in proc_dir_link.stderr.lower()
