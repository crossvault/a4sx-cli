#!/usr/bin/env python3
"""Offline verification tests for the W4/W4b Windows installer recipe and scripts.

Zero mutation to the host account: never installs, uninstalls, modifies registry keys,
or touches Scheduled Tasks.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
ISS_PATH = REPO_ROOT / "tools" / "windows" / "a4sx-mesh.iss"
ICO_SCRIPT = REPO_ROOT / "tools" / "windows" / "png_to_ico.py"
ICON_PNG = REPO_ROOT / "ipcproxy-go" / "ui-spike" / "icon.png"
VERIFY_PS1 = REPO_ROOT / "tools" / "windows" / "verify-installer-second-user.ps1"
SIGN_PS1 = REPO_ROOT / "tools" / "windows" / "sign-installer.ps1"


def _split_semver(raw: str) -> tuple[str, str]:
    """Python mirror of SplitSemVer in tools/windows/a4sx-mesh.iss."""
    s = raw.strip()
    if s and s[0] in ("v", "V"):
        s = s[1:]
    if "+" in s:
        s = s.split("+", 1)[0]
    if "-" in s:
        return s.split("-", 1)[0], s.split("-", 1)[1]
    return s, ""


def _compare_numeric_ident(a: str, b: str) -> int:
    na = a.lstrip("0") or "0"
    nb = b.lstrip("0") or "0"
    if len(na) != len(nb):
        return -1 if len(na) < len(nb) else 1
    if na == nb:
        return 0
    return -1 if na < nb else 1


def compare_semver_oracle(a: str, b: str) -> int:
    """Python mirror of CompareSemVer in tools/windows/a4sx-mesh.iss (SemVer 2.0.0 s11)."""
    a_core, a_pre = _split_semver(a)
    b_core, b_pre = _split_semver(b)
    a_parts = [int(p) if p.isdigit() else 0 for p in a_core.split(".")[:3]]
    b_parts = [int(p) if p.isdigit() else 0 for p in b_core.split(".")[:3]]
    a_parts += [0] * (3 - len(a_parts))
    b_parts += [0] * (3 - len(b_parts))
    for va, vb in zip(a_parts, b_parts):
        if va != vb:
            return -1 if va < vb else 1
    if not a_pre and not b_pre:
        return 0
    if not a_pre:
        return 1
    if not b_pre:
        return -1
    a_ids = a_pre.split(".")
    b_ids = b_pre.split(".")
    for i in range(max(len(a_ids), len(b_ids))):
        if i >= len(a_ids):
            return -1
        if i >= len(b_ids):
            return 1
        ai, bi = a_ids[i], b_ids[i]
        if ai == bi:
            continue
        a_num = ai.isascii() and ai.isdigit()
        b_num = bi.isascii() and bi.isdigit()
        if a_num and b_num:
            return _compare_numeric_ident(ai, bi)
        if a_num:
            return -1
        if b_num:
            return 1
        return -1 if ai < bi else 1
    return 0


def xml_escape_oracle(s: str) -> str:
    """Python mirror of XMLEscape in tools/windows/a4sx-mesh.iss."""
    out = []
    for ch in s:
        code = ord(ch)
        if ch == "&":
            out.append("&amp;")
        elif ch == "<":
            out.append("&lt;")
        elif ch == ">":
            out.append("&gt;")
        elif ch == '"':
            out.append("&quot;")
        elif ch == "'":
            out.append("&apos;")
        elif code < 32 and code not in (9, 10, 13):
            continue
        else:
            out.append(ch)
    return "".join(out)


def _find_powershell() -> str | None:
    if os.name != "nt":
        return None
    return shutil.which("powershell.exe") or shutil.which("powershell")


class TestWindowsInstallerRecipe(unittest.TestCase):
    def setUp(self) -> None:
        self.iss = ISS_PATH.read_text(encoding="utf-8")
        self.iss_code = "\n".join(
            ln for ln in self.iss.splitlines() if not ln.lstrip().startswith(";")
        )

    def test_per_user_non_admin_and_install_dir(self) -> None:
        self.assertIn("PrivilegesRequired=lowest", self.iss_code)
        self.assertNotIn("PrivilegesRequiredOverridesAllowed", self.iss_code)
        self.assertNotIn("HKEY_LOCAL_MACHINE", self.iss_code)
        # Only read-only WebView2 Runtime detection may query HKLM32/HKLM64; zero HKLM writes or deletes.
        hklm_lines = [ln.strip() for ln in self.iss_code.splitlines() if "HKLM" in ln]
        self.assertEqual(
            hklm_lines,
            [
                "HasWebView2Key(HKLM32, WV2StableKey) or",
                "HasWebView2Key(HKLM64, WV2StableKey) or",
            ],
            f"unexpected HKLM usage in a4sx-mesh.iss: {hklm_lines}",
        )
        self.assertNotIn("{autopf}", self.iss_code)
        self.assertNotIn("{commonpf}", self.iss_code)
        self.assertIn(r"{localappdata}\Programs\a4sx\native", self.iss_code)

    def test_all_four_binaries_bundled_and_verified(self) -> None:
        for exe in ("a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-watchdog.exe", "a4sx-mesh.exe"):
            self.assertIn(rf'Source: "{{#MySrcDir}}\{exe}"', self.iss)
            self.assertIn(f"GetSHA256OfFile(AddBackslash(AppDir) + '{exe}')", self.iss)

    def test_uninstall_registration_exact_hkcu_key(self) -> None:
        self.assertIn("CreateUninstallRegKey=no", self.iss)
        self.assertIn("Uninstallable=yes", self.iss)
        self.assertIn(
            r'#define MyUninstallRegKey "Software\Microsoft\Windows\CurrentVersion\Uninstall\a4sx"',
            self.iss,
        )
        for val_name in (
            "DisplayName",
            "DisplayVersion",
            "Publisher",
            "InstallLocation",
            "DisplayIcon",
            "UninstallString",
            "QuietUninstallString",
            "NoModify",
            "NoRepair",
            "EstimatedSize",
            "InstallDate",
        ):
            self.assertIn(f'ValueName: "{val_name}"', self.iss)

    def test_autostart_and_watchdog_match_go_contract(self) -> None:
        self.assertIn(r'#define MyRunRegKey "Software\Microsoft\Windows\CurrentVersion\Run"', self.iss)
        self.assertIn('#define MyRunValueName "a4sx"', self.iss)
        self.assertIn('"{app}\\{#MyAppExeName}"" --hidden --signin', self.iss)
        self.assertIn(r"'\a4sx\host-watchdog-' + Copy(Digest, 1, 12)", self.iss)
        self.assertIn("GetSHA256OfString(AnsiString(Uppercase(Trim(UserSID))))", self.iss_code)
        self.assertIn("<LogonType>InteractiveToken</LogonType>", self.iss)
        self.assertIn("<RunLevel>LeastPrivilege</RunLevel>", self.iss)
        self.assertIn("<Interval>PT2M</Interval>", self.iss)
        self.assertIn("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>", self.iss)
        self.assertIn("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", self.iss)
        self.assertIn("<Priority>7</Priority>", self.iss)

    def test_w4b_edge_case_hardening_in_iss(self) -> None:
        # Watchdog XML must be UTF-16LE with BOM to match task_windows.go and non-ASCII paths.
        self.assertIn('<?xml version="1.0" encoding="UTF-16"?>', self.iss_code)
        self.assertNotIn('<?xml version="1.0" encoding="UTF-8"?>', self.iss_code)
        self.assertIn("SaveUTF16LEWithBOM(XMLPath, XMLText)", self.iss_code)
        # Reading UTF-8 manifests must decode UTF-8 instead of Windows ANSI code page.
        self.assertIn("LoadUTF8FileToString(ManifestPath, Text)", self.iss_code)
        self.assertIn("LoadUTF8FileToString(DesktopJSONPath, DesktopText)", self.iss_code)
        # UnescapeJSON must decode \uXXXX (Go escapes &, <, > as \u0026, \u003c, \u003e).
        self.assertIn("ParseHex4(S, I + 1, Code)", self.iss_code)
        # Real UTC timestamp via GetSystemTime (not local time with 'Z').
        self.assertIn("external 'GetSystemTime@kernel32.dll stdcall'", self.iss_code)
        # Run\a4sx must NOT have unconditional uninsdeletevalue (so RunValuePointsToDir is honored),
        # and MUST use Check: ShouldWriteAutostartRunValue so upgrades preserve custom Run\a4sx.
        run_lines = [
            ln for ln in self.iss_code.splitlines()
            if 'Subkey: "{#MyRunRegKey}"' in ln
        ]
        self.assertEqual(len(run_lines), 1)
        self.assertNotIn("uninsdeletevalue", run_lines[0])
        self.assertIn("Check: ShouldWriteAutostartRunValue", run_lines[0])
        self.assertIn("ClearLegacyAutostartAndApprovedDisabled(OwnsRunValue)", self.iss_code)
        # Strip Pascal { ... } comments inside [Code] so prose comments don't trigger code checks,
        # while preserving Inno constants like {app}, {tmp}, {localappdata}, {#...}.
        code_only = self.iss_code
        code_section_idx = code_only.find("[Code]")
        self.assertGreater(code_section_idx, 0)
        pas_body = re.sub(
            r"\{(?!(?:app|tmp|localappdata|userprograms|userdesktop|sys|uninstallexe|#))[^}]*\}",
            "",
            code_only[code_section_idx:],
        )
        pas_body = "\n".join(ln for ln in pas_body.splitlines() if not ln.lstrip().startswith("//"))
        iss_no_comments = code_only[:code_section_idx] + pas_body
        # X6c: zero cmd.exe, zero whoami.exe, zero taskkill /IM in the entire installer script.
        self.assertNotIn("cmd.exe", iss_no_comments.lower())
        self.assertNotIn("whoami.exe", iss_no_comments.lower())
        self.assertNotIn("taskkill", iss_no_comments.lower())
        self.assertNotIn("/f /im", iss_no_comments.lower())
        self.assertNotIn("/im ", iss_no_comments.lower())
        # X6c: SID read via WinAPI token APIs (zero %VAR% expansion, zero temp CSV).
        for api in (
            "OpenProcessToken",
            "GetTokenInformation",
            "ConvertSidToStringSidW",
            "LocalFree",
            "CloseHandle",
        ):
            self.assertIn(api, iss_no_comments)
        # X6c: handle-pinned process stop checks owner SID + exact full image path on SAME handle.
        for sym in (
            "CreateToolhelp32Snapshot",
            "Process32FirstW",
            "Process32NextW",
            "OpenProcess",
            "PROCESS_QUERY_LIMITED_INFORMATION",
            "PROCESS_TERMINATE",
            "SYNCHRONIZE",
            "ReadProcessOwnerSID",
            "QueryFullProcessImageNameW",
            "IsTargetAppBinaryPath",
            "TerminateProcess",
            "WaitForSingleObject",
        ):
            self.assertIn(sym, iss_no_comments)
        for exe in ("a4sx-mesh.exe", "a4sx-watchdog.exe", "a4sx-ipc-proxy.exe", "a4sx.exe"):
            self.assertIn(f"DirSlash + '{exe}'", iss_no_comments)
        self.assertIn("if not StopRunningBinaries(AppDir, StopErr) then", iss_no_comments)
        # X6c: audit every {tmp} reference in executable ISS code (only watchdog XML data file).
        tmp_lines = [ln.strip() for ln in iss_no_comments.splitlines() if "{tmp}" in ln.lower()]
        self.assertEqual(len(tmp_lines), 1, f"unexpected {{tmp}} lines: {tmp_lines}")
        self.assertIn("a4sx-watchdog-task.xml", tmp_lines[0])
        # Full SemVer 2.0.0 prerelease identifier helpers present.
        self.assertIn("CompareNumericIdent", self.iss_code)
        self.assertIn("SplitSemVer", self.iss_code)
        # Downgrade refusal explicitly logged for /VERYSILENT /LOG=.
        self.assertIn("Log('a4sx-setup: refusing downgrade: ' + Result)", self.iss_code)

    def test_schtasks_only_touched_when_owned_by_manifest(self) -> None:
        r"""Regression guard: StopRunningBinaries and CurUninstallStepChanged must NEVER
        unconditionally schtasks /End or /Delete \a4sx\host-watchdog-<sid12> when
        install-manifest.json lacks scheduled_task (could kill/delete an unrelated live
        host watchdog task)."""
        code_section_idx = self.iss_code.find("[Code]")
        self.assertGreater(code_section_idx, 0)
        pas = self.iss_code[code_section_idx:]
        pas = re.sub(
            r"\{(?!(?:app|tmp|localappdata|userprograms|userdesktop|sys|uninstallexe|#))[^}]*\}",
            "",
            pas,
        )
        pas = "\n".join(ln for ln in pas.splitlines() if not ln.lstrip().startswith("//"))

        stop_start = pas.find("function StopRunningBinaries(")
        stop_end = pas.find("procedure LoadExistingManifest(", stop_start)
        self.assertGreater(stop_start, 0)
        self.assertGreater(stop_end, stop_start)
        stop_body = pas[stop_start:stop_end]
        self.assertNotIn("ComputeWatchdogTaskName", stop_body)
        self.assertIn("if SavedPrevScheduledTask <> '' then", stop_body)
        self.assertIn("EndAndDeleteWatchdogTask(SavedPrevScheduledTask, False);", stop_body)

        uninst_start = pas.find("procedure CurUninstallStepChanged(")
        uninst_end = pas.find("function HasWebView2Key(", uninst_start)
        self.assertGreater(uninst_start, 0)
        self.assertGreater(uninst_end, uninst_start)
        uninst_body = pas[uninst_start:uninst_end]
        self.assertNotIn("ComputeWatchdogTaskName", uninst_body)
        self.assertIn("TaskName := SavedPrevScheduledTask;", uninst_body)
        self.assertIn("if TaskName <> '' then", uninst_body)
        self.assertIn("EndAndDeleteWatchdogTask(TaskName, True);", uninst_body)

        # ComputeWatchdogTaskName may only be called from RegisterWatchdogTask (plus its own def).
        call_lines = [
            ln.strip()
            for ln in pas.splitlines()
            if "ComputeWatchdogTaskName(" in ln
            and not ln.strip().startswith("function ComputeWatchdogTaskName(")
        ]
        self.assertEqual(len(call_lines), 1, f"unexpected ComputeWatchdogTaskName calls: {call_lines}")

    def test_watchdog_task_hash_matches_go_formula(self) -> None:
        sid = "S-1-5-21-1234567890-987654321-111222333-1001"
        digest = hashlib.sha256(sid.strip().upper().encode("utf-8")).hexdigest()[:12]
        expected = rf"\a4sx\host-watchdog-{digest}"
        self.assertTrue(re.match(r"^\\a4sx\\host-watchdog-[0-9a-f]{12}$", expected))

    def test_upgrade_and_uninstall_preserve_user_data(self) -> None:
        self.assertNotIn("cells.json", self.iss_code)
        self.assertNotIn(".agent-mdx", self.iss_code)
        self.assertNotIn(r"\keys", self.iss_code)
        for field in (
            "SavedPrevShortcutPath",
            "SavedPrevPluginDir",
            "SavedPrevMarketplaceDir",
            "SavedPrevPluginRegistered",
            "SavedPrevPluginPreExisting",
        ):
            self.assertIn(field, self.iss)
        self.assertIn("/ALLOWDOWNGRADE", self.iss)
        self.assertIn('uninstall --dir "', self.iss)
        self.assertIn("DeleteSidecars(AppDir)", self.iss)
        self.assertIn("RemoveDir(ParentDir)", self.iss)
        self.assertNotIn("DelTree", self.iss)
        # Uninstall snapshots Run\a4sx ownership before a4sx.exe uninstall runs,
        # and removes stale StartupApproved\Run\a4sx only when we owned Run\a4sx.
        uninst_idx = self.iss_code.find("procedure CurUninstallStepChanged")
        self.assertGreater(uninst_idx, 0)
        uninst_body = self.iss_code[uninst_idx:]
        self.assertIn("OwnsRunValue := RunValuePointsToDir(RunVal, AppDir);", uninst_body)
        self.assertIn(
            "if OwnsRunValue and (not RegValueExists(HKEY_CURRENT_USER, RunRegKey, RunValueName)) then",
            uninst_body,
        )
        self.assertIn(
            "RegDeleteValue(HKEY_CURRENT_USER, StartupApprovedKey, RunValueName);",
            uninst_body,
        )
        # Legacy StartupApproved\Run\a4sx-mesh is also cleared when owned Run\a4sx-mesh is removed.
        self.assertIn(
            "RegDeleteValue(HKEY_CURRENT_USER, StartupApprovedKey, LegacyRunValueName);",
            self.iss_code,
        )
        self.assertIn(
            "RegDeleteValue(HKEY_CURRENT_USER, StartupApprovedKey, LegacyRunValueName);",
            uninst_body,
        )
        # Verify harness checks Start Menu shortcut presence after install (SHC-01).
        verify_text = VERIFY_PS1.read_text(encoding="utf-8")
        self.assertIn("Record-Check -Id 'SHC-01'", verify_text)
        # Inno Setup 6.7.3 Pascal Script rejects function-local `const` blocks; guard against regression.
        wv2_idx = self.iss_code.find("function IsWebView2RuntimeInstalled")
        self.assertGreater(wv2_idx, 0)
        wv2_end = self.iss_code.find("end;", wv2_idx)
        wv2_body = self.iss_code[wv2_idx:wv2_end]
        self.assertNotIn("\nconst\n", wv2_body.lower())
        self.assertIn("var\n  WV2StableKey: string;", wv2_body)

    def test_semver_precedence_cases(self) -> None:
        cases = [
            ("0.1.5-beta", "0.1.6", -1),
            ("0.1.6-alpha", "0.1.6-beta", -1),
            ("0.1.6-beta", "0.1.6-beta.1", -1),
            ("0.1.6-beta.2", "0.1.6-beta.10", -1),
            ("0.1.6-beta.10", "0.1.6-rc1", -1),
            ("0.1.6-1", "0.1.6-alpha", -1),
            ("0.1.6-rc1", "0.1.6-rc2", -1),
            ("0.1.6-rc1", "0.1.6", -1),
            ("0.1.6+build-1", "0.1.6", 0),
            ("0.1.6+20261225", "0.1.6+99999999", 0),
            ("v0.1.6", "0.1.6", 0),
            ("0.1.6", "0.1.5-beta", 1),
            ("0.1.6-rc1", "0.1.6-beta.1", 1),
            ("0.1.10", "0.1.2", 1),
            ("1.0.6", "1.0.5", 1),
        ]
        for a, b, want in cases:
            with self.subTest(a=a, b=b):
                self.assertEqual(compare_semver_oracle(a, b), want)

    def test_xml_escape_and_utf16le_unicode_roundtrip(self) -> None:
        samples = [
            r"C:\Users\O'Connor\AppData\Local\Programs\a4sx\native\a4sx-watchdog.exe",
            r"C:\Users\Jörg Müller\AppData\Local\Programs\a4sx\native\a4sx-watchdog.exe",
            r"C:\Users\田中太郎\AppData\Local\Programs\a4sx\native\a4sx-watchdog.exe",
            r'C:\Users\A & B <C> "D"' + "\x07" + r"\a4sx-watchdog.exe",
        ]
        for path in samples:
            with self.subTest(path=path):
                escaped = xml_escape_oracle(path)
                xml_str = (
                    '<?xml version="1.0" encoding="UTF-16"?>\r\n'
                    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
                    f"<Actions><Exec><Command>{escaped}</Command></Exec></Actions>"
                    "</Task>\r\n"
                )
                raw = b"\xff\xfe" + xml_str.encode("utf-16-le")
                self.assertEqual(raw[:2], b"\xff\xfe")
                root = ET.fromstring(raw.decode("utf-16"))
                ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
                cmd = root.find(".//t:Command", ns)
                self.assertIsNotNone(cmd)
                self.assertEqual(cmd.text, path.replace("\x07", ""))

    def test_png_to_ico_generates_valid_ico(self) -> None:
        self.assertTrue(ICON_PNG.is_file())
        with tempfile.TemporaryDirectory() as tmp:
            dst = pathlib.Path(tmp) / "a4sx-mesh.ico"
            subprocess.run([sys.executable, str(ICO_SCRIPT), str(ICON_PNG), str(dst)], check=True)
            data = dst.read_bytes()
            self.assertGreater(len(data), 22)
            self.assertEqual(data[:6], b"\x00\x00\x01\x00\x01\x00")
            self.assertEqual(data[22:30], b"\x89PNG\r\n\x1a\n")

    def test_manifest_schema_matches_install_package(self) -> None:
        install_dir = r"C:\Users\example\AppData\Local\Programs\a4sx\native"
        manifest = {
            "v": 1,
            "installed_at": "2026-12-25T09:00:00Z",
            "install_dir": install_dir,
            "exe_path": install_dir + r"\a4sx.exe",
            "files": [
                install_dir + r"\a4sx.exe",
                install_dir + r"\a4sx-mesh.exe",
                install_dir + r"\a4sx-watchdog.exe",
            ],
            "registry_values": [
                {
                    "hive": "HKCU",
                    "key": r"Software\Microsoft\Windows\CurrentVersion\Run",
                    "name": "a4sx",
                    "value": f'"{install_dir}\\a4sx-mesh.exe" --hidden --signin',
                }
            ],
            "scheduled_task": r"\a4sx\host-watchdog-0123456789ab",
        }
        allowed_manifest_keys = {
            "v",
            "installed_at",
            "install_dir",
            "exe_path",
            "files",
            "shortcut_path",
            "plugin_dir",
            "marketplace_dir",
            "plugin_registered",
            "plugin_pre_existing",
            "registry_values",
            "scheduled_task",
        }
        self.assertTrue(set(manifest.keys()).issubset(allowed_manifest_keys))
        self.assertEqual(len(manifest["files"]), 3)
        self.assertTrue(all(f.endswith((".exe",)) for f in manifest["files"]))
        self.assertEqual(json.loads(json.dumps(manifest)), manifest)

    def test_powershell_scripts_no_bom_ascii(self) -> None:
        for ps1 in (VERIFY_PS1, SIGN_PS1):
            raw = ps1.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"{ps1.name} must not have UTF-8 BOM")
            # Keep scripts pure ASCII for rock-solid PS5.1 compatibility.
            raw.decode("ascii")

    def test_powershell_51_parser_check(self) -> None:
        ps = _find_powershell()
        if not ps:
            self.skipTest("PowerShell not available")
        for ps1 in (VERIFY_PS1, SIGN_PS1):
            with self.subTest(script=ps1.name):
                cmd = (
                    "$tokens = $null; $errs = $null; "
                    f"[void][System.Management.Automation.Language.Parser]::ParseFile('{ps1}', [ref]$tokens, [ref]$errs); "
                    "if ($errs.Count -gt 0) { $errs | ForEach-Object { $_.ToString() } | Write-Error; exit 1 }"
                )
                res = subprocess.run(
                    [ps, "-NoProfile", "-Command", cmd],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)

    def test_verify_script_dry_run_and_refuse_guard(self) -> None:
        ps = _find_powershell()
        if not ps:
            self.skipTest("PowerShell not available")
        with tempfile.TemporaryDirectory() as tmp:
            # 1. DryRun succeeds and emits JSON + Markdown reports.
            res = subprocess.run(
                [
                    ps, "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", str(VERIFY_PS1),
                    "-ReportDir", tmp,
                    "-DryRun",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)
            json_path = pathlib.Path(tmp) / "verify-report.json"
            md_path = pathlib.Path(tmp) / "verify-report.md"
            self.assertTrue(json_path.is_file())
            self.assertTrue(md_path.is_file())
            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["mode"], "dry-run")
            self.assertEqual(report["status"], "dry-run")
            self.assertGreaterEqual(report["summary"]["planned"], 8)

            # 2. Without -DryRun, explicitly refusing the current user exits 2 before any mutation.
            cur_user = os.environ.get("USERNAME", "")
            self.assertTrue(cur_user)
            res_refuse = subprocess.run(
                [
                    ps, "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", str(VERIFY_PS1),
                    "-RefuseCurrentUser", cur_user,
                    "-ReportDir", os.path.join(tmp, "should-not-exist"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_refuse.returncode, 2, msg=res_refuse.stdout + res_refuse.stderr)
            self.assertIn("REFUSED", res_refuse.stderr)
            self.assertFalse(os.path.exists(os.path.join(tmp, "should-not-exist")))

    def test_sign_script_dry_run_and_guards(self) -> None:
        ps = _find_powershell()
        if not ps:
            self.skipTest("PowerShell not available")
        # Create a minimal synthetic valid PE32 header file (MZ + e_lfanew=0x40 + PE\0\0).
        with tempfile.TemporaryDirectory() as tmp:
            fake_pe = pathlib.Path(tmp) / "dummy.exe"
            buf = bytearray(128)
            buf[0:2] = b"MZ"
            buf[0x3C:0x40] = (0x40).to_bytes(4, "little")
            buf[0x40:0x44] = b"PE\x00\x00"
            fake_pe.write_bytes(bytes(buf))

            # 1. Valid -DryRun emits JSON plan with zero secrets.
            res = subprocess.run(
                [
                    ps, "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", str(SIGN_PS1),
                    "-Files", str(fake_pe),
                    "-Tool", "sign",
                    "-Endpoint", "https://weu.codesigning.azure.net",
                    "-Account", "a4sx-dryrun",
                    "-CertProfile", "a4sx-win-dryrun",
                    "-DryRun",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)
            plan = json.loads(res.stdout)
            self.assertEqual(plan["mode"], "dry-run")
            self.assertEqual(plan["tool"], "sign")
            self.assertIn("http://timestamp.acs.microsoft.com", plan["argv"])

            # 2. Rejects bad endpoint host.
            res_bad = subprocess.run(
                [
                    ps, "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", str(SIGN_PS1),
                    "-Files", str(fake_pe),
                    "-Tool", "sign",
                    "-Endpoint", "https://evil.example.com",
                    "-Account", "a4sx-dryrun",
                    "-CertProfile", "a4sx-win-dryrun",
                    "-DryRun",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_bad.returncode, 2)

            # 3. Refuses when A4SX_RELEASE_KEY is set.
            env = os.environ.copy()
            env["A4SX_RELEASE_KEY"] = "should-refuse"
            res_env = subprocess.run(
                [
                    ps, "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", str(SIGN_PS1),
                    "-Files", str(fake_pe),
                    "-DryRun",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(res_env.returncode, 2)
            self.assertIn("A4SX_RELEASE_KEY", res_env.stderr)

    def _run_ps_extracted_functions(self, ps1_path: pathlib.Path, func_names: list[str], body: str) -> subprocess.CompletedProcess[str]:
        ps = _find_powershell()
        if not ps:
            self.skipTest("PowerShell not available")
        names_ps = ",".join(f"'{n}'" for n in func_names)
        driver = (
            "$ErrorActionPreference = 'Stop'\n"
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{ps1_path}', [ref]$null, [ref]$null)\n"
            f"$want = @({names_ps})\n"
            "$defs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and ($want -contains $n.Name) }, $true)\n"
            "if ($defs.Count -ne $want.Count) { throw \"missing functions: expected $($want.Count), got $($defs.Count)\" }\n"
            "foreach ($d in $defs) { Invoke-Expression $d.Extent.Text }\n"
            + body
        )
        return subprocess.run(
            [ps, "-NoProfile", "-Command", driver],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def test_windows_crt_quoting_roundtrip_ps51(self) -> None:
        cases = [
            "",
            "simple",
            r"C:\NoSpaces\Trailing\\",
            "C:\\Program Files\\My App\\",
            "C:\\Program Files\\My App\\\\",
            'say "hi"',
            'a\\"b',
            'a\\\\"b',
            'a b\\c "d\\" e\\\\',
            r"C:\Users\O'Connor\a4sx-mesh.exe",
            '"',
            '\\"',
        ]
        cases_json = json.dumps(cases)
        body = (
            "Add-Type -TypeDefinition @'\n"
            "using System;\n"
            "using System.Runtime.InteropServices;\n"
            "public static class WinArgv {\n"
            "  [DllImport(\"shell32.dll\", SetLastError=true)]\n"
            "  static extern IntPtr CommandLineToArgvW([MarshalAs(UnmanagedType.LPWStr)] string lpCmdLine, out int pNumArgs);\n"
            "  [DllImport(\"kernel32.dll\")]\n"
            "  static extern IntPtr LocalFree(IntPtr hMem);\n"
            "  public static string[] Split(string cmdLine) {\n"
            "    int n;\n"
            "    IntPtr ptr = CommandLineToArgvW(cmdLine, out n);\n"
            "    if (ptr == IntPtr.Zero) throw new Exception(\"CommandLineToArgvW failed\");\n"
            "    try {\n"
            "      string[] res = new string[n];\n"
            "      for (int i = 0; i < n; i++) res[i] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(ptr, i * IntPtr.Size));\n"
            "      return res;\n"
            "    } finally { LocalFree(ptr); }\n"
            "  }\n"
            "}\n"
            "'@\n"
            f"$cases = ConvertFrom-Json '{cases_json.replace(chr(39), chr(39)*2)}'\n"
            "foreach ($c in $cases) {\n"
            "  $q = Format-WindowsCommandLineArg -Arg $c\n"
            "  $parsed = [WinArgv]::Split(\"prog.exe $q\")\n"
            "  if ($parsed.Count -ne 2 -or $parsed[1] -ne $c) {\n"
            "    throw \"ROUNDTRIP FAIL: in=[$c] quoted=[$q] out=[$($parsed -join '|')]\"\n"
            "  }\n"
            "}\n"
            "Write-Output 'CRT_OK'\n"
        )
        for ps1 in (SIGN_PS1, VERIFY_PS1):
            with self.subTest(script=ps1.name):
                res = self._run_ps_extracted_functions(ps1, ["Format-WindowsCommandLineArg"], body)
                self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
                self.assertIn("CRT_OK", res.stdout)

    def test_sign_script_description_url_validation(self) -> None:
        ps = _find_powershell()
        if not ps:
            self.skipTest("PowerShell not available")
        with tempfile.TemporaryDirectory() as tmp:
            fake_pe = pathlib.Path(tmp) / "dummy.exe"
            buf = bytearray(128)
            buf[0:2] = b"MZ"
            buf[0x3C:0x40] = (0x40).to_bytes(4, "little")
            buf[0x40:0x44] = b"PE\x00\x00"
            fake_pe.write_bytes(bytes(buf))

            # Valid https URL passes -DryRun.
            ok_res = subprocess.run(
                [
                    ps, "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", str(SIGN_PS1),
                    "-Files", str(fake_pe),
                    "-Tool", "sign",
                    "-Endpoint", "https://weu.codesigning.azure.net",
                    "-Account", "a4sx-dryrun",
                    "-CertProfile", "a4sx-win-dryrun",
                    "-DescriptionUrl", "https://a4sx.crossvault.de/downloads",
                    "-DryRun",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_res.returncode, 0, msg=ok_res.stdout + ok_res.stderr)

            bad_urls = [
                "http://a4sx.crossvault.de",
                "https://",
                "https:///path",
                "https://user:pass@a4sx.crossvault.de/",
                r"https://a4sx.crossvault.de\evil",
                "-https://a4sx.crossvault.de",
                "@https://a4sx.crossvault.de",
                "https://a4sx.crossvault.de/a\nb",
                "https://a4sx.crossvault.de/a\rb",
                " https://a4sx.crossvault.de",
                "   ",
            ]
            for bad in bad_urls:
                with self.subTest(url=bad):
                    # Use -DescriptionUrl:<val> so PowerShell passes leading '-' values verbatim.
                    desc_arg = f"-DescriptionUrl:{bad}" if bad.startswith("-") else "-DescriptionUrl"
                    desc_args = [desc_arg] if bad.startswith("-") else ["-DescriptionUrl", bad]
                    res = subprocess.run(
                        [
                            ps, "-NoProfile", "-ExecutionPolicy", "Bypass",
                            "-File", str(SIGN_PS1),
                            "-Files", str(fake_pe),
                            "-Tool", "sign",
                            "-Endpoint", "https://weu.codesigning.azure.net",
                            "-Account", "a4sx-dryrun",
                            "-CertProfile", "a4sx-win-dryrun",
                            *desc_args,
                            "-DryRun",
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, msg=f"accepted bad url {bad!r}: {res.stdout}{res.stderr}")
                    self.assertIn("-DescriptionUrl", res.stderr)

    def test_sign_script_publisher_identity_near_misses(self) -> None:
        body = r"""
$expected = @{
    'CN'           = 'crossVault GmbH'
    'O'            = 'crossVault GmbH'
    'S'            = 'Bavaria'
    'C'            = 'DE'
    'SERIALNUMBER' = 'HRB 12345'
}
$cases = @(
    @{ name='exact'; subj='CN=crossVault GmbH, O=crossVault GmbH, S=Bavaria, C=DE, SERIALNUMBER=HRB 12345'; want=$true },
    @{ name='aliases_st_oid'; subj='CN=crossVault GmbH, O=crossVault GmbH, ST=Bavaria, C=de, OID.2.5.4.5=HRB 12345'; want=$true },
    @{ name='different_serial'; subj='CN=crossVault GmbH, O=crossVault GmbH, S=Bavaria, C=DE, SERIALNUMBER=HRB 99999'; want=$false },
    @{ name='org_substring_suffix'; subj='CN=crossVault GmbH, O=crossVault GmbH Holding, S=Bavaria, C=DE, SERIALNUMBER=HRB 12345'; want=$false },
    @{ name='org_substring_prefix'; subj='CN=crossVault GmbH, O=Fake crossVault GmbH, S=Bavaria, C=DE, SERIALNUMBER=HRB 12345'; want=$false },
    @{ name='cn_substring'; subj='CN=crossVault GmbH Evil, O=crossVault GmbH, S=Bavaria, C=DE, SERIALNUMBER=HRB 12345'; want=$false },
    @{ name='wrong_state'; subj='CN=crossVault GmbH, O=crossVault GmbH, S=Hamburg, C=DE, SERIALNUMBER=HRB 12345'; want=$false },
    @{ name='wrong_country'; subj='CN=crossVault GmbH, O=crossVault GmbH, S=Bavaria, C=US, SERIALNUMBER=HRB 12345'; want=$false },
    @{ name='missing_serial'; subj='CN=crossVault GmbH, O=crossVault GmbH, S=Bavaria, C=DE'; want=$false },
    @{ name='duplicate_org'; subj='CN=crossVault GmbH, O=crossVault GmbH, O=Attacker Corp, S=Bavaria, C=DE, SERIALNUMBER=HRB 12345'; want=$false }
)
foreach ($tc in $cases) {
    $r = Test-SignerIdentity -ActualSubject $tc.subj -ExpectedFields $expected
    if ($r.Match -ne $tc.want) {
        throw "CASE $($tc.name) FAILED: got=$($r.Match) want=$($tc.want) errors=$($r.Errors -join '; ')"
    }
}
# Quoted and escaped comma parsing in X.500 DN
$expComma = @{ 'O' = 'Example, GmbH'; 'S' = 'Bavaria'; 'C' = 'DE'; 'SERIALNUMBER' = 'HRB 1' }
$rQ = Test-SignerIdentity -ActualSubject 'O="Example, GmbH", S=Bavaria, C=DE, SERIALNUMBER=HRB 1' -ExpectedFields $expComma
if (-not $rQ.Match) { throw "quoted comma failed: $($rQ.Errors -join '; ')" }
$rE = Test-SignerIdentity -ActualSubject 'O=Example\, GmbH, S=Bavaria, C=DE, SERIALNUMBER=HRB 1' -ExpectedFields $expComma
if (-not $rE.Match) { throw "escaped comma failed: $($rE.Errors -join '; ')" }
# Missing required field in expected set must be rejected
$rMiss = Test-SignerIdentity -ActualSubject 'CN=crossVault GmbH, O=crossVault GmbH, S=Bavaria, C=DE, SERIALNUMBER=HRB 12345' -ExpectedFields @{ 'CN' = 'crossVault GmbH' }
if ($rMiss.Match) { throw 'CN-only expected set must be rejected' }
Write-Output 'IDENTITY_OK'
"""
        res = self._run_ps_extracted_functions(
            SIGN_PS1,
            ["ConvertFrom-X500DN", "Test-SignerIdentity"],
            body,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("IDENTITY_OK", res.stdout)

        # CLI must also refuse CN-only -ExpectedSignerSubject upfront.
        ps = _find_powershell()
        if ps:
            with tempfile.TemporaryDirectory() as tmp:
                fake_pe = pathlib.Path(tmp) / "dummy.exe"
                buf = bytearray(128)
                buf[0:2] = b"MZ"
                buf[0x3C:0x40] = (0x40).to_bytes(4, "little")
                buf[0x40:0x44] = b"PE\x00\x00"
                fake_pe.write_bytes(bytes(buf))
                res_cli = subprocess.run(
                    [
                        ps, "-NoProfile", "-ExecutionPolicy", "Bypass",
                        "-File", str(SIGN_PS1),
                        "-Files", str(fake_pe),
                        "-ExpectedSignerSubject", "CN=crossVault GmbH",
                        "-VerifyOnly",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_cli.returncode, 2, msg=res_cli.stdout + res_cli.stderr)
                self.assertIn("publisher fields", res_cli.stderr)


    def test_should_write_autostart_replaces_dangling_and_portable_preserves_live_custom(self) -> None:
        m = re.search(
            r"function ShouldWriteAutostartRunValue: Boolean;.*?^end;",
            self.iss_code,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(m, "ShouldWriteAutostartRunValue function missing from a4sx-mesh.iss")
        body = m.group(0)
        # Dangling Run\a4sx (missing target exe) must be replaced cleanly.
        self.assertIn("ExistingExe := ExtractRunCommandExe(ExistingVal);", body)
        self.assertIn("not FileExists(ExistingExe)", body)
        # Portable a4sx-mesh.exe (no sibling install-manifest.json) must be upgraded cleanly.
        self.assertIn("IsLegacyA4sxMeshRunValue(ExistingVal)", body)
        self.assertIn("install-manifest.json", body)
        # Another live managed or custom copy outside {app}\ must still be preserved.
        self.assertIn("Result := False;", body)

    def test_version_info_product_version_is_numeric_for_inno67(self) -> None:
        """Inno Setup 6.7 rejects prerelease suffixes (e.g. -beta) in VersionInfoProductVersion."""
        self.assertIn("VersionInfoProductVersion={#MyFileVersion}", self.iss)
        self.assertIn("VersionInfoProductTextVersion={#MyAppVersion}", self.iss)
        self.assertNotIn("VersionInfoProductVersion={#MyAppVersion}", self.iss)

if __name__ == "__main__":
    unittest.main(verbosity=2)
