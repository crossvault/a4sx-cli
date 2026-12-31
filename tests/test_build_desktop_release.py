"""Tests for tools/build_desktop_release.sh (syntax, flags, dry-run, v2 hardening, and fail-closed packing guards)."""

from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "tools" / "build_desktop_release.sh"
GO_SUMS = REPO_ROOT / "tools" / "go-toolchain.sha256"
GO_ARCHIVE_SUFFIXES = (
    "linux-amd64.tar.gz",
    "linux-arm64.tar.gz",
    "darwin-arm64.tar.gz",
    "darwin-amd64.tar.gz",
    "windows-amd64.zip",
)

# Every run of the script gets this stand-in for curl (through BASH_ENV), so no test uses the network.
FAKE_CURL_SH = r'''curl() {
    local dst="" url=""
    while [ $# -gt 0 ]; do
        case "$1" in
            -o) dst=$2; shift 2 ;;
            https://*) url=$1; shift ;;
            *) shift ;;
        esac
    done
    if [ -z "${FAKE_CURL_FILE:-}" ]; then
        echo "fake-curl: no network in tests ($url)" >&2
        return 7
    fi
    printf '%s\n' "$url" >> "$FAKE_CURL_LOG"
    cp "$FAKE_CURL_FILE" "$dst"
}
'''


def _find_bash() -> str | None:
    if sys.platform == "win32":
        for cand in (
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
        ):
            if Path(cand).is_file():
                return cand
    found = shutil.which("bash")
    if found and sys.platform == "win32" and "system32" in found.lower():
        return None
    return found


def _to_bash_path(path: Path) -> str:
    s = str(path)
    if sys.platform == "win32" and len(s) >= 2 and s[1] == ":":
        drive = s[0].lower()
        rest = s[2:].replace("\\", "/")
        return f"/{drive}{rest}"
    return s.replace("\\", "/")


def _clean_git_env() -> dict[str, str]:
    env = os.environ.copy()
    for key in (
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
    ):
        env.pop(key, None)
    env["GIT_AUTHOR_NAME"] = "Test Bot"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "Test Bot"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    return env


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        env=_clean_git_env(),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


FAKE_GO_PY = r'''#!/usr/bin/env python3
"""Minimal fake `go` tool for testing tools/build_desktop_release.sh fail-closed guards."""
import os
import pathlib
import re
import sys

for env_key, expected_val in (
    ("GOTOOLCHAIN", "local"),
    ("GOWORK", "off"),
    ("GOENV", "off"),
):
    if os.environ.get(env_key) != expected_val:
        sys.stderr.write(
            f"fake-go: expected {env_key}={expected_val}, got {os.environ.get(env_key)!r}\n"
        )
        sys.exit(3)

args = sys.argv[1:]
if not args:
    sys.exit(2)

env_log_path = os.environ.get("FAKE_GO_ENV_LOG", "")
if env_log_path:
    with pathlib.Path(env_log_path).open("a", encoding="utf-8", newline="\n") as log_fh:
        log_fh.write(
            f"{args[0]}\tGOTOOLCHAIN={os.environ.get('GOTOOLCHAIN', '')}"
            f"\tGOWORK={os.environ.get('GOWORK', '')}"
            f"\tGOENV={os.environ.get('GOENV', '')}"
        )
        for key in sorted(os.environ):
            if key.startswith(("GO", "CGO_", "PKG_CONFIG")) and key not in ("GOTOOLCHAIN", "GOWORK", "GOENV") or key in (
                "CC", "CXX", "FC", "AR", "SDKROOT", "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH",
                "OBJC_INCLUDE_PATH", "LIBRARY_PATH", "COMPILER_PATH", "CCC_OVERRIDE_OPTIONS", "DEVELOPER_DIR",
                "TOOLCHAINS",
            ):
                log_fh.write(f"\t{key}={os.environ[key]}")
        log_fh.write("\n")

cmd = args[0]
if cmd == "mod":
    if args[1] == os.environ.get("FAKE_GO_FAIL_MOD", ""):
        sys.stderr.write(f"fake-go: mod {args[1]} failed in {os.getcwd()}\n")
        sys.exit(1)
    if args[1] == "download":  # like Go: the folders of the module cache are read-only
        mod_dir = pathlib.Path(os.environ["GOPATH"], "pkg", "mod", "example.com", "m@v1.0.0")
        if not mod_dir.exists():
            mod_dir.mkdir(parents=True)
            (mod_dir / "m.go").write_bytes(b"package m\n")
            mod_dir.chmod(0o555)
    sys.exit(0)

if cmd == "version":
    ver_line = os.environ.get("FAKE_GO_VERSION", "go version go1.27.5 windows/amd64")
    sys.stdout.buffer.write((ver_line + "\n").encode("utf-8"))
    sys.exit(0)

if cmd == "run":
    out_path = None
    for i, a in enumerate(args):
        if a == "-out" and i + 1 < len(args):
            out_path = args[i + 1]
    if out_path:
        p = pathlib.Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"FAKE-SYSO")
    sys.exit(0)

if cmd != "build":
    sys.exit(0)

tags = ""
ldflags = ""
out_path = ""
pkg = args[-1]
i = 1
while i < len(args):
    a = args[i]
    if a == "-tags" and i + 1 < len(args):
        tags = args[i + 1]
        i += 2
        continue
    if a.startswith("-tags="):
        tags = a.split("=", 1)[1]
    elif a == "-ldflags" and i + 1 < len(args):
        ldflags = args[i + 1]
        i += 2
        continue
    elif a.startswith("-ldflags="):
        ldflags = a.split("=", 1)[1]
    elif a == "-o" and i + 1 < len(args):
        out_path = args[i + 1]
        i += 2
        continue
    elif a.startswith("-o="):
        out_path = a.split("=", 1)[1]
    i += 1

if not out_path:
    sys.stderr.write("fake-go: missing -o\n")
    sys.exit(2)

chunks = [b"MZ-FAKE-BIN\x00", pkg.encode("utf-8"), b"\x00"]
for val in re.findall(r"-X\s+[^\s=]+=([^\s]+)", ldflags):
    if os.environ.get("FAKE_GO_OMIT_WATCHDOG_PIN") == "1" and "a4sx-windows-" in pathlib.Path(out_path).name:
        if re.fullmatch(r"[0-9a-f]{64}", val):
            continue
    chunks.append(val.encode("utf-8"))
    chunks.append(b"\x00")

is_ui = pathlib.Path(out_path).name == "a4sx-mesh.exe" or pkg == "."
if is_ui:
    tag_tokens = set(re.split(r"[\s,]+", tags.strip())) if tags.strip() else set()
    if "production" not in tag_tokens:
        chunks.append(b"FRONTEND_DEVSERVER_URL\x00")
    extra_marker = os.environ.get("FAKE_GO_INJECT_MARKER", "")
    if extra_marker:
        chunks.append(extra_marker.encode("utf-8"))
        chunks.append(b"\x00")

out_file = pathlib.Path(out_path)
out_file.parent.mkdir(parents=True, exist_ok=True)
out_file.write_bytes(b"".join(chunks))
'''


class TestBuildDesktopRelease(unittest.TestCase):
    def setUp(self) -> None:
        self.bash = _find_bash()
        if not self.bash:
            self.skipTest("bash not available")
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.home = Path(home.name)
        self.fake_curl = self.home / "fake-curl.sh"
        self.fake_curl.write_text(FAKE_CURL_SH, encoding="utf-8", newline="\n")

    def _run_script(
        self,
        *args: str,
        script: Path = SCRIPT,
        cwd: Path = REPO_ROOT,
        env_extra: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PYTHON"] = sys.executable
        env["HOME"] = env["USERPROFILE"] = str(self.home)
        env["GIT_CONFIG_GLOBAL"] = "/dev/null"
        env["BASH_ENV"] = _to_bash_path(self.fake_curl)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [self.bash, _to_bash_path(script), *args],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def _make_fake_go(self, td: Path) -> Path:
        py_script = td / "fake_go.py"
        py_script.write_text(FAKE_GO_PY, encoding="utf-8", newline="\n")
        wrapper = td / "fake-go"
        py_exe = _to_bash_path(Path(sys.executable))
        wrapper.write_text(
            f'#!/usr/bin/env bash\nexec "{py_exe}" "{_to_bash_path(py_script)}" "$@"\n',
            encoding="utf-8",
            newline="\n",
        )
        wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)
        return wrapper

    def _make_go_archive(self, go: Path, dst: Path) -> Path:
        """A made-up Go archive in this host's format, with `go` as its go/bin/go."""
        if sys.platform == "win32":
            with zipfile.ZipFile(dst, "w") as zf:
                zf.write(go, "go/bin/go")
        else:
            with tarfile.open(dst, "w:gz") as tf:
                tf.add(go, "go/bin/go")
        return dst

    def _make_temp_git_repo(self, td: Path) -> tuple[Path, str]:
        repo = td / "repo"
        (repo / "ipcproxy-go" / "cmd" / "a4sx").mkdir(parents=True)
        (repo / "ipcproxy-go" / "cmd" / "a4sx-ipc-proxy").mkdir(parents=True)
        (repo / "ipcproxy-go" / "cmd" / "a4sx-watchdog").mkdir(parents=True)
        (repo / "ipcproxy-go" / "ui-spike").mkdir(parents=True)
        (repo / "tools").mkdir(parents=True)
        (repo / "cli").mkdir(parents=True)

        (repo / "ipcproxy-go" / "go.mod").write_text(
            "module github.com/crossvault/a4sx-cli/ipcproxy-go\n\ngo 1.26.0\n",
            encoding="utf-8",
            newline="\n",
        )
        (repo / "ipcproxy-go" / "ui-spike" / "go.mod").write_text(
            "module github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike\n\ngo 1.27.5\n",
            encoding="utf-8",
            newline="\n",
        )
        (repo / "ipcproxy-go" / "cmd" / "a4sx" / "placeholder.go").write_text(
            "package main\n", encoding="utf-8", newline="\n"
        )
        (repo / "ipcproxy-go" / "cmd" / "a4sx-ipc-proxy" / "placeholder.go").write_text(
            "package main\n", encoding="utf-8", newline="\n"
        )
        (repo / "ipcproxy-go" / "cmd" / "a4sx-watchdog" / "placeholder.go").write_text(
            "package main\n", encoding="utf-8", newline="\n"
        )
        (repo / "cli" / "amdx.py").write_text('__version__ = "1.0.1"\n', encoding="utf-8", newline="\n")
        self.go_archive = self._make_go_archive(self._make_fake_go(td), td / "go-archive")
        self.go_archive_sha = hashlib.sha256(self.go_archive.read_bytes()).hexdigest()
        (repo / "tools" / "go-toolchain.sha256").write_text(
            "# made-up archive\n"
            + "".join(f"{self.go_archive_sha}  go1.27.5.{suffix}\n" for suffix in GO_ARCHIVE_SUFFIXES),
            encoding="utf-8",
            newline="\n",
        )

        for rel in (
            "tools/build_desktop_release.sh",
            "tools/build_ipc_proxy_go.sh",
            "tools/check_desktop_release_binary.py",
            "tools/package_macos_app.py",
        ):
            shutil.copy2(REPO_ROOT / rel, repo / rel)

        _git(repo, "init", "-b", "next")
        _git(repo, "config", "user.name", "Test Bot")
        _git(repo, "config", "user.email", "test@example.com")
        _git(repo, "config", "commit.gpgsign", "false")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "seed repo")
        head_sha = _git(repo, "rev-parse", "HEAD")
        return repo, head_sha

    def test_bash_syntax_and_static_production_guards(self) -> None:
        res = subprocess.run(
            [self.bash, "-n", _to_bash_path(SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"bash -n failed:\n{res.stderr}")

        shellcheck = shutil.which("shellcheck")
        if shellcheck:
            sc = subprocess.run(
                [shellcheck, str(SCRIPT)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(sc.returncode, 0, f"shellcheck failed:\n{sc.stdout}\n{sc.stderr}")

        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("export GOTOOLCHAIN=local", text)
        self.assertIn("export GOWORK=off", text)
        self.assertIn("export GOENV=off", text)
        self.assertIn('git -C "$ROOT" status --porcelain', text)
        self.assertIn('git -C "$ROOT" status --porcelain --ignored -- ipcproxy-go', text)
        self.assertIn("--commit", text)
        self.assertIn("--allow-dirty", text)
        self.assertIn("--unsigned", text)
        self.assertIn("build-info.json", text)
        self.assertIn("-tags production", text)
        self.assertNotIn("purego", text, "macOS Wails v3 release build must use cgo, not purego")
        self.assertIn("MACOSX_DEPLOYMENT_TARGET=13.0", text)
        self.assertIn("CGO_ENABLED=1", text)
        self.assertIn('CGO_CFLAGS="-mmacosx-version-min=13.0"', text)
        self.assertIn('CGO_LDFLAGS="-mmacosx-version-min=13.0"', text)
        self.assertIn("GOAMD64=v1", text)
        self.assertIn("-H=windowsgui", text)
        self.assertIn("check_desktop_release_binary.py", text)

        win_section = text[text.index("build_windows_x64()"):text.index("build_darwin_universal()")]
        for exe_name in ("a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-watchdog.exe", "a4sx-mesh.exe"):
            self.assertIn(f'record_binary_hash "windows-x64" "" "{exe_name}"', win_section)

        darwin_section = text[text.index("build_darwin_universal()"):]
        self.assertIn(
            "-X $UI_STATUS_PKG.BundledCLISHA256=$cli_sha",
            darwin_section,
            "darwin-universal must embed post-lipo universal BundledCLISHA256 pin",
        )
        self.assertIn(
            "-X $UI_STATUS_PKG.BundledProxySHA256=$proxy_sha",
            darwin_section,
            "darwin-universal must embed post-lipo universal BundledProxySHA256 pin",
        )
        self.assertNotIn(
            "BundledWatchdogSHA256",
            darwin_section,
            "darwin-universal uses 2-pin darwin mode without a4sx-watchdog",
        )
        self.assertLess(
            darwin_section.index("/usr/bin/lipo -create"),
            darwin_section.index("ui_darwin_ldflags="),
            "darwin-universal must lipo universal helpers before computing and embedding pins into ui_darwin_ldflags",
        )
        self.assertIn("env -u MACOS_CODESIGN_ENABLED", darwin_section)
        self.assertNotIn("-unsigned", darwin_section, "macOS archive filenames must keep canonical names without -unsigned")
        self.assertIn('"$bundle_dir/Contents/MacOS/a4sx-mesh"', darwin_section)
        self.assertIn('"$bundle_dir/Contents/MacOS/a4sx"', darwin_section)
        self.assertIn('"$bundle_dir/Contents/MacOS/a4sx-ipc-proxy"', darwin_section)
        for thin_name in (
            "a4sx-mesh-darwin-arm64",
            "a4sx-mesh-darwin-amd64",
            "a4sx-darwin-arm64",
            "a4sx-darwin-amd64",
            "a4sx-ipc-proxy-darwin-arm64",
            "a4sx-ipc-proxy-darwin-amd64",
        ):
            self.assertIn(f'record_binary_hash "darwin-universal" "thin" "{thin_name}"', darwin_section)
        for uni_name in (
            "a4sx Mesh.app/Contents/MacOS/a4sx-mesh",
            "a4sx Mesh.app/Contents/MacOS/a4sx",
            "a4sx Mesh.app/Contents/MacOS/a4sx-ipc-proxy",
        ):
            self.assertIn(f'record_binary_hash "darwin-universal" "universal" "{uni_name}"', darwin_section)

        self.assertLess(
            text.index('"$SCANNER_SCRIPT" --verify-bundled-dir'),
            text.index('pack_deterministic_zip "$pkg_dir"'),
            "scanner must run before packing Windows zip",
        )
        self.assertLess(
            text.index('"$mesh_stage/a4sx-mesh-darwin-arm64"'),
            text.index('"$PYTHON_BIN" "$MACOS_PACKAGER"'),
            "scanner must run before assembling macOS bundle",
        )
        self.assertLess(
            text.index('"$bundle_dir/Contents/MacOS/a4sx-mesh"'),
            text.index('pack_deterministic_app_tar_gz "$bundle_dir"'),
            "post-lipo scanner must run before packing macOS .app.tar.gz",
        )
        for unpack in ('-m zipfile -e "$archive"', 'tar -xzf "$archive"'):
            self.assertLess(
                text.index('[ "$actual" = "$GO_ARCHIVE_SHA256" ]'),
                text.index(unpack),
                "the Go archive is checked before unpacking",
            )

    def test_help_and_argument_validation(self) -> None:
        res_help = self._run_script("--help")
        self.assertEqual(res_help.returncode, 0, res_help.stderr)
        for flag in ("--target", "--version", "--cli-version", "--go-archive", "--out-dir", "--sign", "--notarize", "--unsigned", "--commit", "--allow-dirty", "--dry-run"):
            self.assertIn(flag, res_help.stdout)

        res_missing = self._run_script("--target", "windows-x64")
        self.assertNotEqual(res_missing.returncode, 0)
        self.assertIn("--version is required", res_missing.stderr)

        res_placeholder = self._run_script("--target", "windows-x64", "--version", "0.0.0")
        self.assertNotEqual(res_placeholder.returncode, 0)
        self.assertIn("placeholder", res_placeholder.stderr)

        res_bad_target = self._run_script("--target", "solaris-sparc", "--version", "0.1.4-beta")
        self.assertNotEqual(res_bad_target.returncode, 0)
        self.assertIn("unsupported --target", res_bad_target.stderr)

        res_bad_cli = self._run_script(
            "--target", "windows-x64", "--version", "0.1.4-beta", "--cli-version", "not-a-ver"
        )
        self.assertNotEqual(res_bad_cli.returncode, 0)
        self.assertIn("invalid --cli-version", res_bad_cli.stderr)

        # macOS signing/unsigned enforcement
        for target in ("darwin-universal", "all"):
            with self.subTest(missing_sign_or_unsigned=target):
                res = self._run_script("--target", target, "--version", "0.1.4-beta", "--dry-run")
                self.assertNotEqual(res.returncode, 0, f"{target} without --sign/--unsigned MUST fail")
                self.assertIn("--sign", res.stderr)
                self.assertIn("--unsigned", res.stderr)

        for combo in (
            ("--target", "darwin-universal", "--version", "0.1.4-beta", "--sign", "--unsigned", "--dry-run"),
            ("--target", "darwin-universal", "--version", "0.1.4-beta", "--notarize", "--unsigned", "--dry-run"),
            ("--target", "windows-x64", "--version", "0.1.4-beta", "--sign", "--unsigned", "--dry-run"),
        ):
            with self.subTest(conflicting=combo):
                res = self._run_script(*combo)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("cannot be combined", res.stderr)

    def test_dry_run_signed_and_unsigned_plans(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, head_sha = self._make_temp_git_repo(tmp)
            script = repo / "tools" / "build_desktop_release.sh"
            out_dir = tmp / "out"
            env_extra = {"A4SX_REPO_ROOT": _to_bash_path(repo)}
            res_signed = self._run_script(
                "--target", "all",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--out-dir", _to_bash_path(out_dir),
                "--sign",
                "--dry-run",
                script=script,
                cwd=repo,
                env_extra=env_extra,
            )
            self.assertEqual(res_signed.returncode, 0, f"signed dry-run failed:\n{res_signed.stdout}\n{res_signed.stderr}")
            self.assertIn(f"commit={head_sha}", res_signed.stdout)
            self.assertIn("GOTOOLCHAIN=local", res_signed.stdout)
            self.assertIn("GOWORK=off", res_signed.stdout)
            self.assertIn("GOENV=off", res_signed.stdout)
            self.assertIn("required_go=1.27.5", res_signed.stdout)
            self.assertIn(self.go_archive_sha, res_signed.stdout)
            self.assertIn("go mod verify", res_signed.stdout)
            self.assertIn("-tags production", res_signed.stdout)
            self.assertIn("expectedWatchdogSHA256", res_signed.stdout)
            self.assertIn("check_desktop_release_binary.py", res_signed.stdout)
            self.assertIn("build-info.json", res_signed.stdout)
            self.assertIn("a4sx-mesh-0.1.4-beta-windows-x64.zip", res_signed.stdout)
            self.assertIn("a4sx-mesh-0.1.4-beta-darwin-universal.app.tar.gz", res_signed.stdout)
            self.assertIn("a4sx-mesh-0.1.4-beta-darwin-universal.dmg", res_signed.stdout)
            self.assertNotIn("-unsigned.app.tar.gz", res_signed.stdout)
            self.assertNotIn("-unsigned.dmg", res_signed.stdout)
            self.assertFalse(out_dir.exists(), "dry-run must not create output directory or archives")

            res_unsigned = self._run_script(
                "--target", "all",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--out-dir", _to_bash_path(out_dir),
                "--unsigned",
                "--dry-run",
                script=script,
                cwd=repo,
                env_extra=env_extra,
            )
            self.assertEqual(res_unsigned.returncode, 0, f"unsigned dry-run failed:\n{res_unsigned.stdout}\n{res_unsigned.stderr}")
            self.assertIn("macos_signing=unsigned", res_unsigned.stdout)
            darwin_plan = res_unsigned.stdout[res_unsigned.stdout.index("[dry-run] darwin-universal plan"):]
            self.assertIn("/usr/bin/lipo -create universal a4sx and a4sx-ipc-proxy helpers", darwin_plan)
            self.assertIn("BundledCLISHA256=<universal-sha>", darwin_plan)
            self.assertIn("BundledProxySHA256=<universal-sha>", darwin_plan)
            self.assertLess(
                darwin_plan.index("/usr/bin/lipo -create universal a4sx"),
                darwin_plan.index("BundledCLISHA256=<universal-sha>"),
                "darwin-universal dry-run must plan helper lipo before embedding universal SHA-256 pins",
            )
            self.assertIn("a4sx-mesh-0.1.4-beta-darwin-universal.app.tar.gz", res_unsigned.stdout)
            self.assertIn("a4sx-mesh-0.1.4-beta-darwin-universal.dmg", res_unsigned.stdout)
            self.assertNotIn("-unsigned.app.tar.gz", res_unsigned.stdout)
            self.assertNotIn("-unsigned.dmg", res_unsigned.stdout)
            self.assertFalse(out_dir.exists())

            res_notarize = self._run_script(
                "--target", "darwin-universal",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--out-dir", _to_bash_path(out_dir),
                "--notarize",
                "--dry-run",
                script=script,
                cwd=repo,
                env_extra=env_extra,
            )
            self.assertEqual(res_notarize.returncode, 0, f"notarize dry-run failed:\n{res_notarize.stdout}\n{res_notarize.stderr}")
            self.assertIn("macos_signing=notarized", res_notarize.stdout)
            self.assertIn("a4sx-mesh-0.1.4-beta-darwin-universal.dmg", res_notarize.stdout)
            self.assertNotIn("-unsigned", res_notarize.stdout)

            res_win = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--out-dir", _to_bash_path(out_dir),
                "--dry-run",
                script=script,
                cwd=repo,
                env_extra=env_extra,
            )
            self.assertEqual(res_win.returncode, 0, f"windows-x64 dry-run should not require --sign/--unsigned:\n{res_win.stderr}")
            self.assertIn("macos_signing=none", res_win.stdout)

    def test_windows_x64_happy_path_clean_repo_packs_zip_and_build_info(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, head_sha = self._make_temp_git_repo(tmp)
            out_dir = tmp / "out"
            res = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_dir),
                script=repo / "tools" / "build_desktop_release.sh",
                cwd=repo,
                env_extra={
                    "GOTOOLCHAIN": "auto",  # script MUST override to GOTOOLCHAIN=local
                    "GOWORK": "/tmp/stray.work",  # script MUST override to GOWORK=off
                    "GOENV": "/tmp/stray.env",  # script MUST override to GOENV=off
                    "A4SX_REPO_ROOT": _to_bash_path(repo),
                },
            )
            self.assertEqual(res.returncode, 0, f"expected clean pack:\n{res.stdout}\n{res.stderr}")
            self.assertIn(head_sha, res.stderr)
            self.assertNotIn(f"{head_sha}-dirty", res.stderr)

            zip_name = "a4sx-mesh-0.1.4-beta-windows-x64.zip"
            zip_path = out_dir / zip_name
            self.assertTrue(zip_path.is_file(), "expected output zip to be created")
            sums_path = out_dir / "SHA256SUMS"
            self.assertTrue(sums_path.is_file(), "expected SHA256SUMS to be written")
            info_path = out_dir / "build-info.json"
            self.assertTrue(info_path.is_file(), "expected build-info.json to be written beside SHA256SUMS")

            zip_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
            self.assertEqual(sums_path.read_text(encoding="utf-8").strip(), f"{zip_sha}  {zip_name}")

            expected_bins: dict[str, str] = {}
            with zipfile.ZipFile(zip_path, "r") as zf:
                self.assertEqual(
                    zf.namelist(),
                    ["a4sx-ipc-proxy.exe", "a4sx-mesh.exe", "a4sx-watchdog.exe", "a4sx.exe"],
                )
                for member in zf.namelist():
                    expected_bins[member] = hashlib.sha256(zf.read(member)).hexdigest()

            info = json.loads(info_path.read_text(encoding="utf-8"))
            self.assertEqual(info["commit"], head_sha)
            self.assertEqual(info["commit_label"], head_sha)
            self.assertIs(info["dirty"], False)
            self.assertNotIn("exported", info)
            self.assertEqual(info["go_version"], "1.27.5")
            self.assertEqual(info["required_go_version"], "1.27.5")
            self.assertRegex(info["go_archive"]["name"], r"^go1\.27\.5\.[a-z]+-[a-z0-9]+\.(tar\.gz|zip)$")
            self.assertEqual(info["go_archive"]["sha256"], self.go_archive_sha)
            self.assertEqual(info["gotoolchain"], "local")
            self.assertEqual(info["gowork"], "off")
            self.assertEqual(info["goenv"], "off")
            self.assertEqual(
                info["go_mod_versions"],
                {"ipcproxy-go/go.mod": "1.26.0", "ipcproxy-go/ui-spike/go.mod": "1.27.5"},
            )
            self.assertEqual(info["desktop_version"], "0.1.4-beta")
            self.assertEqual(info["cli_version"], "1.0.1")
            self.assertEqual(info["target"], "windows-x64")
            self.assertEqual(info["macos_signing"], "none")
            self.assertEqual(info["binaries"], {"windows-x64": expected_bins})
            self.assertEqual(info["archives"], {zip_name: zip_sha})

    def test_refuses_dirty_worktree_modified_and_untracked_unless_allow_dirty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, head_sha = self._make_temp_git_repo(tmp)
            script = repo / "tools" / "build_desktop_release.sh"
            base_env = {
                "A4SX_REPO_ROOT": _to_bash_path(repo),
            }

            # 1. Modified tracked file -> refused without --allow-dirty
            amdx = repo / "cli" / "amdx.py"
            orig_amdx = amdx.read_text(encoding="utf-8")
            amdx.write_text(orig_amdx + "# modified\n", encoding="utf-8", newline="\n")
            out_mod_refused = tmp / "out-mod-refused"
            res_mod = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_mod_refused),
                script=script,
                cwd=repo,
                env_extra=base_env,
            )
            self.assertNotEqual(res_mod.returncode, 0, "dirty modified tree MUST be refused")
            self.assertIn("dirty git worktree", res_mod.stderr)
            self.assertIn("--allow-dirty", res_mod.stderr)
            self.assertFalse(out_mod_refused.exists())

            # 2. Modified tracked file WITH --allow-dirty -> allowed, stamps -dirty
            out_mod_ok = tmp / "out-mod-ok"
            res_mod_ok = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_mod_ok),
                "--allow-dirty",
                script=script,
                cwd=repo,
                env_extra=base_env,
            )
            self.assertEqual(res_mod_ok.returncode, 0, f"--allow-dirty failed:\n{res_mod_ok.stderr}")
            self.assertIn(f"{head_sha}-dirty", res_mod_ok.stderr)
            info_mod = json.loads((out_mod_ok / "build-info.json").read_text(encoding="utf-8"))
            self.assertEqual(info_mod["commit"], head_sha)
            self.assertEqual(info_mod["commit_label"], f"{head_sha}-dirty")
            self.assertIs(info_mod["dirty"], True)

            # 3. Revert tracked file, add ONLY an untracked file -> MUST still refuse
            amdx.write_text(orig_amdx, encoding="utf-8", newline="\n")
            untracked = repo / "stray-untracked.txt"
            untracked.write_text("stray\n", encoding="utf-8", newline="\n")
            out_untracked_refused = tmp / "out-untracked-refused"
            res_untracked = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_untracked_refused),
                script=script,
                cwd=repo,
                env_extra=base_env,
            )
            self.assertNotEqual(res_untracked.returncode, 0, "untracked file MUST be caught by dirty check")
            self.assertIn("dirty git worktree", res_untracked.stderr)
            self.assertIn("stray-untracked.txt", res_untracked.stderr)
            self.assertFalse(out_untracked_refused.exists())

            # 4. Untracked file WITH --allow-dirty -> succeeds with -dirty
            out_untracked_ok = tmp / "out-untracked-ok"
            res_untracked_ok = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_untracked_ok),
                "--allow-dirty",
                script=script,
                cwd=repo,
                env_extra=base_env,
            )
            self.assertEqual(res_untracked_ok.returncode, 0, res_untracked_ok.stderr)
            info_untracked = json.loads((out_untracked_ok / "build-info.json").read_text(encoding="utf-8"))
            self.assertIs(info_untracked["dirty"], True)
            self.assertEqual(info_untracked["commit_label"], f"{head_sha}-dirty")

    def test_refuses_mismatched_go_version_with_gotoolchain_local(self) -> None:
        bad_versions = (
            ("older_than_both", "go version go1.22.2 linux/amd64"),
            ("matches_ipc_only", "go version go1.26.0 windows/amd64"),
            ("newer_patch", "go version go1.27.6 windows/amd64"),
            ("prerelease", "go version go1.27.5rc1 windows/amd64"),
            ("devel", "go version devel go1.28-abc123 windows/amd64"),
        )
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, _ = self._make_temp_git_repo(tmp)
            script = repo / "tools" / "build_desktop_release.sh"
            for label, fake_ver in bad_versions:
                with self.subTest(case=label, go_version=fake_ver):
                    out_dir = tmp / f"out-{label}"
                    res = self._run_script(
                        "--target", "windows-x64",
                        "--version", "0.1.4-beta",
                        "--cli-version", "1.0.1",
                        "--go-archive", _to_bash_path(self.go_archive),
                        "--out-dir", _to_bash_path(out_dir),
                        script=script,
                        cwd=repo,
                        env_extra={
                            "FAKE_GO_VERSION": fake_ver,
                            "A4SX_REPO_ROOT": _to_bash_path(repo),
                        },
                    )
                    self.assertNotEqual(res.returncode, 0, f"{label} ({fake_ver}) MUST be refused")
                    self.assertIn("GOTOOLCHAIN=local", res.stderr)
                    self.assertIn("1.27.5", res.stderr)
                    self.assertFalse(out_dir.exists(), "output directory must not be created on Go version mismatch")

    def test_refuses_to_pack_when_production_tag_stripped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, _ = self._make_temp_git_repo(tmp)
            stripped_script = tmp / "build_desktop_release_stripped.sh"
            orig = SCRIPT.read_text(encoding="utf-8")
            self.assertIn("-tags production", orig)
            stripped_script.write_text(orig.replace("-tags production", ""), encoding="utf-8", newline="\n")

            out_dir = tmp / "out"
            res = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_dir),
                script=stripped_script,
                cwd=repo,
                env_extra={
                    "A4SX_REPO_ROOT": _to_bash_path(repo),
                },
            )
            self.assertNotEqual(res.returncode, 0, f"stripped script MUST fail:\n{res.stdout}\n{res.stderr}")
            self.assertIn("FRONTEND_DEVSERVER_URL", res.stderr)
            self.assertIn("refusing to pack", res.stderr)
            self.assertFalse(
                (out_dir / "a4sx-mesh-0.1.4-beta-windows-x64.zip").exists(),
                "zip must NOT be created when -tags production is stripped",
            )

    def test_refuses_to_pack_when_scanner_fails_on_marker_or_watchdog_pin(self) -> None:
        cases = (
            ("wails_mcp_marker", {"FAKE_GO_INJECT_MARKER": "WAILS_MCP_PORT"}, "WAILS_MCP_PORT"),
            ("wails_server_marker", {"FAKE_GO_INJECT_MARKER": "WAILS_SERVER_PORT"}, "WAILS_SERVER_PORT"),
            ("missing_watchdog_pin", {"FAKE_GO_OMIT_WATCHDOG_PIN": "1"}, "expectedWatchdogSHA256"),
        )
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, _ = self._make_temp_git_repo(tmp)
            script = repo / "tools" / "build_desktop_release.sh"
            for name, extra, expected_err in cases:
                with self.subTest(case=name):
                    out_dir = tmp / f"out-{name}"
                    env_extra = {
                        "A4SX_REPO_ROOT": _to_bash_path(repo),
                        **extra,
                    }
                    res = self._run_script(
                        "--target", "windows-x64",
                        "--version", "0.1.4-beta",
                        "--cli-version", "1.0.1",
                        "--go-archive", _to_bash_path(self.go_archive),
                        "--out-dir", _to_bash_path(out_dir),
                        script=script,
                        cwd=repo,
                        env_extra=env_extra,
                    )
                    self.assertNotEqual(res.returncode, 0, f"{name} MUST fail:\n{res.stdout}\n{res.stderr}")
                    self.assertIn(expected_err, res.stderr)
                    self.assertIn("refusing to pack", res.stderr)
                    self.assertFalse(
                        (out_dir / "a4sx-mesh-0.1.4-beta-windows-x64.zip").exists(),
                        f"zip must NOT be created when {name} fails scanner",
                    )

    def test_exported_source_tree_without_git_and_commit_validation(self) -> None:
        valid_sha = "0123456789abcdef0123456789abcdef01234567"
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, _ = self._make_temp_git_repo(tmp)
            base_env_git = {
                "A4SX_REPO_ROOT": _to_bash_path(repo),
            }

            # 1. --commit MUST be refused when .git IS present (both dry-run and real run)
            out_git_commit = tmp / "out-git-commit"
            res_git_commit = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--commit", valid_sha,
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_git_commit),
                script=repo / "tools" / "build_desktop_release.sh",
                cwd=repo,
                env_extra=base_env_git,
            )
            self.assertNotEqual(res_git_commit.returncode, 0, "--commit inside a real git repo MUST be refused")
            self.assertIn("--commit", res_git_commit.stderr)
            self.assertIn(".git", res_git_commit.stderr)
            self.assertFalse(out_git_commit.exists())

            # Create an exported tree without .git
            exported = tmp / "exported"
            shutil.copytree(repo, exported, ignore=shutil.ignore_patterns(".git"))
            self.assertFalse((exported / ".git").exists())
            exp_script = exported / "tools" / "build_desktop_release.sh"
            base_env_exp = {
                "A4SX_REPO_ROOT": _to_bash_path(exported),
            }

            # 2. Exported tree missing --commit MUST be refused
            out_missing = tmp / "out-missing-commit"
            res_missing = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_missing),
                script=exp_script,
                cwd=exported,
                env_extra=base_env_exp,
            )
            self.assertNotEqual(res_missing.returncode, 0, "exported tree without --commit MUST be refused")
            self.assertIn("--commit", res_missing.stderr)
            self.assertFalse(out_missing.exists())

            # 3. Exported tree with invalid --commit format MUST be refused
            bad_commits = (
                "deadbeef",
                "0" * 39,
                "0" * 41,
                "g" * 40,
                "A" * 40,
                valid_sha + "-dirty",
                "HEAD",
                "",
            )
            for bad in bad_commits:
                with self.subTest(bad_commit=bad):
                    out_bad = tmp / f"out-bad-{abs(hash(bad))}"
                    res_bad = self._run_script(
                        "--target", "windows-x64",
                        "--version", "0.1.4-beta",
                        "--cli-version", "1.0.1",
                        f"--commit={bad}",
                        "--go-archive", _to_bash_path(self.go_archive),
                        "--out-dir", _to_bash_path(out_bad),
                        script=exp_script,
                        cwd=exported,
                        env_extra=base_env_exp,
                    )
                    self.assertNotEqual(res_bad.returncode, 0, f"invalid --commit {bad!r} MUST be refused")
                    self.assertIn("--commit", res_bad.stderr)
                    self.assertFalse(out_bad.exists())

            # 4. Exported tree with valid 40-char hex --commit succeeds with exported=true and no dirty key
            out_ok = tmp / "out-exported-ok"
            res_ok = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--commit", valid_sha,
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_ok),
                script=exp_script,
                cwd=exported,
                env_extra=base_env_exp,
            )
            self.assertEqual(res_ok.returncode, 0, f"exported tree build failed:\n{res_ok.stdout}\n{res_ok.stderr}")
            info = json.loads((out_ok / "build-info.json").read_text(encoding="utf-8"))
            self.assertEqual(info["commit"], valid_sha)
            self.assertEqual(info["commit_label"], valid_sha)
            self.assertIs(info["exported"], True)
            self.assertNotIn("dirty", info)
            self.assertEqual(info["gotoolchain"], "local")
            self.assertEqual(info["gowork"], "off")
            self.assertEqual(info["goenv"], "off")
            self.assertTrue((out_ok / "a4sx-mesh-0.1.4-beta-windows-x64.zip").is_file())
            self.assertTrue((out_ok / "SHA256SUMS").is_file())

    def test_refuses_ignored_leftover_in_ipcproxy_go_unless_allow_dirty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, head_sha = self._make_temp_git_repo(tmp)
            (repo / ".gitignore").write_text("dist/\n", encoding="utf-8", newline="\n")
            (repo / "ipcproxy-go" / "ui-spike" / ".gitignore").write_text(
                "rsrc_windows_*.syso\n", encoding="utf-8", newline="\n"
            )
            _git(repo, "add", ".gitignore", "ipcproxy-go/ui-spike/.gitignore")
            _git(repo, "commit", "-m", "add gitignore rules")
            head_sha = _git(repo, "rev-parse", "HEAD")

            script = repo / "tools" / "build_desktop_release.sh"
            base_env = {
                "A4SX_REPO_ROOT": _to_bash_path(repo),
            }

            # Ignored file OUTSIDE ipcproxy-go/ MUST NOT false-positive
            (repo / "dist").mkdir()
            (repo / "dist" / "outside.txt").write_text("ok\n", encoding="utf-8", newline="\n")
            out_outside = tmp / "out-outside"
            res_outside = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_outside),
                script=script,
                cwd=repo,
                env_extra=base_env,
            )
            self.assertEqual(res_outside.returncode, 0, f"outside ignored file should be allowed:\n{res_outside.stderr}")
            info_outside = json.loads((out_outside / "build-info.json").read_text(encoding="utf-8"))
            self.assertIs(info_outside["dirty"], False)

            # 1. Stray ignored rsrc_windows_amd64.syso inside ipcproxy-go/ui-spike/ -> refused without --allow-dirty
            stray_syso = repo / "ipcproxy-go" / "ui-spike" / "rsrc_windows_amd64.syso"
            stray_syso.write_bytes(b"STRAY-SYSO")
            self.assertEqual(_git(repo, "status", "--porcelain"), "", "plain git status must ignore rsrc_windows_*.syso")

            out_syso_refused = tmp / "out-syso-refused"
            res_syso = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_syso_refused),
                script=script,
                cwd=repo,
                env_extra=base_env,
            )
            self.assertNotEqual(res_syso.returncode, 0, "ignored leftover .syso in ipcproxy-go/ MUST be refused")
            self.assertIn("rsrc_windows_amd64.syso", res_syso.stderr)
            self.assertIn("--allow-dirty", res_syso.stderr)
            self.assertFalse(out_syso_refused.exists())

            # Allowed with --allow-dirty (stamps -dirty and dirty=true)
            out_syso_ok = tmp / "out-syso-ok"
            res_syso_ok = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_syso_ok),
                "--allow-dirty",
                script=script,
                cwd=repo,
                env_extra=base_env,
            )
            self.assertEqual(res_syso_ok.returncode, 0, res_syso_ok.stderr)
            info_syso = json.loads((out_syso_ok / "build-info.json").read_text(encoding="utf-8"))
            self.assertIs(info_syso["dirty"], True)
            self.assertEqual(info_syso["commit_label"], f"{head_sha}-dirty")

            # 2. Stray file ignored via .git/info/exclude inside ipcproxy-go/ -> refused without --allow-dirty
            stray_syso.unlink(missing_ok=True)
            exclude_file = repo / ".git" / "info" / "exclude"
            exclude_file.write_text("ipcproxy-go/stray-excluded.go\n", encoding="utf-8", newline="\n")
            stray_excluded = repo / "ipcproxy-go" / "stray-excluded.go"
            stray_excluded.write_text("package stray\n", encoding="utf-8", newline="\n")
            self.assertEqual(_git(repo, "status", "--porcelain"), "")

            out_excl_refused = tmp / "out-excl-refused"
            res_excl = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_excl_refused),
                script=script,
                cwd=repo,
                env_extra=base_env,
            )
            self.assertNotEqual(res_excl.returncode, 0, "file ignored via .git/info/exclude in ipcproxy-go/ MUST be refused")
            self.assertIn("stray-excluded.go", res_excl.stderr)
            self.assertFalse(out_excl_refused.exists())

    def test_exports_gowork_and_goenv_off_for_version_and_child_builds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, _ = self._make_temp_git_repo(tmp)
            env_log = tmp / "go_env_calls.log"
            out_dir = tmp / "out"
            res = self._run_script(
                "--target", "windows-x64",
                "--version", "0.1.4-beta",
                "--cli-version", "1.0.1",
                "--go-archive", _to_bash_path(self.go_archive),
                "--out-dir", _to_bash_path(out_dir),
                script=repo / "tools" / "build_desktop_release.sh",
                cwd=repo,
                env_extra={
                    "GOTOOLCHAIN": "auto",
                    "GOWORK": str(tmp / "evil.work"),
                    "GOENV": str(tmp / "evil.env"),
                    "FAKE_GO_ENV_LOG": str(env_log),
                    "A4SX_REPO_ROOT": _to_bash_path(repo),
                },
            )
            self.assertEqual(res.returncode, 0, f"build failed:\n{res.stdout}\n{res.stderr}")
            lines = env_log.read_text(encoding="utf-8").splitlines()
            # Expect version check + companion genwinres/build calls + ui-spike genwinres/build calls
            self.assertGreaterEqual(len(lines), 5, f"expected >=5 go invocations, got:\n{lines}")
            cmds = [line.split("\t")[0] for line in lines]
            self.assertIn("version", cmds)
            self.assertIn("run", cmds)
            self.assertIn("build", cmds)
            for line in lines:
                self.assertIn("\tGOTOOLCHAIN=local\tGOWORK=off\tGOENV=off", line)

    def _build_windows(
        self, repo: Path, out_dir: Path, *extra: str, env_extra: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        return self._run_script(
            "--target", "windows-x64",
            "--version", "0.1.4-beta",
            "--out-dir", _to_bash_path(out_dir),
            *extra,
            script=repo / "tools" / "build_desktop_release.sh",
            cwd=repo,
            env_extra={"A4SX_REPO_ROOT": _to_bash_path(repo), **(env_extra or {})},
        )

    def test_builds_use_pinned_checksums_of_the_go_version_in_go_mod(self) -> None:
        go_mod = (REPO_ROOT / "ipcproxy-go" / "ui-spike" / "go.mod").read_text(encoding="utf-8")
        version = re.search(r"(?m)^go (\d+\.\d+\.\d+)$", go_mod).group(1)
        lines = [ln for ln in GO_SUMS.read_text(encoding="utf-8").splitlines() if ln and not ln.startswith("#")]
        self.assertEqual(
            sorted(ln.split("  ")[1] for ln in lines),
            sorted(f"go{version}.{suffix}" for suffix in GO_ARCHIVE_SUFFIXES),
        )
        for line in lines:
            self.assertRegex(line, r"^[0-9a-f]{64}  go\S+$")
        self.assertIn("https://go.dev/dl/?mode=json&include=all", GO_SUMS.read_text(encoding="utf-8"))
        self.assertIn(f"go{version},", GO_SUMS.read_text(encoding="utf-8"))
        # The script has no Go version of its own: it reads the one in go.mod
        self.assertNotRegex(SCRIPT.read_text(encoding="utf-8"), r"\b(go)?1\.2\d(\.\d+)?\b")

    def test_go_archive_with_another_checksum_stops_before_unpacking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, _ = self._make_temp_git_repo(tmp)
            marker = tmp / "other-go-ran"
            other_go = tmp / "other-go"
            other_go.write_text(
                f'#!/usr/bin/env bash\ntouch "{_to_bash_path(marker)}"\n', encoding="utf-8", newline="\n"
            )
            other_go.chmod(0o755)
            other = self._make_go_archive(other_go, tmp / "other-archive")
            other_sha = hashlib.sha256(other.read_bytes()).hexdigest()
            no_archive = tmp / "no-archive"
            no_archive.write_bytes(b"not an archive")
            for archive, sha in ((other, other_sha), (no_archive, hashlib.sha256(b"not an archive").hexdigest())):
                with self.subTest(archive=archive.name):
                    out_dir = tmp / f"out-{archive.name}"
                    res = self._build_windows(repo, out_dir, "--go-archive", _to_bash_path(archive))
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("refusing the Go archive", res.stderr)
                    self.assertIn(sha, res.stderr)
                    self.assertIn(self.go_archive_sha, res.stderr)
                    self.assertNotIn("could not unpack", res.stderr)
                    self.assertFalse(marker.exists())
                    self.assertFalse(out_dir.exists())

    def test_go_archive_comes_from_go_dev_without_the_option(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, _ = self._make_temp_git_repo(tmp)
            curl_log = tmp / "curl.log"
            env_extra = {"FAKE_CURL_FILE": _to_bash_path(self.go_archive), "FAKE_CURL_LOG": _to_bash_path(curl_log)}
            res = self._build_windows(repo, tmp / "out", env_extra=env_extra)
            self.assertEqual(res.returncode, 0, res.stderr)
            info = json.loads((tmp / "out" / "build-info.json").read_text(encoding="utf-8"))
            self.assertEqual(info["go_archive"]["sha256"], self.go_archive_sha)
            self.assertEqual(
                curl_log.read_text(encoding="utf-8").splitlines(),
                [f"https://go.dev/dl/{info['go_archive']['name']}"],
            )

            res_offline = self._build_windows(repo, tmp / "out-offline")
            self.assertNotEqual(res_offline.returncode, 0)
            self.assertIn("--go-archive FILE", res_offline.stderr)
            self.assertFalse((tmp / "out-offline").exists())

    def test_go_and_compiler_variables_from_outside_do_not_count(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, _ = self._make_temp_git_repo(tmp)
            marker = tmp / "outside-go-ran"
            outside_go = tmp / "outside" / "bin" / "go"
            outside_go.parent.mkdir(parents=True)
            outside_go.write_text(
                f'#!/usr/bin/env bash\ntouch "{_to_bash_path(marker)}"\n', encoding="utf-8", newline="\n"
            )
            outside_go.chmod(0o755)
            outside = _to_bash_path(tmp / "outside")
            stage = tmp / "stage"
            stage.mkdir()
            env_log = tmp / "go_env_calls.log"
            res = self._build_windows(
                repo,
                tmp / "out",
                "--go-archive", _to_bash_path(self.go_archive),
                env_extra={
                    "GO": f"{outside}/bin/go",
                    "GOROOT": outside,
                    "GOTOOLDIR": f"{outside}/tool",
                    "GOCACHEPROG": f"{outside}/bin/go",
                    "GOFLAGS": "-mod=mod -tags=debug",
                    "GOEXPERIMENT": "outside",
                    "GOCACHE": f"{outside}/cache",
                    "GOPATH": f"{outside}/gopath",
                    "GOMODCACHE": f"{outside}/mod",
                    **{name: f"{outside}/c" for name in (
                        "CC", "CXX", "FC", "AR", "CGO_CFLAGS", "CGO_LDFLAGS", "CGO_LDFLAGS_ALLOW", "PKG_CONFIG",
                        "PKG_CONFIG_PATH", "SDKROOT", "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH",
                        "OBJC_INCLUDE_PATH", "LIBRARY_PATH", "COMPILER_PATH", "CCC_OVERRIDE_OPTIONS", "DEVELOPER_DIR",
                        "TOOLCHAINS",
                    )},
                    "TMPDIR": _to_bash_path(stage),
                    "FAKE_GO_ENV_LOG": str(env_log),
                },
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(marker.exists())
            lines = env_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual([line.split("\t")[0] for line in lines[:5]], ["version", "mod", "mod", "mod", "mod"])
            for line in lines:
                self.assertNotIn("outside", line)
                self.assertNotRegex(line, r"\t(GOROOT|GOTOOLDIR|GOCACHEPROG|GOEXPERIMENT|GOMODCACHE)=")
                env = dict(field.split("=", 1) for field in line.split("\t")[1:])
                self.assertIn(env.get("GOFLAGS", ""), ("", "-mod=readonly"))
                self.assertRegex(env["GOCACHE"], r"/stage/build_desktop_release\.\w+/gocache$")
                self.assertRegex(env["GOPATH"], r"/stage/build_desktop_release\.\w+/gopath$")
            self.assertEqual(list(stage.iterdir()), [], "the stage folder is removed after the build")

    def test_the_number_of_processors_is_a_setting_of_its_own(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, _ = self._make_temp_git_repo(tmp)
            for jobs, want in (("2", "\tGOMAXPROCS=2"), ("", None), ("0", ""), ("2x", "")):
                log = tmp / f"jobs-{jobs}.log"
                res = self._build_windows(
                    repo, tmp / f"out-{jobs}", "--go-archive", _to_bash_path(self.go_archive),
                    env_extra={"A4SX_BUILD_JOBS": jobs, "GOMAXPROCS": "7", "FAKE_GO_ENV_LOG": str(log)},
                )
                if want == "":
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertIn("A4SX_BUILD_JOBS must be a number from 1 up", res.stderr)
                    self.assertFalse(log.exists())
                    continue
                self.assertEqual(res.returncode, 0, res.stderr)
                for line in log.read_text(encoding="utf-8").splitlines():
                    self.assertEqual("\tGOMAXPROCS=" in line, want is not None, line)
                    self.assertTrue(want is None or want in line, line)

    def test_the_embedded_python_runs_with_3_9(self) -> None:
        """macOS's own /usr/bin/python3 is 3.9: nothing newer in the script's embedded Python."""
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertNotRegex(text, r"write_text\([^\n]*newline=")
        blocks = re.findall(r"\"\$PYTHON_BIN\" -c '\n(.*?)'", text, re.S)
        self.assertEqual(len(blocks), text.count("\"$PYTHON_BIN\" -c '"))
        self.assertGreater(len(blocks), 3)
        for block in blocks:
            ast.parse(block, feature_version=(3, 9))

    def test_go_mod_download_and_verify_faults_stop_the_build(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, _ = self._make_temp_git_repo(tmp)
            for sub in ("download", "verify"):
                with self.subTest(go_mod=sub):
                    out_dir = tmp / f"out-{sub}"
                    res = self._build_windows(
                        repo,
                        out_dir,
                        "--go-archive", _to_bash_path(self.go_archive),
                        env_extra={"FAKE_GO_FAIL_MOD": sub},
                    )
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn(f"go mod {sub} failed in", res.stderr)
                    self.assertNotIn("building companion binaries", res.stderr)
                    self.assertFalse(out_dir.exists())

    def test_cli_version_is_the_one_in_amdx_except_in_marked_test_builds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, head_sha = self._make_temp_git_repo(tmp)
            go_args = ("--go-archive", _to_bash_path(self.go_archive))
            for extra in ((), ("--dry-run",)):
                with self.subTest(extra=extra):
                    res = self._build_windows(repo, tmp / "out-other", "--cli-version", "1.0.2", *go_args, *extra)
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("--cli-version 1.0.2 differs from the version in cli/amdx.py (1.0.1)", res.stderr)
                    self.assertFalse((tmp / "out-other").exists())

            res_test = self._build_windows(
                repo, tmp / "out-test", "--cli-version", "1.0.2", "--allow-dirty", *go_args
            )
            self.assertEqual(res_test.returncode, 0, res_test.stderr)
            info = json.loads((tmp / "out-test" / "build-info.json").read_text(encoding="utf-8"))
            self.assertEqual(info["cli_version"], "1.0.2")
            self.assertIs(info["dirty"], True)
            self.assertEqual(info["commit_label"], f"{head_sha}-dirty")


if __name__ == "__main__":
    unittest.main()
