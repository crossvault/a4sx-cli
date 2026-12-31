#!/usr/bin/env python3
"""Smoke tests for --companions-dir / --companions-sums in tools/build_desktop_release.sh."""

from __future__ import annotations

import hashlib
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "tools" / "build_desktop_release.sh"
COMPANIONS = ("a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-watchdog.exe")
DARWIN_THIN = (
    "a4sx-darwin-arm64",
    "a4sx-darwin-amd64",
    "a4sx-ipc-proxy-darwin-arm64",
    "a4sx-ipc-proxy-darwin-amd64",
)
DARWIN_UNIVERSAL = (
    "a4sx Mesh.app/Contents/MacOS/a4sx",
    "a4sx Mesh.app/Contents/MacOS/a4sx-ipc-proxy",
)
TEST_COMMIT = "7791f0404251654ad2005df54316eb6728fad6af"


def _bash_exe() -> str:
    if os.name == "nt":
        git_bash = pathlib.Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            return str(git_bash)
    return "bash"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _extract_fn(name: str) -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    m = re.search(
        rf"({re.escape(name)}\(\)\s*\{{.*?\n\}})",
        text,
        flags=re.DOTALL,
    )
    if not m:
        raise AssertionError(f"{name} not found in build_desktop_release.sh")
    return m.group(1)


class TestBuildDesktopReleaseCompanions(unittest.TestCase):
    def _run_stage(
        self,
        src_dir: pathlib.Path,
        sums_file: pathlib.Path,
        dst_dir: pathlib.Path,
        names: tuple[str, ...] = COMPANIONS,
    ) -> subprocess.CompletedProcess[str]:
        fn_src = _extract_fn("stage_and_verify_companions")
        wrapper = (
            "set -euo pipefail\n"
            "PROG=test\n"
            f'PYTHON_BIN="{sys.executable.replace(chr(92), "/")}"\n'
            'die() { echo "$PROG: $*" >&2; exit 1; }\n'
            + fn_src
            + "\n"
            + f'stage_and_verify_companions "{src_dir.as_posix()}" "{sums_file.as_posix()}" "{dst_dir.as_posix()}" '
            + " ".join(names)
            + "\n"
        )
        return subprocess.run(
            [_bash_exe(), "-c", wrapper],
            capture_output=True,
            text=True,
        )

    def _run_verify_universal(
        self,
        sums_file: pathlib.Path,
        specs: list[tuple[str, pathlib.Path]],
    ) -> subprocess.CompletedProcess[str]:
        fn_src = _extract_fn("verify_expected_sums")
        quoted = " ".join(f'"{label}={path.as_posix()}"' for label, path in specs)
        wrapper = (
            "set -euo pipefail\n"
            "PROG=test\n"
            f'PYTHON_BIN="{sys.executable.replace(chr(92), "/")}"\n'
            'die() { echo "$PROG: $*" >&2; exit 1; }\n'
            + fn_src
            + "\n"
            + f'verify_expected_sums "{sums_file.as_posix()}" {quoted}\n'
        )
        return subprocess.run(
            [_bash_exe(), "-c", wrapper],
            capture_output=True,
            text=True,
        )

    def _make_fixtures(
        self, tmp: pathlib.Path, names: tuple[str, ...] = COMPANIONS
    ) -> tuple[pathlib.Path, pathlib.Path, dict[str, bytes]]:
        src = tmp / "src"
        src.mkdir()
        payloads = {
            name: f"synthetic-binary-{name}-payload\n".encode("utf-8")
            for name in names
        }
        lines = []
        for name, data in payloads.items():
            (src / name).write_bytes(data)
            lines.append(f"{_sha256(data)}  {name}")
        sums = tmp / "companions.sha256"
        sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return src, sums, payloads

    def test_right_sums_copies_byte_for_byte(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            src, sums, payloads = self._make_fixtures(tmp)
            dst = tmp / "dst"
            res = self._run_stage(src, sums, dst)
            self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
            for name, expected_bytes in payloads.items():
                copied = dst / name
                self.assertTrue(copied.is_file(), f"missing copied file: {name}")
                self.assertEqual(copied.read_bytes(), expected_bytes)

    def test_wrong_sum_fails_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            src, sums, _ = self._make_fixtures(tmp)
            # Corrupt one byte in a4sx-watchdog.exe after writing sums.
            wd = src / "a4sx-watchdog.exe"
            wd.write_bytes(wd.read_bytes() + b"TAMPERED")
            dst = tmp / "dst"
            res = self._run_stage(src, sums, dst)
            self.assertNotEqual(res.returncode, 0, "expected non-zero exit on SHA-256 mismatch")
            self.assertIn("SHA-256 mismatch", res.stderr)

    def test_missing_file_fails_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            src, sums, _ = self._make_fixtures(tmp)
            (src / "a4sx-ipc-proxy.exe").unlink()
            dst = tmp / "dst"
            res = self._run_stage(src, sums, dst)
            self.assertNotEqual(res.returncode, 0, "expected non-zero exit on missing companion")
            self.assertIn("missing or non-regular companion binary", res.stderr)

    def test_companions_dir_requires_sums(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            src, _, _ = self._make_fixtures(tmp)
            res = subprocess.run(
                [
                    _bash_exe(),
                    str(SCRIPT),
                    "--target",
                    "windows-x64",
                    "--version",
                    "0.1.8-beta",
                    "--cli-version",
                    "1.0.7",
                    "--companions-dir",
                    str(src),
                    "--dry-run",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("--companions-dir requires --companions-sums", res.stderr)

    def test_companions_dir_requires_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            src, sums, _ = self._make_fixtures(tmp)
            res = subprocess.run(
                [
                    _bash_exe(),
                    str(SCRIPT),
                    "--target",
                    "windows-x64",
                    "--version",
                    "0.1.8-beta",
                    "--cli-version",
                    "1.0.7",
                    "--companions-dir",
                    str(src),
                    "--companions-sums",
                    str(sums),
                    "--dry-run",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("--companions-dir requires --companions-commit", res.stderr)

    def test_darwin_dry_run_with_companions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            src, sums, _ = self._make_fixtures(tmp, DARWIN_THIN)
            res = subprocess.run(
                [
                    _bash_exe(),
                    str(SCRIPT),
                    "--target",
                    "darwin-universal",
                    "--unsigned",
                    "--version",
                    "0.1.8-beta",
                    "--cli-version",
                    "1.0.7",
                    "--companions-dir",
                    str(src),
                    "--companions-sums",
                    str(sums),
                    "--companions-commit",
                    TEST_COMMIT,
                    "--dry-run",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
            self.assertIn("Copy prebuilt single-arch companion binaries", res.stdout)
            self.assertIn("Verify universal companion binaries", res.stdout)
            self.assertNotIn("tools/build_ipc_proxy_go.sh", res.stdout)

    def test_darwin_thin_right_sums_copies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            src, sums, payloads = self._make_fixtures(tmp, DARWIN_THIN)
            dst = tmp / "dst"
            res = self._run_stage(src, sums, dst, DARWIN_THIN)
            self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
            for name, expected_bytes in payloads.items():
                self.assertEqual((dst / name).read_bytes(), expected_bytes)

    def test_darwin_thin_wrong_sum_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            src, sums, _ = self._make_fixtures(tmp, DARWIN_THIN)
            p = src / "a4sx-darwin-arm64"
            p.write_bytes(p.read_bytes() + b"TAMPERED")
            res = self._run_stage(src, sums, tmp / "dst", DARWIN_THIN)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("SHA-256 mismatch", res.stderr)

    def test_darwin_thin_missing_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            src, sums, _ = self._make_fixtures(tmp, DARWIN_THIN)
            (src / "a4sx-ipc-proxy-darwin-amd64").unlink()
            res = self._run_stage(src, sums, tmp / "dst", DARWIN_THIN)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("missing or non-regular companion binary", res.stderr)

    def test_darwin_universal_sums_right_wrong_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            macos_dir = tmp / "a4sx Mesh.app" / "Contents" / "MacOS"
            macos_dir.mkdir(parents=True)
            f_cli = macos_dir / "a4sx"
            f_proxy = macos_dir / "a4sx-ipc-proxy"
            d_cli = b"universal-a4sx-bytes\n"
            d_proxy = b"universal-proxy-bytes\n"
            f_cli.write_bytes(d_cli)
            f_proxy.write_bytes(d_proxy)

            sums_ok = tmp / "ok.sha256"
            sums_ok.write_text(
                f"{_sha256(d_cli)}  {DARWIN_UNIVERSAL[0]}\n"
                f"{_sha256(d_proxy)}  {DARWIN_UNIVERSAL[1]}\n",
                encoding="utf-8",
            )
            specs = [(DARWIN_UNIVERSAL[0], f_cli), (DARWIN_UNIVERSAL[1], f_proxy)]

            # Right sums -> pass
            res_ok = self._run_verify_universal(sums_ok, specs)
            self.assertEqual(res_ok.returncode, 0, f"stderr={res_ok.stderr}")

            # One missing entry in sums -> fail
            sums_missing = tmp / "missing.sha256"
            sums_missing.write_text(
                f"{_sha256(d_cli)}  {DARWIN_UNIVERSAL[0]}\n",
                encoding="utf-8",
            )
            res_miss = self._run_verify_universal(sums_missing, specs)
            self.assertNotEqual(res_miss.returncode, 0)
            self.assertIn("missing SHA-256 entry", res_miss.stderr)

            # One wrong byte -> fail
            f_proxy.write_bytes(d_proxy + b"X")
            res_bad = self._run_verify_universal(sums_ok, specs)
            self.assertNotEqual(res_bad.returncode, 0)
            self.assertIn("SHA-256 mismatch", res_bad.stderr)


if __name__ == "__main__":
    unittest.main()
