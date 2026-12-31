"""Tests for tools/check_desktop_release_binary.py (unit + real compiled prod vs testkeys binaries)."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCANNER = REPO_ROOT / "tools" / "check_desktop_release_binary.py"
UI_SPIKE_DIR = REPO_ROOT / "ipcproxy-go" / "ui-spike"


def _run_scanner(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCANNER), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class TestCheckDesktopReleaseBinary(unittest.TestCase):
    def test_clean_binary_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "clean.bin"
            bin_path.write_bytes(b"\x00\x01a4sx-mesh-release-0.1.3-beta\x00https://session-exchange.com\x00")
            res = _run_scanner(str(bin_path))
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("OK:", res.stdout)

    def test_default_forbidden_markers_detected(self) -> None:
        markers = (
            "TestDesktopFeedURL",
            "TestDesktopFeedHost",
            "TestDesktopTrustKeyJSON",
            "TestDesktopTrustKeyPath",
            "TestDesktopCACertPEM",
            "TestDesktopCAPath",
            "a4sx_testkeys",
            "127.0.0.1:18443",
            "localhost:18443",
            "FRONTEND_DEVSERVER_URL",
            "WAILS_MCP_PORT",
            "WAILS_SERVER_PORT",
        )
        with tempfile.TemporaryDirectory() as td:
            for idx, marker in enumerate(markers):
                with self.subTest(marker=marker):
                    bin_path = Path(td) / f"dirty-{idx}.bin"
                    bin_path.write_bytes(b"\x00prefix\x00" + marker.encode("utf-8") + b"\x00suffix\x00")
                    res = _run_scanner(str(bin_path))
                    self.assertEqual(res.returncode, 1)
                    self.assertIn("FAIL:", res.stderr)
                    self.assertIn("offset 8 (0x8)", res.stderr)

    def test_custom_forbidden_token_and_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            key_file = tmp_path / "test_key.pem"
            key_body = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestkey12345"
            key_file.write_text(f"-----BEGIN PUBLIC KEY-----\n{key_body}\n-----END PUBLIC KEY-----\n", encoding="utf-8")

            clean_bin = tmp_path / "clean.bin"
            clean_bin.write_bytes(b"prod-binary-content")
            res_ok = _run_scanner(
                "--forbidden-token", "SECRET_FEED_TOKEN", "--forbidden-file", str(key_file), str(clean_bin)
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)

            tok_bin = tmp_path / "tok.bin"
            tok_bin.write_bytes(b"xxSECRET_FEED_TOKENyy")
            res_tok = _run_scanner("--forbidden-token", "SECRET_FEED_TOKEN", str(tok_bin))
            self.assertEqual(res_tok.returncode, 1)
            self.assertIn("SECRET_FEED_TOKEN", res_tok.stderr)

            key_bin = tmp_path / "key.bin"
            key_bin.write_bytes(b"header" + key_body.encode("utf-8") + b"footer")
            res_key = _run_scanner("--forbidden-file", str(key_file), str(key_bin))
            self.assertEqual(res_key.returncode, 1)
            self.assertIn("test_key.pem", res_key.stderr)

    def test_missing_binary_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = _run_scanner(str(Path(td) / "does-not-exist.exe"))
            self.assertEqual(res.returncode, 2)
            self.assertIn("not found", res.stderr)

    def test_real_compiled_prod_passes_and_testkeys_fails(self) -> None:
        from tests._go import go_tool

        go_bin = go_tool()
        if not go_bin:
            self.skipTest("go toolchain not available on PATH")

        env = os.environ.copy()
        env["GOOS"] = "windows"
        env["GOARCH"] = "amd64"
        env["CGO_ENABLED"] = "0"

        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            prod_exe = tmp_path / "a4sx-mesh-prod.exe"
            dev_exe = tmp_path / "a4sx-mesh-dev.exe"
            tk_exe = tmp_path / "a4sx-mesh-testkeys.exe"

            r_prod = subprocess.run(
                [go_bin, "build", "-tags", "production", "-o", str(prod_exe), "."],
                cwd=str(UI_SPIKE_DIR),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_prod.returncode, 0, f"prod build failed:\n{r_prod.stdout}\n{r_prod.stderr}")

            r_dev = subprocess.run(
                [go_bin, "build", "-o", str(dev_exe), "."],
                cwd=str(UI_SPIKE_DIR),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_dev.returncode, 0, f"dev build failed:\n{r_dev.stdout}\n{r_dev.stderr}")

            r_tk = subprocess.run(
                [
                    go_bin,
                    "build",
                    "-tags",
                    "production a4sx_testkeys",
                    "-ldflags",
                    "-X github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status.TestDesktopFeedURL=https://127.0.0.1:18443",
                    "-o",
                    str(tk_exe),
                    ".",
                ],
                cwd=str(UI_SPIKE_DIR),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_tk.returncode, 0, f"testkeys build failed:\n{r_tk.stdout}\n{r_tk.stderr}")

            scan_prod = _run_scanner(str(prod_exe))
            self.assertEqual(
                scan_prod.returncode,
                0,
                f"real -tags production binary MUST pass scanner:\n{scan_prod.stdout}\n{scan_prod.stderr}",
            )

            scan_dev = _run_scanner(str(dev_exe))
            self.assertEqual(
                scan_dev.returncode,
                1,
                f"real untagged dev build MUST fail scanner:\n{scan_dev.stdout}\n{scan_dev.stderr}",
            )
            self.assertIn("FRONTEND_DEVSERVER_URL", scan_dev.stderr)

            scan_tk = _run_scanner(str(tk_exe))
            self.assertEqual(
                scan_tk.returncode,
                1,
                f"real -tags a4sx_testkeys binary MUST fail scanner:\n{scan_tk.stdout}\n{scan_tk.stderr}",
            )
            self.assertIn("TestDesktopFeedURL", scan_tk.stderr)
            self.assertIn("127.0.0.1:18443", scan_tk.stderr)

    def test_verify_bundled_dir_windows_and_linux_matching_package_passes(self) -> None:
        for plat, names in (
            ("windows", ("a4sx-mesh.exe", "a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-watchdog.exe")),
            ("linux", ("a4sx-mesh", "a4sx", "a4sx-ipc-proxy", "a4sx-watchdog")),
        ):
            with self.subTest(plat=plat), tempfile.TemporaryDirectory() as td:
                d = Path(td)
                app_name, cli_name, proxy_name, wd_name = names
                wd_bytes = f"{plat}-watchdog-payload-1.0.1".encode("utf-8")
                wd_sha = hashlib.sha256(wd_bytes).hexdigest().encode("ascii")
                cli_bytes = f"{plat}-cli-payload-1.0.1".encode("utf-8")
                if plat == "windows":
                    cli_bytes += b"\x00" + wd_sha + b"\x00"
                proxy_bytes = f"{plat}-proxy-payload-1.0.1".encode("utf-8")
                (d / cli_name).write_bytes(cli_bytes)
                (d / proxy_name).write_bytes(proxy_bytes)
                (d / wd_name).write_bytes(wd_bytes)
                digests = [hashlib.sha256(b).hexdigest().encode("ascii") for b in (cli_bytes, proxy_bytes, wd_bytes)]
                (d / app_name).write_bytes(b"\x00header\x00" + b"\x00".join(digests) + b"\x00footer\x00")

                res = _run_scanner("--verify-bundled-dir", str(d))
                self.assertEqual(res.returncode, 0, f"expected PASS for {plat}:\n{res.stdout}\n{res.stderr}")
                self.assertIn("OK:", res.stdout)

    def test_verify_bundled_dir_windows_watchdog_pin_missing_and_mismatch_fail(self) -> None:
        for mode in ("missing", "mismatch"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                d = Path(td)
                wd_bytes = b"genuine-watchdog-1.0.1"
                if mode == "missing":
                    cli_bytes = b"a4sx-without-expected-watchdog-sha256"
                else:
                    wrong_sha = hashlib.sha256(b"different-watchdog-binary").hexdigest().encode("ascii")
                    cli_bytes = b"a4sx-with-wrong-pin\x00" + wrong_sha + b"\x00"
                proxy_bytes = b"genuine-proxy-1.0.1"
                (d / "a4sx.exe").write_bytes(cli_bytes)
                (d / "a4sx-ipc-proxy.exe").write_bytes(proxy_bytes)
                (d / "a4sx-watchdog.exe").write_bytes(wd_bytes)
                digests = [hashlib.sha256(b).hexdigest().encode("ascii") for b in (cli_bytes, proxy_bytes, wd_bytes)]
                (d / "a4sx-mesh.exe").write_bytes(b"\x00" + b"\x00".join(digests) + b"\x00")

                res = _run_scanner("--verify-bundled-dir", str(d))
                self.assertEqual(res.returncode, 1, f"expected FAIL for {mode}:\n{res.stdout}\n{res.stderr}")
                self.assertIn("expectedWatchdogSHA256", res.stderr)
                self.assertIn("a4sx.exe", res.stderr)
                self.assertIn("a4sx-watchdog.exe", res.stderr)

    def test_verify_bundled_dir_forbidden_marker_in_companion_fails(self) -> None:
        cases = (
            ("a4sx.exe", "FRONTEND_DEVSERVER_URL"),
            ("a4sx-ipc-proxy.exe", "WAILS_MCP_PORT"),
            ("a4sx-watchdog.exe", "TestDesktopFeedURL"),
        )
        for target_comp, marker in cases:
            with self.subTest(companion=target_comp, marker=marker), tempfile.TemporaryDirectory() as td:
                d = Path(td)
                wd_bytes = b"genuine-watchdog-1.0.1"
                if target_comp == "a4sx-watchdog.exe":
                    wd_bytes += b"\x00" + marker.encode("utf-8") + b"\x00"
                wd_sha = hashlib.sha256(wd_bytes).hexdigest().encode("ascii")
                cli_bytes = b"genuine-cli-1.0.1\x00" + wd_sha + b"\x00"
                if target_comp == "a4sx.exe":
                    cli_bytes += marker.encode("utf-8") + b"\x00"
                proxy_bytes = b"genuine-proxy-1.0.1"
                if target_comp == "a4sx-ipc-proxy.exe":
                    proxy_bytes += b"\x00" + marker.encode("utf-8") + b"\x00"

                (d / "a4sx.exe").write_bytes(cli_bytes)
                (d / "a4sx-ipc-proxy.exe").write_bytes(proxy_bytes)
                (d / "a4sx-watchdog.exe").write_bytes(wd_bytes)
                digests = [hashlib.sha256(b).hexdigest().encode("ascii") for b in (cli_bytes, proxy_bytes, wd_bytes)]
                (d / "a4sx-mesh.exe").write_bytes(b"\x00" + b"\x00".join(digests) + b"\x00")

                res = _run_scanner("--verify-bundled-dir", str(d))
                self.assertEqual(res.returncode, 1, f"expected FAIL when {target_comp} has {marker}:\n{res.stdout}\n{res.stderr}")
                self.assertIn(f"{target_comp}: forbidden marker", res.stderr)
                self.assertIn(marker, res.stderr)

    def test_verify_bundled_dir_mismatched_sibling_sha256_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            cli_bytes = b"genuine-cli"
            proxy_bytes = b"genuine-proxy"
            wd_bytes = b"genuine-watchdog"
            digests = [hashlib.sha256(b).hexdigest().encode("ascii") for b in (cli_bytes, proxy_bytes, wd_bytes)]
            (d / "a4sx-mesh.exe").write_bytes(b"\x00" + b"\x00".join(digests) + b"\x00")
            (d / "a4sx.exe").write_bytes(b"TAMPERED-CLI")
            (d / "a4sx-ipc-proxy.exe").write_bytes(proxy_bytes)
            (d / "a4sx-watchdog.exe").write_bytes(wd_bytes)

            res = _run_scanner("--verify-bundled-dir", str(d))
            self.assertEqual(res.returncode, 1)
            self.assertIn("FAIL:", res.stderr)
            self.assertIn("a4sx.exe", res.stderr)

    def test_verify_bundled_dir_missing_stamped_sha256_dev_build_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "a4sx-mesh.exe").write_bytes(b"dev-build-without-any-stamped-pins")
            (d / "a4sx.exe").write_bytes(b"cli")
            (d / "a4sx-ipc-proxy.exe").write_bytes(b"proxy")
            (d / "a4sx-watchdog.exe").write_bytes(b"watchdog")

            res = _run_scanner("--verify-bundled-dir", str(d))
            self.assertEqual(res.returncode, 1)
            self.assertIn("a4sx.exe", res.stderr)
            self.assertIn("a4sx-ipc-proxy.exe", res.stderr)
            self.assertIn("a4sx-watchdog.exe", res.stderr)

    def test_verify_bundled_dir_stray_top_level_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            wd_bytes = b"wd-ok"
            cli_bytes = b"cli-ok\x00" + hashlib.sha256(wd_bytes).hexdigest().encode("ascii") + b"\x00"
            proxy_bytes = b"proxy-ok"
            digests = [hashlib.sha256(b).hexdigest().encode("ascii") for b in (cli_bytes, proxy_bytes, wd_bytes)]
            (d / "a4sx-mesh.exe").write_bytes(b"\x00" + b"\x00".join(digests) + b"\x00")
            (d / "a4sx.exe").write_bytes(cli_bytes)
            (d / "a4sx-ipc-proxy.exe").write_bytes(proxy_bytes)
            (d / "a4sx-watchdog.exe").write_bytes(wd_bytes)
            (d / "README.txt").write_text("stray file\n", encoding="utf-8")

            res = _run_scanner("--verify-bundled-dir", str(d))
            self.assertEqual(res.returncode, 1)
            self.assertIn("unexpected top-level file", res.stderr)
            self.assertIn("README.txt", res.stderr)

    def test_verify_bundled_dir_real_compiled_ldflags_passes_and_dev_fails(self) -> None:
        from tests._go import go_tool

        go_bin = go_tool()
        if not go_bin:
            self.skipTest("go toolchain not available on PATH")

        env = os.environ.copy()
        env["GOOS"] = "windows"
        env["GOARCH"] = "amd64"
        env["CGO_ENABLED"] = "0"

        with tempfile.TemporaryDirectory() as td:
            pkg_dir = Path(td) / "pkg"
            pkg_dir.mkdir()
            wd_bytes = b"compiled-test-watchdog-1.0.1"
            wd_sha = hashlib.sha256(wd_bytes).hexdigest()
            cli_bytes = b"compiled-test-a4sx-1.0.1\x00" + wd_sha.encode("ascii") + b"\x00"
            proxy_bytes = b"compiled-test-proxy-1.0.1"
            (pkg_dir / "a4sx.exe").write_bytes(cli_bytes)
            (pkg_dir / "a4sx-ipc-proxy.exe").write_bytes(proxy_bytes)
            (pkg_dir / "a4sx-watchdog.exe").write_bytes(wd_bytes)

            cli_sha = hashlib.sha256(cli_bytes).hexdigest()
            proxy_sha = hashlib.sha256(proxy_bytes).hexdigest()
            status_pkg = "github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
            ldflags = (
                f"-X {status_pkg}.BundledCLISHA256={cli_sha} "
                f"-X {status_pkg}.BundledProxySHA256={proxy_sha} "
                f"-X {status_pkg}.BundledWatchdogSHA256={wd_sha}"
            )
            app_exe = pkg_dir / "a4sx-mesh.exe"
            r_pinned = subprocess.run(
                [go_bin, "build", "-tags", "production", "-ldflags", ldflags, "-o", str(app_exe), "."],
                cwd=str(UI_SPIKE_DIR),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_pinned.returncode, 0, f"pinned build failed:\n{r_pinned.stdout}\n{r_pinned.stderr}")

            res_ok = _run_scanner("--verify-bundled-dir", str(pkg_dir))
            self.assertEqual(res_ok.returncode, 0, f"real pinned prod build MUST pass:\n{res_ok.stdout}\n{res_ok.stderr}")

            # Rebuild with pins but WITHOUT -tags production -> MUST FAIL on dev marker.
            r_untagged = subprocess.run(
                [go_bin, "build", "-ldflags", ldflags, "-o", str(app_exe), "."],
                cwd=str(UI_SPIKE_DIR),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_untagged.returncode, 0, f"untagged build failed:\n{r_untagged.stdout}\n{r_untagged.stderr}")

            res_untagged = _run_scanner("--verify-bundled-dir", str(pkg_dir))
            self.assertEqual(
                res_untagged.returncode,
                1,
                f"untagged build without -tags production MUST fail:\n{res_untagged.stdout}\n{res_untagged.stderr}",
            )
            self.assertIn("FRONTEND_DEVSERVER_URL", res_untagged.stderr)

            # Rebuild with -tags production but without -ldflags (dev pins) -> MUST FAIL.
            r_dev = subprocess.run(
                [go_bin, "build", "-tags", "production", "-o", str(app_exe), "."],
                cwd=str(UI_SPIKE_DIR),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_dev.returncode, 0, f"dev build failed:\n{r_dev.stdout}\n{r_dev.stderr}")

            res_dev = _run_scanner("--verify-bundled-dir", str(pkg_dir))
            self.assertEqual(res_dev.returncode, 1, f"dev build without pins MUST fail:\n{res_dev.stdout}\n{res_dev.stderr}")
            self.assertIn("bundled SHA-256 pin mismatch", res_dev.stderr)

    def test_verify_bundled_dir_real_compiled_a4sx_watchdog_pin(self) -> None:
        from tests._go import go_tool

        go_bin = go_tool()
        if not go_bin:
            self.skipTest("go toolchain not available on PATH")

        env = os.environ.copy()
        env["GOOS"] = "windows"
        env["GOARCH"] = "amd64"
        env["CGO_ENABLED"] = "0"
        ipcproxy_dir = REPO_ROOT / "ipcproxy-go"

        with tempfile.TemporaryDirectory() as td:
            pkg_dir = Path(td) / "pkg"
            pkg_dir.mkdir()
            wd_bytes = b"compiled-watchdog-fixture-1.0.1"
            proxy_bytes = b"compiled-proxy-fixture-1.0.1"
            (pkg_dir / "a4sx-watchdog.exe").write_bytes(wd_bytes)
            (pkg_dir / "a4sx-ipc-proxy.exe").write_bytes(proxy_bytes)
            wd_sha = hashlib.sha256(wd_bytes).hexdigest()
            proxy_sha = hashlib.sha256(proxy_bytes).hexdigest()

            cli_exe = pkg_dir / "a4sx.exe"
            install_pkg = "github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
            r_stamped = subprocess.run(
                [
                    go_bin,
                    "build",
                    "-ldflags",
                    f"-s -w -X {install_pkg}.expectedWatchdogSHA256={wd_sha}",
                    "-o",
                    str(cli_exe),
                    "./cmd/a4sx",
                ],
                cwd=str(ipcproxy_dir),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_stamped.returncode, 0, f"a4sx stamped build failed:\n{r_stamped.stdout}\n{r_stamped.stderr}")

            cli_sha = hashlib.sha256(cli_exe.read_bytes()).hexdigest()
            (pkg_dir / "a4sx-mesh.exe").write_bytes(
                b"\x00" + cli_sha.encode("ascii") + b"\x00" + proxy_sha.encode("ascii") + b"\x00" + wd_sha.encode("ascii") + b"\x00"
            )
            res_ok = _run_scanner("--verify-bundled-dir", str(pkg_dir))
            self.assertEqual(res_ok.returncode, 0, f"stamped a4sx.exe MUST pass:\n{res_ok.stdout}\n{res_ok.stderr}")

            # Rebuild a4sx.exe without expectedWatchdogSHA256 -> MUST FAIL.
            r_unstamped = subprocess.run(
                [go_bin, "build", "-ldflags", "-s -w", "-o", str(cli_exe), "./cmd/a4sx"],
                cwd=str(ipcproxy_dir),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                r_unstamped.returncode,
                0,
                f"a4sx unstamped build failed:\n{r_unstamped.stdout}\n{r_unstamped.stderr}",
            )
            cli_sha2 = hashlib.sha256(cli_exe.read_bytes()).hexdigest()
            (pkg_dir / "a4sx-mesh.exe").write_bytes(
                b"\x00" + cli_sha2.encode("ascii") + b"\x00" + proxy_sha.encode("ascii") + b"\x00" + wd_sha.encode("ascii") + b"\x00"
            )
            res_fail = _run_scanner("--verify-bundled-dir", str(pkg_dir))
            self.assertEqual(res_fail.returncode, 1, f"unstamped a4sx.exe MUST fail:\n{res_fail.stdout}\n{res_fail.stderr}")
            self.assertIn("expectedWatchdogSHA256", res_fail.stderr)


if __name__ == "__main__":
    unittest.main()
