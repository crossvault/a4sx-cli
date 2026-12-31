"""Unit tests for #1691: _project_dir_name UTF-16 code-unit & >200-char Claude Code parity."""
from __future__ import annotations

import pathlib
import unittest

from tests._builders import load_python_module

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(REPO_ROOT / "cli" / "amdx.py", "amdx_cli_g5_1691", cache=False)


def _ref_js_hash_base36(text: str) -> str:
    raw = text.encode("utf-16-le", errors="surrogatepass")
    units = [int.from_bytes(raw[i:i + 2], "little") for i in range(0, len(raw), 2)]
    h = 0
    for u in units:
        h = ((h << 5) - h + u) & 0xFFFFFFFF
    if h >= 0x80000000:
        h -= 0x100000000
    n = abs(h)
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
    if n == 0:
        return "0"
    out = []
    while n:
        n, r = divmod(n, 36)
        out.append(alphabet[r])
    return "".join(reversed(out))


class TestProjectDirName1691(unittest.TestCase):
    def test_ascii_windows_and_empty_paths(self) -> None:
        self.assertEqual(amdx._project_dir_name(""), "")
        self.assertEqual(
            amdx._project_dir_name("/root/projects/shop-site/.claude/worktrees/x"),
            "-root-projects-shop-site--claude-worktrees-x",
        )
        self.assertEqual(amdx._project_dir_name("/a/b.c_d e"), "-a-b-c-d-e")
        self.assertEqual(
            amdx._project_dir_name(r"C:\Users\john doe\source\repos\app"),
            "C--Users-john-doe-source-repos-app",
        )

    def test_bmp_non_ascii_and_lone_surrogate_single_dash(self) -> None:
        self.assertEqual(amdx._project_dir_name("/tmp/café"), "-tmp-caf-")
        self.assertEqual(amdx._project_dir_name("/tmp/中"), "-tmp--")
        self.assertEqual(amdx._project_dir_name("/tmp/\ud800x"), "-tmp--x")
        self.assertEqual(amdx._project_dir_name("/tmp/©\ufe0f"), "-tmp---")
        self.assertEqual(amdx._project_dir_name("/tmp/1\ufe0f⃣"), "-tmp-1--")

    def test_non_bmp_emoji_two_dashes_per_code_point(self) -> None:
        # Single non-BMP emoji = UTF-16 surrogate pair = 2 hyphens
        self.assertEqual(amdx._project_dir_name("/work/🚀"), "-work---")
        self.assertEqual(amdx._project_dir_name("/work/😀🎉"), "-work-----")
        # CJK Extension B (U+20000) is non-BMP
        self.assertEqual(amdx._project_dir_name("/work/\U00020000/a"), "-work----a")
        # Regional indicator flag (2 non-BMP code points) = 4 hyphens
        self.assertEqual(amdx._project_dir_name("/w/\U0001f1e9\U0001f1ea"), "-w-----")
        # ZWJ sequence: non-BMP (2) + BMP ZWJ (1) + non-BMP (2) = 5 hyphens
        self.assertEqual(amdx._project_dir_name("/w/\U0001f468\u200d\U0001f4bb"), "-w------")

    def test_200_utf16_unit_boundary_no_hash(self) -> None:
        p_ascii = "/" + "a" * 199
        self.assertEqual(len(p_ascii), 200)
        self.assertEqual(amdx._project_dir_name(p_ascii), "-" + "a" * 199)

        # 100 emoji = 100 Python code points, 200 UTF-16 code units -> exact cap, no hash
        p_emoji = "\U0001f680" * 100
        self.assertEqual(len(p_emoji), 100)
        self.assertEqual(amdx._project_dir_name(p_emoji), "-" * 200)

    def test_over_200_utf16_units_truncates_and_hashes(self) -> None:
        p_ascii = "/" + "a" * 200
        got = amdx._project_dir_name(p_ascii)
        self.assertEqual(got, f"-{'a' * 199}-{_ref_js_hash_base36(p_ascii)}")
        self.assertLessEqual(len(got), 208)
        self.assertRegex(got, r"^[A-Za-z0-9-]+$")

        # 101 emoji = 101 Python code points, 202 UTF-16 code units -> MUST truncate & hash
        p_emoji = "\U0001f680" * 101
        got_emoji = amdx._project_dir_name(p_emoji)
        self.assertEqual(got_emoji, f"{'-' * 200}-{_ref_js_hash_base36(p_emoji)}")

    def test_over_200_collision_resistance_uses_original_cwd(self) -> None:
        prefix = "/root/" + "x" * 210
        p1 = prefix + "/alpha"
        p2 = prefix + ".alpha"
        p3 = prefix + "/beta"
        r1 = amdx._project_dir_name(p1)
        r2 = amdx._project_dir_name(p2)
        r3 = amdx._project_dir_name(p3)
        # All share the exact 200-char sanitized prefix
        self.assertEqual(r1[:200], r2[:200])
        self.assertEqual(r1[:200], r3[:200])
        # Deterministic and distinct because hash runs over the raw cwd string
        self.assertEqual(r1, amdx._project_dir_name(p1))
        self.assertEqual(len({r1, r2, r3}), 3)

    def test_very_long_path_stays_under_os_component_limit(self) -> None:
        p = "/" + "/".join(["segment"] * 150)
        got = amdx._project_dir_name(p)
        self.assertTrue(got.startswith("-" + "-".join(["segment"] * 25)[:199]))
        self.assertLess(len(got), 210)
        self.assertRegex(got, r"^[A-Za-z0-9-]+$")


if __name__ == "__main__":
    unittest.main()
