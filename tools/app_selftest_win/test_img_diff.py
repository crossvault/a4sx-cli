#!/usr/bin/env python3
"""Unit tests for tools/app_selftest_win/img_diff.py."""

from __future__ import annotations

import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

import img_diff


def _solid_rgba(w: int, h: int, color: tuple[int, int, int, int]) -> bytearray:
    buf = bytearray(w * h * 4)
    r, g, b, a = color
    for i in range(0, len(buf), 4):
        buf[i : i + 4] = bytes((r, g, b, a))
    return buf


def _draw_rect(buf: bytearray, w: int, x0: int, y0: int, x1: int, y1: int, color: tuple[int, int, int, int]) -> None:
    r, g, b, a = color
    for y in range(y0, y1):
        for x in range(x0, x1):
            i = (y * w + x) * 4
            buf[i : i + 4] = bytes((r, g, b, a))


def _write_rgb_filtered_png(path: Path, w: int, h: int, rgb_rows: list[bytes], filter_types: list[int]) -> None:
    raw = bytearray()
    for y in range(h):
        ft = filter_types[y]
        row = rgb_rows[y]
        prev = rgb_rows[y - 1] if y > 0 else bytes(w * 3)
        raw.append(ft)
        for i in range(len(row)):
            left = row[i - 3] if i >= 3 else 0
            up = prev[i]
            ul = prev[i - 3] if i >= 3 else 0
            if ft == 0:
                val = row[i]
            elif ft == 1:
                val = (row[i] - left) & 0xFF
            elif ft == 2:
                val = (row[i] - up) & 0xFF
            elif ft == 3:
                val = (row[i] - ((left + up) >> 1)) & 0xFF
            elif ft == 4:
                val = (row[i] - img_diff._paeth(left, up, ul)) & 0xFF
            else:
                raise ValueError(ft)
            raw.append(val)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    data = (
        img_diff.PNG_SIG
        + img_diff._chunk(b"IHDR", ihdr)
        + img_diff._chunk(b"IDAT", zlib.compress(bytes(raw)))
        + img_diff._chunk(b"IEND", b"")
    )
    path.write_bytes(data)


class TestImgDiff(unittest.TestCase):
    def test_decode_all_png_filters_rgb(self) -> None:
        w, h = 8, 5
        rows = [
            bytes(((x * 29 + y * 53) & 0xFF) for x in range(w) for _ in range(3))
            for y in range(h)
        ]
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "filtered.png"
            _write_rgb_filtered_png(p, w, h, rows, [0, 1, 2, 3, 4])
            rw, rh, rgba = img_diff.read_png_rgba(p)
            self.assertEqual((rw, rh), (w, h))
            for y in range(h):
                for x in range(w):
                    si = x * 3
                    di = (y * w + x) * 4
                    self.assertEqual(rgba[di : di + 4], rows[y][si : si + 3] + b"\xff")

    def test_identical_images_pass_with_zero_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            img = _solid_rgba(40, 30, (231, 237, 244, 255))
            _draw_rect(img, 40, 4, 4, 16, 12, (20, 90, 200, 255))
            base = d / "base.png"
            act = d / "act.png"
            img_diff.write_png_rgba(base, 40, 30, bytes(img))
            img_diff.write_png_rgba(act, 40, 30, bytes(img))
            res = img_diff.compare_pngs(base, act)
            self.assertEqual(res["status"], "pass")
            self.assertEqual(res["diff_pixels"], 0)
            self.assertEqual(res["diff_ratio"], 0.0)
            self.assertEqual(res["perceptual_diff"], 0.0)

    def test_jitter_within_tolerance_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            img1 = _solid_rgba(40, 30, (100, 120, 140, 255))
            img2 = _solid_rgba(40, 30, (105, 118, 143, 255))
            base = d / "base.png"
            act = d / "act.png"
            img_diff.write_png_rgba(base, 40, 30, bytes(img1))
            img_diff.write_png_rgba(act, 40, 30, bytes(img2))
            res = img_diff.compare_pngs(base, act, channel_tolerance=12, max_diff_ratio=0.005, max_perceptual_diff=5.0)
            self.assertEqual(res["status"], "pass")
            self.assertEqual(res["diff_pixels"], 0)

    def test_missing_or_broken_button_patch_fails_and_writes_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            base_buf = _solid_rgba(80, 60, (240, 244, 248, 255))
            _draw_rect(base_buf, 80, 10, 10, 40, 26, (25, 115, 232, 255))  # intact primary button
            act_buf = _solid_rgba(80, 60, (240, 244, 248, 255))  # button missing!
            base = d / "base.png"
            act = d / "act.png"
            diff = d / "diff.png"
            img_diff.write_png_rgba(base, 80, 60, bytes(base_buf))
            img_diff.write_png_rgba(act, 80, 60, bytes(act_buf))
            res = img_diff.compare_pngs(base, act, diff_out_path=diff)
            self.assertEqual(res["status"], "fail")
            self.assertEqual(res["diff_pixels"], 30 * 16)
            self.assertEqual(res["changed_bbox"], [10, 10, 39, 25])
            self.assertTrue(diff.is_file())

    def test_dimension_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            base = d / "base.png"
            act = d / "act.png"
            img_diff.write_png_rgba(base, 20, 20, bytes(_solid_rgba(20, 20, (0, 0, 0, 255))))
            img_diff.write_png_rgba(act, 24, 20, bytes(_solid_rgba(24, 20, (0, 0, 0, 255))))
            res = img_diff.compare_pngs(base, act)
            self.assertEqual(res["status"], "fail")
            self.assertIn("dimensions mismatch", res["reason"])

    def test_report_generation_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "out"
            base = root / "base"
            out.mkdir()
            base.mkdir()
            img = bytes(_solid_rgba(40, 30, (230, 236, 244, 255)))
            img_diff.write_png_rgba(out / "view-home.png", 40, 30, img)

            meta = {
                "app_exe": "a4sx-mesh.exe",
                "duration_seconds": 12.3,
                "steps": [
                    {
                        "slug": "view-home",
                        "screenshot": "view-home.png",
                        "walkthrough_status": "pass",
                        "uia_total": 10,
                        "uia_missing": 0,
                        "note": "ok",
                    }
                ],
                "failures": [],
            }
            meta_p = out / "walkthrough.json"
            meta_p.write_text(json.dumps(meta), encoding="utf-8")

            rc = img_diff.run_report(out, base, True, meta_p, 12, 0.005, 2.0)
            self.assertEqual(rc, 0)
            self.assertTrue((base / "view-home.png").is_file())
            self.assertTrue((out / "diff-report.md").is_file())
            self.assertTrue((out / "diff-report.html").is_file())

            # Compare clean -> PASS
            rc = img_diff.run_report(out, base, False, meta_p, 12, 0.005, 2.0)
            self.assertEqual(rc, 0)
            self.assertIn("PASS", (out / "diff-report.md").read_text(encoding="utf-8"))

            # Missing UIA name -> FAIL even if image matches
            meta["steps"][0]["uia_missing"] = 1
            meta["steps"][0]["uia_missing_details"] = ["Button (AutoId=home-new-cell)"]
            meta_p.write_text(json.dumps(meta), encoding="utf-8")
            rc = img_diff.run_report(out, base, False, meta_p, 12, 0.005, 2.0)
            self.assertEqual(rc, 1)
            self.assertIn("FAIL", (out / "diff-report.html").read_text(encoding="utf-8"))

    def test_skip_visual_keyboard_steps_pass_without_png(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "out"
            base = root / "base"
            out.mkdir()
            base.mkdir()
            img_diff.write_png_rgba(out / "1240x800-view-home.png", 32, 24, bytes(_solid_rgba(32, 24, (230, 236, 244, 255))))
            meta = {
                "app_exe": "a4sx-mesh.exe",
                "duration_seconds": 8.5,
                "window_sizes": ["1240x800"],
                "check_keyboard": True,
                "steps": [
                    {
                        "slug": "1240x800-view-home",
                        "screenshot": "1240x800-view-home.png",
                        "walkthrough_status": "pass",
                        "uia_total": 5,
                        "uia_missing": 0,
                        "clipped_count": 0,
                    },
                    {
                        "slug": "1240x800-keyboard-home",
                        "screenshot": "",
                        "skip_visual": True,
                        "visual_skip_reason": "non-visual check",
                        "walkthrough_status": "pass",
                        "uia_total": 5,
                        "uia_missing": 0,
                        "clipped_count": 0,
                        "note": "10 Tabs visited 6 distinct controls",
                    },
                ],
                "failures": [],
            }
            meta_p = out / "walkthrough.json"
            meta_p.write_text(json.dumps(meta), encoding="utf-8")

            self.assertEqual(img_diff.run_report(out, base, True, meta_p, 12, 0.005, 2.0), 0)
            self.assertEqual(img_diff.run_report(out, base, False, meta_p, 12, 0.005, 2.0), 0)
            rep = json.loads((out / "diff-report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["overall_status"], "pass")
            self.assertTrue(rep["check_keyboard"])
            self.assertEqual(rep["steps"][1]["visual"]["status"], "skip")
            self.assertIn("Keyboard audit", (out / "diff-report.md").read_text(encoding="utf-8"))

    def test_multisize_and_clipped_control_reporting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / "out"
            base = root / "base"
            out.mkdir()
            base.mkdir()
            sizes = [(540, 400), (1240, 800), (1366, 768)]
            steps = []
            for w, h in sizes:
                slug = f"{w}x{h}-view-home"
                shot = f"{slug}.png"
                img_diff.write_png_rgba(out / shot, 40, 30, bytes(_solid_rgba(40, 30, (220, 230, 240, 255))))
                steps.append({
                    "slug": slug,
                    "screenshot": shot,
                    "walkthrough_status": "pass",
                    "uia_total": 8,
                    "uia_missing": 0,
                    "clipped_count": 0,
                })
            meta = {
                "app_exe": "a4sx-mesh.exe",
                "duration_seconds": 19.4,
                "window_sizes": [f"{w}x{h}" for w, h in sizes],
                "steps": steps,
                "failures": [],
            }
            meta_p = out / "walkthrough.json"
            meta_p.write_text(json.dumps(meta), encoding="utf-8")

            self.assertEqual(img_diff.run_report(out, base, True, meta_p, 12, 0.005, 2.0), 0)
            for w, h in sizes:
                self.assertTrue((base / f"{w}x{h}-view-home.png").is_file())
            self.assertEqual(img_diff.run_report(out, base, False, meta_p, 12, 0.005, 2.0), 0)
            md = (out / "diff-report.md").read_text(encoding="utf-8")
            self.assertIn("540x400, 1240x800, 1366x768", md)

            # Clipped control at 540x400 must fail the report
            meta["steps"][0]["clipped_count"] = 1
            meta["steps"][0]["clipped_details"] = ["Button 'New mesh' (Rect=500,10,90x30)"]
            meta_p.write_text(json.dumps(meta), encoding="utf-8")
            self.assertEqual(img_diff.run_report(out, base, False, meta_p, 12, 0.005, 2.0), 1)
            rep = json.loads((out / "diff-report.json").read_text(encoding="utf-8"))
            self.assertTrue(any("clipped outside window bounds" in f for f in rep["failures"]))


if __name__ == "__main__":
    unittest.main()
