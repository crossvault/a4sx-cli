#!/usr/bin/env python3
"""Unit tests for tools/windows/ui-diff/png_diff.py (stdlib unittest)."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
import tempfile
import time
import unittest
import zlib

# Allow running directly as `python tools/windows/ui-diff/test_png_diff.py`.
THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import png_diff  # noqa: E402


def _make_pattern(width: int, height: int, rgba: bool = False) -> png_diff.PngImage:
    bpp = 4 if rgba else 3
    buf = bytearray(width * height * bpp)
    for y in range(height):
        for x in range(width):
            i = (y * width + x) * bpp
            buf[i] = (x * 17 + y * 31) & 0xFF
            buf[i + 1] = (x * 7 + y * 53) & 0xFF
            buf[i + 2] = (x * 29 + y * 11) & 0xFF
            if rgba:
                buf[i + 3] = 255 if (x + y) % 5 else 200
    return png_diff.PngImage(
        width=width,
        height=height,
        color_type=png_diff.COLOR_RGBA if rgba else png_diff.COLOR_RGB,
        data=bytes(buf),
    )


def _mutate_pixel(img: png_diff.PngImage, x: int, y: int, color: tuple[int, ...]) -> png_diff.PngImage:
    buf = bytearray(img.data)
    bpp = img.bpp
    off = (y * img.width + x) * bpp
    for ch in range(bpp):
        buf[off + ch] = color[ch]
    return png_diff.PngImage(width=img.width, height=img.height, color_type=img.color_type, data=bytes(buf))


def _make_interlaced_png(width: int = 4, height: int = 4) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, png_diff.COLOR_RGB, 0, 0, 1)
    idat = zlib.compress(b"\x00" * (height * (1 + width * 3)))
    return (
        png_diff.PNG_SIGNATURE
        + png_diff._pack_chunk(b"IHDR", ihdr)
        + png_diff._pack_chunk(b"IDAT", idat)
        + png_diff._pack_chunk(b"IEND", b"")
    )


def _make_bad_crc_png() -> bytes:
    good = bytearray(png_diff.encode_png(_make_pattern(4, 4, rgba=False)))
    # Corrupt the last byte of the IHDR chunk CRC (signature=8, len=4, type=4, data=13, crc=4 -> index 32).
    good[32] ^= 0xFF
    return bytes(good)


def _make_grayscale_png() -> bytes:
    ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 0, 0, 0, 0)  # color_type=0 (grayscale)
    idat = zlib.compress(b"\x00\x10\x20\x00\x30\x40")
    return (
        png_diff.PNG_SIGNATURE
        + png_diff._pack_chunk(b"IHDR", ihdr)
        + png_diff._pack_chunk(b"IDAT", idat)
        + png_diff._pack_chunk(b"IEND", b"")
    )


class TestPngCodec(unittest.TestCase):
    def test_roundtrip_all_filters_rgb_and_rgba(self) -> None:
        for rgba in (False, True):
            original = _make_pattern(19, 13, rgba=rgba)
            for ftype in (0, 1, 2, 3, 4):
                with self.subTest(rgba=rgba, filter_type=ftype):
                    encoded = png_diff.encode_png(original, filter_type=ftype)
                    decoded = png_diff.decode_png(encoded)
                    self.assertEqual(decoded, original)

    def test_multiple_idat_chunks(self) -> None:
        original = _make_pattern(16, 16, rgba=True)
        ihdr = struct.pack(">IIBBBBB", 16, 16, 8, png_diff.COLOR_RGBA, 0, 0, 0)
        raw = png_diff._filter_scanlines(original.data, 16, 16, 4, 4)
        comp = zlib.compress(raw)
        mid = len(comp) // 2
        blob = (
            png_diff.PNG_SIGNATURE
            + png_diff._pack_chunk(b"IHDR", ihdr)
            + png_diff._pack_chunk(b"IDAT", comp[:mid])
            + png_diff._pack_chunk(b"IDAT", comp[mid:])
            + png_diff._pack_chunk(b"IEND", b"")
        )
        self.assertEqual(png_diff.decode_png(blob), original)

    def test_rejects_interlaced_png(self) -> None:
        with self.assertRaisesRegex(png_diff.PngError, "interlaced"):
            png_diff.decode_png(_make_interlaced_png())

    def test_rejects_bad_signature(self) -> None:
        with self.assertRaisesRegex(png_diff.PngError, "signature"):
            png_diff.decode_png(b"NOTAPNG!!")

    def test_rejects_bad_crc(self) -> None:
        with self.assertRaisesRegex(png_diff.PngError, "CRC"):
            png_diff.decode_png(_make_bad_crc_png())

    def test_rejects_unsupported_color_type(self) -> None:
        with self.assertRaisesRegex(png_diff.PngError, "color type"):
            png_diff.decode_png(_make_grayscale_png())

    def test_rejects_truncated_idat(self) -> None:
        good = png_diff.encode_png(_make_pattern(8, 8))
        with self.assertRaises(png_diff.PngError):
            png_diff.decode_png(good[:-10])


class TestPngDiffCLI(unittest.TestCase):
    def _write_case(
        self,
        tmp: Path,
        base_files: dict[str, bytes],
        cand_files: dict[str, bytes],
    ) -> tuple[Path, Path, Path]:
        bdir = tmp / "baseline"
        cdir = tmp / "candidate"
        odir = tmp / "out"
        bdir.mkdir(parents=True, exist_ok=True)
        cdir.mkdir(parents=True, exist_ok=True)
        for rel, content in base_files.items():
            p = bdir / Path(*rel.split("/"))
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
        for rel, content in cand_files.items():
            p = cdir / Path(*rel.split("/"))
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
        return bdir, cdir, odir

    def test_identical_images_across_filters_pass(self) -> None:
        img = _make_pattern(20, 15, rgba=True)
        with tempfile.TemporaryDirectory() as td:
            bdir, cdir, odir = self._write_case(
                Path(td),
                {"screen.png": png_diff.encode_png(img, filter_type=0)},
                {"screen.png": png_diff.encode_png(img, filter_type=4)},
            )
            code = png_diff.main(["--baseline", str(bdir), "--candidate", str(cdir), "--out", str(odir)])
            self.assertEqual(code, 0)
            report = json.loads((odir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "pass")
            self.assertEqual(report["summary"]["passed"], 1)
            self.assertIsNone(report["frames"][0]["diff_image"])
            self.assertTrue((odir / "report.html").is_file())

    def test_single_pixel_mutation_caught_and_diff_emitted(self) -> None:
        base = _make_pattern(20, 15, rgba=False)
        cand = _mutate_pixel(base, 5, 7, (255, 0, 255))
        # Ensure mutation actually changed the pixel.
        if base.data == cand.data:
            cand = _mutate_pixel(base, 5, 7, (0, 255, 0))
        with tempfile.TemporaryDirectory() as td:
            bdir, cdir, odir = self._write_case(
                Path(td),
                {"nested/main.png": png_diff.encode_png(base, filter_type=1)},
                {"nested/main.png": png_diff.encode_png(cand, filter_type=2)},
            )
            code = png_diff.main(["--baseline", str(bdir), "--candidate", str(cdir), "--out", str(odir)])
            self.assertEqual(code, 1)
            report = json.loads((odir / "report.json").read_text(encoding="utf-8"))
            frame = report["frames"][0]
            self.assertEqual(frame["status"], "fail")
            self.assertEqual(frame["changed_pixels"], 1)
            self.assertEqual(frame["diff_bbox"], {"x": 5, "y": 7, "w": 1, "h": 1})
            diff_path = odir / Path(*frame["diff_image"].split("/"))
            self.assertTrue(diff_path.is_file())
            diff_img = png_diff.read_png(diff_path)
            self.assertEqual(diff_img.width, 20 * 3 + 4)
            self.assertEqual(diff_img.height, 15)

    def test_overlay_diff_mode(self) -> None:
        base = _make_pattern(10, 10, rgba=False)
        cand = _mutate_pixel(base, 2, 3, ((base.data[(3 * 10 + 2) * 3] + 100) & 0xFF, 0, 0))
        with tempfile.TemporaryDirectory() as td:
            bdir, cdir, odir = self._write_case(
                Path(td),
                {"a.png": png_diff.encode_png(base)},
                {"a.png": png_diff.encode_png(cand)},
            )
            code = png_diff.main(
                ["--baseline", str(bdir), "--candidate", str(cdir), "--out", str(odir), "--diff-mode", "overlay"]
            )
            self.assertEqual(code, 1)
            diff_img = png_diff.read_png(odir / "diffs" / "a.png")
            self.assertEqual((diff_img.width, diff_img.height), (10, 10))
            off = (3 * 10 + 2) * 3
            self.assertEqual(tuple(diff_img.data[off : off + 3]), (255, 40, 40))

    def test_mask_region_suppresses_expected_diff(self) -> None:
        base = _make_pattern(20, 20, rgba=False)
        cand = _mutate_pixel(base, 2, 3, (0, 0, 0))
        cand = _mutate_pixel(cand, 3, 3, (255, 255, 255))
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bdir, cdir, odir = self._write_case(
                tmp,
                {"clock.png": png_diff.encode_png(base)},
                {"clock.png": png_diff.encode_png(cand)},
            )
            masks_path = tmp / "masks.json"
            masks_path.write_text(
                json.dumps(
                    {
                        "global": [{"x": 0, "y": 0, "w": 5, "h": 2, "label": "status"}],
                        "frames": {
                            "clock.png": [{"x": 2, "y": 3, "w": 2, "h": 1, "label": "clock"}]
                        },
                    }
                ),
                encoding="utf-8",
            )
            code = png_diff.main(
                [
                    "--baseline",
                    str(bdir),
                    "--candidate",
                    str(cdir),
                    "--out",
                    str(odir),
                    "--masks",
                    str(masks_path),
                ]
            )
            self.assertEqual(code, 0)
            report = json.loads((odir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["frames"][0]["masked_pixels"], 12)
            self.assertEqual(report["frames"][0]["changed_pixels"], 0)

    def test_pixel_tolerance_and_max_diff_pct_tuning(self) -> None:
        base = png_diff.PngImage(10, 10, png_diff.COLOR_RGB, b"\x64" * (10 * 10 * 3))
        # Mutate 2 pixels by delta=5 -> 2% of 100 pixels.
        cand = _mutate_pixel(base, 0, 0, (105, 100, 100))
        cand = _mutate_pixel(cand, 1, 0, (100, 95, 100))
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bdir, cdir, odir = self._write_case(
                tmp,
                {"t.png": png_diff.encode_png(base)},
                {"t.png": png_diff.encode_png(cand)},
            )
            # Strict fails.
            self.assertEqual(
                png_diff.main(["--baseline", str(bdir), "--candidate", str(cdir), "--out", str(odir / "strict")]),
                1,
            )
            # Tolerance 5 passes.
            self.assertEqual(
                png_diff.main(
                    [
                        "--baseline", str(bdir),
                        "--candidate", str(cdir),
                        "--out", str(odir / "tol"),
                        "--pixel-tol", "5",
                    ]
                ),
                0,
            )
            # Max diff pct 2.0 passes, 1.9 fails.
            self.assertEqual(
                png_diff.main(
                    [
                        "--baseline", str(bdir),
                        "--candidate", str(cdir),
                        "--out", str(odir / "pct-ok"),
                        "--max-diff-pct", "2.0",
                    ]
                ),
                0,
            )
            self.assertEqual(
                png_diff.main(
                    [
                        "--baseline", str(bdir),
                        "--candidate", str(cdir),
                        "--out", str(odir / "pct-fail"),
                        "--max-diff-pct", "1.9",
                    ]
                ),
                1,
            )

    def test_rgb_vs_rgba_comparison(self) -> None:
        rgb = png_diff.PngImage(4, 4, png_diff.COLOR_RGB, bytes([10, 20, 30] * 16))
        rgba_same = png_diff.PngImage(4, 4, png_diff.COLOR_RGBA, bytes([10, 20, 30, 255] * 16))
        rgba_alpha_diff = png_diff.PngImage(4, 4, png_diff.COLOR_RGBA, bytes([10, 20, 30, 128] * 16))
        m_ok, diff_ok = png_diff.compare_images(rgb, rgba_same, [], pixel_tol=0, max_diff_pct=0.0)
        self.assertEqual(m_ok["status"], "pass")
        self.assertIsNone(diff_ok)
        m_fail, diff_fail = png_diff.compare_images(rgb, rgba_alpha_diff, [], pixel_tol=0, max_diff_pct=0.0)
        self.assertEqual(m_fail["status"], "fail")
        self.assertEqual(m_fail["changed_pixels"], 16)
        self.assertIsNotNone(diff_fail)

    def test_dimension_mismatch_fails_with_composite(self) -> None:
        base = _make_pattern(12, 8)
        cand = _make_pattern(16, 10)
        with tempfile.TemporaryDirectory() as td:
            bdir, cdir, odir = self._write_case(
                Path(td),
                {"resize.png": png_diff.encode_png(base)},
                {"resize.png": png_diff.encode_png(cand)},
            )
            code = png_diff.main(["--baseline", str(bdir), "--candidate", str(cdir), "--out", str(odir)])
            self.assertEqual(code, 1)
            report = json.loads((odir / "report.json").read_text(encoding="utf-8"))
            frame = report["frames"][0]
            self.assertEqual(frame["status"], "dimension_mismatch")
            diff_img = png_diff.read_png(odir / "diffs" / "resize.png")
            self.assertEqual((diff_img.width, diff_img.height), (12 + 4 + 16, 10))

    def test_missing_and_extra_frames(self) -> None:
        img = _make_pattern(6, 6)
        enc = png_diff.encode_png(img)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # Missing frame fails.
            bdir, cdir, odir = self._write_case(tmp / "m", {"a.png": enc, "b.png": enc}, {"a.png": enc})
            self.assertEqual(
                png_diff.main(["--baseline", str(bdir), "--candidate", str(cdir), "--out", str(odir)]),
                1,
            )
            r = json.loads((odir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(r["summary"]["missing"], 1)

            # Extra frame passes by default, fails with --fail-on-extra.
            bdir2, cdir2, odir2 = self._write_case(tmp / "e", {"a.png": enc}, {"a.png": enc, "extra.png": enc})
            self.assertEqual(
                png_diff.main(["--baseline", str(bdir2), "--candidate", str(cdir2), "--out", str(odir2 / "allow")]),
                0,
            )
            self.assertEqual(
                png_diff.main(
                    [
                        "--baseline", str(bdir2),
                        "--candidate", str(cdir2),
                        "--out", str(odir2 / "strict"),
                        "--fail-on-extra",
                    ]
                ),
                1,
            )

    def test_html_report_escapes_filenames_and_has_no_scripts(self) -> None:
        evil_name = '<script>alert("xss")</script>.png'
        report = {
            "schema_version": 1,
            "status": "fail",
            "elapsed_ms": 1.2,
            "baseline_dir": 'C:\\base\\"<img src=x>',
            "candidate_dir": "C:\\cand",
            "out_dir": "C:\\out",
            "options": {
                "pixel_tol": 0,
                "max_diff_pct": 0.0,
                "fail_on_extra": False,
                "diff_mode": "side-by-side",
                "masks_file": None,
            },
            "summary": {
                "total_frames": 1,
                "passed": 0,
                "failed": 1,
                "dimension_mismatch": 0,
                "missing": 0,
                "extra": 0,
            },
            "frames": [
                {
                    "name": evil_name,
                    "status": "fail",
                    "baseline_size": [10, 10],
                    "candidate_size": [10, 10],
                    "changed_pixels": 1,
                    "diff_pct": 1.0,
                    "max_channel_delta": 255,
                    "diff_bbox": {"x": 0, "y": 0, "w": 1, "h": 1},
                    "diff_image": f"diffs/{evil_name}",
                    "message": "<svg onload=alert(1)>",
                }
            ],
        }
        doc = png_diff.render_html_report(report)
        self.assertNotIn("<script>", doc)
        self.assertNotIn("<svg ", doc)
        self.assertNotIn("<img src=x>", doc)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;.png", doc)
        self.assertIn("&lt;svg onload=alert(1)&gt;", doc)
        self.assertIn("Content-Security-Policy", doc)
        self.assertIn("default-src 'none'", doc)

    def test_corrupt_interlaced_and_bad_masks_exit_2(self) -> None:
        good = png_diff.encode_png(_make_pattern(4, 4))
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # Corrupt PNG.
            bdir, cdir, odir = self._write_case(tmp / "corrupt", {"x.png": good}, {"x.png": b"garbage"})
            self.assertEqual(
                png_diff.main(["--baseline", str(bdir), "--candidate", str(cdir), "--out", str(odir)]),
                2,
            )
            # Interlaced PNG.
            bdir2, cdir2, odir2 = self._write_case(
                tmp / "interlaced", {"x.png": good}, {"x.png": _make_interlaced_png()}
            )
            self.assertEqual(
                png_diff.main(["--baseline", str(bdir2), "--candidate", str(cdir2), "--out", str(odir2)]),
                2,
            )
            # Bad masks JSON (bool passed for int).
            bdir3, cdir3, odir3 = self._write_case(tmp / "masks", {"x.png": good}, {"x.png": good})
            bad_mask = tmp / "bad.json"
            bad_mask.write_text(json.dumps({"global": [{"x": True, "y": 0, "w": 1, "h": 1}]}), encoding="utf-8")
            self.assertEqual(
                png_diff.main(
                    [
                        "--baseline", str(bdir3),
                        "--candidate", str(cdir3),
                        "--out", str(odir3),
                        "--masks", str(bad_mask),
                    ]
                ),
                2,
            )
            # Missing directory.
            self.assertEqual(
                png_diff.main(
                    ["--baseline", str(tmp / "nope"), "--candidate", str(cdir3), "--out", str(odir3)]
                ),
                2,
            )


def main() -> int:
    start = time.perf_counter()
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    print(f"\nCompleted {result.testsRun} tests in {elapsed_ms:.1f} ms")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
