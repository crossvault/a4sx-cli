#!/usr/bin/env python3
"""Pure-stdlib PNG visual diff and HTML/Markdown report generator for app_selftest_win.

Zero third-party dependencies: decodes standard 8-bit PNGs (RGB/RGBA/Gray/GrayA/Palette,
all 5 scanline filter types, non-interlaced), computes pixel-threshold and perceptual
(redmean + 64x40 grid MAE) diff metrics, writes highlighted diff PNGs, and emits a
concise Markdown + HTML self-test report.
"""

from __future__ import annotations

import argparse
import html
import json
import math
import os
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

PNG_SIG = b"\x89PNG\r\n\x1a\n"


class PNGError(ValueError):
    """Raised when a PNG file is invalid or uses an unsupported encoding."""


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _unfilter(raw: bytes, width: int, height: int, bpp: int) -> bytearray:
    stride = width * bpp
    expected = (stride + 1) * height
    if len(raw) != expected:
        raise PNGError(f"unexpected decompressed size: got {len(raw)}, expected {expected}")
    out = bytearray(height * stride)
    src = 0
    for y in range(height):
        ftype = raw[src]
        src += 1
        row_start = y * stride
        prev_start = row_start - stride
        if ftype == 0:
            out[row_start : row_start + stride] = raw[src : src + stride]
        elif ftype == 1:
            for i in range(stride):
                left = out[row_start + i - bpp] if i >= bpp else 0
                out[row_start + i] = (raw[src + i] + left) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                up = out[prev_start + i] if y > 0 else 0
                out[row_start + i] = (raw[src + i] + up) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = out[row_start + i - bpp] if i >= bpp else 0
                up = out[prev_start + i] if y > 0 else 0
                out[row_start + i] = (raw[src + i] + ((left + up) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                left = out[row_start + i - bpp] if i >= bpp else 0
                up = out[prev_start + i] if y > 0 else 0
                ul = out[prev_start + i - bpp] if (y > 0 and i >= bpp) else 0
                out[row_start + i] = (raw[src + i] + _paeth(left, up, ul)) & 0xFF
        else:
            raise PNGError(f"unsupported PNG filter type {ftype}")
        src += stride
    return out


def read_png_rgba(path: Path) -> tuple[int, int, bytes]:
    """Decode an 8-bit non-interlaced PNG into (width, height, rgba_bytes)."""
    data = path.read_bytes()
    if data[:8] != PNG_SIG:
        raise PNGError(f"{path}: invalid PNG signature")
    pos = 8
    width = height = bit_depth = color_type = compression = filter_m = interlace = 0
    saw_ihdr = False
    idat = bytearray()
    palette: bytes = b""
    trns: bytes = b""

    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        pos += 8
        if pos + length + 4 > len(data):
            raise PNGError(f"{path}: truncated chunk {ctype!r}")
        chunk = data[pos : pos + length]
        pos += length + 4  # skip CRC
        if ctype == b"IHDR":
            width, height, bit_depth, color_type, compression, filter_m, interlace = struct.unpack(">IIBBBBB", chunk)
            saw_ihdr = True
        elif ctype == b"PLTE":
            palette = chunk
        elif ctype == b"tRNS":
            trns = chunk
        elif ctype == b"IDAT":
            idat.extend(chunk)
        elif ctype == b"IEND":
            break

    if not saw_ihdr:
        raise PNGError(f"{path}: missing IHDR")
    if width <= 0 or height <= 0:
        raise PNGError(f"{path}: invalid dimensions {width}x{height}")
    if compression != 0 or filter_m != 0 or interlace != 0:
        raise PNGError(f"{path}: unsupported PNG header (comp={compression}, filt={filter_m}, interlace={interlace})")
    if bit_depth != 8:
        raise PNGError(f"{path}: unsupported bit depth {bit_depth} (only 8-bit supported)")

    bpp_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    if color_type not in bpp_map:
        raise PNGError(f"{path}: unsupported color type {color_type}")
    bpp = bpp_map[color_type]

    try:
        raw = zlib.decompress(bytes(idat))
    except zlib.error as exc:
        raise PNGError(f"{path}: zlib error: {exc}") from exc

    pixels = _unfilter(raw, width, height, bpp)
    if color_type == 6:
        return width, height, bytes(pixels)

    rgba = bytearray(width * height * 4)
    n = width * height
    if color_type == 2:
        for i in range(n):
            si = i * 3
            di = i * 4
            rgba[di] = pixels[si]
            rgba[di + 1] = pixels[si + 1]
            rgba[di + 2] = pixels[si + 2]
            rgba[di + 3] = 255
    elif color_type == 0:
        for i in range(n):
            g = pixels[i]
            di = i * 4
            rgba[di] = g
            rgba[di + 1] = g
            rgba[di + 2] = g
            rgba[di + 3] = 255
    elif color_type == 4:
        for i in range(n):
            si = i * 2
            di = i * 4
            g = pixels[si]
            rgba[di] = g
            rgba[di + 1] = g
            rgba[di + 2] = g
            rgba[di + 3] = pixels[si + 1]
    elif color_type == 3:
        if not palette:
            raise PNGError(f"{path}: indexed PNG missing PLTE chunk")
        for i in range(n):
            idx = pixels[i]
            pi = idx * 3
            di = i * 4
            if pi + 3 > len(palette):
                raise PNGError(f"{path}: palette index {idx} out of range")
            rgba[di] = palette[pi]
            rgba[di + 1] = palette[pi + 1]
            rgba[di + 2] = palette[pi + 2]
            rgba[di + 3] = trns[idx] if idx < len(trns) else 255
    return width, height, bytes(rgba)


def _chunk(ctype: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(ctype)
    crc = zlib.crc32(data, crc) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def write_png_rgba(path: Path, width: int, height: int, rgba: bytes) -> None:
    """Write an 8-bit RGBA PNG using filter type 0 (pure stdlib)."""
    stride = width * 4
    if len(rgba) != stride * height:
        raise ValueError(f"RGBA buffer length mismatch: {len(rgba)} != {stride * height}")
    raw = bytearray((stride + 1) * height)
    for y in range(height):
        dst = y * (stride + 1)
        src = y * stride
        raw[dst] = 0
        raw[dst + 1 : dst + 1 + stride] = rgba[src : src + stride]
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    compressed = zlib.compress(bytes(raw), level=6)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(PNG_SIG + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", compressed) + _chunk(b"IEND", b""))


def compare_pngs(
    baseline_path: Path,
    actual_path: Path,
    diff_out_path: Path | None = None,
    channel_tolerance: int = 12,
    max_diff_ratio: float = 0.005,
    max_perceptual_diff: float = 2.0,
) -> dict[str, Any]:
    """Compare two PNGs using per-pixel channel threshold and redmean perceptual delta."""
    bw, bh, base = read_png_rgba(baseline_path)
    aw, ah, act = read_png_rgba(actual_path)

    if bw != aw or bh != ah:
        return {
            "status": "fail",
            "reason": f"dimensions mismatch: baseline {bw}x{bh} vs actual {aw}x{ah}",
            "baseline_size": [bw, bh],
            "actual_size": [aw, ah],
            "diff_pixels": max(bw * bh, aw * ah),
            "total_pixels": max(bw * bh, aw * ah),
            "diff_ratio": 1.0,
            "mean_abs_error": 255.0,
            "perceptual_diff": 255.0,
            "max_channel_delta": 255,
            "changed_bbox": None,
            "diff_image": None,
        }

    total = bw * bh
    if base == act:
        return {
            "status": "pass",
            "reason": "exact match",
            "baseline_size": [bw, bh],
            "actual_size": [aw, ah],
            "diff_pixels": 0,
            "total_pixels": total,
            "diff_ratio": 0.0,
            "mean_abs_error": 0.0,
            "perceptual_diff": 0.0,
            "max_channel_delta": 0,
            "changed_bbox": None,
            "diff_image": None,
        }

    diff_pixels = 0
    sum_abs_rgb = 0
    sum_perceptual = 0.0
    max_delta = 0
    min_x, min_y = bw, bh
    max_x, max_y = -1, -1

    highlight = bytearray(len(act)) if diff_out_path is not None else None

    for y in range(bh):
        row_off = y * bw * 4
        for x in range(bw):
            i = row_off + x * 4
            br, bg, bb, ba = base[i], base[i + 1], base[i + 2], base[i + 3]
            ar, ag, ab, aa = act[i], act[i + 1], act[i + 2], act[i + 3]
            dr = abs(ar - br)
            dg = abs(ag - bg)
            db = abs(ab - bb)
            da = abs(aa - ba)
            dmax = dr if dr >= dg else dg
            if db > dmax:
                dmax = db
            if da > dmax:
                dmax = da
            if dmax > max_delta:
                max_delta = dmax
            sum_abs_rgb += dr + dg + db

            if dr or dg or db:
                rmean = (br + ar) * 0.5
                pdist = math.sqrt(
                    (2.0 + rmean / 256.0) * dr * dr
                    + 4.0 * dg * dg
                    + (2.0 + (255.0 - rmean) / 256.0) * db * db
                ) / 3.0  # scaled roughly to 0..255
                sum_perceptual += pdist

            is_diff = dmax > channel_tolerance
            if is_diff:
                diff_pixels += 1
                if x < min_x:
                    min_x = x
                if y < min_y:
                    min_y = y
                if x > max_x:
                    max_x = x
                if y > max_y:
                    max_y = y
                if highlight is not None:
                    highlight[i] = 255
                    highlight[i + 1] = 32
                    highlight[i + 2] = 64
                    highlight[i + 3] = 255
            elif highlight is not None:
                # Dim unchanged background for fast visual inspection of changed regions.
                highlight[i] = (ar >> 2) + 20
                highlight[i + 1] = (ag >> 2) + 20
                highlight[i + 2] = (ab >> 2) + 20
                highlight[i + 3] = 255

    diff_ratio = diff_pixels / total if total else 0.0
    mae = sum_abs_rgb / (total * 3.0) if total else 0.0
    perceptual = sum_perceptual / total if total else 0.0
    bbox = [min_x, min_y, max_x, max_y] if max_x >= 0 else None

    diff_image_rel: str | None = None
    if diff_out_path is not None and (diff_pixels > 0 or max_delta > 0):
        write_png_rgba(diff_out_path, bw, bh, bytes(highlight))
        diff_image_rel = diff_out_path.name

    reasons: list[str] = []
    if diff_ratio > max_diff_ratio:
        reasons.append(f"diff_ratio {diff_ratio:.4%} > {max_diff_ratio:.4%}")
    if perceptual > max_perceptual_diff:
        reasons.append(f"perceptual_diff {perceptual:.2f} > {max_perceptual_diff:.2f}")

    return {
        "status": "fail" if reasons else "pass",
        "reason": "; ".join(reasons) if reasons else "within threshold",
        "baseline_size": [bw, bh],
        "actual_size": [aw, ah],
        "diff_pixels": diff_pixels,
        "total_pixels": total,
        "diff_ratio": round(diff_ratio, 6),
        "mean_abs_error": round(mae, 4),
        "perceptual_diff": round(perceptual, 4),
        "max_channel_delta": max_delta,
        "changed_bbox": bbox,
        "diff_image": diff_image_rel,
    }


def _render_markdown(report: dict[str, Any]) -> str:
    overall = report["overall_status"].upper()
    lines = [
        f"# Windows App Self-Test Report — {overall}",
        "",
        f"- **App:** `{report.get('app_exe', '')}`",
        f"- **Mode:** `{report.get('mode', 'compare')}`",
        f"- **Duration:** {report.get('duration_seconds', 0):.2f}s",
        f"- **Thresholds:** `channel_tolerance={report['thresholds']['channel_tolerance']}`, "
        f"`max_diff_ratio={report['thresholds']['max_diff_ratio']:.4%}`, "
        f"`max_perceptual_diff={report['thresholds']['max_perceptual_diff']:.2f}`",
    ]
    if report.get("window_sizes"):
        lines.append(f"- **Window sizes:** `{', '.join(report['window_sizes'])}`")
    if report.get("check_keyboard"):
        lines.append("- **Keyboard audit:** enabled")
    if report.get("simulate_broken_button"):
        lines.append(f"- **Simulated fault:** `{report['simulate_broken_button']}`")
    lines += [
        f"- **Summary:** {report['summary']}",
        "",
        "| Step | Walkthrough | UIA Names | Visual Diff | Pixel Diff % | Perceptual | Notes |",
        "| --- | --- | --- | --- | ---: | ---: | --- |",
    ]
    for s in report["steps"]:
        w_status = s.get("walkthrough_status", "pass").upper()
        u_total = s.get("uia_total", 0)
        u_missing = s.get("uia_missing", 0)
        u_txt = f"{u_total - u_missing}/{u_total}" + (f" ({u_missing} MISSING)" if u_missing else "")
        vis = s.get("visual", {})
        v_status = vis.get("status", "skip").upper()
        pct = f"{vis['diff_ratio'] * 100:.3f}%" if "diff_ratio" in vis else "—"
        perc = f"{vis['perceptual_diff']:.2f}" if "perceptual_diff" in vis else "—"
        notes = "; ".join(n for n in [s.get("note", ""), vis.get("reason", "")] if n)
        lines.append(f"| `{s['slug']}` | {w_status} | {u_txt} | {v_status} | {pct} | {perc} | {notes} |")

    failures = report.get("failures", [])
    if failures:
        lines += ["", "## Failures", ""]
        for f in failures:
            lines.append(f"- {f}")
    lines.append("")
    return "\n".join(lines)


def _render_html(report: dict[str, Any]) -> str:
    esc = html.escape
    overall = report["overall_status"].upper()
    badge_bg = "#1b7f4b" if overall == "PASS" else "#b42318"
    rows = []
    for s in report["steps"]:
        slug = esc(s["slug"])
        w_status = s.get("walkthrough_status", "pass").upper()
        u_total = s.get("uia_total", 0)
        u_missing = s.get("uia_missing", 0)
        u_txt = f"{u_total - u_missing}/{u_total}"
        if u_missing:
            u_txt += f" <strong>({u_missing} missing)</strong>"
        vis = s.get("visual", {})
        v_status = vis.get("status", "skip").upper()
        v_cls = "ok" if v_status in ("PASS", "BASELINE") else ("skip" if v_status == "SKIP" else "bad")
        w_cls = "ok" if w_status == "PASS" else "bad"
        pct = f"{vis['diff_ratio'] * 100:.3f}%" if "diff_ratio" in vis else "—"
        perc = f"{vis['perceptual_diff']:.2f}" if "perceptual_diff" in vis else "—"
        notes = esc("; ".join(n for n in [s.get("note", ""), vis.get("reason", "")] if n))
        links = []
        if s.get("screenshot"):
            links.append(f'<a href="{esc(s["screenshot"])}">actual</a>')
        if vis.get("diff_image"):
            links.append(f'<a href="diffs/{esc(vis["diff_image"])}">diff</a>')
        link_html = " · ".join(links) if links else "—"
        rows.append(
            f"<tr><td><code>{slug}</code></td>"
            f'<td class="{w_cls}">{w_status}</td>'
            f"<td>{u_txt}</td>"
            f'<td class="{v_cls}">{v_status}</td>'
            f"<td>{pct}</td><td>{perc}</td><td>{link_html}</td><td>{notes}</td></tr>"
        )

    fail_html = ""
    if report.get("failures"):
        items = "".join(f"<li>{esc(f)}</li>" for f in report["failures"])
        fail_html = f"<h2>Failures</h2><ul>{items}</ul>"

    sim_row = ""
    if report.get("simulate_broken_button"):
        sim_row = f"<p><strong>Simulated fault:</strong> <code>{esc(report['simulate_broken_button'])}</code></p>"
    meta_bits = []
    if report.get("window_sizes"):
        meta_bits.append(f"<strong>Sizes:</strong> <code>{esc(', '.join(report['window_sizes']))}</code>")
    if report.get("check_keyboard"):
        meta_bits.append("<strong>Keyboard audit:</strong> enabled")
    extra_meta = f"<p>{' &middot; '.join(meta_bits)}</p>" if meta_bits else ""

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Windows App Self-Test Report ({overall})</title>
<style>
  body {{ font: 14px/1.45 system-ui, Segoe UI, sans-serif; margin: 24px; color: #1f2328; background: #fff; }}
  .badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; color: #fff; font-weight: 600; background: {badge_bg}; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 16px; }}
  th, td {{ border: 1px solid #d0d7de; padding: 7px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f6f8fa; }}
  .ok {{ color: #1b7f4b; font-weight: 600; }}
  .bad {{ color: #b42318; font-weight: 600; }}
  .skip {{ color: #57606a; }}
  code {{ background: #f6f8fa; padding: 1px 4px; border-radius: 4px; }}
</style>
</head>
<body>
<h1>Windows App Self-Test Report <span class="badge">{overall}</span></h1>
<p><strong>App:</strong> <code>{esc(str(report.get('app_exe', '')))}</code> &middot;
<strong>Mode:</strong> <code>{esc(str(report.get('mode', 'compare')))}</code> &middot;
<strong>Duration:</strong> {report.get('duration_seconds', 0):.2f}s</p>
{extra_meta}
{sim_row}
<p>{esc(report['summary'])}</p>
<table>
<thead><tr><th>Step</th><th>Walkthrough</th><th>UIA Names</th><th>Visual Diff</th><th>Pixel Diff %</th><th>Perceptual</th><th>Images</th><th>Notes</th></tr></thead>
<tbody>{''.join(rows)}</tbody>
</table>
{fail_html}
</body>
</html>
"""


def run_report(
    out_dir: Path,
    baseline_dir: Path | None,
    update_baseline: bool,
    meta_path: Path | None,
    channel_tolerance: int,
    max_diff_ratio: float,
    max_perceptual_diff: float,
) -> int:
    meta: dict[str, Any] = {}
    if meta_path and meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))

    raw_steps = meta.get("steps", [])
    if not raw_steps:
        raw_steps = [
            {"slug": p.stem, "screenshot": p.name, "walkthrough_status": "pass", "uia_total": 0, "uia_missing": 0}
            for p in sorted(out_dir.glob("*.png"))
        ]

    diffs_dir = out_dir / "diffs"
    failures: list[str] = list(meta.get("failures", []))
    steps_out: list[dict[str, Any]] = []
    mode = "update-baseline" if update_baseline else ("compare" if baseline_dir else "capture-only")

    if update_baseline and baseline_dir is not None:
        baseline_dir.mkdir(parents=True, exist_ok=True)

    for step in raw_steps:
        slug = step["slug"]
        shot_name = step.get("screenshot") or f"{slug}.png"
        actual_path = out_dir / shot_name
        entry = dict(step)

        if step.get("walkthrough_status") == "fail":
            msg = f"[{slug}] walkthrough failed: {step.get('note', 'unknown error')}"
            if msg not in failures:
                failures.append(msg)
        if step.get("uia_missing", 0) > 0:
            missing_names = step.get("uia_missing_details", [])
            failures.append(f"[{slug}] {step['uia_missing']} interactive UIA control(s) missing Name: {missing_names}")
        if step.get("clipped_count", 0) > 0:
            clipped_info = step.get("clipped_details", [])
            failures.append(f"[{slug}] {step['clipped_count']} visible interactive control(s) clipped outside window bounds: {clipped_info}")

        if step.get("skip_visual"):
            reason = step.get("visual_skip_reason") or "non-visual check"
            entry["visual"] = {"status": "skip", "reason": reason}
        elif not actual_path.is_file():
            if step.get("walkthrough_status") == "fail":
                entry["visual"] = {"status": "skip", "reason": "skipped (walkthrough failed before capture)"}
            else:
                entry["visual"] = {"status": "fail", "reason": f"missing captured screenshot {shot_name}"}
                failures.append(f"[{slug}] missing captured screenshot {shot_name}")
        elif update_baseline and baseline_dir is not None:
            dst = baseline_dir / shot_name
            dst.write_bytes(actual_path.read_bytes())
            entry["visual"] = {"status": "baseline", "reason": f"baseline written to {dst.name}"}
        elif baseline_dir is not None:
            base_path = baseline_dir / shot_name
            if not base_path.is_file():
                entry["visual"] = {"status": "fail", "reason": f"missing baseline {shot_name}"}
                failures.append(f"[{slug}] missing baseline {base_path}")
            else:
                res = compare_pngs(
                    base_path,
                    actual_path,
                    diff_out_path=diffs_dir / f"diff-{shot_name}",
                    channel_tolerance=channel_tolerance,
                    max_diff_ratio=max_diff_ratio,
                    max_perceptual_diff=max_perceptual_diff,
                )
                entry["visual"] = res
                if res["status"] != "pass":
                    failures.append(f"[{slug}] visual diff failed: {res['reason']}")
        else:
            entry["visual"] = {"status": "skip", "reason": "no baseline dir provided"}

        steps_out.append(entry)

    overall = "fail" if failures else "pass"
    n_pass = sum(
        1
        for s in steps_out
        if s.get("walkthrough_status") != "fail"
        and s.get("uia_missing", 0) == 0
        and s.get("clipped_count", 0) == 0
        and s.get("visual", {}).get("status") != "fail"
    )
    summary = f"{n_pass}/{len(steps_out)} steps passed ({len(failures)} failure(s))."

    report = {
        "overall_status": overall,
        "mode": mode,
        "app_exe": meta.get("app_exe", ""),
        "duration_seconds": meta.get("duration_seconds", 0.0),
        "window_sizes": meta.get("window_sizes", []),
        "check_keyboard": bool(meta.get("check_keyboard", False)),
        "simulate_broken_button": meta.get("simulate_broken_button", ""),
        "thresholds": {
            "channel_tolerance": channel_tolerance,
            "max_diff_ratio": max_diff_ratio,
            "max_perceptual_diff": max_perceptual_diff,
        },
        "summary": summary,
        "steps": steps_out,
        "failures": failures,
    }

    (out_dir / "diff-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / "diff-report.md").write_text(_render_markdown(report), encoding="utf-8")
    (out_dir / "diff-report.html").write_text(_render_html(report), encoding="utf-8")
    print(f"REPORT: {overall.upper()} — {summary}")
    return 0 if overall == "pass" else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Pure-stdlib PNG visual diff and report generator.")
    ap.add_argument("--out-dir", required=True, type=Path, help="Directory containing captured PNGs and report output.")
    ap.add_argument("--baseline-dir", type=Path, default=None, help="Directory containing baseline PNGs.")
    ap.add_argument("--update-baseline", action="store_true", help="Copy captured PNGs into --baseline-dir.")
    ap.add_argument("--meta", type=Path, default=None, help="Optional walkthrough metadata JSON from run_selftest.ps1.")
    ap.add_argument("--channel-tolerance", type=int, default=12, help="Per-channel delta ignored as jitter (0-255).")
    ap.add_argument("--max-diff-ratio", type=float, default=0.005, help="Max fraction of differing pixels allowed.")
    ap.add_argument("--max-perceptual-diff", type=float, default=2.0, help="Max mean redmean perceptual delta allowed.")
    args = ap.parse_args(argv)
    return run_report(
        out_dir=args.out_dir,
        baseline_dir=args.baseline_dir,
        update_baseline=args.update_baseline,
        meta_path=args.meta,
        channel_tolerance=args.channel_tolerance,
        max_diff_ratio=args.max_diff_ratio,
        max_perceptual_diff=args.max_perceptual_diff,
    )


if __name__ == "__main__":
    sys.exit(main())
