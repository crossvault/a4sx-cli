#!/usr/bin/env python3
"""Standalone, zero-dependency PNG visual-regression comparator for Windows UI self-tests.

Pure Python stdlib (no Pillow or third-party packages required):
- Decodes and encodes 8-bit RGB (color type 2) and RGBA (color type 6) PNGs.
- Supports all five PNG scanline filter types (0=None, 1=Sub, 2=Up, 3=Average, 4=Paeth).
- Verifies PNG signature, chunk CRCs, chunk ordering, and rejects interlaced or
  unsupported PNGs with a plain error (exit code 2).
- Supports ignore-region masks JSON, per-channel pixel tolerance, max changed-pixel
  percentage threshold, dimension-mismatch detection, and missing/extra frames.
- Emits diff PNG images for failing frames, structured report.json, and a strictly
  escaped, zero-JS, CSP-friendly report.html.

Exit codes:
  0 - pass (no regressions detected)
  1 - regression detected (pixel diff, dimension mismatch, missing frame, or extra
      frame when --fail-on-extra is set)
  2 - bad input (invalid arguments, bad masks JSON, corrupt/unsupported PNG, I/O error)
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import html
import json
import os
from pathlib import Path
import struct
import sys
import time
from typing import Any, Iterable, Sequence
from urllib.parse import quote as url_quote
import zlib

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
COLOR_RGB = 2
COLOR_RGBA = 6
_COLOR_BPP = {COLOR_RGB: 3, COLOR_RGBA: 4}
_COLOR_MODE = {COLOR_RGB: "RGB", COLOR_RGBA: "RGBA"}
# Sanity cap to prevent unbounded memory allocation on crafted IHDR headers (~256 MP).
MAX_IMAGE_PIXELS = 256 * 1024 * 1024


class PngError(ValueError):
    """Raised when a PNG file is corrupt, truncated, or uses an unsupported format."""


class InputError(ValueError):
    """Raised on invalid CLI inputs, directory paths, or mask definitions."""


@dataclass(frozen=True)
class PngImage:
    width: int
    height: int
    color_type: int
    data: bytes

    @property
    def bpp(self) -> int:
        return _COLOR_BPP[self.color_type]

    @property
    def mode(self) -> str:
        return _COLOR_MODE[self.color_type]

    def to_rgba_bytes(self) -> bytes:
        if self.color_type == COLOR_RGBA:
            return self.data
        src = self.data
        total = self.width * self.height
        out = bytearray(total * 4)
        out[0::4] = src[0::3]
        out[1::4] = src[1::3]
        out[2::4] = src[2::3]
        out[3::4] = b"\xff" * total
        return bytes(out)


@dataclass(frozen=True)
class MaskRect:
    x: int
    y: int
    w: int
    h: int
    label: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"x": self.x, "y": self.y, "w": self.w, "h": self.h}
        if self.label:
            d["label"] = self.label
        return d


@dataclass
class MasksConfig:
    global_rects: list[MaskRect] = field(default_factory=list)
    frame_rects: dict[str, list[MaskRect]] = field(default_factory=dict)

    def for_frame(self, rel_path: str) -> list[MaskRect]:
        norm = rel_path.replace("\\", "/")
        rects = list(self.global_rects)
        rects.extend(self.frame_rects.get(norm, ()))
        return rects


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


def _unfilter_scanlines(raw: bytes, width: int, height: int, bpp: int) -> bytes:
    row_bytes = width * bpp
    expected = height * (1 + row_bytes)
    if len(raw) != expected:
        raise PngError(
            f"unexpected decompressed image size: got {len(raw)} bytes, expected {expected}"
        )

    out = bytearray(height * row_bytes)
    pos = 0
    prev_off = -row_bytes

    for y in range(height):
        ftype = raw[pos]
        pos += 1
        row_off = y * row_bytes
        row_end = pos + row_bytes

        if ftype == 0:  # None
            out[row_off : row_off + row_bytes] = raw[pos:row_end]
        elif ftype == 1:  # Sub
            for i in range(row_bytes):
                a = out[row_off + i - bpp] if i >= bpp else 0
                out[row_off + i] = (raw[pos + i] + a) & 0xFF
        elif ftype == 2:  # Up
            if y == 0:
                out[row_off : row_off + row_bytes] = raw[pos:row_end]
            else:
                for i in range(row_bytes):
                    out[row_off + i] = (raw[pos + i] + out[prev_off + i]) & 0xFF
        elif ftype == 3:  # Average
            if y == 0:
                for i in range(row_bytes):
                    a = out[row_off + i - bpp] if i >= bpp else 0
                    out[row_off + i] = (raw[pos + i] + (a >> 1)) & 0xFF
            else:
                for i in range(row_bytes):
                    a = out[row_off + i - bpp] if i >= bpp else 0
                    b = out[prev_off + i]
                    out[row_off + i] = (raw[pos + i] + ((a + b) >> 1)) & 0xFF
        elif ftype == 4:  # Paeth
            if y == 0:
                for i in range(row_bytes):
                    a = out[row_off + i - bpp] if i >= bpp else 0
                    p = a
                    pa = abs(p - a)
                    pb = abs(p)
                    pc = abs(p)
                    if pa <= pb and pa <= pc:
                        pr = a
                    else:
                        pr = 0
                    out[row_off + i] = (raw[pos + i] + pr) & 0xFF
            else:
                for i in range(row_bytes):
                    if i >= bpp:
                        a = out[row_off + i - bpp]
                        c = out[prev_off + i - bpp]
                    else:
                        a = 0
                        c = 0
                    b = out[prev_off + i]
                    p = a + b - c
                    pa = p - a
                    if pa < 0:
                        pa = -pa
                    pb = p - b
                    if pb < 0:
                        pb = -pb
                    pc = p - c
                    if pc < 0:
                        pc = -pc
                    if pa <= pb and pa <= pc:
                        pr = a
                    elif pb <= pc:
                        pr = b
                    else:
                        pr = c
                    out[row_off + i] = (raw[pos + i] + pr) & 0xFF
        else:
            raise PngError(f"unsupported PNG scanline filter type {ftype} at row {y}")

        prev_off = row_off
        pos = row_end

    return bytes(out)


def decode_png(blob: bytes) -> PngImage:
    """Decode an 8-bit RGB/RGBA non-interlaced PNG from bytes."""
    if len(blob) < 8 or blob[:8] != PNG_SIGNATURE:
        raise PngError("invalid PNG signature")

    pos = 8
    length_total = len(blob)
    ihdr_seen = False
    idat_started = False
    idat_ended = False
    iend_seen = False
    idat_chunks: list[bytes] = []

    width = height = color_type = bpp = 0

    while pos < length_total:
        if pos + 12 > length_total:
            raise PngError("truncated PNG chunk header")
        chunk_len = struct.unpack_from(">I", blob, pos)[0]
        chunk_type = blob[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + chunk_len
        crc_end = data_end + 4
        if crc_end > length_total:
            raise PngError(f"truncated PNG chunk {chunk_type!r}")

        chunk_data = blob[data_start:data_end]
        stored_crc = struct.unpack_from(">I", blob, data_end)[0]
        calc_crc = zlib.crc32(chunk_type)
        calc_crc = zlib.crc32(chunk_data, calc_crc) & 0xFFFFFFFF
        if stored_crc != calc_crc:
            raise PngError(
                f"CRC mismatch in PNG chunk {chunk_type.decode('ascii', errors='replace')}: "
                f"stored 0x{stored_crc:08x}, computed 0x{calc_crc:08x}"
            )

        pos = crc_end

        if not ihdr_seen:
            if chunk_type != b"IHDR":
                raise PngError("missing IHDR as first PNG chunk")
            if chunk_len != 13:
                raise PngError(f"invalid IHDR length: {chunk_len}")
            width, height, bit_depth, color_type, compression, filter_method, interlace = (
                struct.unpack(">IIBBBBB", chunk_data)
            )
            if width == 0 or height == 0:
                raise PngError(f"invalid PNG dimensions: {width}x{height}")
            if width * height > MAX_IMAGE_PIXELS:
                raise PngError(
                    f"PNG dimensions exceed safety limit ({MAX_IMAGE_PIXELS} pixels): {width}x{height}"
                )
            if bit_depth != 8:
                raise PngError(f"unsupported PNG bit depth {bit_depth} (only 8-bit is supported)")
            if color_type not in _COLOR_BPP:
                raise PngError(
                    f"unsupported PNG color type {color_type} "
                    "(only 8-bit RGB=2 and RGBA=6 are supported)"
                )
            if compression != 0:
                raise PngError(f"unsupported PNG compression method {compression}")
            if filter_method != 0:
                raise PngError(f"unsupported PNG filter method {filter_method}")
            if interlace != 0:
                raise PngError(
                    f"interlaced PNGs (interlace={interlace}) are not supported"
                )
            bpp = _COLOR_BPP[color_type]
            ihdr_seen = True
            continue

        if chunk_type == b"IHDR":
            raise PngError("duplicate IHDR chunk")

        if chunk_type == b"IDAT":
            if idat_ended:
                raise PngError("non-consecutive IDAT chunks")
            idat_started = True
            idat_chunks.append(chunk_data)
        elif chunk_type == b"IEND":
            if chunk_len != 0:
                raise PngError(f"invalid IEND length: {chunk_len}")
            iend_seen = True
            break
        else:
            if idat_started:
                idat_ended = True

    if not ihdr_seen:
        raise PngError("missing IHDR chunk")
    if not idat_chunks:
        raise PngError("missing IDAT chunk")
    if not iend_seen:
        raise PngError("missing IEND chunk")

    expected_raw = height * (1 + width * bpp)
    try:
        decomp = zlib.decompressobj()
        raw = decomp.decompress(b"".join(idat_chunks), max_length=expected_raw + 1)
        raw += decomp.flush()
    except zlib.error as exc:
        raise PngError(f"corrupt PNG zlib stream: {exc}") from exc

    if not decomp.eof:
        raise PngError("PNG zlib stream exceeds expected image size or is truncated")
    if decomp.unused_data:
        raise PngError("unexpected trailing data in PNG zlib stream")

    pixels = _unfilter_scanlines(raw, width, height, bpp)
    return PngImage(width=width, height=height, color_type=color_type, data=pixels)


def read_png(path: Path) -> PngImage:
    try:
        blob = path.read_bytes()
    except OSError as exc:
        raise PngError(f"cannot read PNG file {path}: {exc}") from exc
    return decode_png(blob)


def _pack_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type)
    crc = zlib.crc32(data, crc) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _filter_scanlines(pixels: bytes, width: int, height: int, bpp: int, filter_type: int) -> bytes:
    if filter_type not in (0, 1, 2, 3, 4):
        raise ValueError(f"filter_type must be 0..4, got {filter_type}")
    row_bytes = width * bpp
    out = bytearray(height * (1 + row_bytes))
    out_pos = 0

    for y in range(height):
        row_off = y * row_bytes
        prev_off = row_off - row_bytes
        out[out_pos] = filter_type
        out_pos += 1

        if filter_type == 0:
            out[out_pos : out_pos + row_bytes] = pixels[row_off : row_off + row_bytes]
        elif filter_type == 1:
            for i in range(row_bytes):
                a = pixels[row_off + i - bpp] if i >= bpp else 0
                out[out_pos + i] = (pixels[row_off + i] - a) & 0xFF
        elif filter_type == 2:
            if y == 0:
                out[out_pos : out_pos + row_bytes] = pixels[row_off : row_off + row_bytes]
            else:
                for i in range(row_bytes):
                    out[out_pos + i] = (pixels[row_off + i] - pixels[prev_off + i]) & 0xFF
        elif filter_type == 3:
            for i in range(row_bytes):
                a = pixels[row_off + i - bpp] if i >= bpp else 0
                b = pixels[prev_off + i] if y > 0 else 0
                out[out_pos + i] = (pixels[row_off + i] - ((a + b) >> 1)) & 0xFF
        else:  # 4 = Paeth
            for i in range(row_bytes):
                a = pixels[row_off + i - bpp] if i >= bpp else 0
                b = pixels[prev_off + i] if y > 0 else 0
                c = pixels[prev_off + i - bpp] if (y > 0 and i >= bpp) else 0
                out[out_pos + i] = (pixels[row_off + i] - _paeth(a, b, c)) & 0xFF
        out_pos += row_bytes

    return bytes(out)


def encode_png(image: PngImage, filter_type: int = 0, compress_level: int = 6) -> bytes:
    """Encode an 8-bit RGB/RGBA PngImage to PNG bytes."""
    if image.width <= 0 or image.height <= 0:
        raise ValueError(f"invalid image dimensions: {image.width}x{image.height}")
    if image.color_type not in _COLOR_BPP:
        raise ValueError(f"unsupported color type: {image.color_type}")
    expected_len = image.width * image.height * image.bpp
    if len(image.data) != expected_len:
        raise ValueError(f"pixel buffer length {len(image.data)} != expected {expected_len}")

    ihdr = struct.pack(">IIBBBBB", image.width, image.height, 8, image.color_type, 0, 0, 0)
    raw = _filter_scanlines(image.data, image.width, image.height, image.bpp, filter_type)
    compressed = zlib.compress(raw, level=compress_level)
    return (
        PNG_SIGNATURE
        + _pack_chunk(b"IHDR", ihdr)
        + _pack_chunk(b"IDAT", compressed)
        + _pack_chunk(b"IEND", b"")
    )


def write_png(path: Path, image: PngImage, filter_type: int = 0, compress_level: int = 6) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(encode_png(image, filter_type=filter_type, compress_level=compress_level))


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_rect(obj: Any, where: str) -> MaskRect:
    if not isinstance(obj, dict):
        raise InputError(f"mask entry at {where} must be an object")
    for key in ("x", "y", "w", "h"):
        if key not in obj or not _is_strict_int(obj[key]):
            raise InputError(f"mask entry at {where} requires integer '{key}'")
    x, y, w, h = obj["x"], obj["y"], obj["w"], obj["h"]
    if x < 0 or y < 0 or w <= 0 or h <= 0:
        raise InputError(
            f"mask entry at {where} must have x>=0, y>=0, w>0, h>0 (got {x},{y},{w},{h})"
        )
    label = obj.get("label", "")
    if not isinstance(label, str):
        raise InputError(f"mask entry at {where} 'label' must be a string")
    return MaskRect(x=x, y=y, w=w, h=h, label=label)


def load_masks(path: Path) -> MasksConfig:
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot read masks file {path}: {exc}") from exc
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid masks JSON in {path}: {exc}") from exc

    cfg = MasksConfig()
    if isinstance(data, list):
        cfg.global_rects = [_parse_rect(r, f"global[{i}]") for i, r in enumerate(data)]
        return cfg

    if not isinstance(data, dict):
        raise InputError("masks JSON must be an object with 'global'/'frames' or a list of rects")

    allowed_keys = {"global", "frames"}
    unknown = set(data.keys()) - allowed_keys
    if unknown:
        raise InputError(f"unknown top-level keys in masks JSON: {sorted(unknown)}")

    if "global" in data:
        if not isinstance(data["global"], list):
            raise InputError("masks 'global' must be a list of rect objects")
        cfg.global_rects = [
            _parse_rect(r, f"global[{i}]") for i, r in enumerate(data["global"])
        ]

    if "frames" in data:
        if not isinstance(data["frames"], dict):
            raise InputError("masks 'frames' must be an object mapping frame path to rect list")
        for frame_key, rects in data["frames"].items():
            if not isinstance(frame_key, str) or not isinstance(rects, list):
                raise InputError(f"masks frames[{frame_key!r}] must map string path to rect list")
            norm_key = frame_key.replace("\\", "/")
            cfg.frame_rects[norm_key] = [
                _parse_rect(r, f"frames[{norm_key}][{i}]") for i, r in enumerate(rects)
            ]

    return cfg


def _build_mask_grid(width: int, height: int, rects: Sequence[MaskRect]) -> tuple[bytearray, int]:
    """Return a width*height bytearray (1=masked, 0=active) and count of masked pixels."""
    mask = bytearray(width * height)
    if not rects:
        return mask, 0
    for r in rects:
        x0 = max(0, min(width, r.x))
        y0 = max(0, min(height, r.y))
        x1 = max(0, min(width, r.x + r.w))
        y1 = max(0, min(height, r.y + r.h))
        if x1 <= x0 or y1 <= y0:
            continue
        span = b"\x01" * (x1 - x0)
        for y in range(y0, y1):
            base = y * width
            mask[base + x0 : base + x1] = span
    masked_count = mask.count(1)
    return mask, masked_count


def _to_rgb_bytes(image: PngImage) -> bytes:
    """Convert RGB or RGBA image to packed 3-byte RGB (RGBA alpha-blended onto dark bg)."""
    if image.color_type == COLOR_RGB:
        return image.data
    src = image.data
    total = image.width * image.height
    out = bytearray(total * 3)
    out[0::3] = src[0::4]
    out[1::3] = src[1::4]
    out[2::3] = src[2::4]
    return bytes(out)


def _render_overlay_rgb(
    base_rgb: bytes,
    width: int,
    height: int,
    mask: bytearray,
    changed: bytearray,
) -> bytes:
    out = bytearray(width * height * 3)
    total = width * height
    for idx in range(total):
        p = idx * 3
        if changed[idx]:
            out[p] = 255
            out[p + 1] = 40
            out[p + 2] = 40
        else:
            r = base_rgb[p]
            g = base_rgb[p + 1]
            b = base_rgb[p + 2]
            lum = (r * 77 + g * 150 + b * 29) >> 8
            if mask[idx]:
                out[p] = (lum * 150) >> 8
                out[p + 1] = (lum * 190) >> 8
                out[p + 2] = min(255, ((lum * 150) >> 8) + 70)
            else:
                dim = (lum * 120) >> 8
                out[p] = dim
                out[p + 1] = dim
                out[p + 2] = dim
    return bytes(out)


def _blit_panel(
    canvas: bytearray,
    canvas_w: int,
    panel_rgb: bytes,
    panel_w: int,
    panel_h: int,
    dst_x: int,
    dst_y: int = 0,
) -> None:
    src_row = panel_w * 3
    dst_row = canvas_w * 3
    dst_x_bytes = dst_x * 3
    for y in range(panel_h):
        so = y * src_row
        do = (dst_y + y) * dst_row + dst_x_bytes
        canvas[do : do + src_row] = panel_rgb[so : so + src_row]


def _make_diff_image(
    baseline: PngImage,
    candidate: PngImage,
    mask: bytearray,
    changed: bytearray,
    diff_mode: str,
) -> PngImage:
    w, h = baseline.width, baseline.height
    base_rgb = _to_rgb_bytes(baseline)
    overlay_rgb = _render_overlay_rgb(base_rgb, w, h, mask, changed)
    if diff_mode == "overlay":
        return PngImage(width=w, height=h, color_type=COLOR_RGB, data=overlay_rgb)

    cand_rgb = _to_rgb_bytes(candidate)
    divider = 2
    out_w = w * 3 + divider * 2
    canvas = bytearray(b"\x3c\x3c\x3c" * (out_w * h))
    _blit_panel(canvas, out_w, base_rgb, w, h, 0)
    _blit_panel(canvas, out_w, overlay_rgb, w, h, w + divider)
    _blit_panel(canvas, out_w, cand_rgb, w, h, (w + divider) * 2)
    return PngImage(width=out_w, height=h, color_type=COLOR_RGB, data=bytes(canvas))


def _make_mismatch_image(baseline: PngImage, candidate: PngImage) -> PngImage:
    divider = 4
    out_w = baseline.width + divider + candidate.width
    out_h = max(baseline.height, candidate.height)
    canvas = bytearray(b"\x20\x24\x2a" * (out_w * out_h))
    # Red vertical divider between panels.
    row_bytes = out_w * 3
    div_start = baseline.width * 3
    red_bar = b"\xdc\x28\x28" * divider
    for y in range(out_h):
        off = y * row_bytes + div_start
        canvas[off : off + divider * 3] = red_bar

    _blit_panel(canvas, out_w, _to_rgb_bytes(baseline), baseline.width, baseline.height, 0)
    _blit_panel(
        canvas,
        out_w,
        _to_rgb_bytes(candidate),
        candidate.width,
        candidate.height,
        baseline.width + divider,
    )
    return PngImage(width=out_w, height=out_h, color_type=COLOR_RGB, data=bytes(canvas))


def compare_images(
    baseline: PngImage,
    candidate: PngImage,
    rects: Sequence[MaskRect],
    pixel_tol: int,
    max_diff_pct: float,
    diff_mode: str = "side-by-side",
) -> tuple[dict[str, Any], PngImage | None]:
    """Compare two decoded PngImages and return (frame_metrics, optional_diff_image)."""
    if baseline.width != candidate.width or baseline.height != candidate.height:
        return (
            {
                "status": "dimension_mismatch",
                "baseline_size": [baseline.width, baseline.height],
                "candidate_size": [candidate.width, candidate.height],
                "baseline_mode": baseline.mode,
                "candidate_mode": candidate.mode,
                "total_pixels": baseline.width * baseline.height,
                "masked_pixels": 0,
                "unmasked_pixels": baseline.width * baseline.height,
                "changed_pixels": None,
                "diff_pct": None,
                "max_channel_delta": None,
                "diff_bbox": None,
                "mask_regions": [r.to_dict() for r in rects],
                "message": (
                    f"dimension mismatch: baseline {baseline.width}x{baseline.height} "
                    f"vs candidate {candidate.width}x{candidate.height}"
                ),
            },
            _make_mismatch_image(baseline, candidate),
        )

    w, h = baseline.width, baseline.height
    total_pixels = w * h
    mask, masked_pixels = _build_mask_grid(w, h, rects)
    unmasked_pixels = total_pixels - masked_pixels

    if baseline.color_type == candidate.color_type:
        b_data = baseline.data
        c_data = candidate.data
        bpp = baseline.bpp
    else:
        b_data = baseline.to_rgba_bytes()
        c_data = candidate.to_rgba_bytes()
        bpp = 4

    # Fast path for byte-identical images.
    if b_data == c_data:
        return (
            {
                "status": "pass",
                "baseline_size": [w, h],
                "candidate_size": [w, h],
                "baseline_mode": baseline.mode,
                "candidate_mode": candidate.mode,
                "total_pixels": total_pixels,
                "masked_pixels": masked_pixels,
                "unmasked_pixels": unmasked_pixels,
                "changed_pixels": 0,
                "diff_pct": 0.0,
                "max_channel_delta": 0,
                "diff_bbox": None,
                "mask_regions": [r.to_dict() for r in rects],
                "message": "identical",
            },
            None,
        )

    changed = bytearray(total_pixels)
    changed_count = 0
    max_delta = 0
    min_x = w
    min_y = h
    max_x = -1
    max_y = -1
    row_bytes = w * bpp
    has_mask = masked_pixels > 0

    for y in range(h):
        row_byte_off = y * row_bytes
        # Skip byte-identical rows quickly.
        if b_data[row_byte_off : row_byte_off + row_bytes] == c_data[row_byte_off : row_byte_off + row_bytes]:
            continue
        pix_row_off = y * w
        for x in range(w):
            pidx = pix_row_off + x
            if has_mask and mask[pidx]:
                continue
            off = row_byte_off + x * bpp
            dr = b_data[off] - c_data[off]
            if dr < 0:
                dr = -dr
            dg = b_data[off + 1] - c_data[off + 1]
            if dg < 0:
                dg = -dg
            db = b_data[off + 2] - c_data[off + 2]
            if db < 0:
                db = -db
            delta = dr if dr >= dg else dg
            if db > delta:
                delta = db
            if bpp == 4:
                da = b_data[off + 3] - c_data[off + 3]
                if da < 0:
                    da = -da
                if da > delta:
                    delta = da

            if delta > max_delta:
                max_delta = delta
            if delta > pixel_tol:
                changed[pidx] = 1
                changed_count += 1
                if x < min_x:
                    min_x = x
                if x > max_x:
                    max_x = x
                if y < min_y:
                    min_y = y
                if y > max_y:
                    max_y = y

    raw_diff_pct = 0.0 if unmasked_pixels == 0 else (changed_count / unmasked_pixels) * 100.0
    passed = raw_diff_pct <= max_diff_pct
    bbox = (
        {"x": min_x, "y": min_y, "w": max_x - min_x + 1, "h": max_y - min_y + 1}
        if max_x >= 0
        else None
    )

    if passed:
        msg = (
            f"within threshold ({changed_count} px / {raw_diff_pct:.4f}% <= {max_diff_pct:.4f}%)"
            if changed_count > 0
            else "identical within mask/tolerance"
        )
        diff_img = None
    else:
        msg = (
            f"changed {changed_count} px ({raw_diff_pct:.4f}% > {max_diff_pct:.4f}%, "
            f"max delta {max_delta})"
        )
        diff_img = _make_diff_image(baseline, candidate, mask, changed, diff_mode)

    return (
        {
            "status": "pass" if passed else "fail",
            "baseline_size": [w, h],
            "candidate_size": [w, h],
            "baseline_mode": baseline.mode,
            "candidate_mode": candidate.mode,
            "total_pixels": total_pixels,
            "masked_pixels": masked_pixels,
            "unmasked_pixels": unmasked_pixels,
            "changed_pixels": changed_count,
            "diff_pct": round(raw_diff_pct, 6),
            "max_channel_delta": max_delta,
            "diff_bbox": bbox,
            "mask_regions": [r.to_dict() for r in rects],
            "message": msg,
        },
        diff_img,
    )


def _discover_pngs(root: Path) -> dict[str, Path]:
    if not root.exists():
        raise InputError(f"directory does not exist: {root}")
    if not root.is_dir():
        raise InputError(f"path is not a directory: {root}")
    found: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fname in sorted(filenames):
            if fname.lower().endswith(".png"):
                full = Path(dirpath) / fname
                if full.is_file():
                    rel = full.relative_to(root).as_posix()
                    found[rel] = full
    return found


def _safe_rel_url(rel_posix: str) -> str:
    return "/".join(url_quote(part, safe="-_.~") for part in rel_posix.split("/"))


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def render_html_report(report: dict[str, Any]) -> str:
    """Render a self-contained, strictly escaped, zero-JS, CSP-friendly HTML report."""
    status = report["status"]
    summary = report["summary"]
    opts = report["options"]
    frames = report["frames"]

    badge_cls = "pass" if status == "pass" else "fail"
    rows: list[str] = []
    for frame in frames:
        fstatus = frame["status"]
        name_esc = _esc(frame["name"])
        msg_esc = _esc(frame.get("message", ""))
        bsize = (
            f"{frame['baseline_size'][0]}x{frame['baseline_size'][1]}"
            if frame.get("baseline_size")
            else "-"
        )
        csize = (
            f"{frame['candidate_size'][0]}x{frame['candidate_size'][1]}"
            if frame.get("candidate_size")
            else "-"
        )
        diff_pct = (
            f"{frame['diff_pct']:.4f}%"
            if isinstance(frame.get("diff_pct"), (int, float))
            else "-"
        )
        changed = (
            str(frame["changed_pixels"])
            if frame.get("changed_pixels") is not None
            else "-"
        )
        delta = (
            str(frame["max_channel_delta"])
            if frame.get("max_channel_delta") is not None
            else "-"
        )
        bbox = frame.get("diff_bbox")
        bbox_text = (
            f"{bbox['x']},{bbox['y']} {bbox['w']}x{bbox['h']}" if isinstance(bbox, dict) else "-"
        )

        diff_img = frame.get("diff_image")
        if diff_img:
            safe_href = _esc(_safe_rel_url(diff_img))
            diff_cell = (
                f'<a href="{safe_href}">'
                f'<img class="thumb" src="{safe_href}" alt="Diff for {name_esc}">'
                f"</a>"
            )
        else:
            diff_cell = '<span class="muted">none</span>'

        rows.append(
            "<tr>"
            f'<td><span class="pill {_esc(fstatus)}">{_esc(fstatus)}</span></td>'
            f'<td class="mono">{name_esc}</td>'
            f'<td class="mono">{_esc(bsize)} / {_esc(csize)}</td>'
            f'<td class="num">{_esc(changed)}</td>'
            f'<td class="num">{_esc(diff_pct)}</td>'
            f'<td class="num">{_esc(delta)}</td>'
            f'<td class="mono">{_esc(bbox_text)}</td>'
            f"<td>{msg_esc}</td>"
            f"<td>{diff_cell}</td>"
            "</tr>"
        )

    rows_html = "\n".join(rows) if rows else '<tr><td colspan="9" class="muted">No PNG frames found.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>UI Screenshot Diff Report ({_esc(status.upper())})</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; color: #1f2328; background: #f6f8fa; }}
  h1 {{ margin: 0 0 8px 0; font-size: 20px; }}
  .header {{ display: flex; align-items: center; gap: 12px; margin-bottom: 16px; }}
  .card {{ background: #fff; border: 1px solid #d0d7de; border-radius: 6px; padding: 14px 16px; margin-bottom: 16px; }}
  .meta {{ font-size: 13px; color: #57606a; line-height: 1.5; word-break: break-all; }}
  .stats {{ display: flex; flex-wrap: wrap; gap: 16px; font-size: 14px; }}
  .stat strong {{ font-size: 16px; color: #1f2328; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 12px; font-weight: 600; text-transform: uppercase; }}
  .pill.pass {{ background: #dafbe1; color: #1a7f37; }}
  .pill.fail, .pill.dimension_mismatch, .pill.missing {{ background: #ffebe9; color: #cf222e; }}
  .pill.extra {{ background: #fff8c5; color: #9a6700; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #d0d7de; border-radius: 6px; overflow: hidden; font-size: 13px; }}
  th, td {{ border-bottom: 1px solid #d8dee4; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f6f8fa; font-weight: 600; color: #24292f; white-space: nowrap; }}
  tr:last-child td {{ border-bottom: none; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break: break-all; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
  .muted {{ color: #6e7781; }}
  .thumb {{ max-width: 320px; max-height: 180px; border: 1px solid #d0d7de; border-radius: 4px; display: block; }}
</style>
</head>
<body>
<div class="header">
  <h1>UI Screenshot Diff Report</h1>
  <span class="pill {_esc(badge_cls)}">{_esc(status)}</span>
</div>
<div class="card">
  <div class="stats">
    <div class="stat">Total: <strong>{_esc(summary['total_frames'])}</strong></div>
    <div class="stat">Passed: <strong>{_esc(summary['passed'])}</strong></div>
    <div class="stat">Failed: <strong>{_esc(summary['failed'])}</strong></div>
    <div class="stat">Dimension mismatch: <strong>{_esc(summary['dimension_mismatch'])}</strong></div>
    <div class="stat">Missing: <strong>{_esc(summary['missing'])}</strong></div>
    <div class="stat">Extra: <strong>{_esc(summary['extra'])}</strong></div>
    <div class="stat">Elapsed: <strong>{_esc(report['elapsed_ms'])} ms</strong></div>
  </div>
  <div class="meta">
    <div>Baseline: <code>{_esc(report['baseline_dir'])}</code></div>
    <div>Candidate: <code>{_esc(report['candidate_dir'])}</code></div>
    <div>Options: pixel_tol=<code>{_esc(opts['pixel_tol'])}</code>, max_diff_pct=<code>{_esc(opts['max_diff_pct'])}</code>, fail_on_extra=<code>{_esc(opts['fail_on_extra'])}</code>, diff_mode=<code>{_esc(opts['diff_mode'])}</code>, masks=<code>{_esc(opts['masks_file'] or 'none')}</code></div>
  </div>
</div>
<table>
  <thead>
    <tr>
      <th>Status</th>
      <th>Frame</th>
      <th>Size (B / C)</th>
      <th>Changed px</th>
      <th>Diff %</th>
      <th>Max Delta</th>
      <th>Diff BBox</th>
      <th>Message</th>
      <th>Diff Image</th>
    </tr>
  </thead>
  <tbody>
    {rows_html}
  </tbody>
</table>
</body>
</html>
"""


def run_diff(
    baseline_dir: Path,
    candidate_dir: Path,
    out_dir: Path,
    masks_path: Path | None = None,
    pixel_tol: int = 0,
    max_diff_pct: float = 0.0,
    fail_on_extra: bool = False,
    diff_mode: str = "side-by-side",
) -> tuple[int, dict[str, Any]]:
    t0 = time.perf_counter()

    if pixel_tol < 0 or pixel_tol > 255:
        raise InputError(f"--pixel-tol must be between 0 and 255, got {pixel_tol}")
    if max_diff_pct < 0.0 or max_diff_pct > 100.0:
        raise InputError(f"--max-diff-pct must be between 0 and 100, got {max_diff_pct}")
    if diff_mode not in ("side-by-side", "overlay"):
        raise InputError(f"--diff-mode must be 'side-by-side' or 'overlay', got {diff_mode}")

    baseline_files = _discover_pngs(baseline_dir)
    candidate_files = _discover_pngs(candidate_dir)
    masks = load_masks(masks_path) if masks_path is not None else MasksConfig()

    all_names = sorted(set(baseline_files.keys()) | set(candidate_files.keys()))
    diffs_dir = out_dir / "diffs"

    frames: list[dict[str, Any]] = []
    passed = failed = dim_mismatch = missing = extra = 0
    has_regression = False

    for name in all_names:
        in_base = name in baseline_files
        in_cand = name in candidate_files

        if in_base and not in_cand:
            missing += 1
            has_regression = True
            b_img = read_png(baseline_files[name])
            frames.append(
                {
                    "name": name,
                    "status": "missing",
                    "baseline_size": [b_img.width, b_img.height],
                    "candidate_size": None,
                    "baseline_mode": b_img.mode,
                    "candidate_mode": None,
                    "total_pixels": b_img.width * b_img.height,
                    "masked_pixels": 0,
                    "unmasked_pixels": b_img.width * b_img.height,
                    "changed_pixels": None,
                    "diff_pct": None,
                    "max_channel_delta": None,
                    "diff_bbox": None,
                    "mask_regions": [],
                    "diff_image": None,
                    "message": "missing in candidate directory",
                }
            )
            continue

        if in_cand and not in_base:
            extra += 1
            if fail_on_extra:
                has_regression = True
            c_img = read_png(candidate_files[name])
            frames.append(
                {
                    "name": name,
                    "status": "extra",
                    "baseline_size": None,
                    "candidate_size": [c_img.width, c_img.height],
                    "baseline_mode": None,
                    "candidate_mode": c_img.mode,
                    "total_pixels": c_img.width * c_img.height,
                    "masked_pixels": 0,
                    "unmasked_pixels": c_img.width * c_img.height,
                    "changed_pixels": None,
                    "diff_pct": None,
                    "max_channel_delta": None,
                    "diff_bbox": None,
                    "mask_regions": [],
                    "diff_image": None,
                    "message": (
                        "extra frame in candidate directory (--fail-on-extra)"
                        if fail_on_extra
                        else "extra frame in candidate directory (ignored)"
                    ),
                }
            )
            continue

        b_img = read_png(baseline_files[name])
        c_img = read_png(candidate_files[name])
        rects = masks.for_frame(name)
        metrics, diff_img = compare_images(
            b_img,
            c_img,
            rects=rects,
            pixel_tol=pixel_tol,
            max_diff_pct=max_diff_pct,
            diff_mode=diff_mode,
        )

        diff_rel: str | None = None
        if diff_img is not None:
            diff_path = diffs_dir / Path(*name.split("/"))
            write_png(diff_path, diff_img)
            diff_rel = f"diffs/{name}"

        entry: dict[str, Any] = {"name": name, **metrics, "diff_image": diff_rel}
        frames.append(entry)

        fstatus = metrics["status"]
        if fstatus == "pass":
            passed += 1
        elif fstatus == "dimension_mismatch":
            dim_mismatch += 1
            has_regression = True
        else:
            failed += 1
            has_regression = True

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    overall_status = "fail" if has_regression else "pass"

    report: dict[str, Any] = {
        "schema_version": 1,
        "status": overall_status,
        "elapsed_ms": elapsed_ms,
        "baseline_dir": str(baseline_dir),
        "candidate_dir": str(candidate_dir),
        "out_dir": str(out_dir),
        "options": {
            "pixel_tol": pixel_tol,
            "max_diff_pct": max_diff_pct,
            "fail_on_extra": fail_on_extra,
            "diff_mode": diff_mode,
            "masks_file": str(masks_path) if masks_path is not None else None,
        },
        "summary": {
            "total_frames": len(frames),
            "passed": passed,
            "failed": failed,
            "dimension_mismatch": dim_mismatch,
            "missing": missing,
            "extra": extra,
        },
        "frames": frames,
    }

    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "report.json").write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
        (out_dir / "report.html").write_text(render_html_report(report), encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot write report to {out_dir}: {exc}") from exc

    return (1 if has_regression else 0), report


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Compare baseline and candidate PNG screenshot folders (zero external deps)."
    )
    parser.add_argument("--baseline", required=True, type=Path, help="Baseline PNG directory")
    parser.add_argument("--candidate", required=True, type=Path, help="Candidate PNG directory")
    parser.add_argument("--out", required=True, type=Path, help="Output directory for report/diffs")
    parser.add_argument("--masks", type=Path, default=None, help="Optional ignore-region masks JSON")
    parser.add_argument(
        "--pixel-tol",
        type=int,
        default=0,
        help="Per-channel delta tolerance (0-255, default: 0)",
    )
    parser.add_argument(
        "--max-diff-pct",
        type=float,
        default=0.0,
        help="Max allowed changed unmasked pixel percentage (0-100, default: 0.0)",
    )
    parser.add_argument(
        "--fail-on-extra",
        action="store_true",
        help="Fail when candidate contains PNG files absent from baseline",
    )
    parser.add_argument(
        "--diff-mode",
        choices=("side-by-side", "overlay"),
        default="side-by-side",
        help="Diff image layout (default: side-by-side)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        code, report = run_diff(
            baseline_dir=args.baseline,
            candidate_dir=args.candidate,
            out_dir=args.out,
            masks_path=args.masks,
            pixel_tol=args.pixel_tol,
            max_diff_pct=args.max_diff_pct,
            fail_on_extra=args.fail_on_extra,
            diff_mode=args.diff_mode,
        )
    except (InputError, PngError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    s = report["summary"]
    print(
        f"{report['status'].upper()}: total={s['total_frames']} passed={s['passed']} "
        f"failed={s['failed']} dim_mismatch={s['dimension_mismatch']} "
        f"missing={s['missing']} extra={s['extra']} ({report['elapsed_ms']} ms)"
    )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
