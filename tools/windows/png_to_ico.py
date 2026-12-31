#!/usr/bin/env python3
"""Convert a square PNG (e.g. ipcproxy-go/ui-spike/icon.png) into a deterministic Windows .ico.

Pure Python stdlib (no Pillow or Go toolchain required). Embeds the PNG payload directly as a
256x256 (or original-size up to 256) PNG-in-ICO entry, supported by Windows Vista+ and Inno Setup 6.
"""
from __future__ import annotations

import argparse
import pathlib
import struct
import sys


def png_dimensions(data: bytes) -> tuple[int, int]:
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        raise ValueError("input is not a valid PNG file")
    width, height = struct.unpack(">II", data[16:24])
    if width <= 0 or height <= 0:
        raise ValueError(f"invalid PNG dimensions: {width}x{height}")
    return width, height


def build_ico(png_bytes: bytes) -> bytes:
    w, h = png_dimensions(png_bytes)
    # In ICO format, width/height bytes store 0 to represent 256 px (or PNG-compressed >=256 px).
    bw = w if w < 256 else 0
    bh = h if h < 256 else 0
    header = struct.pack("<HHH", 0, 1, 1)  # reserved=0, type=1 (icon), count=1
    entry = struct.pack("<BBBBHHII", bw, bh, 0, 0, 1, 32, len(png_bytes), 6 + 16)
    return header + entry + png_bytes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Wrap a PNG icon into a deterministic Windows .ico file.")
    parser.add_argument("src_png", type=pathlib.Path, help="Input PNG file")
    parser.add_argument("dst_ico", type=pathlib.Path, help="Output ICO file")
    args = parser.parse_args(argv)

    png_bytes = args.src_png.read_bytes()
    ico_bytes = build_ico(png_bytes)
    args.dst_ico.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.dst_ico.with_name(args.dst_ico.name + ".tmp")
    tmp.write_bytes(ico_bytes)
    tmp.replace(args.dst_ico)
    return 0


if __name__ == "__main__":
    sys.exit(main())
