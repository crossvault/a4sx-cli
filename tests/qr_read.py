"""Read a QR code back, for tests: `screen` turns terminal output into the modules a person sees, `read` decodes them.
Written from ISO/IEC 18004 on its own: it shares nothing with the encoder in cli/amdx.py. Levels L and M, byte mode, versions
1-10, and no error correction: a single wrong module is an error here."""
from __future__ import annotations

import re

SGR = re.compile(r"\x1b\[([0-9;]*)m")
BLACK, WHITE = 16, 231
#: (data codewords of each block, error-correction codewords per block), by the level's two format bits
LAYOUT = {0b01: {1: ([19], 7), 2: ([34], 10), 3: ([55], 15), 4: ([80], 20), 5: ([108], 26), 6: ([68] * 2, 18),
                 7: ([78] * 2, 20), 8: ([97] * 2, 24), 9: ([116] * 2, 30), 10: ([68] * 2 + [69] * 2, 18)},
          0b00: {1: ([16], 10), 2: ([28], 16), 3: ([44], 26), 4: ([32] * 2, 18), 5: ([43] * 2, 24), 6: ([27] * 4, 16),
                 7: ([31] * 4, 18), 8: ([38, 38, 39, 39], 22), 9: ([36] * 3 + [37] * 2, 22), 10: ([43] * 4 + [44], 26)}}
CENTRES = {1: [], 2: [18], 3: [22], 4: [26], 5: [30], 6: [34], 7: [22, 38], 8: [24, 42], 9: [26, 46], 10: [28, 50]}
MASK = [lambda y, x: (y + x) % 2, lambda y, x: y % 2, lambda y, x: x % 3, lambda y, x: (y + x) % 3,
        lambda y, x: (y // 2 + x // 3) % 2, lambda y, x: (y * x) % 2 + (y * x) % 3,
        lambda y, x: ((y * x) % 2 + (y * x) % 3) % 2, lambda y, x: ((y + x) % 2 + (y * x) % 3) % 2]


def screen(lines: list[str]) -> list[list[bool]]:
    """The modules of lines of half blocks (True = dark). Every character must have black and white set by itself, so
    nothing depends on the terminal's own colours, and every line must end with them off."""
    rows = []
    for line in lines:
        fg = bg = None
        top, low = [], []
        for part in re.split(r"(\x1b\[[0-9;]*m)", line):
            m = SGR.fullmatch(part)
            if m:
                v = m.group(1).split(";")
                if v == ["0"]:
                    fg = bg = None
                    continue
                assert v[0:2] == ["38", "5"] and v[3:5] == ["48", "5"] and len(v) == 6, part
                fg, bg = int(v[2]), int(v[5])
                assert {fg, bg} == {BLACK, WHITE}
                continue
            for ch in part:
                assert fg is not None, "a character in the terminal's own colours"
                up, down = {" ": (bg, bg), "\u2580": (fg, bg), "\u2584": (bg, fg), "\u2588": (fg, fg)}[ch]
                top.append(up == BLACK)
                low.append(down == BLACK)
        assert fg is None, "the colours stay on after the line"
        rows += [top, low]
    return rows


def crop(rows: list[list[bool]]) -> list[list[bool]]:
    """The code without its light border, at least 4 modules at the sides and 2 above and below."""
    ys = [y for y, r in enumerate(rows) if any(r)]
    xs = [x for r in rows for x, v in enumerate(r) if v]
    y0, y1, x0, x1 = ys[0], ys[-1], min(xs), max(xs)
    assert min(x0, min(map(len, rows)) - 1 - x1) >= 4 and min(y0, len(rows) - 1 - y1) >= 2, "quiet zone too small"
    out = [r[x0:x1 + 1] for r in rows[y0:y1 + 1]]
    assert len(out) == len(out[0])
    return out


def _times2(a: int, n: int) -> int:
    for _ in range(n):
        a = a << 1 ^ (0x11D if a & 0x80 else 0)
    return a


def read(m: list[list[bool]]) -> str:
    n = len(m)
    v, rest = divmod(n - 17, 4)
    assert rest == 0 and 1 <= v <= 10
    for oy, ox in ((0, 0), (0, n - 7), (n - 7, 0)):
        assert ["".join(".#"[x] for x in m[oy + y][ox:ox + 7]) for y in range(7)] == [
            "#######", "#.....#", "#.###.#", "#.###.#", "#.###.#", "#.....#", "#######"]
    assert all(m[6][i] == m[i][6] == (i % 2 == 0) for i in range(8, n - 8)) and m[n - 8][8]
    one = [m[8][x] for x in (0, 1, 2, 3, 4, 5, 7, 8)] + [m[y][8] for y in (7, 5, 4, 3, 2, 1, 0)]
    two = [m[n - 1 - i][8] for i in range(7)] + [m[8][n - 8 + i] for i in range(8)]
    assert one == two
    fmt = int("".join("01"[b] for b in one), 2) ^ 0b101010000010010
    r = fmt
    for i in range(14, 9, -1):
        if r >> i & 1:
            r ^= 0b10100110111 << i - 10
    assert r == 0 and fmt >> 13 in LAYOUT, "format bits, or not level L or M"
    mask = MASK[fmt >> 10 & 7]

    def fixed(y, x):
        if (y < 9 and (x < 9 or x > n - 9)) or (y > n - 9 and x < 9) or 6 in (y, x):
            return True
        if v >= 7 and ((y < 6 and x > n - 12) or (x < 6 and y > n - 12)):
            return True
        c = [6, *CENTRES[v]]
        return any(abs(y - a) < 3 and abs(x - b) < 3 for a in c for b in c
                   if (a, b) not in ((6, 6), (6, c[-1]), (c[-1], 6)) and v > 1)
    bits = []
    for k, right in enumerate([x for x in range(n - 1, 0, -2) if x > 6] + [5, 3, 1]):
        for y in (range(n) if k % 2 else range(n - 1, -1, -1)):
            bits += [m[y][x] ^ (mask(y, x) == 0) for x in (right, right - 1) if not fixed(y, x)]
    words = [int("".join("01"[b] for b in bits[i:i + 8]), 2) for i in range(0, len(bits) - 7, 8)]
    sizes, ec = LAYOUT[fmt >> 13][v]
    assert len(words) == sum(sizes) + ec * len(sizes)
    it = iter(words)
    blocks = [[] for _ in sizes]
    for i in range(max(sizes)):
        for b, size in zip(blocks, sizes):
            if i < size:
                b.append(next(it))
    data = [w for b in blocks for w in b]
    for _ in range(ec):
        for b in blocks:
            b.append(next(it))
    for b in blocks:
        for root in range(ec):
            s = 0
            for w in b:
                s = _times2(s, root) ^ w
            assert s == 0, "a codeword is wrong"
    raw = "".join(format(w, "08b") for w in data)
    assert raw[:4] == "0100", "not byte mode"
    wide = 8 if v < 10 else 16
    count = int(raw[4:4 + wide], 2)
    raw = raw[4 + wide:]
    return bytes(int(raw[i:i + 8], 2) for i in range(0, 8 * count, 8)).decode()
