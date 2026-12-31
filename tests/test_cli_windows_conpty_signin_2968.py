"""#2968: `a4sx cell deploy`'s sign-in under Windows' pseudo-console (ConPTY) shows Claude Code's whole address.

The ConPTY path used the old screen filter, whose long-run rule (44 or more base64url characters in a row) took
Claude Code 2.1.340's sign-in address (`authorize?` and a 44-character value) for a token body: everything from
`authorize?` on, its OSC 8 link and the "Paste code here if prompted" prompt included, was withheld. Both paths now
use _DeployShapeFilter (#2966's rules). ConPTY doesn't pass Claude Code's bytes on: it paints its own screen, so these
tests paint one the way ConPTY does (rows joined with CR LF or placed with a cursor move, blanks as moves right,
`\\x1b[K` at each row's end, the cursor hidden while painting, a hyperlink opened again on each row of a wrapped
address) at 60, 80 and 120 columns, and check what reaches the person: the address and the prompt whole, the token
never."""
from __future__ import annotations

import itertools
import json
import pathlib
import random
import re
import time

import pytest

from tests.test_cli_cell_deploy_windows import _FakeConpty
from tests.test_cli_mesh_registry import amdx  # noqa: F401

# ---- Claude Code 2.1.340's own writes (as in #2966's tests: test_cli_linux_signin_sitting.py) -----------------------
Q44 = "Zk3pQ9rT_vX2bN7mL4cW8yH1gF6dS0aJ5eU-iO3tRq7w"   # the address's query: ONE run of 44 base64url characters
REAL_URL = "https://claude.ai/oauth/authorize?" + Q44
CC = "q3Zr9_Kd-7LmP2xVb8NwT4yHs6JfE1uGc0RtYaQoWiM"
ST = "Hn5-Fk2Lp8Rx_Tq1Vz7Mb4Ns9Wd3Gc6Ja0Ye2Ku5Xo"
LONG_URL = ("https://claude.ai/oauth/authorize?code=true&client_id=9d1c250a-e61b-44d9-88ed-5944d1962f5e&response_type="
            "code&redirect_uri=http%3A%2F%2Flocalhost%3A45454%2Fcallback&scope=user%3Ainference&code_challenge=" + CC
            + "&code_challenge_method=S256&state=" + ST)
#: the 429-byte write Claude Code 2.1.340 made in the review's headless retest (shape from the redacted capture)
REAL_CHUNK = ("\x1b[2GBrowser\x1b[10Gdidn't\x1b[17Gopen?\x1b[23GUse\x1b[27Gthe\x1b[31GURL\x1b[35Gbelow\x1b[41Gto"
              "\x1b[44Gsign\x1b[49Gin\x1b[52G\x1b[38;5;246m(c\x1b[55Gto\x1b[58Gcopy)\x1b[39m\r\r\n\r\r\n"
              "\x1b]8;id=k3x9qa;" + REAL_URL + "\x07\x1b[38;5;246m" + REAL_URL + "\x1b[39m\x1b]8;;\x07\r\r\n\r\r\n"
              "\x1b[2GPaste\x1b[8Gcode\x1b[13Ghere\x1b[18Gif\x1b[21Gprompted\r\r\n\x1b[2G\x1b[38;5;246m>\x1b[4G\x1b[39m"
              "\x1b[7m \x1b[27m\r\r\n\x1b[3C\x1b[1A")
LONG_CHUNK = REAL_CHUNK.replace(REAL_URL, LONG_URL)
DONE = ("\r\r\n\x1b[2G\x1b[38;5;114m✔\x1b[4GLong-lived\x1b[15Gauthentication\x1b[30Gtoken\x1b[36Gcreated\x1b[39m"
        "\r\r\n\r\r\n\x1b[2GYour\x1b[7GOAuth\x1b[13Gtoken\x1b[19G(valid\x1b[26Gfor\x1b[30G1\x1b[32Gyear):\r\r\n\r\r\n"
        "\x1b[2G")
_AL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
TOKEN = "sk-ant-oat01-" + "".join(random.Random(2968).choice(_AL) for _ in range(95))
BODY = TOKEN[13:]
PREFIX = amdx._DEPLOY_SETUP_TOKEN_PREFIX


def _token_row(tok=TOKEN):
    return "\x1b[38;5;220m" + tok + "\x1b[39m\r\r\n\r\r\n\x1b[2GStore\x1b[8Gthis\x1b[13Gtoken\x1b[19Gsecurely.\r\r\n"


def test_the_chunk_is_claude_codes_429_bytes_and_the_token_its_108_characters():
    assert len(REAL_CHUNK.encode()) == 429 and len(Q44) == 44 and len(TOKEN) == amdx.DEPLOY_SETUP_TOKEN_EXACT


# ---- a small VT screen, and ConPTY's way of painting it --------------------------------------------------------------
_SEQ = re.compile(r"\x1b\[([0-9;?]*)([@-~])|\x1b\]([^\x07\x1b]*)(?:\x07|\x1b\\)|\x1b[^\[\]]|[\r\n]|[^\x1b\r\n]")


class _Screen:
    """What a terminal (or ConPTY's own buffer) makes of writes, cell by cell: (character, hyperlink)."""

    def __init__(self, cols, rows=60):
        self.cols = cols
        self.cells = [[(" ", None)] * cols for _ in range(rows)]
        self.r = self.c = 0
        self.link, self.pending = None, False
        self.saved = (0, 0)

    def feed(self, s):
        for m in _SEQ.finditer(s):
            t = m.group(0)
            if m.group(2) is not None:
                self._csi(m.group(1), m.group(2))
            elif m.group(3) is not None:
                body = m.group(3)
                if body.startswith("8;"):
                    self.link = body.split(";", 2)[2] or None
            elif t == "\r":
                self.c, self.pending = 0, False
            elif t == "\n":
                self.r, self.pending = self.r + 1, False
            elif t == "\x08":
                self.c, self.pending = max(0, self.c - 1), False
            elif t == "\t":
                self.c, self.pending = min(self.cols - 1, (self.c // 8 + 1) * 8), False
            elif t in ("\x1b7", "\x1b8"):
                if t == "\x1b7":
                    self.saved = (self.r, self.c)
                else:
                    (self.r, self.c), self.pending = self.saved, False
            elif t < " " or t == "\x7f":
                pass   # NUL, BEL, SO/SI, DEL, ...: nothing on the screen
            elif not t.startswith("\x1b"):
                if self.pending:
                    self.r, self.c, self.pending = self.r + 1, 0, False
                self.cells[self.r][self.c] = (t, self.link)
                if self.c == self.cols - 1:
                    self.pending = True
                else:
                    self.c += 1
        return self

    def _csi(self, p, f):
        if p.startswith("?"):
            return
        n = [int(x) if x else 0 for x in p.split(";")] if p else []
        a = (n[0] if n else 0) or 1
        self.pending = False
        if f == "G":
            self.c = min(a, self.cols) - 1
        elif f in "Hf":
            self.r, self.c = a - 1, min((n[1] if len(n) > 1 and n[1] else 1), self.cols) - 1
        elif f == "C":
            self.c = min(self.c + a, self.cols - 1)
        elif f == "D":
            self.c = max(0, self.c - a)
        elif f == "A":
            self.r = max(0, self.r - a)
        elif f == "B":
            self.r += a
        elif f == "K":
            self.cells[self.r][self.c:] = [(" ", None)] * (self.cols - self.c)
        elif f == "J" and p in ("2", "3"):
            self.cells = [[(" ", None)] * self.cols for _ in self.cells]

    def rows(self):
        return ["".join(ch for ch, _ in row).rstrip(" ") for row in self.cells]

    def shows(self, text):
        """Whether `text` stands on the screen, across a wrap or not, blanks between its parts left out."""
        return text in re.sub(r"\s", "", "".join(self.rows()))

    def flat(self):
        """The rows as one text: a row that fills the width goes on in the next (a wrap), others end in a newline."""
        return "".join(r if len(r) == self.cols else r + "\n" for r in self.rows())

    def linked(self, url):
        return "".join(ch for row in self.cells for ch, ln in row if ln == url)


def _paint(screen, style, prev=None):
    """ConPTY's paint of `screen`: the cursor hidden, each row (only those that changed since `prev`) placed with CR LF
    ("crlf") or a cursor move ("moves", which also paints runs of blanks as a move right), a hyperlink opened again on
    each row, `\\x1b[K` at the end of each row short of the width, then the cursor put back and shown."""
    out = ["\x1b[?25l", "\x1b[H"]
    last = max([i for i, row in enumerate(screen.cells) if any(ch != " " for ch, _ in row)] + [0])
    at = 0
    for r in range(last + 1):
        row = screen.cells[r]
        if prev is not None and r < len(prev.cells) and prev.cells[r] == row:
            continue
        if style == "crlf" and prev is None:
            out.append("\r\n" * (r - at))
        else:
            out.append("\x1b[%d;1H" % (r + 1))
        at = r
        end = max([i + 1 for i, (ch, _) in enumerate(row) if ch != " "] + [0])
        c, cur = 0, None
        while c < end:
            ch, ln = row[c]
            if ln != cur:
                out.append("\x1b]8;;\x1b\\" if cur else "")
                out.append("\x1b]8;id=1;%s\x1b\\" % ln if ln else "")
                cur = ln
            if style == "moves" and ch == " " and ln is None:
                n = 1
                while c + n < end and row[c + n] == (" ", None):
                    n += 1
                if n > 1:
                    out.append("\x1b[%dC" % n)
                    c += n
                    continue
            out.append(ch)
            c += 1
        if cur:
            out.append("\x1b]8;;\x1b\\")
        if end < screen.cols:   # never after a full row: there the cursor is on its last cell, which it would erase
            out.append("\x1b[K")
    out += ["\x1b[%d;%dH" % (screen.r + 1, screen.c + 1), "\x1b[?25h"]
    return "".join(out)


def _frames(width, style, chunk=REAL_CHUNK, later=None):
    """ConPTY's output for Claude Code's `chunk` (the sign-in screen) and, when given, its `later` write (a repaint
    of only the rows that changed): (first frame, second frame or "")."""
    scr = _Screen(width).feed(chunk)
    first = _paint(scr, style)
    if later is None:
        return first, ""
    before = _Screen(width).feed(chunk)
    return first, _paint(scr.feed(later), style, prev=before)


def _run(*reads, cols=80, idle=0.0, rows=None):
    f = amdx._DeployShapeFilter(clock=lambda: _run.now, cols=cols, rows=rows)
    out = ""
    for r in reads:
        out += f.feed(r)
        if idle:
            _run.now += idle
            out += f.idle()
    return out + f.finish(), f


_run.now = 0.0
WIDTHS = (60, 80, 120)
STYLES = ("crlf", "moves")


# ---- the address and the prompt reach the person, as ConPTY paints them ---------------------------------------------
@pytest.mark.parametrize("style", STYLES)
@pytest.mark.parametrize("width", WIDTHS)
@pytest.mark.parametrize("chunk", [REAL_CHUNK, LONG_CHUNK], ids=["real-44", "long-query"])
def test_conpty_painted_sign_in_screen_reaches_the_person_split_at_every_offset(chunk, width, style):
    frame, _ = _frames(width, style, chunk)
    url = REAL_URL if chunk is REAL_CHUNK else LONG_URL
    assert "\x1b[?25l" in frame and "\x1b[K" in frame and ("\r\n" in frame or style == "moves")
    if len(url) > width:
        assert frame.count("\x1b]8;id=1;" + url) >= 2   # wrapped: the link opened again on the next row
    for i in range(len(frame) + 1):
        out, f = _run(frame[:i], frame[i:], cols=width)
        assert out == frame and not f.hidden, i   # byte for byte: link, address, prompt, cursor moves
    seen = _Screen(width).feed(out)
    flat = seen.flat()
    assert url in flat and "Paste code here if prompted" in flat and "Browser didn't open?" in flat
    assert seen.linked(url) == url   # every cell of the address carries its link, across the wrap


@pytest.mark.parametrize("width", WIDTHS)
def test_conpty_painted_screen_in_three_reads_and_byte_by_byte_reaches_the_person(width):
    for style in STYLES:
        frame, _ = _frames(width, style, LONG_CHUNK)
        rnd = random.Random(width)
        for _ in range(200):
            a, b = sorted(rnd.sample(range(1, len(frame)), 2))
            assert _run(frame[:a], frame[a:b], frame[b:], cols=width)[0] == frame, (a, b)
        out, f = _run(*frame, cols=width, idle=2.0)
        assert out == frame and not f.hidden


def test_a_read_of_only_cursor_sequences_is_shown_at_once():
    """ConPTY often shows the cursor (or moves it) in a write of its own: it is let out with that read, not held
    until the next text (#2968), and still never after a possible token start."""
    f = amdx._DeployShapeFilter(cols=80)   # (ConPTY's first write clears and homes: 2J + H, as the captures show)
    assert f.feed("\x1b[2J\x1b[HPaste code here if prompted > ") == "\x1b[2J\x1b[HPaste code here if prompted > "
    assert f.feed("\x1b[?25h") == "\x1b[?25h"
    assert f.feed("\x1b[24;31H\x1b[K") == "\x1b[24;31H\x1b[K"
    assert f.feed("x \x1b[1ms") == "x \x1b[1m"          # the colour before a held "s" goes out, the "s" waits
    assert f.feed("\x1b[?25l") == ""                    # after it: held with it
    assert f.feed("k-ant-oat01-" + BODY) == "" and f.hidden


# ---- the token never reaches the person ------------------------------------------------------------------------------
def test_nothing_from_a_stop_on_is_shown_not_even_an_escape():
    """From the end of Claude Code's line, or from a token's start, nothing more goes out: not a hyperlink whose
    address holds a body without its prefix, not a colour."""
    link = "\x1b]8;;https://x.test/?t=" + BODY + "\x07"
    for lead, shown in (("✔ Long-lived authentication token created", "✔ Long-lived authentication token created"),
                        ("Your token: \x1b[1m", "Your token: ")):   # the colour right at the token's start: not shown
        f = amdx._DeployShapeFilter(cols=80)
        out = f.feed(lead + link + "\x1b[39m" + (TOKEN if "Your" in lead else "x"))
        assert out == shown and f.hidden, lead
    f = amdx._DeployShapeFilter(cols=80)
    assert f.feed("Your token: s") == "Your token: " and f.feed(link + "k-ant-oat01-" + BODY) == "" and f.hidden


def _assert_no_token(out, lead=""):
    plain = amdx._deploy_strip_ansi(out)
    tail = plain[len(amdx._deploy_strip_ansi(lead)):]
    assert not any(w in amdx._DEPLOY_TOKEN_GAP_RUN_RE.sub("", tail) for w in amdx._DEPLOY_SETUP_TOKEN_WINDOWS)
    squeezed = re.sub(r"[^A-Za-z0-9_-]", "", plain)
    assert not any(BODY[i:i + 6] in squeezed for i in range(len(BODY) - 5))


@pytest.mark.parametrize("style", STYLES)
@pytest.mark.parametrize("width", WIDTHS)
@pytest.mark.parametrize("phrase", [True, False], ids=["after-claudes-line", "prefix-only"])
def test_conpty_painted_token_never_reaches_the_person_split_at_every_offset(phrase, width, style):
    later = (DONE if phrase else "\r\r\n\x1b[2G") + _token_row()
    first, second = _frames(width, style, REAL_CHUNK, later)
    assert TOKEN[:20] in second   # painted by ConPTY (wrapped at 60 and 80)
    stream = first + second
    for i in range(len(first), len(stream) + 1):
        out, f = _run(stream[:i], stream[i:], cols=width)
        assert f.hidden and out.startswith(first), i   # the sign-in screen before it, whole
        _assert_no_token(out, first)
        if phrase:
            assert "created" in amdx._deploy_strip_ansi(out) and "Your" not in amdx._deploy_strip_ansi(out), i
    _, f = _run(stream, cols=width)
    assert amdx._parse_setup_token(f.text(), width, pipe=False) == TOKEN


@pytest.mark.parametrize("width", (80, 120))
@pytest.mark.parametrize("k", range(1, 13))
def test_a_token_start_wrapped_by_conpty_inside_its_prefix_is_never_shown(width, k):
    """The token starts `k` columns before the console's edge: ConPTY paints its prefix over two rows (CR LF or a
    cursor move between them). No Claude Code line before it: its start alone stops the output."""
    later = "\r\r\n\x1b[%dG" % (width - k + 1) + _token_row()
    for style in STYLES:
        first, second = _frames(width, style, REAL_CHUNK, later)
        stream = first + second
        for i in range(len(first), len(stream) + 1, 3):
            out, f = _run(stream[:i], stream[i:], cols=width)
            assert f.hidden and out.startswith(first), (style, i)
            _assert_no_token(out, first)


#: Claude Code's line as plain words: at a narrow console the screen wraps it wherever the width ends, mid-word
PLAIN_DONE = ("\r\n \x1b[32m✔\x1b[39m Long-lived authentication token created\r\n\r\n"
              " Your OAuth token (valid for 1 year):\r\n\r\n ")


@pytest.mark.parametrize("width", (20, 24, 31, 38, 80))
def test_claudes_line_wrapped_mid_word_by_conpty_still_hides_a_body_without_its_prefix(width):
    """At a narrow console ConPTY wraps "Long-lived authentication token created" inside a word; a token body painted
    without its prefix after it (a cursor move over unchanged cells) is still never shown."""
    later = PLAIN_DONE + _token_row(" " * 13 + BODY)
    rows = _Screen(width).feed(REAL_CHUNK + later).rows()
    i = next(i for i, r in enumerate(rows) if "Long-lived" in r)
    if width < 80:   # cut inside one of its words
        assert "created" not in rows[i] and rows[i][-1:].isalpha() and rows[i + 1][:1].isalpha()
    for style in STYLES:
        first, second = _frames(width, style, REAL_CHUNK, later)
        stream = first + second
        for i in range(len(first), len(stream) + 1, 2):
            out, f = _run(stream[:i], stream[i:], cols=width)
            assert f.hidden, (style, i)
            _assert_no_token(out, first)
            assert "Store" not in amdx._deploy_strip_ansi(out), (style, i)


@pytest.mark.parametrize("gap", ["\x1b[3;999H", "\x1b[900C", " " * 600, "\r\n" + " " * 300 + "\r\n"])
def test_claudes_line_with_a_long_move_between_its_words_still_hides_a_body_without_its_prefix(gap):
    """At a wide console ConPTY may move the cursor far right (up to 999 blanks) between words it paints; the start
    of Claude Code's line, shown in an earlier read, is still found when its end comes."""
    f = amdx._DeployShapeFilter(cols=1000)
    out = f.feed("\x1b[2J\x1b[H✔ Long-lived" + gap) + f.feed("authentication" + gap + "tok") + f.feed("en created")
    out += f.feed("\r\n\r\nYour OAuth token:\r\n" + BODY + "\r\n") + f.finish()
    assert f.hidden and out.endswith("en created") and "Your" not in out and BODY[:6] not in out


#: #2966 delta 1's gaps between the prefix letters, and ConPTY's own (cursor hidden, erase, moves, a row break)
GAPS = ["\t", "\x1b[1C", "\x1b[1A\x1b[1B", "\r", " ", "\x1b[38;5;220m", "x\x08", "\x1b[?25l\x1b[?25h", "\x1b[K",
        "\x1b[12;40H", "\r\n", "x\x1b[1D", "\x1b]8;;\x1b\\"]


@pytest.mark.parametrize("gap", GAPS, ids=["tab", "cuf", "cuu-cud", "cr", "space", "sgr", "bs", "cursor", "el", "cup",
                                           "crlf", "cub", "osc8-end"])
def test_gaps_between_the_prefix_letters_never_let_any_of_the_token_through_conpty(gap):
    """#2966 delta 1 on the ConPTY path: the token's start is found with gaps between all its letters, split at every
    offset, and byte by byte with idle calls and 2 s gaps; nothing after the painted sign-in screen goes out."""
    lead = _frames(80, "crlf", REAL_CHUNK)[0] + "\x1b[9;2H"
    row = gap.join(PREFIX) + BODY + "\r\n"
    for i in range(len(row) + 1):
        out, f = _run(lead + row[:i], row[i:], cols=80)
        assert f.hidden and out == lead, (i, out[len(lead):])
    out, f = _run(*([lead] + list(row)), cols=80, idle=2.0)
    assert f.hidden and out == lead


def _overwritten(prefix, wrong, fix, col0=2):
    """`prefix` painted with a wrong letter at each index in `wrong`, each put right at once by `fix` (its column)."""
    return "".join(("Z" + fix(col0 + i) + ch) if i in wrong else ch for i, ch in enumerate(prefix))


FIXES = {"bs": lambda c: "\x08", "cub": lambda c: "\x1b[1D", "cha": lambda c: "\x1b[%dG" % c,
         "cup": lambda c: "\x1b[9;%dH" % c}


@pytest.mark.parametrize("fix", sorted(FIXES))
def test_a_repaint_that_puts_prefix_letters_over_wrong_ones_never_lets_the_token_through(fix):
    """ConPTY may paint a cell and paint it again (a backspace, a move left, to a column or to row;column, then the
    right letter). With two such letters put right no 6 letters of the prefix stand in a row in the bytes, yet the
    screen shows `sk-ant-oat01-`: the start is still found, the screen before it shown whole."""
    import itertools
    lead = _frames(80, "moves", REAL_CHUNK)[0] + "\x1b[9;2H"
    for wrong in itertools.combinations(range(13), 2):
        row = _overwritten(PREFIX, wrong, FIXES[fix]) + BODY + "\r\n"
        for i in range(0, len(row) + 1, 4):
            out, f = _run(lead + row[:i], row[i:], cols=80)
            # at most the wrong letter painted in place of the "s" (it is no letter of the token) goes out
            assert f.hidden and out.startswith(lead), (wrong, i)
            assert set(amdx._deploy_strip_ansi(out[len(lead):])) <= set("Z\x08"), (wrong, i, out[len(lead):])
    out, f = _run(*([lead] + list(_overwritten(PREFIX, (4, 9), FIXES[fix]) + BODY)), cols=80, idle=2.0)
    assert f.hidden and out == lead


def test_a_move_left_by_two_over_two_wrong_letters_never_lets_the_token_through():
    """A move left by n takes back n letters (up to 4): "sk-aZZ", two left, "nt-oZZ", two left, "at01-" shows the
    start. Only one character a backspace may take back is held (#2966 delta 1), so a read that ends right after
    "sk-aZZ" lets those out (the prefix is no secret); nothing after them, and never the body."""
    lead = _frames(80, "moves", REAL_CHUNK)[0] + "\x1b[9;2H"
    for n in (2, 3, 4):
        row = ("sk-a" + "Z" * n + "\x1b[%dD" % n + "nt-o" + "Z" * n + "\x1b[%dD" % n + "at01-" + BODY + "\r\n")
        for i in range(len(row) + 1):
            out, f = _run(lead + row[:i], row[i:], cols=80)
            assert f.hidden and out.startswith(lead), (n, i)
            assert set(amdx._deploy_strip_ansi(out[len(lead):])) <= set("sk-aZ"), (n, i, out[len(lead):])
        out, f = _run(lead + row, cols=80)
        assert f.hidden and out == lead, n


def test_a_held_start_followed_only_by_taken_back_characters_hides_the_rest_and_stays_quick():
    """A possible token start, then characters each taken back at once (a backspace, a move left, a move to a cell):
    held, never shown; past HOLD_MAX of them the rest is hidden (no screen of Claude Code's does this), so a held start
    is never searched again for thousands of them. Blanks and moves alone never count."""
    import time as _t
    f = amdx._DeployShapeFilter(cols=80)
    assert f.feed("\x1b[2J\x1b[HPaste > s") == "\x1b[2J\x1b[HPaste > "
    for _ in range(2000):
        assert f.feed("\x1b[1;5H") == "" and f.feed(" " * 50) == ""   # moves and blanks: held, never counted
    assert not f.hidden and f.feed("> ") == "s" + ("\x1b[1;5H" + " " * 50) * 2000 + "> " and not f.hidden
    f = amdx._DeployShapeFilter(cols=80)   # a character a backspace may take back is settled by a gap after it
    assert f.feed("\x1b[2J\x1b[HPaste > st") == "\x1b[2J\x1b[HPaste > "
    assert f.feed("\r\n") == "st\r\n" and not f.hidden
    for fix in ("\x08", "\x1b[1D", "\x1b[9G", "\x1b[3;9H"):
        f = amdx._DeployShapeFilter(cols=80)
        t0 = _t.perf_counter()
        out = f.feed("\x1b[2J\x1b[HPaste > s")
        for i in range(5000):
            out += f.feed("x" if i % 2 == 0 else fix)
        assert f.hidden and out == "\x1b[2J\x1b[HPaste > " and f.finish() == "", fix
        assert _t.perf_counter() - t0 < 2.0, fix
        f = amdx._DeployShapeFilter(cols=80)   # under the bound, one read each: held, then settled and shown
        out = f.feed("\x1b[2J\x1b[HPaste > s")
        for _ in range(63):   # HOLD_MAX is 64: a long paste-code echo taken back in pieces still shows
            out += f.feed("x") + f.feed(fix)
        out += f.feed("> ")
        assert not f.hidden and out.endswith("> ") and out.count("x") == 63, fix


# ---- what the screen SHOWS (#2966 final review: screen.py, bsfuzz.py), not only the bytes -------------------------
#: ways to put the token on a screen with its characters taken back, overwritten or apart in the bytes
_ENC = {
    "x_bs_each": "".join(c + "x\x08" for c in TOKEN),
    "overstrike_each": "".join(c + "\x08" + c for c in TOKEN),
    "xy_bsbs_each": "".join(c + "xy\x08\x08" for c in TOKEN),
    "xyz_bs3_each": "".join(c + "xyz\x08\x08\x08" for c in TOKEN),
    "prefix_xy_bsbs_then_body": "".join(c + "xy\x08\x08" for c in PREFIX) + BODY,
    "del_prefix": "\x7f".join(PREFIX) + BODY,
    "nul_prefix": "\x00".join(PREFIX) + BODY,
    "bel_prefix": "\x07".join(PREFIX) + BODY,
    "si_prefix": "\x0f".join(PREFIX) + BODY,
    "cub_overwrite_each": "".join(c + "?\x1b[1D" for c in TOKEN),
    "cub2_overwrite_prefix": "".join(c + "??\x1b[2D" for c in PREFIX) + BODY,
    "cub_cuf_prefix": "".join(c + "\x1b[1D\x1b[1C" for c in PREFIX) + BODY,
    "cr_over_shown_prefix": "sk-an\r" + TOKEN,
    "cr_cuf_rest": "sk-an\r\x1b[5C" + TOKEN[5:],
    "decsc_restore": "\x1b7" + "?" * 13 + "\x1b8" + TOKEN,
    "every_other_cub": "".join(c + "Q\x1b[1D" if i % 2 else c for i, c in enumerate(PREFIX)) + BODY,
}


def _screen_shows_body(out, cols=200):
    scr = _Screen(cols, rows=80).feed(out)
    flat = re.sub(r"\s", "", "".join(scr.rows()))
    return [k for k in range(0, len(BODY) - 7, 4) if BODY[k:k + 8] in flat or BODY[k:k + 8] in out]


@pytest.mark.parametrize("enc", sorted(_ENC))
@pytest.mark.parametrize("lead", ["bare", "conpty", "after-claudes-line"])
def test_the_screen_never_shows_the_token_however_its_characters_are_painted(enc, lead):
    """Each way of painting the token, after nothing, after ConPTY's painted sign-in screen, or after Claude Code's
    line: in one read, byte by byte with idle calls, and split at every second offset, what the screen shows (a VT
    model: backspace, CR, moves, save/restore, controls that show nothing) never holds 8 body characters in a row."""
    first = _frames(200, "crlf", REAL_CHUNK, DONE if lead == "after-claudes-line" else None)
    pre = {"bare": "", "conpty": first[0] + "\r\n", "after-claudes-line": first[0] + first[1]}[lead]
    full = pre + _ENC[enc] + "\r\n"
    cases = [[full], list(full)] + [[full[:i], full[i:]] for i in range(len(pre), len(full) + 1, 2)]
    for reads in cases:
        out, f = _run(*reads, cols=200, idle=1.0)
        assert not _screen_shows_body(out), (enc, lead, len(reads))
        assert f.hidden, (enc, lead, len(reads))
        if lead != "bare":
            assert out.startswith(_shown_lead(first[0])), (enc, lead)


def test_a_body_painted_first_then_its_prefix_in_front_is_hidden_only_by_claudes_line():
    """A body painted first and its prefix put in front of it afterwards (CR or a move to a column) is on the screen
    before any start is: only Claude Code's line before it hides it (documented in _DeployShapeFilter). Claude Code
    prints that line before the token, so the real order is covered."""
    for enc in ("\x1b[14G" + BODY + "\r" + PREFIX, "\x1b[14G" + BODY + "\x1b[1G" + PREFIX):
        first, second = _frames(120, "crlf", REAL_CHUNK, DONE)
        full = first + second + enc + "\r\n"
        for i in range(len(first), len(full) + 1, 3):
            out, f = _run(full[:i], full[i:], cols=120)
            assert f.hidden and not _screen_shows_body(out, 120), i


def _cells_paint(screen, prev, order=1, wrap=False):
    """ConPTY's paint of only the CELLS that changed since `prev` (it skips a cell that already shows the right
    character), each run of changed cells placed with a move to row;column; `order` -1 paints the runs of a row right
    to left (a repaint out of order); `wrap`: a run that ends at the last column and goes on at the next row's first
    one is painted on without a move (the terminal's own wrap)."""
    out = ["\x1b[?25l"]
    at_end = False   # the last run painted ended at the last column
    for r, row in enumerate(screen.cells):
        old = prev.cells[r]
        runs, c = [], 0
        while c < screen.cols:
            if row[c] != old[c]:
                k = c
                while k < screen.cols and row[k] != old[k]:
                    k += 1
                runs.append((c, "".join(ch for ch, _ in row[c:k])))
                c = k
            else:
                c += 1
        for c, text in runs[::order]:
            out.append(text if wrap and at_end and c == 0 else "\x1b[%d;%dH%s" % (r + 1, c + 1, text))
            at_end = c + len(text) == screen.cols
    out.append("\x1b[?25h")
    return "".join(out)


@pytest.mark.parametrize("order", [1, -1, "wrap"], ids=["left-to-right", "right-to-left", "terminal-wrap"])
@pytest.mark.parametrize("width", (24, 80, 120))
def test_claudes_line_repainted_cell_by_cell_still_hides_a_body_without_its_prefix(width, order):
    """ConPTY repaints only the cells that changed. When the screen before already showed some of the letters of
    Claude Code's line in the same cells (here: the same line with every 3rd letter different), the bytes hold only
    the changed ones, maybe right to left; the screen shows the whole line. A body painted after it without its
    prefix is never shown."""
    line = "✔ Long-lived authentication token created"
    # every 3rd letter different, and the letters around the row's end (column 2 on: index i is at column i + 2)
    near = "".join(("#" if (i % 3 == 0 or (i + 1) % width >= width - 3 or (i + 1) % width < 2) and ch != " "
                    else ch) for i, ch in enumerate(line))
    before = _Screen(width).feed(REAL_CHUNK + "\r\r\n\x1b[2G" + near)
    after = _Screen(width).feed(REAL_CHUNK + "\r\r\n\x1b[2G" + line)
    lead = _paint(before, "crlf")
    delta = _cells_paint(after, before, 1 if order == "wrap" else order, wrap=order == "wrap")
    if order == "wrap" and width == 24:   # a changed run goes on at the next row by the terminal's wrap
        assert delta != _cells_paint(after, before, 1)
    assert "Long-lived" not in delta and "created" not in delta
    assert _Screen(width).feed(lead + delta).shows("Long-livedauthenticationtokencreated")
    body = "\x1b[12;14H" + BODY + "\r\n"
    stream = lead + delta + body
    for i in range(len(lead), len(stream) + 1):
        out, f = _run(stream[:i], stream[i:], cols=width)
        assert f.hidden and out.startswith(_shown_lead(lead)) and not _screen_shows_body(out, width), i


@pytest.mark.parametrize("width", (80, 120))
def test_claudes_line_painted_word_by_word_out_of_order_still_hides_a_body(width):
    """Its words painted last to first, each placed with a move to its column, in separate reads."""
    words = [(4, "Long-lived"), (15, "authentication"), (30, "token"), (36, "created")]
    lead = _frames(width, "crlf", REAL_CHUNK)[0]
    reads = [lead] + ["\x1b[10;%dH%s" % (c, w) for c, w in reversed(words)] + ["\x1b[12;14H" + BODY + "\r\n"]
    out, f = _run(*reads, cols=width)
    assert f.hidden and not _screen_shows_body(out, width)
    out, f = _run("".join(reads), cols=width)
    assert f.hidden and not _screen_shows_body(out, width)


def test_a_screen_without_the_token_or_claudes_line_is_never_hidden_by_the_screen_model():
    """The model only stops on what the bytes rule stops on: the sign-in screen painted cell by cell over an older
    screen, out of order, at 80 and 120 columns, is shown whole."""
    for width in (80, 120):
        old = _Screen(width).feed("x" * width * 3 + "\r\nPaste code here if prompted > \r\n")
        new = _Screen(width).feed(REAL_CHUNK)
        lead = _paint(old, "crlf")
        for order in (1, -1):
            delta = _cells_paint(new, old, order)
            out, f = _run(lead, delta, cols=width)
            assert out == lead + delta and not f.hidden, (width, order)


def test_controls_between_the_prefix_letters_stop_the_output_at_the_tokens_first_letter():
    """DEL, NUL, BEL, SO/SI between the prefix letters are gaps for the bytes rule itself, which stops exactly at the
    token's first letter (the screen model alone would hide the whole piece of output, the text before it too)."""
    for c in ("\x7f", "\x00", "\x07", "\x0e", "\x0f", "\x0b"):
        out, f = _run("Your token: " + c.join(PREFIX) + BODY + "\r\n", cols=120)
        assert f.hidden and out == "Your token: ", repr(c)


def test_a_prefix_put_right_after_a_saved_cursor_is_restored_never_lets_the_body_through():
    """ESC 7, a prefix with every 4th letter wrong (no 6 in a row), ESC 8, then the right letters painted over the
    wrong ones with moves right between them: only the screen shows `sk-ant-oat01-`. The body after it never shows."""
    wrong = "".join("?" if i % 4 == 0 else ch for i, ch in enumerate(PREFIX))
    fix = "".join(ch if i % 4 == 0 else "\x1b[1C" for i, ch in enumerate(PREFIX))
    lead = _frames(120, "crlf", REAL_CHUNK)[0] + "\x1b[10;2H"
    stream = lead + "\x1b7" + wrong + "\x1b8" + fix + BODY + "\r\n"
    assert not any(w in amdx._deploy_strip_ansi(stream) for w in amdx._DEPLOY_SETUP_TOKEN_WINDOWS)
    for i in range(len(lead), len(stream) + 1):
        out, f = _run(stream[:i], stream[i:], cols=120)
        assert f.hidden and not _screen_shows_body(out, 120), i


@pytest.mark.parametrize("width", (60, 80, 120))
def test_a_screen_hit_completed_by_a_read_of_gaps_alone_is_never_lost(width):
    """#2971 review 1: Claude Code's line with a wrong letter, then a read of only a move and a blank that puts it
    right (a gap-only read, after something held), then a body without its prefix: never shown. The same for the
    token's start with two wrong letters each put right by such a read."""
    cases = [
        ["s ", "\x1b[1;1HLong-livedXauthentication token created", "\x1b[1;11H ", "\x1b[3;14H" + BODY + "\r\n"],
        ["sk-anQt-oatQ01-\r\n\r\n\r\ns ", "\x1b[1;6H ", "\x1b[1;12H ", "\x1b[3;1H" + BODY + "\r\n"],
    ]
    for reads in cases:
        out, f = _run(*reads, cols=width)
        assert f.hidden and not _screen_shows_body(out, width), reads[1][:12]
        out, f = _run("".join(reads), cols=width)
        assert f.hidden and not _screen_shows_body(out, width), reads[1][:12]


@pytest.mark.parametrize("width", (60, 80, 120))
def test_the_cut_is_the_earliest_of_the_screen_and_the_bytes(width):
    """#2971 review 2: Claude Code's line only on the screen (a wrong pair of letters put right by a move and blanks),
    then a body without its prefix, then the prefix painted in front of it: the bytes show a token start only at the
    end, the screen showed Claude Code's line long before. Nothing from the screen's stop on is shown, in one read
    and byte by byte; the same with the token's start only on the screen."""
    frame = _frames(width, "crlf", REAL_CHUNK)[0]
    lead = frame + "\x1b[10;1H"
    for first in ("Long-livedXYauthentication token created\x1b[10;11H  ", "sk-anQt-oatQ01-\x1b[10;6H \x1b[10;12H "):
        full = lead + first + "\r\n\r\n\x1b[12;14H" + BODY + "\r" + PREFIX + "\r\n"
        for reads in ([full], [lead] + list(full[len(lead):])):
            out, f = _run(*reads, cols=width)
            assert f.hidden and not _screen_shows_body(out, width), (first[:8], len(reads))
            assert out.startswith(_shown_lead(frame)), (first[:8], len(reads))


def test_a_phrase_in_the_bytes_is_still_shown_up_to_its_end():
    """The screen's stop for Claude Code's line is right after its last letter, as the bytes rule's: the line itself
    is shown, nothing after it, in one read and byte by byte."""
    line = "\x1b[2G✔ Long-lived authentication token created"
    for reads in ([line + " successfully!\r\n" + BODY], list(line + " successfully!\r\n" + BODY)):
        out, f = _run(*reads, cols=80)
        assert f.hidden and amdx._deploy_strip_ansi(out).endswith("token created"), len(reads)


def _scrolled_starts(cols, h=30):
    """The token's start painted out of order in 3 pieces, with a scroll between them (#2971 review 3), then its body
    on the row where the screen now shows the start. Each also breaks the bytes' run with two wrong letters."""
    z = "ZZ"
    body = BODY[:cols - 14]
    return {
        "lf-at-bottom": (f"\x1b[{h};1Hsk-an\x1b[1;1H{z}\x1b[{h};1H\n\x1b[{h - 1};6Ht-oa\x1b[1;1H{z}\x1b[{h};1H\n"
                         f"\x1b[{h - 2};10Ht01-\x1b[1;1H{z}\x1b[{h - 2};14H" + body),
        "su": (f"\x1b[{h};1Hsk-an\x1b[1;1H{z}\x1b[S\x1b[{h - 1};6Ht-oa\x1b[1;1H{z}\x1b[S\x1b[{h - 2};10Ht01-"
               f"\x1b[1;1H{z}\x1b[{h - 2};14H" + body),
        "region-ind": ("\x1b[5;10r\x1b[10;1Hsk-an\x1b[1;1H" + z + "\x1b[10;1H\x1bD\x1b[9;6Ht-oa\x1b[1;1H" + z
                       + "\x1b[10;1H\x1bD\x1b[8;10Ht01-\x1b[1;1H" + z + "\x1b[8;14H" + body + "\x1b[r"),
        "sd-ri": ("\x1b[1;1Hsk-an\x1b[20;1H" + z + "\x1b[T\x1b[2;6Ht-oa\x1b[20;1H" + z + "\x1b[1;1H\x1bM\x1b[3;10H"
                  "t01-\x1b[20;1H" + z + "\x1b[3;14H" + body),
        "dch": "sk-anZZt-oaZZt01-\x1b[1;6H\x1b[2P\x1b[1;10H\x1b[2P\x1b[1;14H" + body,
        "dl": ("\x1b[3;1Hsk-an\x1b[1;1H" + z + "\x1b[1;1H\x1b[M\x1b[2;6Ht-oa\x1b[1;1H" + z + "\x1b[1;1H\x1b[M"
               "\x1b[1;10Ht01-\x1b[20;1H" + z + "\x1b[1;14H" + body),
        "ech": "sk-anZZt-oaZZt01-\x1b[1;6H\x1b[2X\x1b[1;12H\x1b[2X\x1b[1;18H" + BODY[:cols - 18],
        "el-across-rows": "sk-an\r\nQQQQQt-oa\x1b[2;5H\x1b[1K\x1b[5;1H" + BODY[:cols],
    }


@pytest.mark.parametrize("width", (60, 80, 120))
@pytest.mark.parametrize("case", ["lf-at-bottom", "su", "region-ind", "sd-ri", "dch", "dl", "ech", "el-across-rows"])
def test_a_start_painted_in_pieces_with_a_scroll_or_an_erase_between_them_never_lets_the_body_through(case, width):
    """#2971 review 3: the screen model scrolls (LF on the bottom row, SU/SD, a scroll region with IND/RI, DL) and
    follows DCH, ECH and EL, so the start these put together is found. Every split, in one read and byte by byte."""
    full = _scrolled_starts(width)[case] + "\r\n"
    cases = [[full], list(full)] + [[full[:i], full[i:]] for i in range(len(full) + 1)]
    for reads in cases:
        out, f = _run(*reads, cols=width, rows=30)
        assert f.hidden and BODY[10:30] not in out, (case, len(reads))


def test_a_scrolled_sign_in_screen_is_shown_whole_and_moves_the_model_does_not_follow_hide_the_rest():
    """A sign-in screen in a short console (10 rows) scrolls by LF on its bottom row: shown byte for byte. A move the
    model doesn't follow (left and right margins, origin mode, DEC's column insert) makes the screen unknown: nothing
    after it is shown, a later body included."""
    frame = _frames(80, "crlf", REAL_CHUNK)[0]
    stream = "\r\n" * 25 + frame + "\r\n" * 12 + "Paste code here if prompted > "
    for reads in ([stream], [stream[:300], stream[300:]]):
        out, f = _run(*reads, cols=80, rows=10)
        assert out == stream and not f.hidden
    for seq in ("\x1b[?69h", "\x1b[?6h", "\x1b[2'}", "\x1b[1 @"):
        out, f = _run("before " + seq + "after " + BODY, cols=80, rows=30)
        assert f.hidden and out == "before " and BODY[:8] not in out, repr(seq)


@pytest.mark.parametrize("fix", ["\x1b[1;6H \x1b[1;12H ", "\x1b[1;6H\x1b[1X\x1b[1;12H\x1b[1X", "\x1b[1;6Ht",
                                 "\x1b[1;5Hnt"], ids=["blank", "ech", "letter", "letters"])
@pytest.mark.parametrize("together", [True, False], ids=["one-read", "two-reads"])
def test_the_piece_that_completes_a_start_on_the_screen_is_never_shown(fix, together):
    """#2971 review 4 (m20): the blank, the erase or the letter that would complete `sk-ant` on the screen is
    withheld, so the screen still shows the wrong letters; nothing after it either."""
    first = "sk-anQt-oatQ01-"
    reads = [first + fix + BODY] if together else [first, fix + BODY]
    out, f = _run(*reads, cols=80)
    assert f.hidden and _Screen(80).feed(out).rows()[0] == first and BODY[:6] not in out


def test_after_the_filter_fails_on_a_read_nothing_held_is_shown_and_the_hidden_line_is_said(monkeypatch, capsys):
    """#2971 review 4 (m14): a read the filter raises on hides the rest of the screen (flt.hidden): the end of the
    output shows nothing held (here "s." of "minutes.", which finish() would otherwise show) and the person is told
    the rest of the screen wasn't shown."""
    con = _FakeConpty(out=[b"in a few minutes.", b"BOOM", b"more\r\n"])
    real_feed = amdx._DeployShapeFilter.feed

    def feed(self, data):
        if data == "BOOM":
            raise ValueError("a parse step failed")
        return real_feed(self, data)
    monkeypatch.setattr(amdx._DeployShapeFilter, "feed", feed)
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    assert amdx._deploy_run_setup_token("C:\\claude.exe", {}) == (1, "")
    screen = "".join(con.screen)
    assert "in a few minute" in screen and "s." not in screen and "more" not in screen
    assert amdx.DEPLOY_TEXT_SIGNIN_HIDDEN_SCREEN in capsys.readouterr().err


#: (RI, SD, SU and IND are off the allowlist since #2971 D3: they hide the rest, NARROWED_AWAY; LF is the one scroll)
_TWO_ROW_SCROLLS = {   # (where the first piece goes, a scroll by two rows, the rows the next pieces go to)
    "lf-at-bottom": ("\x1b[30;1H", "\x1b[30;1H\n\n", (28, 26)),
}


@pytest.mark.parametrize("width", (60, 80, 120))
@pytest.mark.parametrize("how", sorted(_TWO_ROW_SCROLLS))
def test_a_start_put_together_by_scrolls_of_two_rows_never_lets_the_body_through(how, width):
    """"sk-a", a scroll by two rows, "nt-o" after it where it now is, another, "at01-" and the body: without the
    scrolls (or in a console of another height) the three pieces stand two rows apart and no 6 letters of the
    prefix are next to each other anywhere, in the bytes or on the screen; only a model that scrolls, at the
    console's height (30 rows here), sees the start."""
    first, scroll, (r2, r3) = _TWO_ROW_SCROLLS[how]
    full = (first + "sk-a\x1b[15;1HZZ" + scroll + "\x1b[%d;5Hnt-o\x1b[15;1HZZ" % r2 + scroll
            + "\x1b[%d;9Hat01-" % r3 + BODY[:width - 14] + "\r\n")
    assert not any(w in amdx._deploy_strip_ansi(full) for w in amdx._DEPLOY_SETUP_TOKEN_WINDOWS)
    for reads in [[full], list(full)] + [[full[:i], full[i:]] for i in range(len(full) + 1)]:
        out, f = _run(*reads, cols=width, rows=30)
        assert f.hidden and BODY[10:30] not in out, len(reads)


# ---- #2971 delta review: an allowlist; anything else hides the rest -----------------------------------------------
#: sequences the model doesn't follow (the review's list): each makes the screen unknown
UNFOLLOWED = ["\x1b[2a", "\x1b[2e", "\x1b[2I", "\x1b[3b", "\x1b[4h", "\x1b[20h", "\x1b[?7l", "\x1b[!p",
              "\x1b[1;1;2;2$x",
              "\x1b[1;1;2;2;1;3;3;1$v", "\x1b[1;1;2;2$z", "\x1b[?K", "\x1b[?J", "\x1b[?3h", "\x1b[?6h", "\x1b[?69h",
              "\x1b[2'}", "\x1b[1 @", "\x1b[8;24;80t", "\x1b(0", "\x1b#8", "\x1bP1$r\x1b\\", "\x1b[1;2T", "\u009b2a",
              "\u0085", "\u008d"]


@pytest.mark.parametrize("seq", UNFOLLOWED, ids=[repr(s) for s in UNFOLLOWED])
def test_a_sequence_the_model_does_not_follow_hides_everything_from_it_on(seq):
    """#2971 delta review 1, 3: not on _DEPLOY_SCREEN_KNOWN (or a C1 control as UTF-8): from that sequence on nothing
    is shown, a token body included, in one read and split anywhere."""
    full = "before " + seq + "after sk-a" + BODY + "\r\n"
    for reads in [[full], list(full)] + [[full[:i], full[i:]] for i in range(len(full) + 1)]:
        out, f = _run(*reads, cols=80)
        assert f.hidden and out == "before " and f.said_unknown, (repr(seq), len(reads))


#: what ConPTY really sends (Claude Code 2.1.340's sign-in under ConPTY, fixture-conpty.bin: its sequence classes),
#: around a ConPTY-style paint of the sign-in screen
CONPTY_START = ("\x1b[?25l\x1b[2J\x1b[m\x1b[H\x1b]0;claude\x07\x1b[?25h\x1b[?2004h\x1b[?2031h\x1b[<u\x1b[>5u\x1b[>4;2m"
                "\x1b[?2026h\x1b[?2026l\x1b[>0q\x1b[?u\x1b]7501;?\x07\x1b[?2026h")
CONPTY_END = "\x1b[?2026l\x1b[38;2;153;153;153m\x1b[m\x1b[1C\x1b[39C\x1b[K\x1b[?25h"   # (no ED 0: never seen)


@pytest.mark.parametrize("style", STYLES)
@pytest.mark.parametrize("width", WIDTHS)
@pytest.mark.parametrize("chunk", [REAL_CHUNK, LONG_CHUNK], ids=["real-44", "long-query"])
def test_the_allowlist_shows_conptys_real_sign_in_screen_whole(chunk, width, style):
    """The guard against hiding too much (#2971 delta review 1): ConPTY's real sequence classes (cursor hidden and
    shown, CUP per row, EL / ED, SGR resets and true colour, OSC 8 per row, synchronized output, the keyboard and
    colour-scheme modes, the queries), around the 429-byte write painted ConPTY's way: the whole address, its link
    and the paste prompt, at 60/80/120 columns, every split."""
    frame = _frames(width, style, chunk)[0]
    stream = CONPTY_START + frame + CONPTY_END
    shown = amdx._deploy_vt_split(stream)[0]
    expect = "".join(r for r, _ in shown)   # the title and the OSC 7501 query are dropped, as ever
    for i in range(len(stream) + 1):
        out, f = _run(stream[:i], stream[i:], cols=width, rows=30)
        assert out == expect and not f.hidden, i
    url = REAL_URL if chunk is REAL_CHUNK else LONG_URL
    seen = _Screen(width).feed(expect)
    assert url in seen.flat() and "Paste code here if prompted" in seen.flat() and seen.linked(url) == url


def test_the_real_conpty_capture_shows_its_screen_up_to_the_token():
    """fixture-conpty.bin (Claude Code 2.1.340 under ConPTY, scrubbed) through the filter: nothing in it is unknown
    before the token's place; the address and the paste prompt are shown."""
    import pathlib
    import struct
    FX = pathlib.Path(__file__).parent / "fixtures" / "linux_signin_2026-12-11"
    def _records(data: bytes) -> list:
        out, i = [], 0
        while i < len(data):
            assert data[i] == 0
            (n,) = struct.unpack(">I", data[i + 1:i + 5])
            out.append(data[i + 5:i + 5 + n])
            i += 5 + n
        return out
    data = b"".join(_records((FX / "fixture-conpty.bin").read_bytes())).decode("utf-8", "replace")
    out, f = _run(data, cols=120, rows=30)
    flat = amdx._deploy_strip_ansi(out)
    assert "claude.ai/oauth/authorize" in flat.replace("\x1b[1C", " ") or "oauth" in flat
    assert "Paste" in flat and "code" in flat and f.hidden


def test_an_unknown_sequence_says_the_hidden_line_at_once_and_only_once(monkeypatch, capsys):
    """When an unknown sequence hides the rest, the approved line is said right then, on the
    screen after what was shown (synchronized output ended first: #2971 D3 nit 5), so a headless person knows why the
    address is missing; exactly once, though reads come after it (D3 nit 1), and not again at the end."""
    con = _FakeConpty(out=[b"Browser didn't open? ", "\x1b[!p".encode() + b"https://claude.ai/oauth/x\r\n",
                           b"more\r\n", b"and more\r\n", b"\x1b[!p again\r\n"])
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    amdx._deploy_run_setup_token("C:\\claude.exe", {})
    screen = "".join(con.screen)
    line = amdx.DEPLOY_TEXT_SIGNIN_HIDDEN_SCREEN
    assert line == ("(The rest of Claude's sign-in screen was not shown here because it may contain the sign-in.)")
    assert screen.startswith("Browser didn't open? \x1b[?2026l\r\n" + line + "\r\n") and "claude.ai" not in screen
    assert screen.count(line) == 1 and "more" not in screen and screen.endswith(amdx.DEPLOY_VT_RESET)
    assert line not in capsys.readouterr().err


def test_on_a_quiet_console_the_hidden_line_is_said_at_the_end(monkeypatch, capsys):
    """#2971 D3 nit 4: a console that can't be written to any more (quiet) never showed the line at once, so it is
    said at the end, on stderr, once."""
    con = _FakeConpty(out=[b"Browser didn't open? ", b"\x1b[!phttps://claude.ai/oauth/x\r\n", b"more\r\n"])

    def show(s):
        raise OSError("the console is gone")
    con.show = show
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    amdx._deploy_run_setup_token("C:\\claude.exe", {})
    assert capsys.readouterr().err.count(amdx.DEPLOY_TEXT_SIGNIN_HIDDEN_SCREEN) == 1


def test_the_console_reset_ends_what_setup_token_may_have_left_on():
    """#2971 D3 nit 5: synchronized output first (a cut inside a ?2026h frame), then what setup-token puts back
    itself at its end (#2966's captures), since its end is hidden with the token; nothing on the allowlist turns on
    the alternate screen or a mouse mode, so neither needs putting back."""
    reset = amdx.DEPLOY_VT_RESET
    assert reset.startswith("\x1b[?2026l") and reset.endswith("\r\n")
    for seq in ("\x1b[0m", "\x1b[?25h", "\x1b[?2031l", "\x1b[?2004l"):
        assert seq in reset
    assert "u" not in reset and ">" not in reset   # never a kitty pop or modifyOtherKeys: we never pushed (run A)
    modes = amdx._DEPLOY_SCREEN_KNOWN["modes"]
    assert not any(m + "h" in modes for m in ("47", "1047", "1049", "1000", "1002", "1003", "1005", "1006", "1015",
                                              "1016"))
    for seq in ("\x1b[?1049h", "\x1b[?1000h", "\x1b[?1006h", "\x1b[?47h"):
        out, f = _run("a" + seq + "b", cols=80)
        assert f.hidden and out == "a", repr(seq)


#: #2971 D3 blocker 2: what the allowlist was narrowed to, and why (the evidence: _DEPLOY_SCREEN_KNOWN's comment)
NARROWED_AWAY = [
    "\x1b[5;9f", "\x1b[2E", "\x1b[2F", "\x1b[5`", "\x1b[5d", "\x1b[3X", "\x1b[2P", "\x1b[2@", "\x1b[2L", "\x1b[2M",
    "\x1b[2S", "\x1b[2T", "\x1b[5;20r", "\x1b[r", "\x1b[s", "\x1b[u", "\x1b[5n", "\x1b[0c", "\x1b[2 q", '\x1b[1"q',
    "\x1b[4$p", "\x1b[?2026$p", "\x1b[?6n", "\x1b[=c", "\x1b[J", "\x1b[0J", "\x1b[1J", "\x1b[3J",
    "\x1b[2K", "\x1b[1K", "\x1b[1;2C", "\x1b[1;2;3H", "\x1b[1;31m", "\x1b[38;5;1;1m",
    "\x1b[1u", "\x1b[>1c",
    "\x1b[?1h", "\x1b[?5h", "\x1b[?12h", "\x1b[?47h", "\x1b[?1047h", "\x1b[?1049h", "\x1b[?1049l", "\x1b[?1005h",
    "\x1b[?1015h", "\x1b[?7h", "\x1b[?1000h", "\x1b[?1002h", "\x1b[?1003h", "\x1b[?1006h", "\x1b[?1016h",
    "\x1b[?25;2004h", "\x1b[?2026;25l", "\x1b[4l", "\x1b[20l", "\x1b[25h",
    "\x1b7", "\x1b8", "\x1bD", "\x1bE", "\x1bM", "\x1bc", "\x1b=", "\x1b>", "\x1b\\", "\x1b(B", "\x1b)B",
    "\x1b[1:2C", "\x1b[38:2::1:2:3m", "\x1b[38;2;1:2;3m", "\x1b[2:J", "\x1b[?25:1h", "\x1b[1;1:2H",
]


@pytest.mark.parametrize("seq", NARROWED_AWAY, ids=[repr(s) for s in NARROWED_AWAY])
def test_a_sequence_narrowed_off_the_allowlist_hides_everything_from_it_on(seq):
    """#2971 D3 blocker 2: the list holds only what the captures show, with their numbers of parameters and no colon;
    every other move, erase, mode, scroll region, saved cursor, alternate screen and ESC sequence hides the rest."""
    full = "before " + seq + "after sk-a" + BODY + "\r\n"
    for reads in [[full], list(full)] + [[full[:i], full[i:]] for i in range(len(full) + 1)]:
        out, f = _run(*reads, cols=80)
        assert f.hidden and out == "before " and f.said_unknown, (repr(seq), len(reads))


#: one of each class on the list, as the captures show it: none of them hides anything
ON_THE_LIST = ["\x1b[m", "\x1b[1m", "\x1b[38;5;246m", "\x1b[38;2;1;2;3m", "\x1b[H", "\x1b[5;9H", "\x1b[3C", "\x1b[K",
               "\x1b[2J", "\x1b[>0q", "\x1b[1A", "\x1b[1B",
               "\x1b[3D", "\x1b[4G", "\x1b[c", "\x1b[>c", "\x1b[6n", "\x1b]8;;https://claude.ai/x\x1b\\",
               "\x1b]8;;\x07"] + ["\x1b[?%s%s" % (m, f) for m in ("25", "1004", "2004", "2026", "2031", "9001")
                                  for f in "hl"] + ["\x1b[?%sl" % m for m in ("1000", "1002", "1003", "1006", "1016")]


def test_each_class_on_the_allowlist_shows_as_it_comes():
    assert len(ON_THE_LIST) == 36
    for seq in ON_THE_LIST:
        full = "\x1b[20;1Hbefore " + seq + "after\r\n"
        expect = "".join(r for r, _ in amdx._deploy_vt_split(full)[0])
        out, f = _run(full, cols=80)
        assert out == expect and not f.hidden and not f.screen.unknown, repr(seq)


@pytest.mark.parametrize("case", ["cuu", "cud", "cub", "cha", "cup", "el", "ed"])
def test_each_move_and_erase_on_the_list_is_followed(case):
    """The moves and erases left on the list are followed as a terminal does (no scroll region can be set, so CUU and
    CUD stop only at the screen's edges): "sk-a" and "nt-oa" stand next to each other only on the screen, and only if
    the model follows that one; or (el, ed) an erase takes "sk-a" away, and nothing is hidden."""
    full = {
        "cuu": "\x1b[6;1Hsk-a\x1b[20;1HZZ\x1b[8;1H\x1b[2A\x1b[5G",   # (two rows: the rows next to it count)
        "cud": "\x1b[4;1Hsk-a\x1b[20;1HZZ\x1b[2;1H\x1b[2B\x1b[5G",
        "cub": "\x1b[5;1Hsk-a" + "Q" * 20 + "\x1b[20;1HZZ\x1b[5;9H\x1b[4D",   # (Q: not a gap of blanks)
        "cha": "\x1b[5;1Hsk-a" + "Q" * 20 + "\x1b[20;1HZZ\x1b[5;20H\x1b[5G",
        "cup": "\x1b[5;1Hsk-a\x1b[20;1HZZ\x1b[5;5H",
        "el": "\x1b[5;1Hsk-a\x1b[5;1H\x1b[K\x1b[20;1HZZ\x1b[5;5H",
        "ed": "\x1b[5;1Hsk-a\x1b[2J\x1b[20;1HZZ\x1b[5;5H",
    }[case] + "nt-oa" + BODY[:60] + "\r\n"
    assert not amdx._DEPLOY_TOKEN_START_RE.search("".join(p for _, p in amdx._deploy_vt_split(full)[0]))
    for reads in ([full], list(full)):
        out, f = _run(*reads, cols=80, rows=30)
        if case in ("el", "ed"):
            assert not f.hidden and out == full, (case, len(reads))
        else:
            assert f.hidden and BODY[:8] not in out, (case, len(reads))


def test_a_row_scrolled_off_is_still_seen():
    """A start cut by the top edge as it scrolls off is seen with the row scrolled off (#2971 delta review 2)."""
    full = "\x1b[1;77Hsk-a\x1b[15;1HZZ\x1b[30;1H\n\x1b[1;1Hnt-oZZ\x1b[1;5Hat01-" + BODY   # ZZ: not in the bytes
    assert not amdx._DEPLOY_TOKEN_START_RE.search("".join(p for _, p in amdx._deploy_vt_split(full)[0]))
    out, f = _run(full, cols=80, rows=30)
    assert f.hidden and BODY[:8] not in out and "nt-o" not in out


def test_a_start_a_long_run_completes_and_then_wraps_off_the_screen_is_seen():
    """#2971 D3 blocker 1 (a wrap): "sk-a" on the bottom row, then one run writes "nt" right after it and wraps on
    for 31 rows, which scrolls that row off: the screen is checked before the first wrap."""
    full = "\x1b[30;1Hsk-a\x1b[15;1HZZ\x1b[30;5Hnt" + "Y" * (80 * 31)
    out, f = _run(full, cols=80, rows=30)
    assert f.hidden and out == "\x1b[30;1Hsk-a\x1b[15;1HZZ\x1b[30;5H"


@pytest.mark.parametrize("case", ["s-then-cr", "s-k-then-dash"])
def test_a_short_run_cuts_a_start_where_the_screen_was_last_without_one(case):
    """The character path (runs of 64 characters or fewer): "k-ant" is on the screen; "s" in front of it shows
    "sk-ant". A control character after it (CR, then X over the row) is checked before it takes the row (#2971 D3
    blocker 1); a needle's last letter later ("-", written over the same "-") is checked too, and the cut is before
    the "s", where the screen was last seen without a start, not at that later letter."""
    lead = "\x1b[12;1HZk-antQ"
    run = {"s-then-cr": "\rs\rXXXXXXX", "s-k-then-dash": "\rsk-XXXX"}[case]
    out, f = _run(lead + run + "\r\n", cols=80, rows=30)
    assert f.hidden and out == lead


def test_the_consoles_row_count_reaches_the_model(monkeypatch):
    """n20: the pseudo-console's own rows: a start put together by LF on the bottom row of a 12-row console."""
    full = ("\x1b[12;1Hsk-a\x1b[6;1HZZ\x1b[12;1H\n\n\x1b[10;5Hnt-o\x1b[6;1HZZ\x1b[12;1H\n\n\x1b[8;9Hat01-" + BODY
            + "\r\n")
    con = _FakeConpty(out=[full.encode()])
    con.rows = 12
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    amdx._deploy_run_setup_token("C:\\claude.exe", {})
    assert BODY[:8] not in "".join(con.screen)


def test_a_megabyte_read_is_quick():
    import time as _t
    words = ["the", "quick", "brown", "fox", "tests", "data", "total", "01", "-", "created", "a"]
    big = " ".join(words[i % len(words)] for i in range(200_000))[:1_000_000] + "\r\n"
    f = amdx._DeployShapeFilter(cols=120, rows=30)
    t0 = _t.perf_counter()
    out = f.feed(big) + f.finish()
    assert _t.perf_counter() - t0 < 2.0 and out == big and not f.hidden


# ---- the review's real ConPTY captures: structure only, replayed with the sign-in's text --------
CAPTURES = sorted((pathlib.Path(__file__).parent / "fixtures" / "conpty_capture_2971").glob("*.jsonl"))
#: the 429-byte write's printable characters, in order: what the replay puts at each run of printable characters
SIGNIN_TEXT = "".join(ch for ch in re.sub(r"\x1b\[[0-9;?]*[@-~]|\x1b\][^\x07]*\x07", " ", REAL_CHUNK)
                      if ch >= " ")


def _capture_stream(path):
    """The capture's ordered structure as a ConPTY stream (a list of reads): each sequence class as a sequence of
    that class (parameters made up: rows counted down the screen, colours fixed), each P<n> the next n characters of
    the sign-in's text, a read boundary where the capture had one (|~: inside the next sequence)."""
    seq = []
    for line in path.read_text().splitlines():
        d = json.loads(line)
        if d.get("kind") == "seq":
            seq.extend(d["tokens"])
    text = itertools.cycle(SIGNIN_TEXT)
    osc8 = itertools.cycle(["\x1b]8;id=1;" + REAL_URL + "\x1b\\", "\x1b]8;;\x1b\\"])
    rows = itertools.cycle(range(1, 31))
    fixed = {"CSI m/0": "\x1b[m", "CSI m/1": "\x1b[1m", "CSI m/5": "\x1b[38;2;153;153;153m", "CSI C/1": "\x1b[1C",
             "CSI H/0": "\x1b[H", "CSI J/1": "\x1b[2J", "CSI K/0": "\x1b[K", "CSI <u/0": "\x1b[<u",
             "CSI >m/1": "\x1b[>4m", "CSI >m/2": "\x1b[>4;2m", "CSI >q/1": "\x1b[>0q", "CSI >u/1": "\x1b[>5u",
             "CSI ?u/0": "\x1b[?u", "OSC 0 BEL": "\x1b]0;claude\x07", "OSC 7501 BEL": "\x1b]7501;?\x07",
             "BS": "\x08", "CR": "\r", "LF": "\n"}
    reads, cur, split_next = [], "", False
    for tok in seq:
        if tok.startswith("|"):
            if cur:
                reads.append(cur)
            cur, split_next = "", tok == "|~"
            continue
        if tok.startswith("P") and tok[1:].isdigit():
            piece = "".join(next(text) for _ in range(int(tok[1:])))
        elif tok.startswith("CSI ?h:") or tok.startswith("CSI ?l:"):
            piece = "\x1b[?" + tok[7:] + tok[5]
        elif tok == "CSI H/2":
            piece = "\x1b[%d;1H" % next(rows)
        elif tok == "OSC 8 ST":
            piece = next(osc8)
        else:
            piece = fixed[tok]   # a class not seen before: the test fails here, to be added on purpose
        if split_next and piece.startswith("\x1b"):
            reads.append(cur + piece[:2])
            cur, piece, split_next = "", piece[2:], False
        cur += piece
    reads.append(cur + "\r\n> ")   # what follows settles a possible start the end held
    return reads


def test_the_capture_fixtures_are_cell01s_files():
    import hashlib
    sums = {name.lstrip("*"): h for h, name in (line.split() for line in
                                                (CAPTURES[0].parent / "SHA256SUMS").read_text().splitlines())}
    assert len(CAPTURES) == 4
    for c in CAPTURES:
        assert hashlib.sha256(c.read_bytes()).hexdigest() == sums[c.name]


@pytest.mark.parametrize("cap", CAPTURES, ids=["A-wt-80", "B-wt-120", "C-conhost-80", "D-conhost-120"])
def test_each_real_conpty_capture_replayed_shows_the_whole_address_and_the_prompt(cap):
    """Every sequence class they hold is on
    _DEPLOY_SCREEN_KNOWN, so their structure, with the sign-in's own text at each run of printable characters,
    reaches the person whole: nothing hidden, nothing held, the address and the paste prompt in what is shown, read
    by read as captured and in one read."""
    meta = json.loads(cap.read_text().splitlines()[0])
    reads = _capture_stream(cap)
    stream = "".join(reads)
    expect = "".join(r for r, _ in amdx._deploy_vt_split(stream)[0])   # OSC 0 / 7501 dropped, as ever
    for rs in (reads, [stream]):
        out, f = _run(*rs, cols=meta["cols"], rows=meta["rows"])
        assert out == expect and not f.hidden and not f.screen.unknown, cap.name
    printable = "".join(ch for ch in amdx._deploy_strip_ansi(expect) if ch >= " ")
    assert REAL_URL.replace(" ", "") in printable.replace(" ", "")
    assert "Paste code here if prompted".replace(" ", "") in printable.replace(" ", "")


# ---- #2971 D3 on Windows: one Ctrl-C ends setup-token ----------------------------------------------------------
def _bare(k32):
    from tests.test_cli_cell_deploy_windows import _bare_conpty
    import threading
    con = _bare_conpty(k32)
    con.proc, con._proc_lock = "PROC", threading.Lock()
    return con


def _join_ctrl_c():
    import threading
    for t in threading.enumerate():
        if t.name == "setup-token-ctrl-c":
            t.join(5)


def test_windows_keys_take_a_ctrl_c_outside_a_paste_and_keep_one_inside():
    from tests.test_cli_cell_deploy_windows import _FakeK32
    con = _bare(_FakeK32())
    hits = []
    con._interrupt = lambda: hits.append(1)
    assert con._take_ctrl_c("x\x03y") == "xy" and hits == [1]
    assert con._take_ctrl_c("\x1b[200~a\x03b\x1b[201~") == "\x1b[200~a\x03b\x1b[201~" and hits == [1]
    assert con._take_ctrl_c("\x1b[20") + con._take_ctrl_c("0~p\x03q") == "\x1b[200~p\x03q" and hits == [1]   # split


def test_windows_keys_read_from_the_console_never_pass_a_ctrl_c_on():
    """_DeployConpty.keys() itself: key events read from the console ("a", Ctrl-C, "b") come back as "ab" and the
    Ctrl-C ends setup-token (_interrupt), never reaching it as a key."""
    import ctypes
    from tests.test_cli_cell_deploy_windows import _FakeK32

    class KEY(ctypes.Structure):
        _fields_ = [("bKeyDown", ctypes.c_int), ("wRepeatCount", ctypes.c_ushort), ("wVirtualKeyCode", ctypes.c_ushort),
                    ("wVirtualScanCode", ctypes.c_ushort), ("uChar", ctypes.c_wchar),
                    ("dwControlKeyState", ctypes.c_ulong)]

    class EV(ctypes.Union):
        _fields_ = [("KeyEvent", KEY), ("_pad", ctypes.c_byte * 16)]

    class IR(ctypes.Structure):
        _fields_ = [("EventType", ctypes.c_ushort), ("Event", EV)]
    typed = "a\x03b"

    def count(h, ref):
        ref._obj.value = len(typed)
        return 1

    def read(h, recs, n, ref):
        for i, ch in enumerate(typed):
            recs[i].EventType, recs[i].Event.KeyEvent.bKeyDown = 1, 1
            recs[i].Event.KeyEvent.uChar, recs[i].Event.KeyEvent.wRepeatCount = ch, 1
        ref._obj.value = len(typed)
        return 1
    con = _bare(_FakeK32(WaitForSingleObject=0, GetNumberOfConsoleInputEvents=count, ReadConsoleInputW=read))
    con.api.INPUT_RECORD = IR
    hits = []
    con._interrupt = lambda: hits.append(1)
    assert con.keys(10) == "ab" and hits == [1]


def test_windows_ctrl_c_first_asks_claude_code_to_leave_and_ends_our_own_child_if_it_doesnt(monkeypatch):
    """_DeployConpty._interrupt: two Ctrl-C on setup-token's input (Claude Code's own way out); still running after
    DEPLOY_PTY_INT_WAIT_S, TerminateProcess on our child's handle only. Later presses are noted, nothing more."""
    from tests.test_cli_cell_deploy_windows import _FakeK32
    monkeypatch.setattr(amdx, "DEPLOY_PTY_INT_WAIT_S", 0.2)
    written = []

    def wf(h, data, n, ref, ov):
        written.append(bytes(data[:n]))
        ref._obj.value = n
        return 1
    k = _FakeK32(WaitForSingleObject=0x102, WriteFile=wf)   # still running
    con = _bare(k)
    con._take_ctrl_c("\x03")
    _join_ctrl_c()
    con._take_ctrl_c("\x03")   # noted: nothing more
    _join_ctrl_c()
    assert con.interrupted and written == [b"\x03\x03"]
    assert [c for c in k.calls if c[0] == "TerminateProcess"] == [("TerminateProcess", "PROC", 130)]


def test_windows_ctrl_c_never_terminates_once_setup_token_has_left(monkeypatch):
    from tests.test_cli_cell_deploy_windows import _FakeK32
    monkeypatch.setattr(amdx, "DEPLOY_PTY_INT_WAIT_S", 0.2)

    def wf(h, data, n, ref, ov):
        ref._obj.value = n
        return 1
    k = _FakeK32(WaitForSingleObject=0, WriteFile=wf)   # it has ended
    con = _bare(k)
    con._take_ctrl_c("\x03")
    _join_ctrl_c()
    assert not [c for c in k.calls if c[0] == "TerminateProcess"]
    con2 = _bare(_FakeK32(WaitForSingleObject=0x102, WriteFile=wf))
    con2.proc = None   # closed already (close() holds the same lock): nothing to end
    con2._take_ctrl_c("\x03")
    _join_ctrl_c()
    assert not [c for c in con2.api.k32.calls if c[0] == "TerminateProcess"]


def test_windows_ctrl_c_terminates_under_the_lock_close_takes(monkeypatch):
    """#2971 D3 nit 2: close() (another thread) running between _interrupt's check that setup-token still runs and
    its TerminateProcess waits for the lock, so the handle terminated is still ours and still open: TerminateProcess
    on "PROC" comes before close() closes it, and never on a handle close() cleared."""
    import threading
    from tests.test_cli_cell_deploy_windows import _FakeK32
    monkeypatch.setattr(amdx, "DEPLOY_PTY_INT_WAIT_S", 0.0)   # straight to the last check
    closer = []

    def wait(h, ms):
        if not closer:   # the last check: close() starts now, and gets a moment to run
            t = threading.Thread(target=con.close)
            closer.append(t)
            t.start()
            t.join(0.3)
        return 0x102     # still running

    def wf(h, data, n, ref, ov):
        ref._obj.value = n
        return 1
    k = _FakeK32(WaitForSingleObject=wait, WriteFile=wf)
    con = _bare(k)
    con._take_ctrl_c("\x03")
    _join_ctrl_c()
    closer[0].join(5)
    calls = [c[:3] for c in k.calls]
    assert ("TerminateProcess", "PROC", 130) in calls
    assert calls.index(("TerminateProcess", "PROC", 130)) < calls.index(("CloseHandle", "PROC"))
    assert not [c for c in calls if c[0] == "TerminateProcess" and c[1] is None] and con.proc is None


def test_windows_ctrl_c_write_holds_the_lock_close_closes_the_input_under(monkeypatch):
    """#2971 D3 nit 3: the two Ctrl-C go to setup-token's input under the lock close() closes that input under, so
    they never go to a handle number that was closed (and maybe reused)."""
    import threading
    from tests.test_cli_cell_deploy_windows import _FakeK32
    monkeypatch.setattr(amdx, "DEPLOY_PTY_INT_WAIT_S", 0.0)
    closer, seen = [], []

    def wf(h, data, n, ref, ov):
        t = threading.Thread(target=con.close)   # close() while the write is under way
        closer.append(t)
        t.start()
        t.join(0.3)
        seen.append((h, ("CloseHandle", "IN") in [c[:2] for c in k.calls]))
        ref._obj.value = n
        return 1
    k = _FakeK32(WaitForSingleObject=0, WriteFile=wf)   # it ends on the Ctrl-C
    con = _bare(k)
    con._take_ctrl_c("\x03")
    _join_ctrl_c()
    closer[0].join(5)
    assert seen == [("IN", False)]   # the input was still open while it was written to
    assert ("CloseHandle", "IN") in [c[:2] for c in k.calls] and con.inp is None
    con2 = _bare(_FakeK32(WaitForSingleObject=0, WriteFile=wf))
    con2.inp = None   # closed already: nothing is written
    con2._take_ctrl_c("\x03")
    _join_ctrl_c()
    assert not [c for c in con2.api.k32.calls if c[0] == "WriteFile"]
    # setup-token's handle closed already: close() still closes the input under the lock, after the write
    closer.clear(), seen.clear()
    k = _FakeK32(WaitForSingleObject=0, WriteFile=wf)
    con = _bare(k)
    con.proc = None
    con._take_ctrl_c("\x03")
    _join_ctrl_c()
    closer[0].join(5)
    assert seen == [("IN", False)] and con.inp is None


def test_windows_close_first_then_ctrl_c_writes_nothing(monkeypatch):
    """#2971 D3 nit 3, the other order: close() already holds the lock when the Ctrl-C comes; it closes the input
    before it lets go, so the Ctrl-C finds none and writes nothing (never to a closed handle)."""
    import threading
    from tests.test_cli_cell_deploy_windows import _FakeK32
    monkeypatch.setattr(amdx, "DEPLOY_PTY_INT_WAIT_S", 0.0)
    started = []

    def close_handle(h):
        if h == "PROC":   # close() holds the lock here: the person's Ctrl-C comes now
            t = threading.Thread(target=con._take_ctrl_c, args=("\x03",))
            started.append(t)
            t.start()
        if h == "IN":
            time.sleep(0.3)   # a moment for the Ctrl-C's thread, were the lock let go already
        return 1

    def wf(h, data, n, ref, ov):
        ref._obj.value = n
        return 1
    k = _FakeK32(WaitForSingleObject=0x102, WriteFile=wf, CloseHandle=close_handle)
    con = _bare(k)
    con.close()
    started[0].join(5)
    _join_ctrl_c()
    assert not [c for c in k.calls if c[0] == "WriteFile"] and con.inp is None


# ---- #2971 D3 blocker 1: a text run's rows are checked before they can leave the screen ---------------------------
#: the review's probes (/tmp/zzz_rev2971_d3/p/atk2.py): CR, TAB and BS paint the token's start on a row the bytes
#: never show (TAB lands on the "a" already there), then LF scrolls it off, or later text paints over it, or a wrap
#: scrolls it off; all in ONE text run longer than 64 characters (the quick path)
def _b1_paint(width):
    return "\x1b[12;1HZZZZZt-oaZZZZ\rsk-an\tat01-" + BODY[:width - 14]


BLOCKER1 = {
    "scrolled-off-by-lf": lambda w: _b1_paint(w) + "\n" * 40,
    "painted-over": lambda w: _b1_paint(w) + "\r" + "X" * (w - 5),
    "scrolled-off-by-a-wrap": lambda w: _b1_paint(w).replace("[12;", "[30;") + "Y" * (w * 31),
    "painted-over-after-bs": lambda w: "\x1b[12;1HZZZZZt-oaZZZZ" + "\b" * 13 + "sk-an\tat01-" + BODY[:w - 14]
    + "\r" + "X" * (w - 5),
    "last-letter-n-then-painted-over": lambda w: "\x1b[12;1HZZZZZt-oaQ01-" + BODY[:w - 14] + "\r\tat\rsk-an\r"
    + "X" * (w - 5),
    "control-no-scroll": _b1_paint,
}


def _ever_shows(stream, width, needle):
    """Whether a terminal fed `stream` shows `needle` at any moment: after each character or sequence, on the row the
    cursor is on and the one above it (where a letter just written stands, wrapped or not); 80 rows, so nothing the
    probes scroll is lost (as a terminal's scrollback)."""
    scr = _Screen(width, rows=80)
    for m in _SEQ.finditer(stream):
        scr.feed(m.group(0))
        if any(needle in "".join(ch for ch, _ in scr.cells[r]) for r in (scr.r - 1, scr.r) if 0 <= r < 80):
            return True
    return scr.shows(needle)


@pytest.mark.parametrize("width", (80, 120))
@pytest.mark.parametrize("case", sorted(BLOCKER1))
def test_a_start_a_text_run_paints_and_takes_away_is_never_shown(case, width):
    full = BLOCKER1[case](width)
    needle = PREFIX + BODY[:20]
    assert _ever_shows(full, width, needle)   # the bytes as they are do show it, if only for a moment
    assert not amdx._DEPLOY_TOKEN_START_RE.search(amdx._deploy_strip_ansi(full))   # the bytes alone: no start
    cases = [[full], list(full)] + [[full[:i], full[i:]] for i in range(0, len(full) + 1, 3)]
    for reads in cases:
        out, f = _run(*reads, cols=width, rows=30)
        assert f.hidden and not _ever_shows(out, width, needle), (case, [len(r) for r in reads][:3])


def test_a_long_run_scrolling_rows_that_show_nothing_stays_quick_and_whole():
    """The quick path still lets a long run through at once: rows of text, CR LF between them, scrolling."""
    import time as _t
    rows = "".join("row %05d the quick brown fox jumps over the lazy dog, a run of plain text\r\n" % i
                   for i in range(12_000))   # about 1 MB
    f = amdx._DeployShapeFilter(cols=120, rows=30)
    t0 = _t.perf_counter()
    out = f.feed(rows) + f.finish()
    assert _t.perf_counter() - t0 < 4.0 and out == rows and not f.hidden


#: what ConPTY puts between characters: cursor hidden/shown, home, erase, positions, moves, colours, a title
_CONPTY_SEQS = ("\x1b[?25l", "\x1b[?25h", "\x1b[H", "\x1b[K", "\x1b[2K", "\x1b[7;14H", "\x1b[12;1H", "\x1b[1C",
                "\x1b[3C", "\x1b[m", "\x1b[38;5;220m", "\x1b[39m", "\r\n", "\x1b[1A", "\x1b]0;Claude\x07", "\x1b[2J",
                "\x1b[4G", " ", "")


def _shown_lead(lead):
    """`lead` (a ConPTY frame) as it must reach the person when a token's start follows it at once: its last escape
    (the cursor shown) sits right at that start, where nothing goes out (DEPLOY_VT_RESET shows the cursor at the
    end)."""
    assert lead.endswith("\x1b[?25h")
    return lead[:-len("\x1b[?25h")]


@pytest.mark.parametrize("seed", range(40))
def test_fuzz_a_token_byte_by_byte_with_conpty_sequences_between_its_characters_is_never_shown(seed):
    rnd = random.Random(seed)
    lead = _frames(80, STYLES[seed % 2], REAL_CHUNK)[0]
    pre = (DONE if seed % 3 == 0 else "\r\r\n\x1b[2G")
    pieces = [lead, pre]
    for ch in TOKEN:
        pieces.append(ch)
        pieces.append("".join(rnd.choice(_CONPTY_SEQS) for _ in range(rnd.randint(0, 3))))
    pieces.append("\r\nStore this token securely.\r\n")
    # one character or sequence per read, with idle calls and 2 s on the clock between them
    out, f = _run(*[p for p in pieces if p], cols=80, idle=2.0)
    assert f.hidden and out.startswith(_shown_lead(lead))
    _assert_no_token(out, lead)
    # the same, as one stream cut into 2 or 3 reads anywhere
    stream = "".join(pieces)
    for _ in range(60):
        cuts = sorted(rnd.sample(range(len(lead), len(stream)), rnd.choice((1, 2))))
        reads = [stream[a:b] for a, b in zip([0] + cuts, cuts + [len(stream)])]
        out, f = _run(*reads, cols=80)
        assert f.hidden and out.startswith(_shown_lead(lead)), cuts
        _assert_no_token(out, lead)


@pytest.mark.parametrize("seed", range(10))
def test_fuzz_a_token_inside_an_osc_8_link_is_never_shown(seed):
    rnd = random.Random(1000 + seed)
    lead = _frames(120, "crlf", REAL_CHUNK)[0]
    n = rnd.choice((0, 3, 6, 13, 20, 108))   # how much of the token is the link's text
    link = ("\x1b]8;id=t;https://claude.ai/x?code=" + TOKEN + "\x1b\\" + TOKEN[:n] + "\x1b]8;;\x1b\\" + "\r\n")
    stream = lead + link + "\x1b]8;;https://claude.ai/ok\x07safe\x1b]8;;\x07\r\n"
    for i in range(len(lead), len(stream) + 1):
        out, f = _run(stream[:i], stream[i:], cols=120)
        assert out.startswith(_shown_lead(lead)) and "code=" not in out, i
        assert TOKEN[:6] not in out and BODY[:6] not in out, i
        assert f.hidden == (n >= 6), i   # its link is dropped either way; its text stops the output from its start
        assert ("\x1b]8;;https://claude.ai/ok\x07safe" in out) == (n < 6), i


# ---- through the ConPTY run itself -----------------------------------------------------------------------------------
@pytest.mark.parametrize("width", (80, 120))
def test_conpty_run_shows_claudes_whole_address_and_prompt_and_captures_the_token(monkeypatch, capsys, width):
    first, second = _frames(width, "crlf", REAL_CHUNK, DONE + _token_row())
    stream = (first + second).encode()
    reads = [stream[i:i + 61] for i in range(0, len(stream), 61)]   # cut anywhere, a UTF-8 "✔" included
    con = _FakeConpty(out=reads, keys=["code#state\r"])
    con.cols = width
    monkeypatch.setattr(amdx, "_deploy_conpty_open", lambda c, e: con)
    rc, out = amdx._deploy_run_setup_token("C:\\claude.exe", {"CLAUDE_CONFIG_DIR": "x"})
    screen = "".join(con.screen)
    assert rc == 0 and amdx._deploy_parse_out(out) == TOKEN
    assert screen.startswith(first)   # the whole sign-in screen, byte for byte, as ConPTY painted it
    seen = _Screen(width).feed(screen).flat()
    assert REAL_URL in seen and "Paste code here if prompted" in seen and "Long-lived authentication" in seen
    _assert_no_token(screen, first)
    err = capsys.readouterr().err
    assert err.count(amdx.DEPLOY_TEXT_SIGNIN_HIDDEN_SCREEN) == 1 and TOKEN not in err and BODY[:10] not in err
    assert screen.endswith(amdx.DEPLOY_VT_RESET)


# ---- #2971 D4 blocker: on a Linux pty the model's rows are where the terminal's cursor started --------------------
def _up(n):
    return "\x1b[1A" * n


def _dn(n):
    return "\x1b[1B" * n


#: the review's probes (/tmp/zzz_rev2971_d4/p/linux_start.py, linux_start_b.py): no H ever, so the terminal's cursor
#: is wherever the preamble left it; "sk-an", "t-oa" and "t01-<body>" go to model rows 0 / 3 / 6, which a CUU at the
#: model's top (or a CUD at the terminal's bottom) puts on ONE terminal row; an off-row ZZ between them in the bytes
LINUX_START = {
    "cuu-above-row-0": lambda w: ("sk-an" + _up(3) + _dn(3) + _dn(1) + "\x1b[1GZZ" + _up(1) + "\x1b[6Gt-oa" + _up(6)
                                  + _dn(6) + _dn(1) + "\x1b[1GZZ" + _up(1) + "\x1b[10Gt01-" + BODY[:w - 14]),
    "cud-below-the-lowest-row": lambda w: ("sk-an" + _dn(3) + _up(1) + "\x1b[1GZZ" + _dn(1) + "\x1b[6Gt-oa" + _dn(3)
                                           + _up(1) + "\x1b[1GZZ" + _dn(1) + "\x1b[10Gt01-" + BODY[:w - 14]),
}


@pytest.mark.parametrize("width", (80, 120))
@pytest.mark.parametrize("case", sorted(LINUX_START))
def test_before_an_h_a_move_past_the_rows_known_on_the_terminal_hides_the_rest(case, width):
    full = LINUX_START[case](width)
    first = full.index("\x1b[1A" if case.startswith("cuu") else "\x1b[1B")
    for reads in [[full], list(full)] + [[full[:i], full[i:]] for i in range(len(full) + 1)]:
        out, f = _run(*reads, cols=width, rows=30)
        assert f.hidden and f.said_unknown and len(out) <= first, (case, [len(r) for r in reads][:3])
        assert "t-oa" not in out and BODY[:8] not in out


def test_moves_inside_the_rows_known_and_any_move_after_an_h_are_followed():
    """A CUU back to a row LF reached and a CUD back to the lowest row reached are on the terminal too (Claude Code's
    own `\\x1b[1A` ... `\\x1b[1B` after its rows); after an H the model is where the terminal is, and CUU / CUD stop at
    the screen's edges as there."""
    for full in ("a\r\nb\r\n" + _up(2) + "c" + _dn(2) + "d\r\n", "\x1b[H" + _up(3) + "x" + _dn(40) + "y\r\n",
                 "\r\n > \x1b[7m \x1b[27m\x1b[3C\x1b[1A\x1b[3D\x1b[1BWelcome\r\n"):
        out, f = _run(full, cols=80, rows=30)
        assert out == full and not f.hidden and not f.screen.unknown, repr(full)
    for full, shown in ((_up(1) + "x", "ok "), ("a\r\n" + _dn(2) + "x", "ok a\r\n")):
        out, f = _run("ok " + full, cols=80, rows=30)
        assert f.hidden and out == shown, repr(full)


# ---- #2971 D5 blocker: the first H after painted text ---------------------------------------------------------------
@pytest.mark.parametrize("width", (80, 120))
@pytest.mark.parametrize("start", (10, 20, 29))
def test_a_first_h_after_painted_text_hides_the_rest(start, width):
    """The review's probe: the terminal's cursor starts on row `start` (the preamble's); "sk-anZZZZt01-<body>" goes
    there and on the model's row 0; an H to the terminal's row then puts "t-oa" over ZZZZ on the terminal (the whole
    token) and on a blank row of the model. The first H with painted cells is unknown: nothing from it is shown."""
    full = "sk-anZZZZt01-" + BODY[:width - 14] + "\x1b[%d;6Ht-oa" % (start + 1)
    pre = "p\r\n" * start
    needle = PREFIX + BODY[:20]
    assert _ever_shows(pre + full, width, needle)
    for reads in [[full], list(full)] + [[full[:i], full[i:]] for i in range(len(full) + 1)]:
        out, f = _run(*reads, cols=width, rows=30)
        assert f.hidden and f.said_unknown and not _ever_shows(pre + out, width, needle), [len(r) for r in reads][:3]
        assert "t-oa" not in out


def test_painted_cells_then_a_first_h_is_unknown_and_a_cleared_screen_is_not():
    """Any painted cell before the first H (or the row scrolled off) makes that H unknown; after an ED 2 (the screen
    blank on both sides, as ConPTY starts: 2J then H) it is a sync, and later H's are followed as ever."""
    # painted on row 0, on row 1 and lower (any row counts, not row 0 only), and on the row scrolled off
    for lead in ("x", "x\r\n", "\r\nx", "\r\n" * 5 + "x", "\r\n" * 31 + "x" + "\r\n" * 30):
        out, f = _run(lead + "\x1b[5;1Hmore\r\n", cols=80, rows=30)   # (nothing else on row 0)
        assert f.hidden and f.screen.unknown and "more" not in out, repr(lead[:5])
    full = "x\x1b[2J\x1b[5;1Hmore\x1b[9;3Hand more\x1b[H\r\n"
    out, f = _run(full, cols=80, rows=30)
    assert out == full and not f.hidden and f.screen.synced


def test_an_erase_of_the_screen_is_not_a_sync():
    """ED 2 clears the rows but moves no cursor: CUU past row 0 is still unknown after it (the review's new4 probe:
    "sk-an", up 5 past the model's top, back down by LF only, the pieces then share a terminal row)."""
    full = ("\x1b[2J" + "\r\n" * 3 + "sk-an" + "\x1b[5A" + "\rZZ" + "\r\n" * 5 + "\x1b[6Gt-oa" + "\x1b[10A" + "\rYY"
            + "\r\n" * 10 + "\x1b[10Gt01-" + BODY[:60])
    out, f = _run(full, cols=80, rows=30)
    assert f.hidden and f.screen.unknown and "t-oa" not in out and not f.screen.synced


# ---- the review run A (Windows Terminal, 120 columns): one Ctrl-C as a win32-input-mode key record ----------------------
W32_DOWN, W32_UP = "\x1b[67;46;3;1;8;1_", "\x1b[67;46;3;0;8;1_"   # Ctrl-C with LEFT_CTRL: key down, key up


def test_a_win32_input_mode_ctrl_c_ends_setup_token_and_never_goes_on():
    from tests.test_cli_cell_deploy_windows import _FakeK32
    for down, up in ((W32_DOWN, W32_UP), ("\x1b[67;46;3;1;4;1_", "\x1b[67;46;3;0;4;1_"),   # RIGHT_CTRL
                     ("\x1b[67;46;3;1;40;1_", "\x1b[67;46;3;0;40;1_"), ("\x1b[67;46;3;1;8_", "\x1b[67;46;3;0;8_")):
        con = _bare(_FakeK32())
        hits = []
        con._interrupt = lambda: hits.append(1)
        assert con._take_w32_ctrl_c("a" + down + up + "b") == "ab" and hits == [1], repr(down)
    stream = "x\x1b[17;29;0;1;8;1_" + W32_DOWN + W32_UP + "\x1b[17;29;0;0;0;1_y"   # Ctrl down, C down/up, Ctrl up
    for i in range(len(stream) + 1):   # cut anywhere: an unfinished record waits for the next read
        con = _bare(_FakeK32())
        hits = []
        con._interrupt = lambda: hits.append(1)
        got = con._take_w32_ctrl_c(stream[:i]) + con._take_w32_ctrl_c(stream[i:])
        assert got == "x\x1b[17;29;0;1;8;1_\x1b[17;29;0;0;0;1_y" and hits == [1], i


def test_other_win32_input_mode_records_and_keys_go_on_as_they_are():
    from tests.test_cli_cell_deploy_windows import _FakeK32
    hits = []
    for keys in ("\x1b[A", "\x1b[1;5C", "\x1b", "x\x1b", "\x1b[200~x\x1b[201~",   # no records yet: a lone ESC goes on
                 "\x1b[65;30;97;1;0;1_", "\x1b[67;46;99;1;0;1_",   # 'a'; 'c' without Ctrl
                 "\x1b[67;46;3;1;0;1_"):                            # the character 3 without Ctrl down: not a Ctrl-C
        con = _bare(_FakeK32())
        con._interrupt = lambda: hits.append(1)
        assert con._take_w32_ctrl_c(keys) == keys and not hits, repr(keys)
    assert con._take_w32_ctrl_c("\x1b[1;5") == "" and con._take_w32_ctrl_c("C") == "\x1b[1;5C"   # held, then whole
    con = _bare(_FakeK32())   # once records were seen, a lone ESC at the end waits too (the Esc key is a record then)
    assert con._take_w32_ctrl_c("\x1b[65;30;97;1;0;1_\x1b") == "\x1b[65;30;97;1;0;1_"
    assert con._take_w32_ctrl_c("[27;1;27;1;0;1_") == "\x1b[27;1;27;1;0;1_"


def test_windows_keys_read_as_win32_input_mode_records_take_the_ctrl_c():
    """keys itself: the console hands key events whose characters spell a win32-input-mode Ctrl-C record (the review
    run A): nothing goes to setup-token, and _interrupt runs once."""
    import ctypes
    from tests.test_cli_cell_deploy_windows import _FakeK32

    class KEY(ctypes.Structure):
        _fields_ = [("bKeyDown", ctypes.c_int), ("wRepeatCount", ctypes.c_ushort), ("wVirtualKeyCode", ctypes.c_ushort),
                    ("wVirtualScanCode", ctypes.c_ushort), ("uChar", ctypes.c_wchar),
                    ("dwControlKeyState", ctypes.c_ulong)]

    class EV(ctypes.Union):
        _fields_ = [("KeyEvent", KEY), ("_pad", ctypes.c_byte * 16)]

    class IR(ctypes.Structure):
        _fields_ = [("EventType", ctypes.c_ushort), ("Event", EV)]
    typed = W32_DOWN + W32_UP

    def count(h, ref):
        ref._obj.value = len(typed)
        return 1

    def read(h, recs, n, ref):
        for i, ch in enumerate(typed):
            recs[i].EventType, recs[i].Event.KeyEvent.bKeyDown = 1, 1
            recs[i].Event.KeyEvent.uChar, recs[i].Event.KeyEvent.wRepeatCount = ch, 1
        ref._obj.value = len(typed)
        return 1
    con = _bare(_FakeK32(WaitForSingleObject=0, GetNumberOfConsoleInputEvents=count, ReadConsoleInputW=read))
    con.api.INPUT_RECORD = IR
    hits = []
    con._interrupt = lambda: hits.append(1)
    assert con.keys(10) == "" and hits == [1]


KITTY_CTRL_C = ["\x1b[99;5u", "\x1b[99;5:1u", "\x1b[99;5:3u", "\x1b[1089::99;5u", "\x1b[99;69u"]


def test_the_win32_and_the_kitty_ctrl_c_never_take_each_others_sequences():
    """#3001's kitty parser (merged, shared by both consoles) and the win32-input-mode step: a kitty Ctrl+c goes
    through the win32 step unchanged, whole or cut anywhere, and no win32 record is a kitty CSI u, nor the other way
    round; both in one read through keys()'s two steps: one interrupt, nothing of either goes on."""
    from tests.test_cli_cell_deploy_windows import _FakeK32
    for k in KITTY_CTRL_C:
        assert not amdx._DEPLOY_W32_KEY_RE.search(k) and amdx._KITTY_CSI_U.fullmatch(k), repr(k)
        stream = "a" + k + "b"
        for i in range(len(stream) + 1):
            con = _bare(_FakeK32())
            hits = []
            con._interrupt = lambda: hits.append(1)
            assert con._take_w32_ctrl_c(stream[:i]) + con._take_w32_ctrl_c(stream[i:]) == stream and not hits, (k, i)
    for rec in (W32_DOWN, W32_UP, "\x1b[67;46;3;1;4;1_", "\x1b[67;46;3;1;8_"):
        assert not amdx._KITTY_CSI_U.search(rec), repr(rec)
    con = _bare(_FakeK32())
    hits = []
    con._interrupt = lambda: hits.append(1)
    assert con._take_ctrl_c(con._take_w32_ctrl_c("\x1b[99;5u" + W32_DOWN + W32_UP + "x")) == "x" and len(hits) == 2


# ---- the review's trace: the kitty keyboard protocol, not win32-input-mode -----------------------------
#: what the trace shows at the start: setup-token's kitty push and modifyOtherKeys reached Windows Terminal (and its
#: query), which then sent every Ctrl-C as `ESC [ 99 ; 5 u`
TRACE_START = "\x1b[<u\x1b[>5u\x1b[>4;2m"


def test_the_keyboard_protocols_never_reach_the_terminal():
    for seq in (TRACE_START, "\x1b[?u", "\x1b[=5;1u", "\x1b[>1u", "\x1b[<2u", "\x1b[>4m", "\x1b[>4;1m"):
        full = "\x1b[2J\x1b[Hbefore" + seq + "after\r\n"
        for reads in [[full], list(full)] + [[full[:i], full[i:]] for i in range(len(full) + 1)]:
            out, f = _run(*reads, cols=80)
            assert out == "\x1b[2J\x1b[Hbeforeafter\r\n" and not f.hidden and not f.screen.unknown, repr(seq)
    assert amdx._deploy_vt_raw("\x1b[?u") == "" and amdx._deploy_vt_raw("\x1b[?25h") == "\x1b[?25h"
    for key in ("<u", ">m", ">u", "?u"):   # never seen by the model: not on its list (#2971 kit v3 nit)
        assert key not in amdx._DEPLOY_SCREEN_KNOWN["csi"]
    model = amdx._DeployScreenModel(80, 30)
    model.seq("\x1b[>5u")
    assert model.unknown   # were one ever to reach the model, it would hide the rest


@pytest.mark.parametrize("keys, ends", [("\x1b[99;5u", True), ("\x1b[99;5:1u", True), ("\x1b[99;5:2u", True),
                                        ("\x1b[99;5:3u", False), ("\x1b[99:67;5u", True), ("\x1b[99;69u", True),
                                        ("\x1b[99;133u", True), ("\x1b[99;7u", False), ("\x1b[99;3u", False),
                                        ("\x1b[99;2u", False), ("\x1b[99;6u", False)])
def test_windows_keys_take_a_kitty_ctrl_c(keys, ends):
    """The trace's exact Ctrl-C (`ESC [ 99 ; 5 u`) and kitty's other forms through _DeployConpty.keys(): press and
    repeat end setup-token once, a release is swallowed, a lock bit on top still counts, Alt or Shift doesn't; none
    goes on to setup-token, every other one goes on unchanged."""
    import ctypes
    from tests.test_cli_cell_deploy_windows import _FakeK32

    class KEY(ctypes.Structure):
        _fields_ = [("bKeyDown", ctypes.c_int), ("wRepeatCount", ctypes.c_ushort), ("wVirtualKeyCode", ctypes.c_ushort),
                    ("wVirtualScanCode", ctypes.c_ushort), ("uChar", ctypes.c_wchar),
                    ("dwControlKeyState", ctypes.c_ulong)]

    class EV(ctypes.Union):
        _fields_ = [("KeyEvent", KEY), ("_pad", ctypes.c_byte * 16)]

    class IR(ctypes.Structure):
        _fields_ = [("EventType", ctypes.c_ushort), ("Event", EV)]

    def count(h, ref):
        ref._obj.value = len(keys)
        return 1

    def read(h, recs, n, ref):
        for i, ch in enumerate(keys):
            recs[i].EventType, recs[i].Event.KeyEvent.bKeyDown = 1, 1
            recs[i].Event.KeyEvent.uChar, recs[i].Event.KeyEvent.wRepeatCount = ch, 1
        ref._obj.value = len(keys)
        return 1
    con = _bare(_FakeK32(WaitForSingleObject=0, GetNumberOfConsoleInputEvents=count, ReadConsoleInputW=read))
    con.api.INPUT_RECORD = IR
    hits = []
    con._interrupt = lambda: hits.append(1)
    released = keys.endswith(":3u") and ends is False
    assert con.keys(10) == ("" if ends or released else keys) and hits == ([1] if ends else [])


def test_a_held_kitty_start_goes_on_when_no_key_comes_within_the_wait():
    import ctypes
    from tests.test_cli_cell_deploy_windows import _FakeK32
    con = _bare(_FakeK32(WaitForSingleObject=0x102))
    con.api.INPUT_RECORD = ctypes.c_int
    assert con._take_ctrl_c(con._take_w32_ctrl_c("\x1b[99:")) == "" and con.keys(10) == "\x1b[99:"


#: the review's diagnostic in Windows Terminal with ?9001h (ctrlc-diag-2971-2026-12-12): the exact records.
#: The control state is 40 (LEFT_CTRL 0x08 | NUMLOCK 0x20), so the Ctrl test is a mask, never == 8
CAP_CTRL_C_DOWN, CAP_CTRL_C_UP = "\x1b[67;46;3;1;40;1_", "\x1b[67;46;3;0;40;1_"
CAP_CTRL_DOWN, CAP_ESC_DOWN = "\x1b[17;29;0;1;40;1_", "\x1b[27;1;27;1;32;1_"   # Ctrl alone; Esc with NumLock only


@pytest.mark.parametrize("what", ["ctrl-c", "ctrl-alone", "esc"])
def test_cell01s_captured_records_split_at_every_byte(what):
    """The captured Ctrl-C (down and up) is one Ctrl-C and goes nowhere; Ctrl alone and Esc with NumLock go on
    unchanged; each cut at every byte, between other records as Windows Terminal sends them."""
    from tests.test_cli_cell_deploy_windows import _FakeK32
    keys = {"ctrl-c": CAP_CTRL_DOWN + CAP_CTRL_C_DOWN + CAP_CTRL_C_UP, "ctrl-alone": CAP_CTRL_DOWN,
            "esc": CAP_ESC_DOWN}[what]
    stream = "\x1b[65;30;97;1;32;1_" + keys + "\x1b[66;48;98;1;32;1_"   # 'a' before, 'b' after (NumLock on)
    expect = stream.replace(CAP_CTRL_C_DOWN, "").replace(CAP_CTRL_C_UP, "")
    for i in range(len(stream) + 1):
        con = _bare(_FakeK32())
        hits = []
        con._interrupt = lambda: hits.append(1)
        assert con._take_w32_ctrl_c(stream[:i]) + con._take_w32_ctrl_c(stream[i:]) == expect, (what, i)
        assert hits == ([1] if what == "ctrl-c" else []), (what, i)


@pytest.mark.parametrize("state, taken", [(0x08, True), (0x04, True), (0x28, True), (0x24, True), (0x18, True),
                                          (0x0A, False), (0x09, False), (0x06, False), (0x05, False), (0x20, False),
                                          (0x00, False)])
def test_a_win32_ctrl_c_is_ctrl_without_alt_as_conhost_takes_it(state, taken):
    """conhost's own rule (input.cpp HandleGenericKeyEvent): LEFT or RIGHT CTRL down and neither ALT. Ctrl+Alt+C and
    AltGr (RIGHT_ALT | LEFT_CTRL) go on as keys; Shift or NumLock on top of Ctrl still make a Ctrl-C."""
    from tests.test_cli_cell_deploy_windows import _FakeK32
    con = _bare(_FakeK32())
    hits = []
    con._interrupt = lambda: hits.append(1)
    down, up = "\x1b[67;46;3;1;%d;1_" % state, "\x1b[67;46;3;0;%d;1_" % state
    assert con._take_w32_ctrl_c(down + up) == ("" if taken else down + up) and hits == ([1] if taken else [])


def test_a_win32_ctrl_c_compares_numbers():
    """The key and the character are numbers: a leading zero is the same key."""
    from tests.test_cli_cell_deploy_windows import _FakeK32
    con = _bare(_FakeK32())
    hits = []
    con._interrupt = lambda: hits.append(1)
    assert con._take_w32_ctrl_c("\x1b[067;46;03;1;8;1_") == "" and hits == [1]


def test_a_paste_ending_right_before_a_win32_ctrl_c_in_the_same_read_lets_it_be_taken():
    """The review's probe: a read ends inside a bracketed paste; the next one ends the paste and holds a Ctrl-C
    record right after it. The paste state is followed in order within the read, so the Ctrl-C is taken; a Ctrl-C
    record still inside the paste goes on as pasted text."""
    from tests.test_cli_cell_deploy_windows import _FakeK32
    con = _bare(_FakeK32())
    hits = []
    con._interrupt = lambda: hits.append(1)
    assert con._take_ctrl_c(con._take_w32_ctrl_c("\x1b[200~tok")) == "\x1b[200~tok"
    got = con._take_ctrl_c(con._take_w32_ctrl_c("en\x1b[201~" + CAP_CTRL_C_DOWN + CAP_CTRL_C_UP))
    assert got == "en\x1b[201~" and hits == [1]
    con = _bare(_FakeK32())
    con._interrupt = lambda: hits.append(2)
    inside = "\x1b[200~" + CAP_CTRL_C_DOWN + "\x1b[201~"
    assert con._take_ctrl_c(con._take_w32_ctrl_c(inside)) == inside and hits == [1]


def test_a_held_record_start_goes_on_when_no_key_comes_within_the_wait():
    """Alt+[ without win32-input-mode is ESC [: held as a possible record start, it goes on at the next empty wait
    of keys() (100 ms in the run), not with the next key (#3001's way)."""
    import ctypes
    from tests.test_cli_cell_deploy_windows import _FakeK32
    con = _bare(_FakeK32(WaitForSingleObject=0x102))   # the wait times out: no key
    con.api.INPUT_RECORD = ctypes.c_int
    assert con._take_ctrl_c(con._take_w32_ctrl_c("\x1b[")) == "" and con.keys(10) == "\x1b[" and con.keys(10) == ""
