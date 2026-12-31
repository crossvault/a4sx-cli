"""The approval link of a new cell as a QR code in the terminal (`a4sx launch --new-cell`, `mesh cell claim`), and the
link of `mesh me connect`.

- The code holds exactly the printed link and never the typed code: read back from what was printed.
- `a4sx login` (its link carries the code) and `cell attach` draw nothing.
- Where it can't be drawn whole and black on white, the output is as it was before.
- The claim start says `"qr": true` only when it is drawn, and only to a server with mesh spec 0.12.47 or later."""
from __future__ import annotations

import io
import json
import os
import pathlib
import re
import sys

import pytest

from tests import qr_read
from tests.test_cc_attach_cli import _attach, cca  # noqa: F401
from tests.test_cli_mesh_cell_claim import (CLM, KEY, SECRET, USER_CODE, _approved, _claim_server, _host_name,  # noqa: F401
                                            _launch_ns, seen_http)
from tests.test_cli_mesh_cell_first import _launch, launcher  # noqa: F401
from tests.test_cli_mesh_registry import MESH, amdx, host, ns, reg  # noqa: F401

CODES = json.loads((pathlib.Path(__file__).parent / "fixtures" / "qr_ts_codes.json").read_text(encoding="utf-8"))["codes"]
SAY = "Scan this with your phone, or open the link:"


class Term(io.StringIO):
    """stderr as a terminal window."""
    encoding = "utf-8"
    tty = True

    def isatty(self):
        return self.tty

    def fileno(self):
        return 2


@pytest.fixture
def term(monkeypatch):
    t = Term()
    t.cols, t.rows = 120, 40
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr(os, "get_terminal_size", lambda fd=1: os.terminal_size((t.cols, t.rows)))
    t.vt = True

    class Colours:
        def __enter__(self):
            return t.vt

        def __exit__(self, *_):
            pass
    monkeypatch.setattr(amdx, "_ClaimQrColours", Colours)

    class Sys:   # pytest puts its own sys.stderr back when a test starts, so only amdx gets this one
        stderr = t

        def __getattr__(self, name):
            return getattr(sys, name)
    monkeypatch.setattr(amdx, "sys", Sys())
    return t


def _spec(reg, version):
    reg.on("GET", "/.well-known/a4sx.json", (200, {"protocol": {"version": version}}) if version else (404, {}))


def _claim(reg, tmp_path, version="0.12.47", **kw):
    _claim_server(reg, (200, _approved()))
    _spec(reg, version)
    assert str(_launch(_launch_ns(tmp_path, cell=None, new_cell=True, **kw))) == "stop-at-ipc-preflight"


def _starts(seen):
    return [c["body"] for c in seen if c["method"] == "POST" and c["path"] == "/meshes/cells/claim"]


def _picture(text: str) -> list[str]:
    return [x for x in text.split("\n") if "\x1b" in x]


def _decode(text: str) -> str:
    return qr_read.read(qr_read.crop(qr_read.screen(_picture(text))))


# ---- the encoder ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("text,rows", CODES, ids=[f"{len(r)}-{i}" for i, (_t, r) in enumerate(CODES)])
def test_the_encoder_makes_the_same_code_as_qr_ts_and_it_reads_back(text, rows):
    m = amdx._qr_matrix(text, "M")
    assert ["".join("01"[x] for x in r) for r in m] == rows
    assert qr_read.read(m) == text
    assert qr_read.read(qr_read.crop(qr_read.screen(amdx._claim_qr_lines(text)))) == text


#: bytes that fit, versions 1-10 (ISO/IEC 18004, table 7, byte mode)
FIT = {"L": (17, 32, 53, 78, 106, 134, 154, 192, 230, 271), "M": (14, 26, 42, 62, 84, 106, 122, 152, 180, 213)}


@pytest.mark.parametrize("level,v", [(x, v) for x in "LM" for v in range(1, 11)])
def test_every_version_and_level_holds_what_the_standard_says_and_reads_back(level, v):
    """Level M from version 7 isn't compared with qr.ts: it leaves out the alignment patterns on the timing lines, and
    its codes of more than 106 bytes can't be read."""
    n = FIT[level][v - 1]
    text = ("https://a.example/" + "abcXYZ-_09" * 30)[:n]
    m = amdx._qr_matrix(text, level)
    assert len(m) == 17 + 4 * v and qr_read.read(m) == text
    if v < 10:
        assert len(amdx._qr_matrix(text + "x", level)) == 21 + 4 * v
    else:
        with pytest.raises(ValueError):
            amdx._qr_matrix(text + "x", level)


def _level(m) -> str:
    return {(True, True): "L", (True, False): "M"}[m[8][0], m[8][1]]   # format bits 14 and 13, masked with 10


@pytest.mark.parametrize("n,size,level", [(62, 29, "M"), (63, 33, "M"), (78, 33, "L"), (79, 37, "M"), (84, 37, "M"),
                                          (85, 37, "L"), (106, 37, "L"), (107, 41, "L")])
def test_level_l_only_where_it_makes_the_code_smaller(n, size, level):
    text = "x" * n
    m = amdx._qr_matrix(text)
    want = min(len(amdx._qr_matrix(text, x)) for x in "LM")
    assert len(m) == want and qr_read.read(m) == text
    assert _level(m) == ("M" if len(amdx._qr_matrix(text, "M")) == want else "L")


def test_the_reader_of_these_tests_refuses_a_single_wrong_module():
    m = amdx._qr_matrix("https://a4sx.example/meshes/claim#" + CLM)
    m[20][20] = not m[20][20]   # no error correction in the reader
    with pytest.raises(AssertionError, match="codeword"):
        qr_read.read(m)


# ---- conditions 1 and 2: exactly the printed link, never the typed code --------------------------------------------
def test_the_code_holds_exactly_the_printed_link_and_never_the_typed_code(launcher, tmp_path, seen_http, term, capsys):
    _claim(launcher, tmp_path)
    err = term.getvalue()
    printed = re.findall(r"^  (http\S+)$", err, re.M)
    assert printed == [f"http://{launcher.base}/meshes/claim#{CLM}"] == launcher.opened
    got = _decode(err)
    assert got == printed[0]
    for form in (USER_CODE, USER_CODE.replace("-", ""), *USER_CODE.split("-"), SECRET, KEY):
        assert form not in got and form.lower() not in got.lower()
    assert err.count(USER_CODE) == 1 and f"\nEnter this code on the page: {USER_CODE}\n" in err
    assert SECRET not in err and KEY not in err


def test_the_picture_is_made_from_the_variable_that_is_printed_and_opened(launcher, tmp_path, term, monkeypatch):
    monkeypatch.setattr(amdx, "_claim_link", lambda base, cid: "https://made-up.example/other#" + cid)
    _claim(launcher, tmp_path)
    want = "https://made-up.example/other#" + CLM
    assert _decode(term.getvalue()) == want and f"\n  {want}\n" in term.getvalue() and launcher.opened == [want]


def test_a_server_that_puts_the_code_into_its_links_changes_nothing(launcher, tmp_path, term):
    reg = launcher
    link = f"http://{reg.base}/meshes/claim#{CLM}"
    _claim_server(reg, (200, _approved()), start=(201, {
        "claim_id": CLM, "user_code": USER_CODE, "verification_url": f"{link}/{USER_CODE}",
        "verification_url_complete": f"{link}/{USER_CODE}", "poll_secret": SECRET, "expires_in": 600}))
    _spec(reg, "0.12.47")
    _launch(_launch_ns(tmp_path, cell=None, new_cell=True))
    assert _decode(term.getvalue()) == link and term.getvalue().count(USER_CODE) == 1


# ---- what is shown -------------------------------------------------------------------------------------------------
def _screen(text: str, cols: int, rows: int) -> list[str]:
    """What a window shows after `text`: wrapped and scrolled, the cursor on its last row."""
    out = []
    for line in text.split("\n"):
        out += [line[i:i + cols] for i in range(0, len(line), cols)] or [""]
    return out[-rows:]


def _plain(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


REAL = "session-exchange.com"
NOT_OPENED = "there is no graphical display (DISPLAY / WAYLAND_DISPLAY unset)"   # the longest reason


@pytest.fixture
def real(term, monkeypatch):
    """The claim's lines for the real server's name (78 bytes of link), without a server."""
    monkeypatch.setattr(amdx, "_scheme_for", lambda b: "https")

    def show(cols, rows, host="work-pc", why=""):
        term.cols, term.rows = cols, rows
        term.seek(0)
        term.truncate()
        monkeypatch.setattr(amdx, "_mesh_claim_machine", lambda: {"host": host})
        monkeypatch.setattr(amdx, "_no_browser_reason", lambda force=False: why or None)
        qr = amdx._claim_qr_can(REAL, False)
        link = amdx._claim_link(REAL, CLM)
        say = amdx._claim_say(link, USER_CODE, 600, True, host, why)
        amdx._claim_print(say, link, qr)
        return qr, term.getvalue(), [x for x in say.values() if x]
    return show


def test_the_order_is_as_before_with_the_picture_put_in_and_no_empty_lines(real):
    qr, err, _say = real(120, 30, why="--no-browser was given")
    lines = _plain(err).split("\n")
    assert qr and lines[0] == "" and lines[-1] == ""
    lines = lines[1:-1]
    link = f"https://{REAL}/meshes/claim#{CLM}"
    assert lines[:2] == ["Approve this new cell in your browser, signed in to a4sx:", SAY]
    assert len(lines[2:21]) == 19 and not set("".join(lines[2:21])) - set(" \u2580\u2584")
    assert lines[21:] == [
        f"  {link}",
        "(not opened here: --no-browser was given. Open it in a browser where you are signed in, on any device)",
        f"Enter this code on the page: {USER_CODE}",
        "Before you approve, check that the page shows this machine: work-pc",
        "Only approve a cell you started yourself: approving adds the computer that shows this code. If you didn't run "
        "this command, close the page.",
        "waiting for you to approve it in the browser (it expires in 10 minutes)..."]
    assert _decode(err) == link


@pytest.mark.parametrize("cols", [200, 120, 80, 60, 42])
@pytest.mark.parametrize("host", ["work-pc", "h" * 64])
@pytest.mark.parametrize("why", ["--no-browser was given", NOT_OPENED])
def test_at_the_smallest_window_every_line_is_on_the_screen_and_one_row_less_draws_nothing(real, cols, host, why):
    drawn = [r for r in range(10, 60) if real(cols, r, host, why)[0]]
    low = drawn[0]
    assert drawn == list(range(low, 60))
    _qr, err, say = real(cols, low, host, why)
    seen = _screen(_plain(err), cols, low)
    for line in [*say, SAY]:
        rows = [line[i:i + cols] for i in range(0, len(line), cols)]
        assert any(seen[i:i + len(rows)] == rows for i in range(len(seen))), line
    assert len(_picture(err)) == 19 and seen[0] == say[0][:cols]   # nothing to spare: its first line is the top row
    _qr, err, say = real(cols, low - 1, host, why)
    assert "\x1b" not in err and SAY not in err and err == "\n" + "\n\n".join(
        x for x in (say[0], say[1], *say[2:])) + "\n"


@pytest.mark.parametrize("cols,host,why,low", [
    (120, "work-pc", "", 29), (120, "h" * 64, "", 30), (120, "h" * 64, "--no-browser was given", 30),
    (120, "work-pc", NOT_OPENED, 30), (120, "h" * 64, NOT_OPENED, 31), (80, "work-pc", "", 30),
    (80, "h" * 64, "", 31), (42, "work-pc", "", 38)])
def test_the_smallest_windows(real, cols, host, why, low):
    assert [real(cols, r, host, why)[0] for r in (low - 1, low)] == [False, True]


def test_a_tall_window_that_is_one_column_too_narrow_gets_none(real):
    assert [real(c, 500)[0] for c in (40, 41, 42)] == [False, False, True]


def test_a_window_made_smaller_since_the_start_gets_the_lines_without_the_picture(launcher, tmp_path, term,
                                                                                 monkeypatch):
    """The warnings count more than the picture, also when the server was already told of it."""
    def opened(url, nb):
        term.rows = 20
        return True
    monkeypatch.setattr(amdx, "_mesh_open_url", opened)
    _claim(launcher, tmp_path)
    assert _before(launcher) in term.getvalue() and "\x1b" not in term.getvalue()


def test_a_browser_that_doesnt_start_was_reckoned_with(real, monkeypatch, term):
    """Whether it starts is known only after the server was told: the room for that line is kept."""
    qr, _err, _say = real(120, 29)
    assert qr
    link = amdx._claim_link(REAL, CLM)
    term.truncate(0)
    amdx._claim_print(amdx._claim_say(link, USER_CODE, 600, True, "work-pc", amdx.MESH_TEXT_BROWSER_DIDNT_START), link, qr)
    assert _decode(term.getvalue().lstrip("\0")) == link and "the browser didn't start" in term.getvalue()


# ---- condition 4: not drawn, and then as before --------------------------------------------------------------------
def _before(reg) -> str:
    return ("\nApprove this new cell in your browser, signed in to a4sx:\n\n"
            f"  http://{reg.base}/meshes/claim#{CLM}\n\n"
            f"Enter this code on the page: {USER_CODE}\n\n"
            "Before you approve, check that the page shows this machine: Work_Station.example.com\n\n"
            "Only approve a cell you started yourself: approving adds the computer that shows this code. If you didn't "
            "run this command, close the page.\n\n"
            "waiting for you to approve it in the browser (it expires in 10 minutes)...\n")


@pytest.mark.parametrize("why", ["no terminal", "narrow", "low", "encoding", "no encoding", "no colours", "NO_COLOR",
                                 "no size", "json"])
def test_where_it_cant_be_drawn_the_output_is_as_before_and_the_server_isnt_told(launcher, tmp_path, term, seen_http,
                                                                                why, monkeypatch, capsys):
    if why == "no terminal":
        term.tty = False
    elif why == "narrow":
        term.cols = 30
    elif why == "low":
        term.rows = 25
    elif why == "encoding":
        term.encoding = "cp1252"
    elif why == "no encoding":
        term.encoding = None
    elif why == "no colours":
        term.vt = False
    elif why == "NO_COLOR":
        monkeypatch.setenv("NO_COLOR", "1")
    elif why == "no size":
        def none(fd=1):
            raise OSError(6, "not a console")
        monkeypatch.setattr(os, "get_terminal_size", none)
    if why == "json":
        _claim_server(launcher, (200, _approved()))
        _spec(launcher, "0.12.47")
        assert amdx.cmd_mesh_cell_claim(ns(json=True, yes=True, mesh=None, agent_as=None)) == 0
        assert json.loads(capsys.readouterr().out)["ok"] is True
    else:
        _claim(launcher, tmp_path)
    err = term.getvalue()
    assert _before(launcher) in err and "\x1b" not in err and SAY not in err
    assert ["qr" in b for b in _starts(seen_http)] == [False]
    assert not [c for c in seen_http if c["path"] == "/.well-known/a4sx.json"]   # nor asked for its version


@pytest.mark.skipif(os.name == "nt", reason="TERM says nothing on Windows")
@pytest.mark.parametrize("value", ["dumb", None])
def test_a_terminal_without_colours_gets_none(term, monkeypatch, value):
    monkeypatch.setenv("TERM", value) if value else monkeypatch.delenv("TERM")
    assert amdx._claim_qr_can("a4sx.example", False) is False


def test_cell_attach_draws_nothing_and_says_nothing(cca, capsys, term, monkeypatch):   # noqa: F811
    monkeypatch.setattr(amdx, "_qr_matrix", lambda *_: pytest.fail("drawn"))
    _claim_server(cca.reg, (200, {"status": "pending"}))
    _spec(cca.reg, "0.12.47")
    rc, *_ = _attach(capsys, mesh=MESH, json=False)
    assert rc == 0 and USER_CODE in term.getvalue()
    assert "\x1b" not in term.getvalue() and SAY not in term.getvalue()
    posts = [c.body for c in cca.reg.calls if c.method == "POST" and c.path == "/meshes/cells/claim"]
    assert len(posts) == 1 and "qr" not in posts[0]


# ---- condition 3: `a4sx login` is as it was ------------------------------------------------------------------------
@pytest.mark.parametrize("no_browser", [None, "--no-browser was given"])
def test_login_draws_nothing(term, monkeypatch, no_browser):
    import shutil
    monkeypatch.setattr(sys, "stdout", term)
    monkeypatch.setattr(shutil, "which", lambda *a, **k: None)   # its own optional code comes from `qrencode`, if there
    monkeypatch.setattr(amdx, "_qr_matrix", lambda *_: pytest.fail("drawn"))
    link = "https://a4sx.example/auth/cli/d/WXYZ-2345"
    amdx._show_pairing({"login_url": link, "short_url": link, "user_code": USER_CODE}, no_browser)
    check = f"On the approval page, confirm this code matches (anti-phishing check):\n\n      {USER_CODE}\n\n"
    assert term.getvalue() == (
        f"\nOpen this URL in your browser and sign in:\n\n  {link}\n\n{check}" if no_browser is None else
        f"\nNo browser can be opened from here ({no_browser}).\n"
        f"Sign in from any device \u2014 your phone or another computer:\n\n  {link}\n\n"
        "Already signed in somewhere? `a4sx login --token <ge_sess_\u2026>` stores a session you already have \u2014 no "
        f"browser needed.\n\n{check}")


def test_only_the_links_of_a_new_cell_and_of_connecting_use_the_encoder():
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8")
    users = {}
    for name in ("_qr_matrix(", "_claim_qr_lines(", "_claim_qr_block(", "_claim_qr_can(", "_claim_print(", "qr=qr"):
        users[name] = {re.findall(r"^(?:async )?def (\w+)", src[:m.start()], re.M)[-1]
                       for m in re.finditer(re.escape(name), src) if not src[:m.start()].endswith("def ")}
    assert users == {"_qr_matrix(": {"_claim_qr_lines"}, "_claim_qr_lines(": {"_claim_qr_block"},
                     "_claim_qr_block(": {"_claim_qr_can", "_claim_print", "_connect_print_link"}, "_claim_qr_can(": {"_mesh_cell_claim"},
                     "_claim_print(": {"_mesh_cell_claim"}, "qr=qr": {"_mesh_cell_claim"}}


# ---- the link of `mesh me connect` ---------------------------------------------------------------------------------
CONNECT = "https://keys.example.com/connect#i=" + MESH + ".ins_" + "5e" * 16 + "&k=" + "aB3-_" * 8 + "xyz"


def test_the_connect_link_is_drawn_too_and_holds_exactly_the_link(term, capsys):
    amdx._connect_print_link(CONNECT)
    err = term.getvalue()
    lines = _plain(err).rstrip("\n").split("\n")
    assert _decode(err) == CONNECT and capsys.readouterr().out == ""
    assert lines[:2] == ["Open this link in the browser where you use your You tab:", SAY]
    assert lines[-2:] == [f"  {CONNECT}", "It works once, for 30 minutes. Don't share it."]


@pytest.mark.parametrize("why", ["no terminal", "low window", "narrow window", "no colour", "no console colours"])
def test_the_connect_link_is_printed_as_before_where_it_cant_be_drawn(term, capsys, monkeypatch, why):
    if why == "no terminal":
        term.tty = False
    elif why == "low window":
        term.rows = 24
    elif why == "narrow window":
        term.cols = 40
    elif why == "no colour":
        monkeypatch.setenv("NO_COLOR", "1")
    else:
        term.vt = False
    amdx._connect_print_link(CONNECT)
    assert capsys.readouterr().out == amdx.CONNECT_TEXT_LINK.format(link=CONNECT) + "\n" and term.getvalue() == ""


# ---- condition 5: `"qr": true` in the claim start ------------------------------------------------------------------
@pytest.mark.parametrize("version,sent", [("0.12.47", True), ("0.12.48", True), ("0.13", True), ("1.0.0", True),
                                          ("0.12.46", False), ("0.12.42", False), (None, False), ("new", False)])
def test_only_a_server_with_the_spec_is_told_and_it_is_drawn_either_way(launcher, tmp_path, seen_http, term, version,
                                                                       sent):
    _claim(launcher, tmp_path, version)
    (body,) = _starts(seen_http)
    assert body.get("qr", "missing") == (True if sent else "missing")
    assert _decode(term.getvalue()).endswith(CLM)


@pytest.mark.parametrize("unknown", [["qr"], ["host", "mesh_id", "qr"], ["qr", "platform", "mesh_id"]])
def test_a_server_that_refuses_the_field_gets_the_same_claim_without_it(launcher, tmp_path, seen_http, term, unknown):
    reg = launcher
    _claim_server(reg, (200, _approved()))
    ok = (201, {"claim_id": CLM, "user_code": USER_CODE, "poll_secret": SECRET, "expires_in": 600})

    def start(req):
        for f in unknown:
            if f in (req.body or {}):
                return 400, {"error": {"code": "bad_field", "details": {"field": f}}}
        return ok
    reg.on("POST", r"/meshes/cells/claim", start)
    _spec(reg, "0.12.47")
    assert str(_launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh=MESH))) == "stop-at-ipc-preflight"
    bodies = _starts(seen_http)
    assert len(bodies) == len(unknown) + 1 and bodies[0]["qr"] is True and "qr" not in bodies[-1]
    assert all(b.get("qr", True) is True for b in bodies)
    assert _decode(term.getvalue()).endswith(CLM)


def test_all_four_optional_groups_refused_one_after_the_other_still_make_a_claim(reg, seen_http):
    drop = ["host", "mesh_id", "target", "qr"]

    def start(req):
        for f in drop:
            if f in (req.body or {}):
                return 400, {"error": {"code": "bad_field", "details": {"field": f}}}
        return 201, {"claim_id": CLM, "user_code": USER_CODE, "poll_secret": SECRET, "expires_in": 600}
    reg.on("POST", r"/meshes/cells/claim", start)
    _spec(reg, "0.12.47")
    got = amdx._mesh_claim_start(reg.base, None, mesh=MESH, target={"harness": "claude-code"}, qr=True)
    assert got["claim_id"] == CLM and len(_starts(seen_http)) == 5


def test_a_refused_field_isnt_tried_forever(launcher, tmp_path, seen_http, term):
    reg = launcher
    reg.on("POST", r"/meshes/cells/claim", (400, {"error": {"code": "bad_field", "details": {"field": "qr"}}}))
    _spec(reg, "0.12.47")
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=True))
    assert e.code not in (0, None) and len(_starts(seen_http)) == 2 and SAY not in term.getvalue()


# ---- the Windows console -------------------------------------------------------------------------------------------
@pytest.mark.parametrize("before,ok,want,sets", [(3, True, True, [7, 3]), (7, True, True, []), (3, False, False, [7])])
def test_the_windows_console_takes_colours_only_while_it_draws(monkeypatch, before, ok, want, sets):
    import ctypes
    done = []

    class K32:
        def GetStdHandle(self, which):
            assert which.value == 0xFFFFFFF4   # STD_ERROR_HANDLE
            return 77

        def GetConsoleMode(self, h, ref):
            ref._obj.value = before
            return h == 77

        def SetConsoleMode(self, h, mode):
            done.append(mode)
            return ok

    class W:
        DWORD = ctypes.c_uint32
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_term_modes_k32", lambda: (ctypes, W, K32()))
    with amdx._ClaimQrColours() as got:
        assert got is want
    assert done == sets
