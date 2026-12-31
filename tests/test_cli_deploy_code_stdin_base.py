"""#2982's bootstrap and `a4sx cell deploy`: the page's setup command pipes the setup code from PowerShell
(`... | a4sx cell deploy --code -`) and sets $env:A4SX_BASE to the page's origin for that session only.

Pinned here: the code as PowerShell pipes it (read as bytes: CRLF, a UTF-8 byte-order mark, trailing spaces) is taken;
empty or blank input has its own refusal and UTF-16 is refused, before anything is sent; after a piped code stdin is the
console again (CONIN$ / /dev/tty), so the questions and the sign-in after it work; the server (--base, else A4SX_BASE)
goes through _norm_base as `mesh pair --base` does, is stored in cell.json and the key's
sidecar as before, and read from there at every later start whatever the env says then; the default server is named
when nothing set one; and the code never reaches a child's argv or env, a file or the output. In-process only: no
subprocess, no network."""
from __future__ import annotations

import io
import json
import os
import pathlib
import subprocess
import sys

import pytest

from tests._deploy_provision_fake import PREVIEW, PROVISION, REDEEM, TOKEN, TokenStdin
from tests.test_cli_cell_deploy_windows import (  # noqa: F401
    _clean_codes,
    _deploy_dir,
    _ns,
    _out,
    _redeem_ok,
    _server,
    _state_dir,
    win,
)
from tests.test_cli_mesh_registry import MESH, amdx, reg  # noqa: F401


def _no_base_env(monkeypatch):
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "BASE", raising=False)


def _lib(base):
    pathlib.Path(amdx.LIB_FILE).write_text(json.dumps({"base": base}))


# ---- the code on stdin, as PowerShell pipes it -------------------------------------------------------------------------
class BytesStdin:
    """A piped stdin as a process has one: text on top of bytes (`.buffer`), not a terminal. Its fd isn't 0 (pytest's
    stdin stays where it is: the reattach is tested on its own below)."""

    def __init__(self, data: bytes):
        self.buffer = io.BytesIO(data)
        self.sizes: list = []
        real = self.buffer.readline
        self.buffer.readline = lambda n=-1: (self.sizes.append(n), real(n))[1]

    def isatty(self):
        return False

    def fileno(self):
        raise io.UnsupportedOperation("no fd here")

    def readline(self, n=-1):
        raise AssertionError("a piped stdin is read as bytes")


_TAKEN = {
    "crlf": TOKEN.encode() + b"\r\n",
    "bom-crlf": b"\xef\xbb\xbf" + TOKEN.encode() + b"\r\n",   # Windows PowerShell with $OutputEncoding UTF-8
    "bom-blank-line-first": b"\xef\xbb\xbf\r\n" + TOKEN.encode() + b"\r\n",
    "trailing-spaces": TOKEN.encode() + b"   \r\n",
    "surrounded": b" \t" + TOKEN.encode() + b" \n",
    "no-newline": TOKEN.encode(),
}
_REFUSED = {"empty": b"", "blank-crlf": b"\r\n", "spaces": b"   \r\n", "only-whitespace": b" \t\r\n\r\n \n",
            "bom-only": b"\xef\xbb\xbf\r\n", "bom-spaces": b"\xef\xbb\xbf  \n"}


def _empty_text():
    return f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_TOKEN_EMPTY.format(nothing=amdx.DEPLOY_TEXT_NOTHING)


@pytest.mark.parametrize("text", _TAKEN.values(), ids=_TAKEN.keys())
def test_windows_takes_the_code_as_powershell_pipes_it(win, monkeypatch, text):
    stdin = BytesStdin(text)
    monkeypatch.setattr(amdx.sys, "stdin", stdin)
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0
    prev = next(c for c in win.reg.calls if c.path == PREVIEW)
    assert prev.auth == f"Bearer {TOKEN}"   # exactly the code: no BOM, no CR, no space
    assert stdin.sizes and all(0 < n <= 4096 for n in stdin.sizes)   # bounded reads


@pytest.mark.parametrize("text", _REFUSED.values(), ids=_REFUSED.keys())
def test_windows_empty_or_blank_input_is_refused_and_nothing_is_sent(win, monkeypatch, text):
    monkeypatch.setattr(amdx.sys, "stdin", BytesStdin(text))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert ei.value.code == _empty_text()
    assert win.reg.calls == [] and not _deploy_dir(_state_dir()).exists()


@pytest.mark.parametrize("text", ["", "   ", "\ufeff\r\n"])
def test_the_text_path_and_the_prompt_say_empty_too(win, text):
    """A stdin without bytes (TokenStdin) and an Enter at the hidden prompt end in the same words."""
    win.stdin.text = text
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert ei.value.code == _empty_text() and win.reg.calls == []


def test_a_cell_code_or_other_text_is_still_not_a_setup_code(win, monkeypatch):
    monkeypatch.setattr(amdx.sys, "stdin", BytesStdin("a4sx_mpt_\u00e9t\u00e9\r\n".encode("utf-8")))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert ei.value.code == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_NOT_A_TOKEN.format(nothing=amdx.DEPLOY_TEXT_NOTHING)
    assert win.reg.calls == []


@pytest.mark.parametrize("enc", ["utf-16", "utf-16-le", "utf-16-be"])
def test_utf16_is_refused_and_nothing_is_sent(win, monkeypatch, enc):
    data = ("\ufeff" if enc != "utf-16" else "") + TOKEN + "\r\n"
    monkeypatch.setattr(amdx.sys, "stdin", BytesStdin(data.encode(enc)))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert ei.value.code == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_TOKEN_UTF16.format(nothing=amdx.DEPLOY_TEXT_NOTHING)
    assert TOKEN not in str(ei.value.code) and win.reg.calls == []


def test_a_bom_never_survives_the_clean():
    for raw in ("\ufeffa4sx_mcc_x", " \ufeff\ufeff a4sx_mcc_x \r\n", "\x1b[200~\ufeffa4sx_mcc_x\x1b[201~"):
        assert amdx._mesh_cell_code_clean(raw) == "a4sx_mcc_x"
    assert amdx._mesh_cell_code_clean("a4sx\ufeff_x") == "a4sx\ufeff_x"   # only a leading one; the format check refuses


def test_a_terminal_keeps_the_hidden_prompt(win, monkeypatch):
    """A terminal on stdin is the existing design's hidden prompt (no hang, nothing echoed), not a refusal."""
    asked = []

    class Tty(TokenStdin):
        def isatty(self):
            return True
    monkeypatch.setattr(amdx.sys, "stdin", Tty())
    monkeypatch.setattr(amdx, "_posix_hidden_lines", lambda p, n: (asked.append(p), "\ufeff" + TOKEN + "\r\n")[1])
    monkeypatch.setattr(amdx, "_drain_tty_input", lambda: None)
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert asked == [amdx.DEPLOY_TEXT_TOKEN_PROMPT]


# ---- the code never reaches a child, a file or the output ---------------------------------------------------------------
class _Child:
    """A fake child process: records its argv and env, never runs anything."""

    seen: list = []

    def __init__(self, args, *a, **kw):
        _Child.seen.append((args, dict(kw.get("env") or {})))
        self.args, self.returncode, self.pid = args, 0, 4242

    def communicate(self, *a, **kw):
        return b"", b""

    def wait(self, *a, **kw):
        return 0

    def poll(self):
        return 0

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _files_with(root: pathlib.Path, secret: str) -> list:
    out = []
    for p in root.rglob("*"):
        if p.is_file() and not p.is_symlink():
            try:
                if secret.encode() in p.read_bytes():
                    out.append(str(p))
            except OSError:
                pass
    return out


def test_windows_the_code_never_reaches_a_child_a_file_or_the_output(win, monkeypatch, capsys, tmp_path):
    _Child.seen = []
    monkeypatch.setattr(subprocess, "Popen", _Child)
    monkeypatch.setattr(amdx.sys, "stdin", BytesStdin(b"\xef\xbb\xbf" + TOKEN.encode() + b"\r\n"))
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0
    # the children deploy starts here are its seams (Claude Code's setup-token, the task): their argv and env
    assert win.setup_calls and win.tasks
    for claude, env in win.setup_calls:
        assert TOKEN not in claude and all(TOKEN not in str(v) for v in env.values())
    for t in win.tasks:
        assert TOKEN not in json.dumps(t, default=str)
    for args, env in _Child.seen:
        assert TOKEN not in json.dumps(args, default=str) and all(TOKEN not in str(v) for v in env.values())
    assert TOKEN not in _out(capsys)
    assert _files_with(tmp_path, TOKEN) == []   # cell.json, status, the log, the key's sidecar: none holds it


# ---- the server: through _norm_base as `mesh pair --base`, stored, used at every later start --------------------------
@pytest.mark.parametrize("raw, host", [
    ("https://staging.example.org", "staging.example.org"),
    ("https://staging.example.org/", "staging.example.org"),   # an origin as a page may give it
    ("https://staging.example.org/path", "staging.example.org"),   # as before: the path is dropped (follow-up)
    ("staging.example.org:8443", "staging.example.org:8443"),
    ("http://localhost:8080", "localhost:8080"),
    ("http://[::1]:9", "[::1]:9"),
    ("  https://x.example \r\n", "x.example"),
])
@pytest.mark.parametrize("how", ["flag", "env"])
def test_a_base_is_taken_as_mesh_pair_takes_it(monkeypatch, reg, raw, host, how):
    _no_base_env(monkeypatch)
    if how == "env":
        monkeypatch.setenv("A4SX_BASE", raw)
    got = amdx._deploy_base(_ns(base=raw if how == "flag" else None))
    assert got == (host, "arg" if how == "flag" else "env") and got[0] == amdx._norm_base(raw)


_REFUSALS = {"https://user:secret@staging.example.org": "userinfo", "https://user@staging.example.org": "userinfo",
             "https://": "no_host", "https:///": "no_host", "//": "no_host"}


@pytest.mark.parametrize("bad, why", _REFUSALS.items())
@pytest.mark.parametrize("how", ["flag", "env"])
def test_windows_a_bad_base_is_refused_before_anything(win, monkeypatch, bad, why, how):
    if how == "env":
        monkeypatch.setenv("A4SX_BASE", bad)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(base=bad if how == "flag" else None))
    assert ei.value.code == f"{amdx.PROG}: " + amdx._base_refusal(why)   # the existing words, as every command
    assert "secret" not in str(ei.value)   # never echoed
    assert win.stdin.reads == 0 and win.reg.calls == [] and win.steps == []
    assert amdx._MESH_BASE_ARG is None


def _run_seen(monkeypatch):
    """A later start's proxy mint, faked: it records the servers the run hands on, as the runtime reads them: the
    proxy's --mesh-registry (_deploy_proxy_pre) and the mint's server (_mesh_key_base, the key's sidecar)."""
    seen = []
    monkeypatch.setattr(amdx, "_deploy_proxy_file", lambda: "ipc_proxy.py")
    monkeypatch.setattr(amdx, "_mesh_proxy_supports", lambda p: True)
    monkeypatch.setattr(amdx, "_mesh_select_tier", lambda a, cfg: {"tier": "reduced"})
    monkeypatch.setattr(amdx, "_mesh_launch_refusal", lambda sel: None)

    def mint(d, cell, endpoint, key_file):
        seen.append({"registry": amdx._deploy_proxy_pre(cell)["mesh"]["registry"],
                     "mint": amdx._mesh_key_base(cell["key"])})
        return "declined", None
    monkeypatch.setattr(amdx, "_deploy_proxy_mint", mint)
    return seen


@pytest.mark.parametrize("later_env", [None, "other.example.org"])
def test_windows_the_base_is_stored_and_used_at_every_later_start(win, monkeypatch, later_env):
    """The bootstrap's A4SX_BASE lives for its PowerShell session only: the task, the service or `cell start` run the
    cell later without it (or with another one); the stored server wins."""
    origin = win.reg.base
    monkeypatch.setenv("A4SX_BASE", f"http://{origin}/")   # as the page's origin (a loopback test server)
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert amdx._MESH_BASE_ARG is None   # restored after the deploy
    d = _deploy_dir(_state_dir())
    cell = json.loads((d / "cell.json").read_text())
    assert cell["base"] == origin
    assert json.loads(pathlib.Path(cell["key"][:-4] + ".json").read_text())["base"] == origin
    _no_base_env(monkeypatch)
    _lib("signin.example.org")   # a stored sign-in for another server doesn't move the cell either
    if later_env:
        monkeypatch.setenv("A4SX_BASE", later_env)
    assert amdx._mesh_reg_base() != origin
    seen = _run_seen(monkeypatch)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert seen == [{"registry": f"http://{origin}", "mint": origin}]


def test_an_older_record_without_a_base_keeps_the_base_in_effect(win, monkeypatch):
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0
    p = _deploy_dir(_state_dir()) / "cell.json"
    cell = json.loads(p.read_text())
    del cell["base"]
    p.write_text(json.dumps(cell))
    seen = _run_seen(monkeypatch)
    amdx.cmd_cell_run(_ns(name="reviewer"))
    assert seen[0]["registry"] == f"http://{win.reg.base}"   # A4SX_BASE, as before


# ---- the order: A4SX_BASE, then AGENT_MDX_BASE, then the stored sign-in, then the default (named) -------------------
def test_the_precedence(monkeypatch, reg):
    """--base, then A4SX_BASE, then AGENT_MDX_BASE, then the stored sign-in's server, then the default."""
    def base(given=None):
        return amdx._deploy_base(_ns(base=given))
    _no_base_env(monkeypatch)
    assert base() == (amdx.DEFAULT_BASE, "default")
    assert amdx._deploy_base(types_ns()) == (amdx.DEFAULT_BASE, "default")   # a namespace without the flag
    _lib("https://signin.example.org")
    assert base() == ("signin.example.org", "signin")
    monkeypatch.setenv("AGENT_MDX_BASE", "https://legacy.example.org")
    assert base() == ("legacy.example.org", "env")
    monkeypatch.setenv("A4SX_BASE", "https://page.example.org")
    assert base() == ("page.example.org", "env")
    assert base("https://given.example.org:8443/") == ("given.example.org:8443", "arg")
    assert base("  ") == ("page.example.org", "env")   # blank: as not given
    monkeypatch.setenv("A4SX_BASE", "   ")
    assert base() == ("legacy.example.org", "env")


def types_ns():
    import types
    return types.SimpleNamespace()


def test_a_bad_base_flag_is_refused_even_with_a_good_env(win, monkeypatch):
    monkeypatch.setenv("A4SX_BASE", "https://fine.example.org")   # --base wins, so it is the one checked
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(base="https://u:secret@x.example.org"))
    assert ei.value.code == f"{amdx.PROG}: " + amdx._base_refusal("userinfo")
    assert "secret" not in str(ei.value.code) and win.stdin.reads == 0 and win.reg.calls == []


def test_base_flag_wins_over_the_env_and_is_stored(win, monkeypatch):
    origin = win.reg.base
    monkeypatch.setenv("A4SX_BASE", "https://elsewhere.example.org")
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns(base=f"http://{origin}")) == 0
    assert json.loads((_deploy_dir(_state_dir()) / "cell.json").read_text())["base"] == origin


def test_the_parser_takes_base(monkeypatch, capsys):
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "cell", "deploy", "--help"])
    with pytest.raises(SystemExit):
        amdx.main()
    assert "--base URL" in capsys.readouterr().out


def test_the_default_is_named_before_the_code_is_read(win, monkeypatch, capsys):
    _no_base_env(monkeypatch)
    monkeypatch.setattr(amdx, "DEFAULT_BASE", win.reg.base)   # the default, pointed at the test server
    order = []
    real = amdx._mesh_read_secret_stdin
    monkeypatch.setattr(amdx, "_mesh_read_secret_stdin",
                        lambda p, n=256: (order.append(capsys.readouterr().err), real(p, n))[1])
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0
    line = f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_BASE_DEFAULT.format(url=f"http://{win.reg.base}")
    assert line in order[0]
    assert json.loads((_deploy_dir(_state_dir()) / "cell.json").read_text())["base"] == win.reg.base


@pytest.mark.parametrize("how", ["env", "signin"])
def test_a_given_or_stored_server_is_not_called_the_default(win, monkeypatch, capsys, how):
    if how == "signin":
        _no_base_env(monkeypatch)
        _lib(win.reg.base)
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert "No server was given" not in _out(capsys)


_APPROVED_912D130C = {   # Verbatim
    "DEPLOY_TEXT_BASE_DEFAULT": "No server was given, so the cell uses {url}.",
    "DEPLOY_TEXT_HELP_BASE": ("the server to set the cell up at, https://HOST[:PORT]; the cell keeps using it (default: "
                              "$A4SX_BASE, else the server you signed in to, else {default})"),
    "DEPLOY_TEXT_TOKEN_EMPTY": "No setup code came in: the input was empty. {nothing}",
    "DEPLOY_TEXT_TOKEN_UTF16": ("The setup code came in as UTF-16 text; give it as plain text (ASCII or UTF-8). "
                                "{nothing}"),
}


def test_the_texts_are_cell01s_912d130c_verbatim():
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    assert not hasattr(amdx, "DEPLOY_TEXT_BASE_BAD") and not hasattr(amdx, "_deploy_base_ok")   # one validator
    for name, text in _APPROVED_912D130C.items():
        assert getattr(amdx, name) == text, name
        head = src[:src.index(f"\n{name} = ")]
        assert head.rsplit("\n", 1)[-1] == "# tester-approved (cell01, 2026-12-11), verbatim \u2014 a4sx msg 912d130c", name
    doc = ("For an unattended run (Task Scheduler, WinRM, ssh without a terminal), use `--provision-token-file`: after a "
           "piped `--code -`, a4sx gives stdin back to the console and may wait there for an answer to a question.")
    assert doc in " ".join((pathlib.Path(amdx.__file__).resolve().parents[1] / "docs" / "mesh-cli.md").read_text(
        "utf-8").split())


# ---- after a piped code, stdin is the console again (#2982 C1) ---------------------------------------------------------
class _Fd0:
    """sys.stdin as the process has it: fd 0 (a pipe, as the setup command's)."""

    def fileno(self):
        return 0

    def isatty(self):
        return False


def _console_seams(monkeypatch, tty_fd, opened, dups):
    real_open = os.open
    monkeypatch.setattr(amdx.os, "open", lambda path, flags, *a: (opened.append(path), real_open(
        os.ttyname(tty_fd), os.O_RDWR | os.O_NOCTTY))[1])
    monkeypatch.setattr(amdx.os, "dup2", lambda fd, to: dups.append((os.isatty(fd), to)))


def test_windows_takes_conin_onto_fd_0_and_the_std_handle(monkeypatch):
    master, slave = os.openpty()
    try:
        opened, dups, std = [], [], []
        monkeypatch.setattr(amdx, "_in_a4sx_harness", lambda: False)
        monkeypatch.setattr(amdx, "pf_win", lambda: True)
        _console_seams(monkeypatch, slave, opened, dups)
        monkeypatch.setattr(amdx, "_deploy_set_std_input", lambda: std.append(1) or True)
        fresh = object()
        monkeypatch.setattr(amdx, "_deploy_fresh_stdin", lambda win: (std.append(("fresh", win)), fresh)[1])
        monkeypatch.setattr(amdx.sys, "stdin", _Fd0())
        assert amdx._deploy_stdin_reattach() is True
        assert opened == ["CONIN$"] and dups == [(True, 0)] and std == [1, ("fresh", True)]
        assert amdx.sys.stdin is fresh
    finally:
        os.close(master)
        os.close(slave)


@pytest.mark.parametrize("why", ["harness", "not fd 0", "no console", "not a terminal"])
def test_without_a_console_deploy_stays_non_interactive(monkeypatch, tmp_path, why):
    opened, dups = [], []
    monkeypatch.setattr(amdx, "_in_a4sx_harness", lambda: why == "harness")
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    plain = tmp_path / "plain"
    plain.write_text("")
    real_open = os.open

    def fake_open(path, flags, *a):
        opened.append(path)
        if why == "no console":   # a scheduled task, a service: no console to open
            raise OSError("The handle is invalid")
        return real_open(str(plain), os.O_RDONLY)
    monkeypatch.setattr(amdx.os, "open", fake_open)
    monkeypatch.setattr(amdx.os, "dup2", lambda fd, to: dups.append(to))
    stdin = _Fd0() if why != "not fd 0" else TokenStdin()
    monkeypatch.setattr(amdx.sys, "stdin", stdin)
    assert amdx._deploy_stdin_reattach() is False
    assert dups == [] and amdx.sys.stdin is stdin
    assert opened == ([] if why in ("harness", "not fd 0") else ["CONIN$"])


@pytest.mark.skipif(not hasattr(os, "openpty") or sys.platform == "win32", reason="POSIX pty")
def test_posix_takes_dev_tty_onto_fd_0_with_a_real_pty(monkeypatch):
    """A real pseudo-terminal stands in for /dev/tty: after the reattach fd 0 is it, and sys.stdin reads what is typed
    there. fd 0 is put back afterwards."""
    master, slave = os.openpty()
    saved = os.dup(0)
    opened = []
    real_open = os.open
    monkeypatch.setattr(amdx, "_in_a4sx_harness", lambda: False)
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx.os, "open", lambda path, flags, *a: (opened.append(path), real_open(
        os.ttyname(slave), os.O_RDWR | os.O_NOCTTY))[1])
    monkeypatch.setattr(amdx.sys, "stdin", _Fd0())
    try:
        assert amdx._deploy_stdin_reattach() is True
        assert opened == ["/dev/tty"] and os.isatty(0) and amdx.sys.stdin.isatty()
        os.write(master, b"yes\n")
        assert amdx.sys.stdin.readline() == "yes\n"
    finally:
        os.dup2(saved, 0)
        os.close(saved)
        os.close(master)
        os.close(slave)


def test_deploy_reattaches_right_after_a_piped_read_only(win, monkeypatch, tmp_path):
    order = []
    real_read = amdx._deploy_read_piped
    monkeypatch.setattr(amdx, "_deploy_read_piped", lambda n: (order.append("read"), real_read(n))[1])
    monkeypatch.setattr(amdx, "_deploy_stdin_reattach", lambda: order.append("reattach") or False)
    monkeypatch.setattr(amdx.sys, "stdin", BytesStdin(TOKEN.encode() + b"\r\n"))
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert order == ["read", "reattach"]


def test_a_token_file_or_a_terminal_never_reattaches(win, monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_deploy_stdin_reattach", lambda: pytest.fail("no pipe was read"))
    f = tmp_path / "code"
    f.write_text(TOKEN + "\n")
    f.chmod(0o600)
    win.reg.on("POST", REDEEM, _redeem_ok())
    assert amdx.cmd_cell_deploy(_ns(code=None, provision_token_file=str(f))) == 0
