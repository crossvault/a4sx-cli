"""#1620 B6: the CLI's marketplace-first help and its `search` command.

`--help` lists the commands by group (marketplace and library first, the router/mesh/config ones under
"Advanced"); the router and mesh `launch` flags still work but stay out of `launch --help` (except the
four mesh-join flags, #1892); `search`
reads the public marketplace (`GET /memory/discover`), signed in or not, and never lets author-written
listing text drive the terminal.
"""
from __future__ import annotations

import contextlib
from tests._builders import load_python_module
import io
import json
import pathlib
import re

import pytest

CLI_FILE = pathlib.Path(__file__).resolve().parents[1] / "cli" / "amdx.py"
amdx = load_python_module(CLI_FILE, "amdx_cli_help_groups_1620", cache=False)


def _run(monkeypatch, argv) -> tuple[int | None, str, str]:
    monkeypatch.setattr(amdx.sys, "argv", argv)
    out, err = io.StringIO(), io.StringIO()
    code = None
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = amdx.main()
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    for k in ("A4SX_SESSION", "AGENT_MDX_SESSION", "A4SX_BASE", "AGENT_MDX_BASE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setattr(amdx, "_rename_notice", lambda: None)
    monkeypatch.setattr(amdx, "_migrate_config", lambda: str(tmp_path / "cfg"))


def _argparse_commands() -> list[str]:
    src = CLI_FILE.read_text("utf-8")
    return [n for v, n in re.findall(r"\b(\w+)\.add_parser\(\s*\"([^\"]+)\"", src) if v == "sub" and not n.startswith("_")]


# --- help groups ---------------------------------------------------------------------------------

def test_help_lists_every_command_once_in_its_group_marketplace_first(monkeypatch):
    _, out, _ = _run(monkeypatch, ["a4sx", "--help"])
    assert out.startswith("usage: a4sx [-h] [--version] <command> ...")
    block = out.split("commands:\n", 1)[1].split("\noptions:", 1)[0]
    assert "Other:" not in block                         # every command sits in a named group
    listed = re.findall(r"^    (\S+)", block, re.M)
    off = {"backup", "backups", "restore"}               # behind CHAT_BACKUP_ENV until they are ready
    assert sorted(listed) == sorted(set(_argparse_commands()) - off)
    groups = re.findall(r"^  (\S[^\n]*):$", block, re.M)
    assert groups == [g for g, _ in amdx.COMMAND_GROUPS]
    assert groups[0] == "Marketplace and library" and groups[-2].startswith("Advanced")
    assert listed.index("search") == 0 and listed.index("acquire") < listed.index("craft")
    advanced = block.split("  Advanced", 1)[1].split("  This CLI:", 1)[0]
    for name in ("router-token", "router-config", "mesh", "config", "tenants"):
        assert re.search(rf"^    {re.escape(name)}\b", advanced, re.M), name
    assert "{search,login" not in out                    # argparse's flat choices list is gone


def test_every_command_group_name_is_a_real_command():
    names = {n for _, cs in amdx.COMMAND_GROUPS for n in cs}
    assert names == set(_argparse_commands())


def _option_rows(out: str) -> set[str]:
    """The options `launch --help` lists, by their first spelling (a row starts with `  --flag`)."""
    return set(re.findall(r"^  (--[\w-]+)", out, re.M))


def test_launch_help_hides_the_router_and_mesh_flags_but_they_still_work(monkeypatch):
    """The lab flags stay out of `launch --help`, except the four an agent needs to join a mesh
    (#1892, MESH_FLAGS_IN_HELP), whose help text may name the hidden ones (`--as`, `--ipc-proxy`)."""
    _, out, _ = _run(monkeypatch, ["a4sx", "launch", "--help"])
    rows = _option_rows(out)
    for flag in ("--a4sx-router", "--agent-mdx-router", "--ipc-proxy", "--as", "--no-sandbox", "--preflight",
                 "--mesh-lan-interface", "--no-browser", "--yes", "--json"):
        assert flag not in rows, flag
    assert "--a4sx-router" not in out and "--agent-mdx-router" not in out
    assert "--a4sx-session" in rows and "--reasoning-proxy" in rows
    assert amdx.LAB_FLAGS_IN_HELP is False


def test_launch_help_shows_the_mesh_join_flags_with_their_help(monkeypatch):
    """#1892: `--cell`, `--new-cell`, `--mesh` and `--mesh-reduced-isolation` show, with their help text."""
    _, out, _ = _run(monkeypatch, ["a4sx", "launch", "--help"])
    assert set(amdx.MESH_FLAGS_IN_HELP) == {"--cell", "--new-cell", "--mesh", "--mesh-reduced-isolation", "--mesh-isolated",
                                            "--mesh-presence-notices"}   # #2178: the documented presence switch
    assert set(amdx.MESH_FLAGS_IN_HELP) <= _option_rows(out)
    flat = "".join(out.split())                     # argparse wraps (and splits `--ipc-proxy`)
    for text in ("Linux, macOS and Windows: run this session in a mesh (implies --ipc-proxy; needs --as NAME).",
                 "start a mesh cell (implies --mesh and --as)",
                 "claim a new cell in your browser even when cells are stored here",
                 "this launch only: run --mesh on a host with neither the sandbox nor a proxy user",
                 "with --mesh or --cell, this start only: also tell Claude when another cell leaves"):
        assert "".join(text.split()) in flat, text


def test_epilog_shows_search_before_acquire(monkeypatch):
    _, out, _ = _run(monkeypatch, ["a4sx", "--help"])
    assert out.index("a4sx search <words>") < out.index("a4sx acquire <collection-id>")


# --- search --------------------------------------------------------------------------------------

ITEMS = [
    {"id": "col_free1", "title": "Free kit", "price_cents": 0, "currency": "eur"},
    {"id": "col_paid1", "title": "Paid\x1b[2J kit\u202e evil\x07", "price_cents": 1250, "currency": "eur"},
]


def _fake_http(calls, answers):
    def _http(method, host, path, token=None, body=None, **_kw):
        calls.append({"method": method, "path": path, "token": token})
        return answers.pop(0)
    return _http


def test_search_signed_out_reads_discover_and_prints_safe_rows(monkeypatch):
    calls: list = []
    monkeypatch.setattr(amdx, "_hints_on", lambda: True)
    monkeypatch.setattr(amdx, "_http", _fake_http(calls, [(200, {
        "items": ITEMS, "total": 7, "pricing": {"price_note": "prices shown without VAT"}})]))
    code, out, err = _run(monkeypatch, ["a4sx", "search", "react", "hooks", "--sort", "recent", "--limit", "2"])
    assert code == 0
    assert calls == [{"method": "GET", "path": "/memory/discover?q=react+hooks&sort=recent&limit=2", "token": None}]
    assert "col_free1" in out and "free" in out and "12.50 EUR" in out
    assert "\x1b" not in out and "\u202e" not in out and "\x07" not in out
    assert "Paid [2J kit evil" in out
    assert "2 of 7 shown" in err and "prices shown without VAT" in err
    assert "a4sx acquire <id>" in err


def test_search_sends_the_session_and_retries_anonymously_on_401(monkeypatch):
    monkeypatch.setenv("A4SX_SESSION", "ge_sess_stale")
    calls: list = []
    monkeypatch.setattr(amdx, "_http", _fake_http(calls, [(401, {"error": {"code": "auth_invalid"}}),
                                                           (200, {"items": ITEMS[:1], "total": 1})]))
    code, out, _ = _run(monkeypatch, ["a4sx", "search"])
    assert code == 0 and [c["token"] for c in calls] == ["ge_sess_stale", None]
    assert calls[0]["path"] == "/memory/discover?q=&sort=relevance&limit=20"
    assert "col_free1" in out


def test_search_json_and_empty_results(monkeypatch):
    body = {"items": [], "total": 0, "query": "nothing"}
    monkeypatch.setattr(amdx, "_http", _fake_http([], [(200, body), (200, body), (200, body)]))
    code, out, _ = _run(monkeypatch, ["a4sx", "search", "nothing", "--json"])
    assert code == 0 and json.loads(out) == body
    _, out, _ = _run(monkeypatch, ["a4sx", "search", "nothing"])
    assert out.strip() == "(no marketplace sessions match 'nothing')"
    _, out, _ = _run(monkeypatch, ["a4sx", "search"])
    assert out.strip() == "(the marketplace has no listings yet)"


def test_search_server_error_exits_with_the_reason(monkeypatch):
    monkeypatch.setattr(amdx, "_http", _fake_http([], [(400, {"error": {"code": "validation_failed",
                                                                      "message": "bad sort"}})]))
    code, _, _ = _run(monkeypatch, ["a4sx", "search", "x"])
    assert isinstance(code, str) and "Could not complete search: validation_failed" in code


def test_term_safe_strips_controls_and_cuts():
    assert amdx._term_safe("a\x1b]0;x\x07b\u2066c") == "a ]0;x b c"
    assert amdx._term_safe("x" * 300, 10) == "x" * 9 + "…"
    assert amdx._term_safe(None) == ""


def test_completion_knows_search_and_its_sort_values():
    c = amdx._bash_completion()
    assert '"search login push' in c
    assert "search)        COMPREPLY=($(compgen -W \"--sort --limit --json\"" in c
    assert "relevance imports rating recent" in c and "updated created name" in c


# --- review follow-up (#1644) --------------------------------------------------------------------

def test_advanced_heading_names_no_unreleased_feature(monkeypatch):
    _, out, _ = _run(monkeypatch, ["a4sx", "--help"])
    assert "  Advanced:\n" in out
    headings = " ".join(g for g, _ in amdx.COMMAND_GROUPS).lower()
    assert "router" not in headings and "mesh" not in headings


@pytest.mark.parametrize("ch", ["\u061c", "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"])
def test_term_safe_strips_invisible_and_arabic_letter_mark(ch):
    assert amdx._term_safe(f"ab{ch}cd") == "ab cd"


def test_cli_source_carries_no_literal_invisible_characters_in_the_filter():
    line = next(l for l in CLI_FILE.read_text("utf-8").splitlines() if l.startswith("_TERM_UNSAFE = "))
    assert line.isascii(), "write the filter with \\u escapes, not literal invisible characters"


@pytest.mark.parametrize("raw, shown", [(None, "free"), ("", "free"), (0, "free"), ("1250", "12.50 EUR"),
                                        ("12.5", "?"), ("abc", "?"), (12.5, "?"), (True, "?"),
                                        ({"x": 1}, "?"), (-5, "free")])
def test_price_never_crashes_on_odd_values(raw, shown):
    assert amdx._price_text({"price_cents": raw, "currency": "eur"}) == shown


def test_search_prints_odd_prices_safely(monkeypatch):
    items = [{"id": "col_a", "title": "A", "price_cents": "n/a"}, {"id": "col_b", "title": "B"}]
    monkeypatch.setattr(amdx, "_http", _fake_http([], [(200, {"items": items, "total": 2,
                                                              "pricing": {"price_note": "note"}})]))
    code, out, err = _run(monkeypatch, ["a4sx", "search"])
    assert code == 0 and "col_a" in out and "col_b" in out and "note" not in err


@pytest.mark.parametrize("bad", ["0", "-3", "201", "abc", "2.5"])
def test_search_limit_is_validated_locally(monkeypatch, bad):
    calls: list = []
    monkeypatch.setattr(amdx, "_http", _fake_http(calls, []))
    code, _, err = _run(monkeypatch, ["a4sx", "search", "--limit", bad])
    assert code == 2 and calls == []
    assert "must be a whole number from 1 to 200" in err


def test_search_limit_accepts_the_bounds(monkeypatch):
    for ok in ("1", "200"):
        calls: list = []
        monkeypatch.setattr(amdx, "_http", _fake_http(calls, [(200, {"items": [], "total": 0})]))
        code, _, _ = _run(monkeypatch, ["a4sx", "search", "--limit", ok])
        assert code == 0 and calls[0]["path"].endswith(f"limit={ok}")
