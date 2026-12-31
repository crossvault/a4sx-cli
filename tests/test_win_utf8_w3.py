"""W3: `launch --a4sx-session <name>` copied the fetched transcript with the
platform's default encoding (cp1252 on Windows), so nearly every real conversation (typographic quotes, dashes,
emoji) crashed with UnicodeDecodeError and left a partly written seed .jsonl behind.

1. The copy reads and writes UTF-8 (a stand-in `open` with cp1252 as its default shows it), and on any failure it
   removes the copy it made (only that one file) and says why, what to do, and that nothing was started.
2. A walk over the CLI's and the proxy's source: every text-mode open() / os.fdopen() names its encoding, except
   the console (/dev/tty, CON), which has the terminal's own.
3. A server without the start-here routes no longer says there is no such cell.
"""
from __future__ import annotations

import ast
import builtins
import json
import os
import pathlib

import pytest

from tests.test_cli_mesh_registry import amdx  # noqa: F401

ROOT = pathlib.Path(__file__).resolve().parents[1]
CONSOLE = ('"/dev/tty"', '"CON"')   # the terminal's own encoding, never a file's
LINES = [{"type": "user", "sessionId": "old", "message": {"content": "„Grüße“ — it’s fine ✓ 🚀"}},
         {"type": "assistant", "sessionId": "old", "message": {"content": "naïve café, Ýmir, Tōkyō"}}]   # Ý, ō: bytes cp1252 has no character for


def _text_opens(path: pathlib.Path):
    src = path.read_text("utf-8")
    lines = src.split("\n")
    for node in ast.walk(ast.parse(src)):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if not ((isinstance(fn, ast.Name) and fn.id == "open") or (
                isinstance(fn, ast.Attribute) and fn.attr == "fdopen" and isinstance(fn.value, ast.Name)
                and fn.value.id == "os")):
            continue
        mode = None
        if len(node.args) > 1:
            mode = node.args[1].value if isinstance(node.args[1], ast.Constant) else "?"
        for k in node.keywords:
            if k.arg == "mode":
                mode = k.value.value if isinstance(k.value, ast.Constant) else "?"
        if isinstance(mode, str) and "b" in mode and mode != "?":
            continue
        seg = "\n".join(lines[node.lineno - 1: node.end_lineno])
        yield node.lineno, seg, any(k.arg == "encoding" for k in node.keywords)


@pytest.mark.parametrize("rel", ["cli/amdx.py", "cli/ipc_proxy.py"])
def test_every_text_open_names_its_encoding(rel):
    bad = [f"{rel}:{ln}: {seg.strip()[:100]}" for ln, seg, enc in _text_opens(ROOT / rel)
           if not enc and not any(c in seg for c in CONSOLE)]
    assert bad == [], "an open() without encoding= reads cp1252 on Windows:\n" + "\n".join(bad)


def test_the_guard_sees_a_missing_encoding(tmp_path):
    p = tmp_path / "x.py"
    p.write_text('open("a")\nopen("b", "rb")\nopen("c", encoding="utf-8")\nimport os\nos.fdopen(3, "w")\n')
    assert [(ln, enc) for ln, _s, enc in _text_opens(p)] in ([(1, False), (3, True), (5, False)],
                                                              [(1, False), (5, False), (3, True)],
                                                              [(3, True), (1, False), (5, False)])


@pytest.fixture
def seeded(tmp_path, monkeypatch):
    """_launch_seed against a saved base on disk, with Windows' default text encoding (cp1252) for every open()
    in amdx that doesn't name one."""
    src = tmp_path / "base.jsonl"
    src.write_bytes(("\n".join(json.dumps(x, ensure_ascii=False) for x in LINES) + "\n").encode("utf-8"))
    projects = tmp_path / "projects"
    monkeypatch.setattr(amdx, "_claude_projects_dir", lambda: str(projects))
    monkeypatch.setattr(amdx, "LINEAGE_DIR", str(tmp_path / "lineage"))
    monkeypatch.setattr(amdx, "_launch_fetch_meta", lambda *a, **k: {
        "path": str(src), "internal_sid": "base-1", "cid": "col_1", "version": "1.0.0", "foreign": False})

    def cp1252_open(file, mode="r", *a, **k):
        if "b" not in mode:
            k.setdefault("encoding", "cp1252")
        return builtins.open(file, mode, *a, **k)
    monkeypatch.setattr(amdx, "open", cp1252_open, raising=False)
    monkeypatch.chdir(tmp_path)
    return src, projects


def test_a_real_conversation_is_copied_as_utf8(seeded):
    _src, projects = seeded
    sid, meta = amdx._launch_seed("https://x.example", "tok", "mine", False, False)
    (out,) = list(projects.rglob("*.jsonl"))
    assert out.name == f"{sid}.jsonl"
    got = [json.loads(x) for x in out.read_text("utf-8").splitlines()]
    assert [g["message"] for g in got] == [x["message"] for x in LINES]
    assert {g["sessionId"] for g in got} == {sid}
    assert b"\r\n" not in out.read_bytes()   # newline="\n": the same file on every platform


def test_a_transcript_that_isnt_utf8_leaves_nothing_behind(seeded, capsys):
    src, projects = seeded
    src.write_bytes(json.dumps(LINES[0]).encode() + b"\n" + b'{"x": "\xff\xfe broken"}\n')
    with pytest.raises(SystemExit) as e:
        amdx._launch_seed("https://x.example", "tok", "mine", False, False)
    assert str(e.value) == "a4sx: " + amdx.LAUNCH_TEXT_SEED_FAILED.format(
        why="its transcript isn't valid UTF-8", fix=amdx.LAUNCH_TEXT_SEED_FIX_UTF8.format(cmd="a4sx launch --a4sx-session mine"))
    assert list(projects.rglob("*.jsonl")) == []   # the partly written copy is gone


def test_a_write_failure_removes_only_its_own_copy(seeded, monkeypatch):
    _src, projects = seeded
    other = projects / amdx._project_dir_name(os.getcwd()) / "someone-elses.jsonl"
    other.parent.mkdir(parents=True)
    other.write_text("{}\n")
    real = amdx.json.dumps
    n = {"i": 0}

    def dumps(obj, *a, **k):
        n["i"] += 1
        if n["i"] == 2:
            raise OSError(28, "No space left on device")
        return real(obj, *a, **k)
    monkeypatch.setattr(amdx.json, "dumps", dumps)
    with pytest.raises(SystemExit) as e:
        amdx._launch_seed("https://x.example", "tok", "mine", False, False)
    assert "No space left on device" in str(e.value) and "has free space" in str(e.value)
    assert sorted(p.name for p in projects.rglob("*.jsonl")) == ["someone-elses.jsonl"]


def test_the_seed_texts_say_what_why_fix_and_consequence():
    t = amdx.LAUNCH_TEXT_SEED_FAILED
    assert "couldn't be copied" in t and "{why}" in t and "nothing was started" in t and "removed" in t
    assert "{fix}" in t and "run" in amdx.LAUNCH_TEXT_SEED_FIX_UTF8 and "run the same command" in \
        amdx.LAUNCH_TEXT_SEED_FIX_OS


def test_an_older_server_says_it_cant_start_a_cell_elsewhere_not_that_there_is_none():
    t = amdx.MESH_TEXT_CELL_HERE_NO_ROUTE.format(name="cell01", server="r.example", prog="a4sx", where="")
    assert "can't start a stored cell on another computer yet" in t and "nothing was started" in t
    assert "no cell named" not in t and "Run it on the computer that has it" in t


def test_a_key_file_saved_as_utf16_is_refused_with_the_fix_and_a_bom_is_dropped(tmp_path):
    p = tmp_path / "key.txt"
    p.write_bytes("ge_key_abc\r\n".encode("utf-16"))   # what Windows PowerShell 5's `>` writes
    with pytest.raises(SystemExit) as e:
        amdx._read_key_text(str(p), "--key-file")
    assert "isn't UTF-8 text" in str(e.value) and "Set-Content -Encoding utf8" in str(e.value)
    p.write_bytes(b"\xef\xbb\xbfge_key_abc\n")
    assert amdx._read_key_text(str(p), "--key-file") == "ge_key_abc"


def test_a_proc_name_cut_mid_character_never_raises():
    import ast as _ast
    src = (ROOT / "cli" / "amdx.py").read_text("utf-8") + (ROOT / "cli" / "ipc_proxy.py").read_text("utf-8")
    for node in _ast.walk(_ast.parse(src)):
        if isinstance(node, _ast.Call) and isinstance(node.func, _ast.Name) and node.func.id == "open" and node.args:
            a0 = node.args[0]
            text = _ast.unparse(a0)
            binary = len(node.args) > 1 and isinstance(node.args[1], _ast.Constant) and "b" in str(node.args[1].value)
            if ("/proc/{" in text or "/proc/stat" in text) and not binary:   # the comm field is raw bytes
                assert any(k.arg == "errors" for k in node.keywords), text   # the comm field is raw bytes
