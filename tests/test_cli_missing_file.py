"""Failing-first tests: missing user-supplied files exit 1 with one plain sentence, never a traceback.

Covers W10 (published 1.0.3 crashed with FileNotFoundError in cmd_push) plus _push_as_is,
tokens/craft when given a local path, and _read_key_text (router-config --key-file / EMIT_TOKEN_FILE).
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]
AMDX_PATH = REPO / "cli" / "amdx.py"


def _load_amdx():
    spec = importlib.util.spec_from_file_location("amdx_missing_file_test", AMDX_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _cli_entry(tmp_path: pathlib.Path) -> pathlib.Path:
    """Invoke amdx.py under the name a4sx.py without requiring symlink privileges on Windows."""
    entry = tmp_path / "a4sx.py"
    try:
        entry.symlink_to(AMDX_PATH)
    except OSError:
        try:
            os.link(AMDX_PATH, entry)
        except OSError:
            entry.write_bytes(AMDX_PATH.read_bytes())
    return entry


def _run_cli(args: list[str], cwd: pathlib.Path, home: pathlib.Path) -> subprocess.CompletedProcess[str]:
    entry = _cli_entry(home)
    env = os.environ.copy()
    env.update({
        "HOME": str(home),
        "USERPROFILE": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "LOCALAPPDATA": str(home / "AppData" / "Local"),
        "APPDATA": str(home / "AppData" / "Roaming"),
        "A4SX_HOME": str(home / ".a4sx"),
        "A4SX_STATE_DIR": str(home / ".a4sx-state"),
        "NO_COLOR": "1",
    })
    return subprocess.run(
        [sys.executable, "-I", str(entry), *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        input="",
        timeout=30,
    )


def _assert_one_plain_sentence(proc_rc: int, stderr: str, expected_path: str, what: str = "nothing was sent") -> None:
    assert proc_rc == 1, f"expected rc=1, got {proc_rc}; stderr={stderr!r}"
    assert "Traceback" not in stderr
    assert "FileNotFoundError" not in stderr
    assert "OSError" not in stderr
    lines = [ln for ln in stderr.splitlines() if ln.strip()]
    assert len(lines) == 1, f"expected exactly 1 stderr line, got {lines!r}"
    assert lines[0] == f"a4sx: {expected_path} isn't there; {what}.", lines[0]


@pytest.mark.parametrize(
    "args,expected_path,what",
    [
        (["push", "./push.jsonl", "--label", "L"], "./push.jsonl", "nothing was sent"),
        (["push", "x.jsonl", "--label", "my-work"], "x.jsonl", "nothing was sent"),
        (["push", "--dry-run", "./push.jsonl"], "./push.jsonl", "nothing was sent"),
        (["push", "--no-scrub", "./push.jsonl"], "./push.jsonl", "nothing was sent"),
        (["push", "--as-is", "./push.jsonl"], "./push.jsonl", "nothing was sent"),
        (["tokens", "./missing.jsonl"], "./missing.jsonl", "nothing was read"),
        (["tokens", "x.jsonl"], "x.jsonl", "nothing was read"),
        (["craft", "./missing.jsonl", "--label", "combined"], "./missing.jsonl", "nothing was changed"),
        (["craft", "x.jsonl", "--label", "combined"], "x.jsonl", "nothing was changed"),
    ],
)
def test_missing_file_subcommands_exit_1_one_sentence(tmp_path: pathlib.Path, args: list[str], expected_path: str, what: str):
    work = tmp_path / "work"
    home = tmp_path / "home"
    work.mkdir()
    home.mkdir()
    res = _run_cli(args, cwd=work, home=home)
    _assert_one_plain_sentence(res.returncode, res.stderr, expected_path, what)


def test_tokens_library_name_not_treated_as_missing_file(tmp_path: pathlib.Path):
    work = tmp_path / "work"
    home = tmp_path / "home"
    work.mkdir()
    home.mkdir()
    res = _run_cli(["tokens", "my-work"], cwd=work, home=home)
    assert res.returncode == 1
    assert "isn't there" not in res.stderr
    assert "Traceback" not in res.stderr


def test_push_dry_run_existing_file_still_works(tmp_path: pathlib.Path):
    work = tmp_path / "work"
    home = tmp_path / "home"
    work.mkdir()
    home.mkdir()
    sample = work / "session.jsonl"
    sample.write_text('{"type":"user","message":{"role":"user","content":"hi"}}\n', encoding="utf-8")
    res = _run_cli(["push", "--dry-run", "session.jsonl"], cwd=work, home=home)
    assert res.returncode == 0, res.stderr
    assert "dry run" in res.stdout


def test_read_key_text_missing_file_exits_1_one_sentence(tmp_path: pathlib.Path):
    amdx = _load_amdx()
    amdx.PROG = "a4sx"
    missing = str(tmp_path / "missing.key")
    with pytest.raises(SystemExit) as exc:
        amdx._read_key_text(missing, "--key-file")
    assert exc.value.code == f"a4sx: {missing} isn't there; nothing was changed."


def test_read_user_file_folder_exits_1_one_sentence(tmp_path: pathlib.Path):
    amdx = _load_amdx()
    amdx.PROG = "a4sx"
    folder = tmp_path / "some-dir"
    folder.mkdir()
    with pytest.raises(SystemExit) as exc:
        amdx._read_user_file(str(folder))
    assert exc.value.code == f"a4sx: {folder} is a folder, not a file; nothing was sent."


def test_read_user_file_reads_existing_bytes(tmp_path: pathlib.Path):
    amdx = _load_amdx()
    f = tmp_path / "ok.jsonl"
    f.write_bytes(b'{"a":1}\n')
    assert amdx._read_user_file(str(f)) == b'{"a":1}\n'
