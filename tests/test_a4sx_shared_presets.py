"""Tests that a4sx_shared preset tables stay in sync with cli/amdx.py via tools/sync_shared.py."""
from __future__ import annotations

import ast
import importlib.util
from tests._builders import load_python_module
import re
import shutil
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sync = load_python_module(REPO / "tools" / "sync_shared.py", "sync_shared_p1b", cache=False)
P = sync.PRESETS


@pytest.fixture
def scratch(tmp_path):
    """A copy of what the generator reads and writes."""
    (tmp_path / "a4sx_shared").mkdir()
    (tmp_path / "cli").mkdir()
    for rel in [b.source for b in sync.BLOCKS] + [sync.VERSION_FILE, sync.TARGET]:
        shutil.copyfile(REPO / rel, tmp_path / rel)
    return tmp_path


def _check(repo: Path, capsys, *extra) -> tuple[int, str]:
    rc = sync.main(["--check", "--repo", str(repo), *extra])
    return rc, capsys.readouterr().out


def _edit(path: Path, old: str, new: str, start: str = "") -> None:
    t = path.read_text(encoding="utf-8")
    i = t.index(old, t.index(start) if start else 0)
    path.write_text(t[:i] + new + t[i + len(old):], encoding="utf-8")


def _defined_names(tree_body) -> set[str]:
    body = [n for n in tree_body if not isinstance(n, (ast.Import, ast.ImportFrom))]
    return set(sync.block_names(ast.unparse(ast.Module(body=body, type_ignores=[]))))


# --- the layout ------------------------------------------------------------------------------------

def test_every_shared_module_is_a_block_the_cli_inlines():
    """a4sx_shared is public a4sx-cli code: each module is the source of a block in cli/amdx.py and holds nothing
    else (no server-only code), and __init__ holds only SHARED_VERSION. Every file counts, not only `*.py`
    : a data file (`.json`, `.txt`) dropped in here would be public, unreviewed content."""
    mods = {p.relative_to(REPO) for p in (REPO / "a4sx_shared").iterdir() if p.is_file()} - {sync.VERSION_FILE}
    assert mods == {b.source for b in sync.BLOCKS}, "a module of a4sx_shared that is no block of tools/sync_shared.py"
    assert not [p for p in (REPO / "a4sx_shared").iterdir() if p.is_dir() and p.name != "__pycache__"]
    init = ast.parse((REPO / sync.VERSION_FILE).read_text(encoding="utf-8")).body
    assert [type(n).__name__ for n in init] == ["Expr", "Assign"] and _defined_names(init) == {"SHARED_VERSION"}
    cli = (REPO / sync.TARGET).read_text(encoding="utf-8")
    for b in sync.BLOCKS:
        src = (REPO / b.source).read_text(encoding="utf-8")
        module = _defined_names(ast.parse(src).body)
        inlined = _defined_names(ast.parse(sync.body_of(cli, "cli", b)).body)
        assert module == inlined, (b.name, sorted(module - inlined)[:10], sorted(inlined - module)[:10])
        outside = src[:src.index(b.begin)] + src[src.index(b.end) + len(b.end):]
        assert [type(n).__name__ for n in ast.parse(outside).body] == ["Expr", "ImportFrom"], b.name


def test_presets_block_holds_the_tables_not_the_server_registry():
    from a4sx_shared import harness_presets as shared
    names = _defined_names(ast.parse((REPO / P.source).read_text(encoding="utf-8")).body)
    assert {"HARNESS_ENV_ALLOW", "HARNESS_FLAG_ALLOW", "_HARNESS_FORBIDDEN_ENV", "_HENV_TIER"} <= names
    # server-only: the registry's validation, caps and resolution; CLI-only: its defaults and checks
    assert not names & {"validate_preset", "resolve", "PROVIDER_ID", "MAX_ENV", "MAX_NOTES", "PresetError",
                        "HARNESS_ENV_DEFAULTS", "_henv_value", "_henv_typed"}
    assert not [n for n in names if callable(getattr(shared, n)) and n != "re"]



def test_cli_marker_records_version_and_sha():
    cli = (REPO / sync.TARGET).read_text(encoding="utf-8")
    body = sync.body_of((REPO / P.source).read_text(encoding="utf-8"), "src", P)
    line = cli[cli.index(P.begin):].split("\n", 1)[0]
    v = sync.shared_version(REPO)
    assert line == sync.marker(v, body, P)
    assert f"SHARED_VERSION={v} " in line and f"sha256={sync.sha256(body)} " in line
    assert sync.body_of(cli, "cli", P) == body


# --- the generator's --check -----------------------------------------------------------------------

def test_check_clean_on_the_repo(capsys):
    assert _check(REPO, capsys) == (0, "")
    assert _check(REPO, capsys, "--block", "presets") == (0, "")


def test_block_without_a_known_name_is_a_usage_error(capsys):
    assert sync.main(["--check", "--block", "brand"]) == 2
    assert sync.main(["--check", "--block"]) == 2
    assert "usage:" in capsys.readouterr().err


def test_check_red_on_a_hand_edited_copy(scratch, capsys):
    _edit(scratch / sync.TARGET, '"MCP_TIMEOUT": ["int", 1000, 600000]', '"MCP_TIMEOUT": ["int", 1000, 600001]',
          P.begin)
    rc, out = _check(scratch, capsys)
    assert rc == 1 and "(presets block): the inlined block does not hash to its marker's sha256" in out
    assert "differs from a4sx_shared/harness_presets.py" in out.replace("\\", "/") and "(scrub block)" not in out


def test_check_red_on_a_source_edit_until_regenerated(scratch, capsys):
    _edit(scratch / P.source, '"DISABLE_TELEMETRY": ["flag"],\n', "")
    rc, out = _check(scratch, capsys)
    assert rc == 1 and "(presets block): the marker's sha256 is not" in out
    before = (scratch / sync.TARGET).read_text(encoding="utf-8")
    assert sync.main(["--repo", str(scratch)]) == 0                      # regenerate every block
    assert capsys.readouterr().out.replace("\\", "/") == "updated cli/amdx.py\n"
    after = (scratch / sync.TARGET).read_text(encoding="utf-8")
    assert '"DISABLE_TELEMETRY"' not in after[after.index(P.begin):after.index(P.end)]
    assert after[:after.index(P.begin)] == before[:before.index(P.begin)]   # the scrub block is untouched
    assert after[after.index(P.end):] == before[before.index(P.end):]
    assert _check(scratch, capsys) == (0, "")


def test_check_red_on_a_changed_shared_version_names_every_block(scratch, capsys):
    v = sync.shared_version(REPO)
    _edit(scratch / sync.VERSION_FILE, f'SHARED_VERSION = "{v}"', f'SHARED_VERSION = "{v}.1"')
    rc, out = _check(scratch, capsys)
    assert rc == 1 and all(f"({b.name} block): the marker says SHARED_VERSION={v}," in out for b in sync.BLOCKS)


@pytest.mark.parametrize("after_end", [
    '\n_HENV_TIER = {"provider": 1, "fleet_operator": 3, "model": 2, "provider+model": 4}\n',
    '\nHARNESS_FLAG_ALLOW["codex"]["bare"].append("--dangerously-bypass-approvals-and-sandbox")\n',
    '\n_HARNESS_FORBIDDEN_ENV = re.compile(r"(?i)^PATH$")\n',
])
def test_check_red_on_a_rebinding_or_a_mutation_after_the_block(scratch, capsys, after_end):
    """Byte parity holds, behaviour does not: the CLI rebinds or mutates a shared table after the END marker."""
    _edit(scratch / sync.TARGET, P.end + "\n", P.end + "\n" + after_end)
    rc, out = _check(scratch, capsys)
    assert rc == 1 and "the CLI's value is not the shared module's" in out


def test_check_red_on_two_blocks(scratch, capsys):
    t = (scratch / sync.TARGET).read_text(encoding="utf-8")
    (scratch / sync.TARGET).write_text(t + "\n" + P.end + "\n", encoding="utf-8")
    rc, out = _check(scratch, capsys)
    assert rc == 1 and "exactly one BEGIN and one END marker of the shared presets block" in out


def test_behaviour_probe_sees_a_changed_table():
    """The corpus reaches the tables and patterns: a copy that drops a key, a flag or loosens a pattern is told
    apart by behaviour alone (not only by its bindings)."""
    a = sync.load(REPO / P.source, "_p1b_presets_a")
    lines = sync.preset_corpus(a)
    assert sync.behaviour_problems(a, a, lines, probes=P.probes) == []
    for change in (lambda m: m.HARNESS_ENV_ALLOW["claude-code"].pop("API_TIMEOUT_MS"),
                   lambda m: m.HARNESS_ENV_ALLOW["codex"].__setitem__("CODEX_HOME", ["model"]),
                   lambda m: m.HARNESS_FLAG_ALLOW["claude-code"]["bare"].append("--yolo"),
                   lambda m: setattr(m, "_HENV_MODEL_RE", re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/\[\]@+ -]{0,127}")),
                   lambda m: setattr(m, "_HENV_NOTE_BAD", re.compile("[\x00-\x1f\x7f-\x9f]")),
                   lambda m: setattr(m, "_HENV_MAX_STARS", 5),
                   lambda m: setattr(m, "_HARNESS_FORBIDDEN_ENV", re.compile(r"(?i)^(?:PATH|HOME)$"))):
        b = sync.load(REPO / P.source, "_p1b_presets_b")
        change(b)
        assert sync.behaviour_problems(a, b, lines, limit=1, probes=P.probes)


def test_corpus_reaches_every_key_and_both_sides_of_every_pattern():
    from a4sx_shared import harness_presets as shared
    lines = sync.preset_corpus(shared)
    for h in shared.HARNESS_ENV_ALLOW.values():
        assert set(h) <= set(lines)
    for n in sync._preset_pattern_names(shared):
        rx = getattr(shared, n)
        assert any(rx.fullmatch(s) for s in lines) and any(not rx.fullmatch(s) for s in lines), n
