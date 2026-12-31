"""Tests that a4sx_shared scrub rules stay in sync with cli/amdx.py via tools/sync_scrub_rules.py."""
from __future__ import annotations

import ast
from tests._builders import load_python_module
import re
import shutil
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sync = load_python_module(REPO / "tools" / "sync_scrub_rules.py", "sync_scrub_rules_p1a", cache=False)


@pytest.fixture
def scratch(tmp_path):
    """A copy of what the generator reads and writes."""
    (tmp_path / "a4sx_shared").mkdir()
    (tmp_path / "cli").mkdir()
    for rel in (sync.SOURCE, sync.VERSION_FILE, sync.TARGET):
        shutil.copyfile(REPO / rel, tmp_path / rel)
    return tmp_path


def _check(repo: Path, capsys) -> tuple[int, str]:
    rc = sync.main(["--check", "--repo", str(repo)])
    return rc, capsys.readouterr().out


def _edit(path: Path, old: str, new: str, start: str = "") -> None:
    t = path.read_text(encoding="utf-8")
    i = t.index(old, t.index(start) if start else 0)
    path.write_text(t[:i] + new + t[i + len(old):], encoding="utf-8")


# --- the layout ------------------------------------------------------------------------------------



def test_corpus_reaches_every_rule_and_the_long_paths():
    """Every rule of sr_rules (both inputs) and sr_extra_rules redacts on some corpus line, so the behaviour
    check runs each of them; a new rule with no line fails here. Lines of 3-5 KB reach the size bounds."""
    from a4sx_shared import scrub_rules as shared
    lines = sync.corpus()
    for raw in (False, True):
        rules = list(shared.sr_rules(raw)) + [r[:3] for r in shared.sr_extra_rules(raw, ("example.com",),
                                                                                    r"example\.org")]
        dead = [n for n, p, c in rules if not any((c(m) if c else m.span()) for s in lines for m in p.finditer(s))]
        assert not dead, f"no corpus line (tools/sync_scrub_rules.py SEEDS) reaches {dead} (raw_json={raw})"
    assert sum(3000 <= len(s) <= 5200 for s in lines) >= 4


def test_check_red_on_a_builtin_shadowed_in_the_cli(scratch, capsys):
    t = (scratch / sync.TARGET).read_text(encoding="utf-8")
    (scratch / sync.TARGET).write_text(t + "\n\ndef divmod(a, b):\n    return (0, 0)\n", encoding="utf-8")
    rc, out = _check(scratch, capsys)
    assert rc == 1 and "divmod: the CLI binds a name the shared block reads from builtins" in out


def test_repo_without_a_value_is_a_usage_error(capsys):
    assert sync.main(["--check", "--repo"]) == 2
    assert "usage:" in capsys.readouterr().err


def test_fingerprint_tells_classes_apart_by_their_members():
    class A:
        def f(self):
            return 1
    one = A

    class A:  # noqa: F811 - the same name on purpose
        def f(self):
            return 2
    assert sync._fp(one) != sync._fp(A) and sync._fp(one) == sync._fp(one)


def _defined_names(tree_body) -> set[str]:
    """Top-level names bound by defs, classes and assignments (imports and __future__ left out)."""
    body = [n for n in tree_body if not isinstance(n, (ast.Import, ast.ImportFrom))]
    return set(sync.block_names(ast.unparse(ast.Module(body=body, type_ignores=[]))))


def test_shared_module_holds_only_what_the_cli_inlines():
    """Every name a4sx_shared/scrub_rules.py defines is bound inside the CLI's generated block and vice versa: no
    server-only code in the public shared module (it would ship as a4sx-cli code with no client using it)."""
    src = (REPO / sync.SOURCE).read_text(encoding="utf-8")
    cli = (REPO / sync.TARGET).read_text(encoding="utf-8")
    module = _defined_names(ast.parse(src).body)
    inlined = _defined_names(ast.parse(sync.body_of(cli, "cli")).body)
    assert module == inlined, (sorted(module - inlined)[:10], sorted(inlined - module)[:10])
    assert "detect_credentials" not in module and "sr_pem_spans" not in module
    # nothing but the docstring and `from __future__` outside the markers
    outside = src[:src.index(sync.BEGIN)] + src[src.index(sync.END) + len(sync.END):]
    assert [type(n).__name__ for n in ast.parse(outside).body] == ["Expr", "ImportFrom"]


def test_shared_package_is_stdlib_only():
    for f in sorted((REPO / "a4sx_shared").glob("*.py")):
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            mods = ([a.name for a in node.names] if isinstance(node, ast.Import)
                    else [node.module or ""] if isinstance(node, ast.ImportFrom) and not node.level else [])
            for m in mods:
                top = m.split(".")[0]
                assert top in sys.stdlib_module_names or top in ("__future__", "a4sx_shared"), (f.name, m)


def test_cli_marker_records_version_and_sha():
    cli = (REPO / sync.TARGET).read_text(encoding="utf-8")
    src = (REPO / sync.SOURCE).read_text(encoding="utf-8")
    body = sync.body_of(src, "src")
    line = cli[cli.index(sync.BEGIN):].split("\n", 1)[0]
    assert line == sync.marker(sync.shared_version(REPO), body)
    assert f"SHARED_VERSION={sync.shared_version(REPO)} " in line and f"sha256={sync.sha256(body)} " in line
    assert sync.body_of(cli, "cli") == body


# --- the generator's --check -----------------------------------------------------------------------

def test_check_clean_on_the_repo(capsys):
    assert _check(REPO, capsys) == (0, "")


def test_check_red_on_a_hand_edited_copy(scratch, capsys):
    _edit(scratch / sync.TARGET, "SR_VALUE_MAX = 65536", "SR_VALUE_MAX = 65535", sync.BEGIN)
    rc, out = _check(scratch, capsys)
    assert rc == 1 and "does not hash to its marker's sha256" in out and "differs from" in out


def test_check_red_on_a_changed_shared_version(scratch, capsys):
    v = sync.shared_version(REPO)
    _edit(scratch / sync.VERSION_FILE, f'SHARED_VERSION = "{v}"', f'SHARED_VERSION = "{v}.1"')
    rc, out = _check(scratch, capsys)
    assert rc == 1 and f"the marker says SHARED_VERSION={v}," in out


def test_check_red_on_a_changed_marker(scratch, capsys):
    t = (scratch / sync.TARGET).read_text(encoding="utf-8")
    sha = re.search(r"sha256=([0-9a-f]{64}) ---", t)[1]
    _edit(scratch / sync.TARGET, sha, ("0" if sha[0] != "0" else "1") + sha[1:])
    rc, out = _check(scratch, capsys)
    assert rc == 1 and "marker's sha256 is not the sha256 of the block" in out
    _edit(scratch / sync.TARGET, f" SHARED_VERSION={sync.shared_version(REPO)} ", " SHARED_VERSION=0 ", sync.BEGIN)
    assert _check(scratch, capsys)[0] == 1
    _edit(scratch / sync.TARGET, " SHARED_VERSION=0 ", " ", sync.BEGIN)  # an old, unversioned marker
    rc, out = _check(scratch, capsys)
    assert rc == 1 and "not a generated one" in out


def test_check_red_on_a_source_edit_until_regenerated(scratch, capsys):
    _edit(scratch / sync.SOURCE, "SR_VALUE_MAX = 65536", "SR_VALUE_MAX = 65537")
    rc, out = _check(scratch, capsys)
    assert rc == 1 and "the marker's sha256 is not" in out
    before = (scratch / sync.TARGET).read_text(encoding="utf-8")
    assert sync.main(["--repo", str(scratch)]) == 0                      # regenerate
    assert capsys.readouterr().out.replace("\\", "/") == "updated cli/amdx.py\n"
    after = (scratch / sync.TARGET).read_text(encoding="utf-8")
    assert "SR_VALUE_MAX = 65537" in after and after.replace("65537", "65536") != before   # the sha moved too
    assert after[:after.index(sync.BEGIN)] == before[:before.index(sync.BEGIN)]
    assert after[after.index(sync.END):] == before[before.index(sync.END):]
    assert _check(scratch, capsys) == (0, "")


def test_check_red_on_a_rebinding_after_the_block(scratch, capsys):
    """Byte parity holds, behaviour does not: the CLI redefines a shared name after the END marker."""
    _edit(scratch / sync.TARGET, sync.END + "\n", sync.END + "\n\ndef _sr_name_exempt(tok, pfx, s, span):\n"
          "    return False\n")
    rc, out = _check(scratch, capsys)
    assert rc == 1 and "_sr_name_exempt: the CLI's value is not the shared module's" in out


def test_check_red_on_two_blocks(scratch, capsys):
    t = (scratch / sync.TARGET).read_text(encoding="utf-8")
    (scratch / sync.TARGET).write_text(t + "\n" + sync.END + "\n", encoding="utf-8")
    rc, out = _check(scratch, capsys)
    assert rc == 1 and "exactly one BEGIN and one END" in out


def test_behaviour_probe_sees_a_changed_rule_list():
    """The corpus reaches the rules: a copy that drops one rule is told apart (not only by its bindings)."""
    a = sync.load(REPO / sync.SOURCE, "_p1a_shared_a")
    b = sync.load(REPO / sync.SOURCE, "_p1a_shared_b")
    assert sync.behaviour_problems(a, b, sync.corpus()) == []
    full = b.sr_rules
    for i in range(len(full(True))):
        b.sr_rules = lambda raw_json=False, i=i: [r for j, r in enumerate(full(raw_json)) if j != i]
        assert sync.behaviour_problems(a, b, sync.corpus(), limit=1), full(True)[i][0]
