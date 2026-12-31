"""A7: Lightweight verifier for CLI command examples across user-facing markdown docs.

Parses fenced code blocks in `README.md`, `docs/**/*.md`, and `integrations/*/README.md`
and asserts that:
1. Every referenced `a4sx <subcommand>` / `amdx <subcommand>` exists in the Go `a4sx`
   CLI (`ipcproxy-go/cmd/a4sx/*.go`) or Python `cli/amdx.py` argparse tree.
2. Referenced `--flags` on Go/Python CLI commands exist (and value-taking flags such as
   `cell attach --wake on|off` are not documented as bare boolean flags).
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import shlex
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
PY_CLI = REPO_ROOT / "cli" / "amdx.py"
GO_CMD_DIR = REPO_ROOT / "ipcproxy-go" / "cmd" / "a4sx"
GO_INTERNAL_DIR = REPO_ROOT / "ipcproxy-go" / "internal"

FENCE_OPEN_RE = re.compile(r"^```([A-Za-z0-9_-]*)\s*$")
ALLOWED_LANGS = frozenset(
    {
        "",
        "bash",
        "sh",
        "shell",
        "zsh",
        "powershell",
        "ps1",
        "pwsh",
        "cmd",
        "console",
        "text",
        "a4sx-cmd",
    }
)
GO_PLUGIN_SUBCMDS = frozenset({"install", "status", "uninstall"})
LONG_FLAG_RE = re.compile(r"^--[a-z][a-z0-9-]*$")


@dataclass(frozen=True)
class DocCliCommand:
    source: str
    line_no: int
    raw: str
    tokens: tuple[str, ...]


def iter_checked_docs() -> list[Path]:
    docs: list[Path] = []
    readme = REPO_ROOT / "README.md"
    if readme.is_file():
        docs.append(readme)
    docs.extend(sorted((REPO_ROOT / "docs").rglob("*.md")))
    docs.extend(sorted((REPO_ROOT / "integrations").glob("*/README.md")))
    return docs


def extract_doc_cli_commands(markdown_text: str, source: str = "<memory>") -> list[DocCliCommand]:
    """Extract `a4sx ...` and `amdx ...` commands from fenced code blocks."""
    commands: list[DocCliCommand] = []
    lines = markdown_text.splitlines()
    in_fence = False
    lang = ""
    i = 0

    while i < len(lines):
        stripped = lines[i].strip()
        if not in_fence:
            m = FENCE_OPEN_RE.match(stripped)
            if m:
                in_fence = True
                lang = m.group(1).lower()
            i += 1
            continue

        if stripped.startswith("```"):
            in_fence = False
            lang = ""
            i += 1
            continue

        if lang not in ALLOWED_LANGS:
            i += 1
            continue

        start_line = i + 1
        cmd_line = stripped
        while cmd_line.endswith("\\") and i + 1 < len(lines):
            nxt = lines[i + 1].strip()
            if nxt.startswith("```"):
                break
            cmd_line = cmd_line[:-1].rstrip() + " " + nxt
            i += 1
        i += 1

        # Split compound shell lines (including synopsis separators like `·`).
        for seg in re.split(r"\s*(?:&&|\|\||;|\||·)\s*", cmd_line):
            s = re.sub(r"^(?:\$\s+|PS(?:\s+[^>]+)?>\s+)", "", seg).strip()
            if not s or s.startswith("#"):
                continue
            while re.match(r"^[A-Z_][A-Z0-9_]*=\S+\s+", s):
                s = re.sub(r"^[A-Z_][A-Z0-9_]*=\S+\s+", "", s, count=1)

            # Normalize explicit native binary paths used in Windows/macOS install guides.
            s = re.sub(
                r'^&\s+"\$env:LOCALAPPDATA\\Programs\\a4sx\\native\\a4sx\.exe"\s*',
                "a4sx ",
                s,
            )
            s = re.sub(r'^"\$HOME/\.local/bin/a4sx"\s*', "a4sx ", s)

            rest_str: str | None = None
            for prefix in ("a4sx", "amdx", "./a4sx", "a4sx.exe", ".\\a4sx.exe"):
                if s == prefix or s.startswith(prefix + " "):
                    rest_str = s[len(prefix) :].strip()
                    break
            if rest_str is None:
                m_py = re.match(r"^(?:python3?|py)\s+(?:\./)?cli/amdx\.py(?:\s+(.*))?$", s)
                if m_py:
                    rest_str = (m_py.group(1) or "").strip()
            if rest_str is None:
                continue

            # Skip log banners like `a4sx collector — first-run admin bootstrap`.
            if " — " in rest_str:
                continue

            try:
                tokens = shlex.split(rest_str, comments=True, posix=True)
            except ValueError:
                tokens = rest_str.split()

            clean: list[str] = []
            for tok in tokens:
                if tok in (">", ">>", "2>&1", "2>", "<"):
                    break
                clean.append(tok)

            if not clean:
                continue
            if clean[0] in ("-h", "--help", "--version"):
                continue
            if clean[0].startswith(("<", "[")) or clean[0] in ("...", "…"):
                continue

            commands.append(
                DocCliCommand(
                    source=source,
                    line_no=start_line,
                    raw=s,
                    tokens=tuple(clean),
                )
            )
    return commands


def load_go_registered_commands() -> set[tuple[str, ...]]:
    """Read registered command paths from `ipcproxy-go/cmd/a4sx/*.go`."""
    reg_re = re.compile(r'register\("([^"]+)"')
    cmds: set[tuple[str, ...]] = set()
    for gof in sorted(GO_CMD_DIR.glob("*.go")):
        if gof.name.endswith("_test.go"):
            continue
        text = gof.read_text(encoding="utf-8", errors="ignore")
        for m in reg_re.finditer(text):
            words = m.group(1)
            if not words.startswith("__"):
                cmds.add(tuple(words.split()))
    return cmds


def load_python_cli_tree() -> tuple[dict[tuple[str, ...], set[str]], dict[tuple[str, ...], set[str]], set[tuple[str, ...]]]:
    """Capture the live `argparse.ArgumentParser` command/flag tree from `cli/amdx.py`."""
    captured: dict[str, argparse.ArgumentParser] = {}
    orig_parse_args = argparse.ArgumentParser.parse_args
    orig_argv = list(sys.argv)
    saved_env = {k: os.environ.get(k) for k in ("HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME")}

    class _Captured(Exception):
        pass

    def _capture(self: argparse.ArgumentParser, args=None, namespace=None):
        captured["ap"] = self
        raise _Captured()

    with tempfile.TemporaryDirectory(prefix="a7_docs_cli_") as tmp_home:
        os.environ["HOME"] = tmp_home
        os.environ["USERPROFILE"] = tmp_home
        os.environ["XDG_CONFIG_HOME"] = str(Path(tmp_home) / ".config")
        os.environ["XDG_STATE_HOME"] = str(Path(tmp_home) / ".local" / "state")
        os.environ["XDG_DATA_HOME"] = str(Path(tmp_home) / ".local" / "share")
        os.environ["XDG_CACHE_HOME"] = str(Path(tmp_home) / ".cache")
        argparse.ArgumentParser.parse_args = _capture  # type: ignore[method-assign]
        sys.argv = ["a4sx", "uninstall", "--dry-run"]
        try:
            spec = importlib.util.spec_from_file_location("_a7_amdx_cli", str(PY_CLI))
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            try:
                mod.main()
            except _Captured:
                pass
        finally:
            argparse.ArgumentParser.parse_args = orig_parse_args  # type: ignore[method-assign]
            sys.argv = orig_argv
            for k, v in saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    ap = captured["ap"]
    py_flags: dict[tuple[str, ...], set[str]] = {}
    py_children: dict[tuple[str, ...], set[str]] = {}
    py_remainder: set[tuple[str, ...]] = set()

    def _walk(parser: argparse.ArgumentParser, path: tuple[str, ...] = ()) -> None:
        flags: set[str] = set()
        children: set[str] = set()
        has_rem = False
        for act in parser._actions:
            for opt in act.option_strings:
                flags.add(opt)
            if act.nargs == argparse.REMAINDER:
                has_rem = True
            if isinstance(act, argparse._SubParsersAction):
                for name, subp in act.choices.items():
                    children.add(name)
                    _walk(subp, path + (name,))
        py_flags[path] = flags
        py_children[path] = children
        if has_rem:
            py_remainder.add(path)

    _walk(ap)
    return py_flags, py_children, py_remainder


def load_go_command_flags() -> dict[tuple[str, ...], set[str]]:
    """Extract known Go-specific flags for native Go `cell` commands from Go source."""
    # Exact flag sets for native Go cell subcommands whose flags differ from or extend Python.
    spec_map: dict[tuple[str, ...], tuple[Path, str]] = {
        ("cell", "attach"): (GO_INTERNAL_DIR / "attachcmd" / "attach.go", "func Cmd("),
        ("cell", "status"): (GO_INTERNAL_DIR / "cellcmd" / "status.go", "func Status("),
        ("cell", "detach"): (GO_INTERNAL_DIR / "cellcmd" / "detach.go", "func Detach("),
        ("cell", "autostart"): (GO_CMD_DIR / "cell_autostart.go", "func cmdCellAutostart("),
        ("cell", "wake"): (GO_INTERNAL_DIR / "cellcmd" / "settings.go", "func CellWake("),
        ("cell", "slow-down-replies"): (
            GO_INTERNAL_DIR / "cellcmd" / "settings.go",
            "func CellSlowDownReplies(",
        ),
    }
    flag_re = re.compile(r'"(--[a-z][a-z0-9-]*)"')
    out: dict[tuple[str, ...], set[str]] = {}
    for cmd_key, (path, anchor) in spec_map.items():
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        idx = text.find(anchor)
        if idx == -1:
            continue
        # Inspect the cli.Parse / flag parsing preamble of the handler.
        snippet = text[idx : idx + 1200]
        parse_idx = snippet.find("cli.Parse(")
        if parse_idx != -1:
            end_idx = snippet.find("}, argv)", parse_idx)
            if end_idx != -1:
                snippet = snippet[parse_idx : end_idx + 8]
        out[cmd_key] = set(flag_re.findall(snippet)) | {"-h", "--help"}
    return out


def validate_commands(
    commands: list[DocCliCommand],
    go_cmds: set[tuple[str, ...]],
    py_flags: dict[tuple[str, ...], set[str]],
    py_children: dict[tuple[str, ...], set[str]],
    py_remainder: set[tuple[str, ...]],
    go_flags: dict[tuple[str, ...], set[str]],
) -> list[str]:
    """Return a list of human-readable error strings for any invalid subcommands or flags."""
    errors: list[str] = []

    for cmd in commands:
        tokens = cmd.tokens
        ctx = f"{cmd.source}:{cmd.line_no} `{cmd.raw}`"

        # 1. Walk Python argparse subcommand tree strictly.
        py_path: tuple[str, ...] = ()
        idx = 0
        py_valid = True
        while idx < len(tokens):
            tok = tokens[idx]
            if tok.startswith("-"):
                break
            children = py_children.get(py_path, set())
            if children:
                if tok in children:
                    py_path = py_path + (tok,)
                    idx += 1
                    continue
                py_valid = False
                break
            break
        if py_valid and py_children.get(py_path) and idx < len(tokens) and not tokens[idx].startswith("-"):
            py_valid = False

        # 2. Match Go registered command path.
        go_match: tuple[str, ...] | None = None
        for n in range(min(3, len(tokens)), 0, -1):
            cand = tokens[:n]
            if cand in go_cmds:
                go_match = cand
                break
        if go_match == ("plugin",) and len(tokens) >= 2 and not tokens[1].startswith("-"):
            if tokens[1] not in GO_PLUGIN_SUBCMDS:
                go_match = None

        if not py_valid and go_match is None:
            bad_tok = tokens[idx] if idx < len(tokens) else tokens[0]
            errors.append(f"Unknown CLI subcommand {bad_tok!r} (after {py_path}) at {ctx}")
            continue

        # 3. Validate `--flags` for matched commands.
        matched_len = len(py_path) if py_valid else (len(go_match) if go_match else 0)
        if go_match is not None:
            matched_len = max(matched_len, len(go_match))
        if go_match == ("plugin",) and len(tokens) >= 2 and tokens[1] in GO_PLUGIN_SUBCMDS:
            matched_len = max(matched_len, 2)

        rem = tokens[matched_len:]
        allowed_flags: set[str] | None = None
        if go_match in go_flags:
            allowed_flags = set(go_flags[go_match])
            if py_valid and py_path in py_flags:
                allowed_flags |= py_flags[py_path]
        elif py_valid and py_path not in py_remainder:
            allowed_flags = set(py_flags.get(py_path, set())) | {"-h", "--help"}

        if allowed_flags is None:
            continue

        for tok in rem:
            if tok == "--":
                break
            cleaned = tok.strip("[](),")
            if cleaned.startswith("--") and len(cleaned) > 2:
                fl = cleaned.split("=", 1)[0]
                if LONG_FLAG_RE.match(fl) and fl not in allowed_flags:
                    errors.append(
                        f"Unknown flag {fl!r} for `a4sx {' '.join(go_match or py_path)}` at {ctx}"
                    )

    return errors


@pytest.fixture(scope="module")
def cli_catalog():
    go_cmds = load_go_registered_commands()
    py_flags, py_children, py_remainder = load_python_cli_tree()
    go_flags = load_go_command_flags()
    return go_cmds, py_flags, py_children, py_remainder, go_flags


def test_all_doc_fenced_cli_commands_exist_and_have_valid_flags(cli_catalog):
    """Every `a4sx`/`amdx` subcommand and flag in fenced doc code blocks must exist."""
    go_cmds, py_flags, py_children, py_remainder, go_flags = cli_catalog
    all_cmds: list[DocCliCommand] = []
    for doc in iter_checked_docs():
        rel = doc.relative_to(REPO_ROOT).as_posix()
        all_cmds.extend(extract_doc_cli_commands(doc.read_text(encoding="utf-8", errors="ignore"), source=rel))

    assert len(all_cmds) >= 150, f"Expected >= 150 fenced CLI examples across docs, got {len(all_cmds)}"
    errors = validate_commands(all_cmds, go_cmds, py_flags, py_children, py_remainder, go_flags)
    assert not errors, "Invalid CLI commands/flags in docs:\n" + "\n".join(errors)


def test_mesh_cli_cell_synopsis_has_no_stale_flags():
    """Regression guard for fixed flags in `docs/mesh-cli.md`."""
    text = (REPO_ROOT / "docs" / "mesh-cli.md").read_text(encoding="utf-8")
    assert "a4sx cell status [--cell NAME]" not in text
    assert "a4sx cell slow-down-replies --as <name>" not in text
    assert "[--wake] [--json]" not in text
    assert "[--wake on|off]" in text
    assert "a4sx cell status <name> [--mesh M] [--json]" in text
    assert "a4sx cell slow-down-replies <name> [on|off|unset] [--mesh M]" in text


def test_validator_rejects_unknown_subcommand_and_flag(cli_catalog):
    """Negative meta-test proving the validator catches bogus subcommands and stale flags."""
    go_cmds, py_flags, py_children, py_remainder, go_flags = cli_catalog
    synthetic_md = (
        "```bash\n"
        "a4sx frobnicate --demo\n"
        "a4sx cell status --cell my-cell --json\n"
        "a4sx cell slow-down-replies --as my-cell\n"
        "```\n"
    )
    cmds = extract_doc_cli_commands(synthetic_md, source="<synthetic>")
    errors = validate_commands(cmds, go_cmds, py_flags, py_children, py_remainder, go_flags)
    assert any("frobnicate" in e for e in errors), f"Expected unknown subcommand error, got: {errors}"
    assert any("--cell" in e for e in errors), f"Expected unknown --cell flag error, got: {errors}"
    assert any("--as" in e for e in errors), f"Expected unknown --as flag error, got: {errors}"
