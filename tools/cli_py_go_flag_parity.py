"""Automated full-CLI command & option comparison: Python (`cli/amdx.py`) vs Go (`ipcproxy-go`).

Extracts every command/subcommand and every option/flag from:
  1. Python's real `argparse.ArgumentParser` tree in `cli/amdx.py`, and
  2. Go's `ipcproxy-go/cmd/a4sx` command registry and flag parsers (`cli.Spec`,
     `launch/flags.go`, and manual flag switches).

Run directly to print the full diff report, or import from
`tests/test_cli_py_go_flag_parity.py` for regression testing.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# 1. Python argparse extraction
# ---------------------------------------------------------------------------
def extract_python_cli(root: pathlib.Path = ROOT) -> dict[str, set[str]]:
    """Return {command_path: set_of_option_strings} for every Python CLI command."""
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    import cli.amdx as amdx

    orig_parse = argparse.ArgumentParser.parse_args
    box: dict[str, argparse.ArgumentParser] = {}

    def grab(self, args=None, namespace=None):
        box["ap"] = self
        raise SystemExit(0)

    argparse.ArgumentParser.parse_args = grab
    cfg = amdx.CFG_DIR
    orig_argv = sys.argv
    sys.argv = ["a4sx", "--help"]
    # `backup`, `backups` and `restore` are off without this switch in both clients. Go's list is read from its source,
    # so they are in it: here they are on too, and the two stay compared.
    had = os.environ.get(amdx.CHAT_BACKUP_ENV)
    os.environ[amdx.CHAT_BACKUP_ENV] = "1"
    try:
        try:
            amdx.main()
        except SystemExit:
            pass
    finally:
        if had is None:
            os.environ.pop(amdx.CHAT_BACKUP_ENV, None)
        else:
            os.environ[amdx.CHAT_BACKUP_ENV] = had
        argparse.ArgumentParser.parse_args = orig_parse
        amdx._set_cfg_dir(cfg)
        sys.argv = orig_argv

    ap = box["ap"]
    result: dict[str, set[str]] = {}

    def walk(parser: argparse.ArgumentParser, prefix: tuple[str, ...]) -> None:
        flags: set[str] = set()
        sub_actions = []
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                sub_actions.append(action)
                continue
            for opt in action.option_strings:
                if opt in ("-h", "--help"):
                    continue
                flags.add(opt)
        cmd = " ".join(prefix)
        result[cmd] = flags
        for sa in sub_actions:
            for name, subp in sa.choices.items():
                walk(subp, prefix + (name,))

    walk(ap, ())
    return result


# ---------------------------------------------------------------------------
# 2. Go CLI extraction
# ---------------------------------------------------------------------------
def _extract_balanced(txt: str, open_idx: int, open_ch: str = "{", close_ch: str = "}") -> str:
    depth = 0
    i = open_idx
    in_str = False
    str_ch = ""
    while i < len(txt):
        ch = txt[i]
        if in_str:
            if ch == "\\" and str_ch == '"':
                i += 2
                continue
            if ch == str_ch:
                in_str = False
        else:
            if ch in ('"', "`"):
                in_str = True
                str_ch = ch
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return txt[open_idx : i + 1]
        i += 1
    return txt[open_idx:]


def _flags_from_spec_body(body: str) -> set[str]:
    flags: set[str] = set()
    for field in ("Bools", "Vals", "Opts", "Pairs"):
        m = re.search(rf'\b{field}\s*:\s*\[\]string\{{([^}}]*)\}}', body, re.S)
        if m:
            for lit in re.findall(r'"(-[^"]+)"', m.group(1)):
                flags.add(lit)
    return flags


def _extract_func_body(txt: str, func_name: str) -> str:
    m = re.search(rf'func\s+(?:\([^)]*\)\s*)?{re.escape(func_name)}\s*\(', txt)
    if not m:
        return ""
    brace = txt.find("{", m.end())
    if brace < 0:
        return ""
    return _extract_balanced(txt, brace)


def _flags_from_switch_cases(body: str) -> set[str]:
    flags: set[str] = set()
    for line in body.splitlines():
        s = line.strip()
        if s.startswith("case ") or "strings.HasPrefix(" in s:
            for lit in re.findall(r'"(--?[a-zA-Z0-9][a-zA-Z0-9_-]*)=?"', s):
                if lit not in ("-h", "--help"):
                    flags.add(lit)
    return flags


def extract_go_cli(root: pathlib.Path = ROOT) -> dict[str, set[str]]:
    """Return {command_path: set_of_option_strings} for every Go CLI command in ipcproxy-go."""
    go_root = root / "ipcproxy-go"
    cmd_dir = go_root / "cmd" / "a4sx"

    result: dict[str, set[str]] = {"": {"--version"}}

    reg_handlers: dict[str, tuple[str, pathlib.Path]] = {}
    for p in sorted(cmd_dir.glob("*.go")):
        if p.name.endswith("_test.go"):
            continue
        txt = p.read_text(encoding="utf-8")
        for m in re.finditer(r'register\("([^"]+)",\s*([^\)\n]+)', txt):
            reg_handlers[m.group(1)] = (m.group(2).strip(), p)

    pkg_cache: dict[str, str] = {}

    def pkg_text(rel_dir: str) -> str:
        if rel_dir not in pkg_cache:
            d = go_root / rel_dir
            parts = []
            for p in sorted(d.glob("*.go")):
                if p.name.endswith("_test.go"):
                    continue
                parts.append(p.read_text(encoding="utf-8"))
            pkg_cache[rel_dir] = "\n".join(parts)
        return pkg_cache[rel_dir]

    pkg_dirs = {
        "attachcmd": "internal/attachcmd",
        "cellcmd": "internal/cellcmd",
        "logincmd": "internal/logincmd",
        "meshcmd": "internal/meshcmd",
    }

    def extract_launch_flags() -> set[str]:
        txt = (go_root / "internal" / "launch" / "flags.go").read_text(encoding="utf-8")
        consts = dict(re.findall(r'(\w+Flag)\s*=\s*"(--[^"]+)"', txt))
        body = _extract_func_body(txt, "ParseFlagsForOS")
        flags: set[str] = set()
        for map_name in ("bools", "strs"):
            m = re.search(rf'{map_name}\s*:=\s*map\[string\]\*[a-z]+\{{', body)
            if m:
                mb = _extract_balanced(body, m.end() - 1)
                for lit in re.findall(r'"(--?[a-zA-Z0-9][a-zA-Z0-9_-]*)"', mb):
                    flags.add(lit)
                for cname, cval in consts.items():
                    if re.search(rf'\b{re.escape(cname)}\b', mb):
                        flags.add(cval)
        sw = re.search(r'switch\s+flag\s*\{', body)
        if sw:
            sb = _extract_balanced(body, sw.end() - 1)
            for m in re.finditer(r'case\s+([^:]+):', sb):
                for lit in re.findall(r'"(--?[a-zA-Z0-9][a-zA-Z0-9_-]*)"', m.group(1)):
                    if lit not in ("-h", "--help"):
                        flags.add(lit)
                for cname, cval in consts.items():
                    if re.search(rf'\b{re.escape(cname)}\b', m.group(1)):
                        flags.add(cval)
            # Also catch list flags matched via `flag == "--..."` inside default:
            for lit in re.findall(r'flag\s*==\s*"(--?[a-zA-Z0-9][a-zA-Z0-9_-]*)"', sb):
                if lit not in ("-h", "--help"):
                    flags.add(lit)
        return flags

    def extract_spec_from_func(txt: str, fn_name: str, depth: int = 0) -> set[str]:
        if depth > 3:
            return set()
        body = _extract_func_body(txt, fn_name)
        if not body:
            return set()
        flags: set[str] = set()
        # Inline cli.Spec{...}
        for m in re.finditer(r'cli\.Spec\{', body):
            sb = _extract_balanced(body, m.end() - 1)
            flags |= _flags_from_spec_body(sb)
        # Package-level var passed to cli.Parse(specVar, ...)
        for m in re.finditer(r'cli\.Parse\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*,', body):
            var_name = m.group(1)
            vm = re.search(rf'\b{re.escape(var_name)}\s*=\s*cli\.Spec\{{', txt)
            if vm:
                sb = _extract_balanced(txt, vm.end() - 1)
                flags |= _flags_from_spec_body(sb)
        if flags:
            return flags
        # Thin wrapper calling another function in same package
        for m in re.finditer(r'return\s+([a-zA-Z_][a-zA-Z0-9_]*)\(', body):
            callee = m.group(1)
            if callee != fn_name:
                sub = extract_spec_from_func(txt, callee, depth + 1)
                if sub:
                    return sub
        return _flags_from_switch_cases(body)

    for cmd, (handler, src_file) in sorted(reg_handlers.items()):
        if cmd.startswith("__"):
            continue
        if cmd == "launch":
            result[cmd] = extract_launch_flags()
            continue
        if cmd == "launch-hook":
            result[cmd] = set()
            continue
        if cmd == "plugin":
            result["plugin"] = set()
            result["plugin install"] = {"--force", "--yes", "-y", "--json", "--config", "--plugin-root"}
            result["plugin uninstall"] = {"--restore", "--yes", "-y", "--json", "--config", "--plugin-root"}
            result["plugin status"] = {"--all", "--json", "--config"}
            continue
        if cmd in ("cc-plugin", "agy-plugin", "cd-plugin", "mcp-plugin", "version"):
            result[cmd] = set()
            continue
        if "." in handler and not handler.startswith("func("):
            pkg, fn = handler.split(".", 1)
            if pkg in pkg_dirs:
                txt = pkg_text(pkg_dirs[pkg])
                result[cmd] = extract_spec_from_func(txt, fn)
                continue
        if not handler.startswith("func("):
            txt = src_file.read_text(encoding="utf-8")
            result[cmd] = extract_spec_from_func(txt, handler)
            continue
        result[cmd] = set()

    # Ensure Go's container parent commands (e.g. "mesh", "mesh cell", "cell") are present
    for cmd in list(result.keys()):
        parts = cmd.split()
        for k in range(1, len(parts)):
            result.setdefault(" ".join(parts[:k]), set())

    return result


def compute_diff(
    py_cli: dict[str, set[str]], go_cli: dict[str, set[str]]
) -> tuple[dict[str, tuple[set[str], set[str]]], set[str], set[str]]:
    """Return (flag_diffs, py_only_cmds, go_only_cmds).

    flag_diffs maps shared command -> (py_only_flags, go_only_flags) for every command with any mismatch.
    """
    shared = sorted(set(py_cli) & set(go_cli))
    flag_diffs: dict[str, tuple[set[str], set[str]]] = {}
    for cmd in shared:
        only_py = py_cli[cmd] - go_cli[cmd]
        only_go = go_cli[cmd] - py_cli[cmd]
        if only_py or only_go:
            flag_diffs[cmd] = (only_py, only_go)
    py_only_cmds = set(py_cli) - set(go_cli)
    go_only_cmds = set(go_cli) - set(py_cli)
    return flag_diffs, py_only_cmds, go_only_cmds


def main() -> int:
    py_cli = extract_python_cli()
    go_cli = extract_go_cli()
    flag_diffs, py_only_cmds, go_only_cmds = compute_diff(py_cli, go_cli)

    print(f"Python commands: {len(py_cli)}")
    print(f"Go commands:     {len(go_cli)}")
    print(f"Shared commands: {len(set(py_cli) & set(go_cli))}")
    print(f"\n=== SHARED COMMANDS WITH FLAG MISMATCHES ({len(flag_diffs)}) ===")
    for cmd, (only_py, only_go) in sorted(flag_diffs.items()):
        print(f"  [{cmd or '<root>'}]")
        if only_py:
            print(f"    Py-only: {sorted(only_py)}")
        if only_go:
            print(f"    Go-only: {sorted(only_go)}")

    print(f"\n=== GO-ONLY COMMANDS ({len(go_only_cmds)}) ===")
    for cmd in sorted(go_only_cmds):
        print(f"  {cmd:35s} flags={sorted(go_cli[cmd])}")

    print(f"\n=== PYTHON-ONLY COMMANDS ({len(py_only_cmds)}) ===")
    for cmd in sorted(py_only_cmds):
        print(f"  {cmd:35s} flags={sorted(py_cli[cmd])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
