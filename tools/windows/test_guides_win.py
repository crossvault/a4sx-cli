#!/usr/bin/env python3
"""Self-proving guide harness for Windows and cross-platform a4sx docs.

Stdlib-only Python unittest suite that:
1. Parses registered Go CLI verbs (`register(...)` in `ipcproxy-go/cmd/a4sx/*.go`)
   and declared flags (`cli.Spec{...}` plus custom parsers for `launch`, `plugin`,
   and `agy-plugin`) directly from the repository Go source.
2. Verifies documented Python-only verbs in the explicit allowlist against
   `cli/amdx.py`'s argparse `add_parser(...)` registrations.
3. Extracts every `a4sx ...` / `a4sx.exe ...` command snippet from Windows and
   cross-platform user guides under `docs/` (fenced `powershell`/`ps1`/`pwsh`/
   `bash`/`sh`/`shell`/`cmd`/`text`/`console`/plain blocks, plus inline backtick
   invocations in the harness/Windows guides).
4. Fails with the exact doc path, line number, command, and mismatched verb/flag
   whenever a guide references a non-existent verb or flag.
5. With `--probe-live-clis` (or `A4SX_PROBE_LIVE_CLIS=1`), runs read-only,
   non-interactive `--help` checks (10s timeout, stdin closed) against CLIs
   installed on this Windows host and reports any live CLI / help drift.

SAFETY: Read-only / non-sign-in / non-mutating checks only. Never runs install,
uninstall, login, or attach against live `a4sx`, and never reads protected dirs.
"""

from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
import sys
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCS_ROOT = REPO_ROOT / "docs"
GO_ROOT = REPO_ROOT / "ipcproxy-go"
AMDX_PATH = REPO_ROOT / "cli" / "amdx.py"

# Windows-native guides: every `a4sx` / `a4sx.exe` command MUST exist in Go `cmd/a4sx`.
WINDOWS_NATIVE_DOCS = (
    "manual-install-windows.md",
    "antigravity.md",
)

# Cross-platform guides that document Go commands and/or explicitly allowlisted Python-only commands.
CROSS_PLATFORM_DOCS = (
    "claude-code-attach.md",
    "harnesses.md",
    "mesh-cli.md",
    "go-back.md",
    "harness-presets.md",
    "cli-v1.0-stability-contract.md",
    "mesh-grok-bot-routine.md",
)

# Docs where inline backticked `a4sx ...` invocations (e.g. Markdown capability tables) are also checked.
INLINE_CHECK_DOCS = (
    "manual-install-windows.md",
    "antigravity.md",
    "claude-code-attach.md",
    "harnesses.md",
    "go-back.md",
    "mesh-grok-bot-routine.md",
)

# Explicit allowlist for documented Python-only verbs (verified dynamically against cli/amdx.py!).
# Keys are command verb strings ("config set", "agent-host", etc.); values are the
# leaf subparser names that must appear in `cli/amdx.py`'s `add_parser(...)` calls.
PYTHON_ONLY_ALLOWLIST: Dict[str, Tuple[str, ...]] = {
    "agent-host": ("agent-host",),
    "agent-host setup-vscode": ("agent-host", "setup-vscode"),
    "agent-host status": ("agent-host", "status"),
    "agent-host stop": ("agent-host", "stop"),
    "browser": ("browser",),
    "cell deploy": ("cell", "deploy"),
    "cell restart": ("cell", "restart"),
    "cell resume": ("cell", "resume"),
    "cell sleep": ("cell", "sleep"),
    "config set": ("config", "set"),
    "mesh admin-key": ("mesh", "admin-key"),
    "mesh allow": ("mesh", "allow"),
    "mesh hub": ("mesh", "hub"),
    "mesh archive": ("mesh", "archive"),
    "mesh cell auto-allow": ("mesh", "cell", "auto-allow"),
    "mesh cell default": ("mesh", "cell", "default"),
    "mesh cell follow": ("mesh", "cell", "follow"),
    "mesh cell local-login": ("mesh", "cell", "local-login"),
    "mesh cell profile": ("mesh", "cell", "profile"),
    "mesh cell wake": ("mesh", "cell", "wake"),
    "mesh deliveries": ("mesh", "deliveries"),
    "mesh group": ("mesh", "group"),
    "mesh guard": ("mesh", "guard"),
    "mesh introduction": ("mesh", "introduction"),
    "mesh introductions": ("mesh", "introductions"),
    "mesh leave": ("mesh", "leave"),
    "mesh member": ("mesh", "member"),
    "mesh pair": ("mesh", "pair"),
    "mesh restore": ("mesh", "restore"),
    "mesh tag": ("mesh", "tag"),
    "mesh transfer": ("mesh", "transfer"),
    "mesh unpair": ("mesh", "unpair"),
    "profile": ("profile",),
    "profiles": ("profiles",),
}

# Known non-verb second tokens for `a4sx <prog> <arg>` (e.g. `mesh cell wake set|show|test`).
PYTHON_MULTI_WORD_VERBS = {
    "mesh cell wake set",
    "mesh cell wake show",
    "mesh cell wake test",
    "mesh guard serve",
    "mesh introduction decline",
    "mesh introduction end",
    "mesh member suspend",
    "mesh member remove",
}

FENCE_LANGS = {"", "powershell", "ps1", "pwsh", "bash", "sh", "shell", "cmd", "text", "console"}
FENCE_RE = re.compile(r"^```([a-zA-Z0-9_-]*)\s*$")
# Matches a leading PowerShell `& "...a4sx.exe"`, quoted Unix `"$HOME/.../a4sx"`, or bare `a4sx` / `a4sx.exe`.
A4SX_PREFIX_RE = re.compile(
    r"""^(?:
        &\s+["'][^"']*[/\\]a4sx(?:\.exe)?["']
        | ["'][^"']*[/\\]a4sx(?:\.exe)?["']
        | (?:\.[\\/])?a4sx(?:\.exe)?
    )(?=\s|$)""",
    re.VERBOSE | re.IGNORECASE,
)
INLINE_A4SX_RE = re.compile(
    r"""`((?:&\s+["'][^"'`]*[/\\]a4sx(?:\.exe)?["']|["'][^"'`]*[/\\]a4sx(?:\.exe)?["']|a4sx(?:\.exe)?)\s+[^`]+)`""",
    re.IGNORECASE,
)

# Flags accepted by every Go command (via subhelp.go / main.go).
GLOBAL_GO_FLAGS = {"-h", "--help", "--version"}

# Known Go-deferred flags (declared in `internal/launch/flags.go`'s `deferredRefusals`).
PROBE_LIVE_CLIS = os.environ.get("A4SX_PROBE_LIVE_CLIS", "").strip() in ("1", "true", "yes")
PROBE_TIMEOUT_S = 10


@dataclass
class GoCLISpec:
    verbs: Set[str] = field(default_factory=set)
    flags: Dict[str, Set[str]] = field(default_factory=dict)
    launch_deferred_flags: Set[str] = field(default_factory=set)
    plugin_harnesses: Set[str] = field(default_factory=set)


@dataclass
class DocCommand:
    doc: str
    line: int
    raw: str
    source: str  # "fenced" or "inline"
    tokens: List[str]


def _extract_brace_block(text: str, open_idx: int) -> str:
    depth = 0
    for i in range(open_idx, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx : i + 1]
    return text[open_idx:]


def _collect_string_consts(paths: List[Path]) -> Dict[str, str]:
    consts: Dict[str, str] = {}
    pat = re.compile(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*"([^"]+)"')
    for p in paths:
        txt = p.read_text(encoding="utf-8", errors="replace")
        for m in pat.finditer(txt):
            consts.setdefault(m.group(1), m.group(2))
    return consts


def _parse_go_string_slice(block: str, field_name: str, consts: Dict[str, str]) -> Set[str]:
    out: Set[str] = set()
    m = re.search(rf"\b{re.escape(field_name)}\s*:\s*\[\]string\s*\{{([^}}]*)\}}", block, re.DOTALL)
    if not m:
        return out
    inner = m.group(1)
    for item in inner.split(","):
        tok = item.strip()
        if not tok:
            continue
        sm = re.match(r'^"([^"]+)"$', tok)
        if sm:
            out.add(sm.group(1))
        elif tok in consts:
            out.add(consts[tok])
    return out


def parse_go_cli_spec(go_root: Path = GO_ROOT) -> GoCLISpec:
    """Parse registered Go CLI verbs and declared flags from ipcproxy-go sources."""
    spec = GoCLISpec()

    # 1. Registered commands from cmd/a4sx/*.go
    cmd_files = sorted(
        p for p in (go_root / "cmd" / "a4sx").glob("*.go") if not p.name.endswith("_test.go")
    )
    reg_re = re.compile(r'\bregister\(\s*"([^"]+)"\s*,')
    for p in cmd_files:
        txt = p.read_text(encoding="utf-8", errors="replace")
        for m in reg_re.finditer(txt):
            spec.verbs.add(m.group(1))

    # 2. All cli.Spec{...} blocks in cmd/a4sx/*.go and internal/*/*.go
    all_go_files = list(cmd_files) + sorted(
        p
        for p in (go_root / "internal").rglob("*.go")
        if not p.name.endswith("_test.go")
    )
    consts_by_dir: Dict[Path, Dict[str, str]] = {}
    for p in all_go_files:
        consts_by_dir.setdefault(p.parent, {})
    for d in list(consts_by_dir):
        dir_files = [p for p in d.glob("*.go") if not p.name.endswith("_test.go")]
        consts_by_dir[d] = _collect_string_consts(dir_files)

    spec_re = re.compile(r"cli\.Spec\s*\{")
    for p in all_go_files:
        txt = p.read_text(encoding="utf-8", errors="replace")
        consts = consts_by_dir.get(p.parent, {})
        # Track local `prog := cli.Prog + " ..."` definitions with source offsets
        prog_defs = [
            (pm.start(), pm.group(1), pm.group(2).strip())
            for pm in re.finditer(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:=\s*cli\.Prog\s*\+\s*"\s*([^"]+)"', txt)
        ]
        for m in spec_re.finditer(txt):
            prog_vars: Dict[str, str] = {}
            for pos, var_name, val in prog_defs:
                if pos < m.start():
                    prog_vars[var_name] = val
            open_idx = txt.index("{", m.start())
            block = _extract_brace_block(txt, open_idx)
            flags = set()
            flags |= _parse_go_string_slice(block, "Bools", consts)
            flags |= _parse_go_string_slice(block, "Vals", consts)
            flags |= _parse_go_string_slice(block, "Pairs", consts)

            # Determine verb(s) from Prog field
            verbs: List[str] = []
            pm_lit = re.search(r'Prog\s*:\s*cli\.Prog\s*\+\s*"\s*([^"]+)"(?:\s*\+\s*([a-zA-Z_][a-zA-Z0-9_]*))?', block)
            if pm_lit:
                base = pm_lit.group(1).strip()
                extra_var = pm_lit.group(2)
                if extra_var == "verb" and "mesh cell" in base:
                    # cellAdmin handles both deny and revoke
                    verbs.extend(["mesh cell deny", "mesh cell revoke"])
                elif extra_var:
                    verbs.append(base)
                else:
                    verbs.append(base)
            else:
                pm_var = re.search(r"Prog\s*:\s*([a-zA-Z_][a-zA-Z0-9_]*)", block)
                if pm_var and pm_var.group(1) in prog_vars:
                    verbs.append(prog_vars[pm_var.group(1)])

            for v in verbs:
                spec.flags.setdefault(v, set()).update(flags)

    # 3. Custom parser: internal/launch/flags.go
    launch_flags_path = go_root / "internal" / "launch" / "flags.go"
    if launch_flags_path.exists():
        ltxt = launch_flags_path.read_text(encoding="utf-8", errors="replace")
        lflags: Set[str] = set()
        for map_name in ("bools", "strs"):
            mm = re.search(rf"{map_name}\s*:=\s*map\[string\]\*[a-z]+\s*\{{", ltxt)
            if mm:
                blk = _extract_brace_block(ltxt, ltxt.index("{", mm.start()))
                for fm in re.finditer(r'"(--[a-z0-9-]+)"\s*:', blk):
                    lflags.add(fm.group(1))
        for cm in re.finditer(r'case\s+"(--[a-z0-9-]+)"\s*:', ltxt):
            lflags.add(cm.group(1))
        for eqm in re.finditer(r'flag\s*==\s*"(--[a-z0-9-]+)"', ltxt):
            lflags.add(eqm.group(1))
        spec.flags.setdefault("launch", set()).update(lflags)

        dm = re.search(r"deferredRefusals\s*=\s*map\[string\]bool\s*\{", ltxt)
        if dm:
            blk = _extract_brace_block(ltxt, ltxt.index("{", dm.start()))
            for fm in re.finditer(r'"(--[a-z0-9-]+)"\s*:', blk):
                spec.launch_deferred_flags.add(fm.group(1))

    # 4. Custom parser: plugin command (cmd/a4sx/plugin.go + mcpplugin/ccplugin/cdplugin/agyplugin)
    plugin_flags: Set[str] = set()
    plugin_harnesses: Set[str] = set()
    plugin_go = go_root / "cmd" / "a4sx" / "plugin.go"
    if plugin_go.exists():
        ptxt = plugin_go.read_text(encoding="utf-8", errors="replace")
        for fm in re.finditer(r'==\s*"(--[a-z0-9-]+|-[a-z])"', ptxt):
            plugin_flags.add(fm.group(1))
        for hm in re.finditer(r'args\[i\]\s*==\s*"([a-z0-9-]+)"', ptxt):
            tok = hm.group(1)
            if not tok.startswith("-"):
                plugin_harnesses.add(tok)
        switch_m = re.search(r"func isPullMCPPluginTarget\b.*?\n\}", ptxt, re.DOTALL)
        if switch_m:
            for hm in re.finditer(r'"([a-z0-9-]+)"', switch_m.group(0)):
                tok = hm.group(1)
                if not tok.startswith("-"):
                    plugin_harnesses.add(tok)
        plugin_harnesses.add("claude-desktop")  # via cdplugin.HarnessName

    for sub_path in (
        go_root / "internal" / "mcpplugin" / "cli.go",
        go_root / "internal" / "cdplugin" / "config.go",
        go_root / "internal" / "agyplugin" / "install.go",
        go_root / "internal" / "ccplugin" / "install.go",
    ):
        if sub_path.exists():
            stxt = sub_path.read_text(encoding="utf-8", errors="replace")
            for fm in re.finditer(r'==\s*"(--[a-z0-9-]+|-[a-z])"', stxt):
                # Skip --source / --url which are explicitly refused
                if fm.group(1) not in ("--source", "--url"):
                    plugin_flags.add(fm.group(1))
            for fm in re.finditer(r'HasPrefix\(\s*[a-zA-Z_]+\s*,\s*"(--[a-z0-9-]+)="', stxt):
                if fm.group(1) not in ("--source", "--url"):
                    plugin_flags.add(fm.group(1))
    spec.flags.setdefault("plugin", set()).update(plugin_flags)
    spec.plugin_harnesses = plugin_harnesses

    # 5. Custom parser: agy-plugin (internal/agyplugin/cli.go)
    agy_cli = go_root / "internal" / "agyplugin" / "cli.go"
    if agy_cli.exists():
        atxt = agy_cli.read_text(encoding="utf-8", errors="replace")
        aflags: Set[str] = set()
        for fm in re.finditer(r'fs\.(?:String|Bool|Int)\(\s*"([a-z0-9-]+)"', atxt):
            aflags.add("--" + fm.group(1))
        spec.flags.setdefault("agy-plugin", set()).update(aflags)

    return spec


def parse_python_subparsers(amdx_path: Path = AMDX_PATH) -> Set[str]:
    """Extract all argparse add_parser names from cli/amdx.py."""
    txt = amdx_path.read_text(encoding="utf-8", errors="replace")
    return set(re.findall(r'add_parser\(\s*["\']([a-z0-9_-]+)["\']', txt))


def _strip_comment(line: str) -> str:
    """Strip shell `# ...` comments outside quotes."""
    in_s = False
    in_d = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
    return line.rstrip()


def _tokenize_command(cmd: str) -> List[str]:
    """Tokenize a doc command snippet while tolerating <placeholders> and [optional flags]."""
    # Strip outer angle-bracket placeholders with spaces like `<cell name>` -> `<cell-name>`
    cleaned = re.sub(r"<([^<>]+)>", lambda m: "<" + m.group(1).replace(" ", "-") + ">", cmd)
    # Remove literal `[` and `]` around optional arguments so optional flags get validated too
    cleaned = cleaned.replace("[", " ").replace("]", " ")
    # Normalize alternation bars with surrounding spaces: `--block | --unblock` -> `--block --unblock`
    cleaned = cleaned.replace("|", " ")
    raw_tokens = cleaned.split()
    tokens: List[str] = []
    for tok in raw_tokens:
        t = tok.strip("(),.;:")
        # Trailing markdown backslash escape (e.g. `diagnose\`)
        t = t.rstrip("\\")
        if not t:
            continue
        tokens.append(t)
    return tokens


def extract_doc_commands(docs_root: Path = DOCS_ROOT) -> List[DocCommand]:
    """Extract `a4sx` / `a4sx.exe` command invocations from user-facing docs."""
    results: List[DocCommand] = []
    seen_keys: Set[Tuple[str, int, str]] = set()
    target_docs = list(WINDOWS_NATIVE_DOCS) + list(CROSS_PLATFORM_DOCS)

    for rel in target_docs:
        p = docs_root / rel
        if not p.exists():
            continue
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        in_fence = False
        lang = ""

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            fm = FENCE_RE.match(stripped)
            if fm:
                if not in_fence:
                    in_fence = True
                    lang = fm.group(1).lower()
                else:
                    in_fence = False
                    lang = ""
                continue

            if in_fence and lang in FENCE_LANGS:
                # Some lines chain multiple commands with middle dot `·`
                for part in _strip_comment(stripped).split("·"):
                    part = part.strip()
                    m = A4SX_PREFIX_RE.match(part)
                    if not m:
                        continue
                    tail = part[m.end() :].strip()
                    if not tail or tail in ("<command>", "Mesh.app"):
                        continue
                    # Skip prose lines that merely start with `a4sx` (e.g. `a4sx-mesh.exe`)
                    toks = _tokenize_command(tail)
                    if not toks:
                        continue
                    key = (rel, idx, part)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        results.append(DocCommand(doc=f"docs/{rel}", line=idx, raw=part, source="fenced", tokens=toks))

            elif not in_fence and rel in INLINE_CHECK_DOCS:
                for im in INLINE_A4SX_RE.finditer(line):
                    snippet = im.group(1).strip()
                    m = A4SX_PREFIX_RE.match(snippet)
                    if not m:
                        continue
                    tail = snippet[m.end() :].strip()
                    if not tail or tail in ("<command>", "Mesh.app"):
                        continue
                    # Skip lines that describe a file path or non-command like `a4sx cell diagnose\`
                    toks = _tokenize_command(tail)
                    if not toks:
                        continue
                    key = (rel, idx, snippet)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        results.append(DocCommand(doc=f"docs/{rel}", line=idx, raw=snippet, source="inline", tokens=toks))

    return results


def _match_longest_verb(tokens: List[str], verb_set: Set[str]) -> Tuple[Optional[str], int]:
    """Return (matched_verb, consumed_token_count) for the longest matching prefix."""
    max_n = min(len(tokens), 4)
    for n in range(max_n, 0, -1):
        cand = " ".join(tokens[:n])
        if cand in verb_set:
            return cand, n
    return None, 0


def _extract_flags_from_tokens(tokens: List[str]) -> List[str]:
    """Extract CLI flags before any `--` passthrough marker."""
    flags: List[str] = []
    for tok in tokens:
        if tok == "--":
            break
        if tok.startswith("--") and len(tok) > 2:
            flag_name = tok.split("=", 1)[0]
            # Ignore placeholders like `--<flag>`
            if "<" in flag_name or ">" in flag_name:
                continue
            flags.append(flag_name)
        elif re.match(r"^-[a-zA-Z]$", tok):
            flags.append(tok)
    return flags


def validate_command(
    cmd: DocCommand,
    go_spec: GoCLISpec,
    strict_go_only: bool,
) -> Tuple[List[str], List[str]]:
    """Validate one documented command.

    Returns (errors, notes).
    - `errors`: hard mismatches (unknown verb, unknown flag on a Go command,
      Python-only verb inside a Windows-native Go guide, unknown plugin harness).
    - `notes`: non-fatal parity findings (e.g. Go-deferred flag in cross-platform doc).
    """
    errors: List[str] = []
    notes: List[str] = []
    toks = cmd.tokens

    # Global flags only: `a4sx --version`, `a4sx --help`, `a4sx -h`
    if toks and toks[0] in GLOBAL_GO_FLAGS:
        return errors, notes

    go_verb, consumed = _match_longest_verb(toks, go_spec.verbs)
    if go_verb is not None:
        rest = toks[consumed:]
        # Special case: `plugin install|uninstall|status <harness>`
        if go_verb == "plugin" and rest:
            sub = rest[0]
            if sub not in ("install", "uninstall", "status"):
                errors.append(
                    f"{cmd.doc}:{cmd.line}: unknown plugin subcommand `{sub}` in `{cmd.raw}`"
                )
            else:
                # Check non-flag target harness names
                for tok in rest[1:]:
                    if tok.startswith("-") or "<" in tok or ">" in tok:
                        continue
                    if tok not in go_spec.plugin_harnesses:
                        errors.append(
                            f"{cmd.doc}:{cmd.line}: unknown plugin harness `{tok}` in `{cmd.raw}` "
                            f"(known: {sorted(go_spec.plugin_harnesses)})"
                        )

        allowed_flags = set(go_spec.flags.get(go_verb, set())) | GLOBAL_GO_FLAGS
        for fl in _extract_flags_from_tokens(rest):
            if fl in allowed_flags:
                continue
            if go_verb == "launch" and fl in go_spec.launch_deferred_flags:
                if strict_go_only:
                    errors.append(
                        f"{cmd.doc}:{cmd.line}: flag `{fl}` for `a4sx {go_verb}` is deferred/unsupported "
                        f"in native Go a4sx.exe (`{cmd.raw}`)"
                    )
                else:
                    notes.append(
                        f"{cmd.doc}:{cmd.line}: `a4sx {go_verb} {fl}` is Python-only / deferred in Go a4sx.exe"
                    )
                continue
            errors.append(
                f"{cmd.doc}:{cmd.line}: unknown flag `{fl}` for Go command `a4sx {go_verb}` "
                f"in `{cmd.raw}` (declared: {sorted(allowed_flags)})"
            )
        return errors, notes

    # Not a registered Go verb: check explicit Python-only allowlist
    py_verbs = set(PYTHON_ONLY_ALLOWLIST.keys()) | PYTHON_MULTI_WORD_VERBS
    py_verb, _ = _match_longest_verb(toks, py_verbs)
    if py_verb is not None:
        if strict_go_only:
            errors.append(
                f"{cmd.doc}:{cmd.line}: Windows-native guide references Python-only verb "
                f"`a4sx {py_verb}` not registered in Go cmd/a4sx (`{cmd.raw}`)"
            )
        else:
            notes.append(
                f"{cmd.doc}:{cmd.line}: `a4sx {py_verb}` is allowlisted Python-only (not in Go cmd/a4sx)"
            )
        return errors, notes

    # Unknown verb completely!
    errors.append(
        f"{cmd.doc}:{cmd.line}: unknown `a4sx` verb `{' '.join(toks[:3])}` in `{cmd.raw}`"
    )
    return errors, notes


def _run_help_probe(exe: str, args: List[str], timeout: int = PROBE_TIMEOUT_S) -> Tuple[int, str, str]:
    """Run a non-interactive read-only CLI help probe with strict timeout."""
    proc = subprocess.run(
        [exe, *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _find_installed_cli(name: str, extra_candidates: Tuple[Path, ...] = ()) -> Optional[str]:
    found = shutil.which(name)
    if found:
        return found
    for cand in extra_candidates:
        if cand.exists():
            return str(cand)
    return None


class TestWindowsSelfProvingGuides(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.go_spec = parse_go_cli_spec(GO_ROOT)
        cls.py_subparsers = parse_python_subparsers(AMDX_PATH)
        cls.doc_commands = extract_doc_commands(DOCS_ROOT)

    def test_go_spec_parser_loaded_core_verbs_and_flags(self) -> None:
        for verb in (
            "cell attach",
            "cell autostart",
            "cell detach",
            "cell diagnose",
            "install",
            "launch",
            "login",
            "logout",
            "mesh cells",
            "mesh cell create",
            "mesh cell stop",
            "mesh cell forget",
            "mesh create",
            "mesh list",
            "mesh show",
            "mesh me",
            "plugin",
            "agy-plugin",
            "uninstall",
            "update",
        ):
            self.assertIn(verb, self.go_spec.verbs, f"missing Go verb {verb}")
        self.assertIn("--harness", self.go_spec.flags["cell attach"])
        self.assertIn("--conversation", self.go_spec.flags["cell attach"])
        self.assertIn("--allow-downgrade", self.go_spec.flags["update"])
        self.assertIn("--all", self.go_spec.flags["plugin"])
        self.assertIn("antigravity", self.go_spec.plugin_harnesses)

    def test_python_allowlist_matches_amdx_py(self) -> None:
        missing: List[str] = []
        for verb, parts in sorted(PYTHON_ONLY_ALLOWLIST.items()):
            for part in parts:
                if part not in self.py_subparsers:
                    missing.append(f"allowlist `{verb}` references missing amdx.py subparser `{part}`")
        self.assertEqual(missing, [], "\n".join(missing))

    def test_extracted_commands_non_empty(self) -> None:
        self.assertGreater(
            len(self.doc_commands),
            20,
            "expected to extract >20 a4sx commands from docs/",
        )

    def test_windows_native_guides_match_go_cli(self) -> None:
        win_set = {f"docs/{d}" for d in WINDOWS_NATIVE_DOCS}
        errors: List[str] = []
        for cmd in self.doc_commands:
            if cmd.doc not in win_set:
                continue
            errs, _ = validate_command(cmd, self.go_spec, strict_go_only=True)
            errors.extend(errs)
        self.assertEqual(errors, [], "Windows-native guide drift:\n" + "\n".join(errors))

    def test_cross_platform_guides_match_go_or_verified_allowlist(self) -> None:
        cross_set = {f"docs/{d}" for d in CROSS_PLATFORM_DOCS}
        errors: List[str] = []
        notes: List[str] = []
        for cmd in self.doc_commands:
            if cmd.doc not in cross_set:
                continue
            errs, nts = validate_command(cmd, self.go_spec, strict_go_only=False)
            errors.extend(errs)
            notes.extend(nts)
        self.assertEqual(errors, [], "Cross-platform guide drift:\n" + "\n".join(errors))
        if notes:
            # Print notes on stderr only so unittest output remains clean and informative.
            sys.stderr.write(
                f"\n[guide-harness notes] {len(notes)} cross-platform Python-only / Go-deferred references verified against allowlist.\n"
            )

    def test_negative_validator_catches_bad_verb_and_flag(self) -> None:
        bad_verb = DocCommand(
            doc="docs/fake.md", line=10, raw="a4sx frobnicate --now", source="fenced", tokens=["frobnicate", "--now"]
        )
        errs, _ = validate_command(bad_verb, self.go_spec, strict_go_only=True)
        self.assertTrue(errs and "docs/fake.md:10" in errs[0] and "frobnicate" in errs[0])

        bad_flag = DocCommand(
            doc="docs/fake.md",
            line=22,
            raw="a4sx cell attach --bogus-flag",
            source="fenced",
            tokens=["cell", "attach", "--bogus-flag"],
        )
        errs2, _ = validate_command(bad_flag, self.go_spec, strict_go_only=True)
        self.assertTrue(errs2 and "docs/fake.md:22" in errs2[0] and "--bogus-flag" in errs2[0])

        bad_harness = DocCommand(
            doc="docs/fake.md",
            line=33,
            raw="a4sx plugin install nonexistent-ide",
            source="fenced",
            tokens=["plugin", "install", "nonexistent-ide"],
        )
        errs3, _ = validate_command(bad_harness, self.go_spec, strict_go_only=True)
        self.assertTrue(errs3 and "nonexistent-ide" in errs3[0])

        py_in_win = DocCommand(
            doc="docs/win-only.md",
            line=5,
            raw="a4sx browser",
            source="fenced",
            tokens=["browser"],
        )
        errs4, _ = validate_command(py_in_win, self.go_spec, strict_go_only=True)
        self.assertTrue(errs4 and "Python-only" in errs4[0] and "browser" in errs4[0])

    def test_live_cli_help_flags(self) -> None:
        if not PROBE_LIVE_CLIS:
            self.skipTest("pass --probe-live-clis to probe installed CLIs on this machine")
        drift: List[str] = []
        local_app_data = Path(os.environ.get("LOCALAPPDATA", ""))

        # 1. Native Go a4sx.exe --help & __version-plain (read-only per main.go / version.go)
        native_a4sx = _find_installed_cli(
            "a4sx.exe",
            (local_app_data / "Programs" / "a4sx" / "native" / "a4sx.exe",),
        )
        if native_a4sx:
            rc, out, err = _run_help_probe(native_a4sx, ["--help"])
            self.assertEqual(rc, 0, f"a4sx.exe --help exited {rc}: {err}")
            # Check whether docs/antigravity.md and docs/harnesses.md commands are surfaced in top-level --help
            if "antigravity" not in out.lower():
                drift.append(
                    "LIVE a4sx.exe --help: `plugin` line does not mention `antigravity` "
                    "(or cursor/codex/opencode/chatgpt/grok) even though Go `a4sx.exe` supports them."
                )
            for doc_cmd in ("install", "orchestrate", "host-status"):
                if re.search(rf"^\s+{re.escape(doc_cmd)}\b", out, re.MULTILINE) is None:
                    drift.append(
                        f"LIVE a4sx.exe --help: Go command `{doc_cmd}` is missing from top-level `--help` output."
                    )
            if "self-update: re-pull the a4sx CLI from the server" in out:
                drift.append(
                    "LIVE a4sx.exe --help: `update` still advertises server self-update even though "
                    "Windows native `a4sx.exe update` returns `platform_not_served`."
                )
            vrc, vout, verr = _run_help_probe(native_a4sx, ["__version-plain"])
            self.assertEqual(vrc, 0, f"a4sx.exe __version-plain exited {vrc}: {verr}")
            self.assertIn("impl:go", vout, f"unexpected __version-plain output: {vout!r}")

        # 2. Codex CLI (`docs/harness-presets.md` documents `-c key=value`)
        codex_exe = _find_installed_cli(
            "codex",
            (Path(r"D:\work\winpc-agy\apps\codex\codex-x86_64-pc-windows-msvc.exe"),),
        )
        if codex_exe:
            rc, out, err = _run_help_probe(codex_exe, ["--help"])
            combined = out + "\n" + err
            self.assertEqual(rc, 0, f"codex --help exited {rc}: {err}")
            if "-c," not in combined and "--config" not in combined:
                drift.append(
                    "LIVE codex --help: documented `-c key=value` flag (docs/harness-presets.md) not found."
                )
            elif re.search(r"-c,\s*--config.*?\n\s*Deprecated\.", combined):
                drift.append(
                    "LIVE codex --help: `-c, --config <key=value>` (docs/harness-presets.md) is now marked Deprecated."
                )

        # 3. Grok CLI (`docs/mesh-cli.md` documents Grok Build cells)
        grok_exe = _find_installed_cli("grok")
        if grok_exe:
            rc, out, err = _run_help_probe(grok_exe, ["--help"])
            combined = out + "\n" + err
            self.assertEqual(rc, 0, f"grok --help exited {rc}: {err}")
            for expected_flag in ("-c", "--continue"):
                if expected_flag not in combined:
                    drift.append(f"LIVE grok --help: expected flag `{expected_flag}` not found.")

        # 4. Cursor CLI (`docs/harnesses.md` documents Cursor harness)
        cursor_exe = _find_installed_cli(
            "cursor",
            (Path(r"D:\work\winpc-agy\apps\cursor\resources\app\bin\cursor.cmd"),),
        )
        if cursor_exe:
            rc, out, err = _run_help_probe(cursor_exe, ["--help"])
            combined = out + "\n" + err
            self.assertEqual(rc, 0, f"cursor --help exited {rc}: {err}")
            if "Usage: grok-build" in combined:
                drift.append(
                    "LIVE cursor --help: installed Cursor CLI prints `Usage: grok-build [options][paths...]` "
                    "(unexpected argv0/wrapper quirk in installed Cursor binary)."
                )

        if drift:
            self.fail("Live CLI / guide drift detected:\n- " + "\n- ".join(drift))


def main(argv: List[str]) -> int:
    global PROBE_LIVE_CLIS
    filtered: List[str] = [argv[0]]
    for arg in argv[1:]:
        if arg == "--probe-live-clis":
            PROBE_LIVE_CLIS = True
        else:
            filtered.append(arg)
    # Re-run unittest with remaining args (test_live_cli_help_flags checks PROBE_LIVE_CLIS at runtime).
    unittest.main(argv=filtered, verbosity=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
