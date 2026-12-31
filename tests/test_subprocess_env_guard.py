"""Enforceable AST lint guard (CI guardrail; runtime hooks + PATH/BROWSER stubs in tests/conftest.py and
tests/_netguard_site/sitecustomize.py are the actual enforcement guarantee):
1. No test may pass a raw unwrapped env dict to subprocess/os.exec*/os.spawn*.
2. No test may directly invoke desktop openers (xdg-open, gio open, wslview, wsl-open, explorer[.exe],
   rundll32[.exe], cmd[.exe] /c start, start, open, osascript, sensible-browser, x-www-browser, firefox,
   gnome-open, gvfs-open, kde-open5, powershell/pwsh Start-Process, os.startfile,
   webbrowser.open/open_new/open_new_tab/get) without stubbing.
"""
import ast
import os
import pathlib
import re
import shlex

ROOT = pathlib.Path(__file__).resolve().parents[1]
TESTS_DIR = ROOT / "tests"

SUBPROC_FUNCS = frozenset({"run", "Popen", "call", "check_call", "check_output"})
OS_EXEC_ENV_POS = {
    "execve": 2,
    "execvpe": 2,
    "spawnve": 3,
    "spawnvpe": 3,
    "posix_spawn": 2,
    "posix_spawnp": 2,
}
OS_EXEC_LAST_ENV = frozenset({"execle", "execlpe", "spawnle", "spawnlpe"})
SAFE_WRAPPER_NAMES = frozenset({"guarded_env", "claude_isolation_env", "IsolatedCliEnv"})

OPENER_BIN_NAMES = frozenset({
    "xdg-open",
    "wslview",
    "wsl-open",
    "explorer.exe",
    "explorer",
    "rundll32",
    "rundll32.exe",
    "start",
    "open",
    "osascript",
    "sensible-browser",
    "x-www-browser",
    "firefox",
    "iceweasel",
    "seamonkey",
    "mozilla-firefox",
    "mozilla",
    "google-chrome",
    "chrome",
    "chromium",
    "chromium-browser",
    "microsoft-edge",
    "opera",
    "epiphany",
    "konqueror",
    "kfm",
    "kfmclient",
    "www-browser",
    "links",
    "elinks",
    "lynx",
    "w3m",
    "gnome-open",
    "gvfs-open",
    "kde-open",
    "kde-open5",
})
POWERSHELL_BINS = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
_START_PROCESS_RE = re.compile(r"\b(?:Start-Process|Invoke-Item|saps)\b|\b(?:start|ii)\s+(?:['\"]?(?:https?://|file://)|-)", re.IGNORECASE)
WEBBROWSER_FUNCS = frozenset({"open", "open_new", "open_new_tab", "get"})
_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "mksh", "ash"})
_SHELL_SPLIT = re.compile(r"\|\||&&|\$\(|[;&|()`\n]")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_PASS_WORDS = frozenset({"sudo", "command", "exec", "nohup", "time", "setsid", "!", "{", "then", "do", "else", "if",
                         "while", "until"})
_WRAPPER_SPECS = {
    "timeout": (("-s", "--signal", "-k", "--kill-after"), 1),
    "xargs": (("-a", "--arg-file", "-d", "--delimiter", "-E", "--eof", "-I", "--replace",
               "-L", "--max-lines", "-l", "-n", "--max-args", "-P", "--max-procs", "-s", "--max-chars"), 0),
    "nice": (("-n", "--adjustment"), 0),
    "ionice": (("-c", "--class", "-n", "--classdata", "-p", "-P", "-u"), 0),
    "stdbuf": (("-i", "--input", "-o", "--output", "-e", "--error"), 0),
    "chrt": (("-p", "--pid"), 1),
    "taskset": (("-c", "--cpu-list", "-p", "--pid"), 1),
    "flock": (("-w", "--wait", "--timeout", "-E", "--conflict-exit-code"), 1),
}

# Minimal, explicitly documented allowlist: ONLY unit tests of conftest / _netguard / docker_guard itself
# that intentionally pass raw env={...} to verify the in-process Popen/exec guard's fallback/injection behavior.
ALLOWLIST: dict[tuple[str, str], str] = {
    (
        "tests/test_conftest_claude_isolation.py",
        "test_popen_hook_is_add_only_and_safe_under_simulated_win32",
    ): "Unit test of conftest.py B1/S1 add-only Popen hook verifying raw env={...} handling.",
    (
        "tests/test_conftest_claude_isolation.py",
        "test_in_process_and_child_backstop_catches_all_spawn_routes_and_wrappers",
    ): "Unit test of conftest.py/sitecustomize.py S2 backstop verifying os.posix_spawn(..., {}) refuses outside claude.",
    (
        "tests/test_conftest_claude_isolation.py",
        "test_desktop_opener_guard_blocks_all_openers_in_process_and_child",
    ): "Unit test of desktop-opener guard verifying os.posix_spawn('/usr/bin/open', ..., {}) is refused.",
    (
        "tests/test_docker_guard.py",
        "test_spawning_the_real_docker_binary_is_refused_whatever_the_path",
    ): "Unit test of conftest.py docker guard verifying raw env without PATH falls back to os.defpath and is refused.",
    (
        "tests/test_docker_guard.py",
        "test_a_test_fake_named_docker_still_runs",
    ): "Unit test of conftest.py docker guard verifying a fake docker binary in tmp_path still runs.",
}

# Minimal allowlist for tests that intentionally invoke desktop openers to verify the guard refuses them.
OPENER_ALLOWLIST: dict[tuple[str, str], str] = {
    (
        "tests/test_conftest_claude_isolation.py",
        "test_desktop_opener_guard_blocks_all_openers_in_process_and_child",
    ): "Guard test that intentionally invokes every desktop opener to assert PermissionError.",
    (
        "tests/test_conftest_claude_isolation.py",
        "test_exact_child_path_marker_preserves_path_while_keeping_guards",
    ): "Guard test verifying check_claude_popen still refuses desktop openers under @pytest.mark.exact_child_path.",
    (
        "tests/test_cli_login_url_not_in_argv_3353.py",
        "test_no_test_starts_a_real_browser_or_a_process_from_sign_in_code",
    ): "Guard test (review #3379 S2) that calls webbrowser.open and os.startfile only to assert the conftest refuses them.",
}


def _is_os_environ(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute) and node.attr == "environ":
        return isinstance(node.value, ast.Name) and node.value.id in ("os", "_os")
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "copy":
        return _is_os_environ(node.func.value)
    return False


def _is_safe_wrapper_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    f = node.func
    if isinstance(f, ast.Name) and f.id in SAFE_WRAPPER_NAMES:
        return True
    if isinstance(f, ast.Attribute) and f.attr in (SAFE_WRAPPER_NAMES | {"build_env"}):
        return True
    return False


def _is_raw_unwrapped_dict(node: ast.AST, raw_vars: set[str]) -> bool:
    if _is_safe_wrapper_call(node) or _is_os_environ(node):
        return False
    if isinstance(node, ast.Dict):
        unpacks = [v for k, v in zip(node.keys, node.values) if k is None]
        if not unpacks:
            return True
        return all(_is_raw_unwrapped_dict(u, raw_vars) for u in unpacks)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict":
        if not node.args:
            return True
        return _is_raw_unwrapped_dict(node.args[0], raw_vars)
    if isinstance(node, ast.Name) and node.id in raw_vars:
        return True
    return False


def _collect_calls(node: ast.AST) -> list[ast.Call]:
    """Collect ast.Call nodes inside an expression or statement without descending into nested scopes."""
    calls: list[ast.Call] = []

    def _walk(cur: ast.AST) -> None:
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(cur, ast.Call):
            calls.append(cur)
        for child in ast.iter_child_nodes(cur):
            _walk(child)

    _walk(node)
    return calls


def _bin_base(word: str) -> str:
    return os.path.basename(word.replace("\\", "/")).lower()


def _words(text: str) -> list[str]:
    try:
        return shlex.split(text, comments=True)
    except ValueError:
        return text.split()


def _skip_wrapper(words: list[str], i: int, base: str) -> int:
    val_opts, pos_args = _WRAPPER_SPECS[base]
    i += 1
    saw_cpu_list = False
    while i < len(words):
        a = words[i]
        if a == "--":
            i += 1
            break
        if a.startswith("-") and a != "-":
            if base == "taskset" and (a in ("-c", "--cpu-list") or a.startswith("--cpu-list=")):
                saw_cpu_list = True
            i += 2 if a in val_opts else 1
        else:
            break
    skip_pos = 0 if (base == "taskset" and saw_cpu_list) else pos_args
    for _ in range(skip_pos):
        if i < len(words):
            i += 1
    return i


def _opener_in_argv(words: list[str], depth: int = 0) -> str | None:
    i = 0
    while i < len(words):
        w = words[i]
        base = _bin_base(w)
        if _ASSIGNMENT.match(w):
            i += 1
        elif base == "env":
            i += 1
            while i < len(words):
                a = words[i]
                if a == "--":
                    i += 1
                    break
                if a.startswith("-") or _ASSIGNMENT.match(a):
                    i += 1
                else:
                    break
        elif base in _PASS_WORDS:
            i += 1
            while i < len(words) and words[i].startswith("-") and words[i] != "-":
                i += 1
        elif base in _WRAPPER_SPECS:
            i = _skip_wrapper(words, i, base)
        else:
            break
    if i >= len(words):
        return None
    base = _bin_base(words[i])
    if base in OPENER_BIN_NAMES:
        return base
    if base == "gio":
        for a in words[i + 1:]:
            if a.startswith("-"):
                continue
            return "gio open" if a.lower() == "open" else None
        return None
    if base in POWERSHELL_BINS:
        if _START_PROCESS_RE.search(" ".join(words[i + 1:])):
            return f"{base} Start-Process"
        return None
    if base in ("cmd", "cmd.exe") and depth < 3:
        for j in range(i + 1, len(words)):
            if words[j].lower() in ("/c", "/k"):
                rest = words[j + 1:]
                if not rest:
                    return None
                if len(rest) == 1:
                    return _opener_in_shell(rest[0], depth + 1)
                return _opener_in_argv(rest, depth + 1)
        return None
    if base in _SHELLS and depth < 3:
        for j in range(i + 1, len(words)):
            a = words[j]
            if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
                return _opener_in_shell(words[j + 1], depth + 1) if j + 1 < len(words) else None
            if not a.startswith(("-", "+")):
                break
    return None


def _opener_in_shell(cmd: str, depth: int = 0) -> str | None:
    for seg in _SHELL_SPLIT.split(cmd):
        toks = _words(seg)
        if toks:
            hit = _opener_in_argv(toks, depth=depth)
            if hit:
                return hit
    return None


def _literal_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            else:
                parts.append("ARG")
        return "".join(parts)
    return None


def _literal_argv(node: ast.AST) -> list[str] | None:
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
        out: list[str] = []
        for e in node.elts:
            s = _literal_str(e)
            if s is None:
                if not out:
                    return None
                out.append("ARG")
            else:
                out.append(s)
        return out
    return None


_SUBPROC_IMPORT_RE = re.compile(r"\b(?:import\b[^\n]*\bsubprocess\b|from\s+subprocess\s+import)\b")
_WB_IMPORT_RE = re.compile(r"\b(?:import\b[^\n]*\bwebbrowser\b|from\s+webbrowser\s+import)\b")
_OS_IMPORT_RE = re.compile(r"\b(?:import\b[^\n]*\bos\b|from\s+os\s+import)\b")
_OS_EXEC_SPAWN_RE = re.compile(
    r"\b(?:exec[lv]\w*|spawn[lv]\w*|posix_spawn\w*)\b|\bfrom\s+os\s+import\b|\.\s*(?:exec|spawn|posix_spawn)\w*\s*\("
)
_OS_SYSTEM_RE = re.compile(r"\.\s*system\s*\(|\bfrom\s+os\s+import\b")


def _may_match_env_scan(source: str) -> bool:
    if "subprocess" in source and ("env" in source or "Popen" in source) and _SUBPROC_IMPORT_RE.search(source):
        return True
    if ("exec" in source or "spawn" in source) and _OS_EXEC_SPAWN_RE.search(source) and _OS_IMPORT_RE.search(source):
        return True
    return False


def _may_match_opener_scan(source: str) -> bool:
    if "subprocess" in source and _SUBPROC_IMPORT_RE.search(source):
        return True
    if "webbrowser" in source and _WB_IMPORT_RE.search(source):
        return True
    if (
        "startfile" in source
        or ("system" in source and _OS_SYSTEM_RE.search(source))
        or (("exec" in source or "spawn" in source) and _OS_EXEC_SPAWN_RE.search(source))
    ) and _OS_IMPORT_RE.search(source):
        return True
    return False


_TEST_AST_CACHE: list[tuple[str, str, ast.AST | None, bool, bool]] | None = None


def _iter_test_files() -> list[tuple[str, str, ast.AST | None, bool, bool]]:
    """Read tests/**/*.py once and AST-parse only files that can match either scanner."""
    global _TEST_AST_CACHE
    if _TEST_AST_CACHE is None:
        entries: list[tuple[str, str, ast.AST | None, bool, bool]] = []
        for path in sorted(TESTS_DIR.rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            want_env = _may_match_env_scan(text)
            want_opener = _may_match_opener_scan(text)
            tree = ast.parse(text, filename=rel) if (want_env or want_opener) else None
            entries.append((rel, text, tree, want_env, want_opener))
        _TEST_AST_CACHE = entries
    return _TEST_AST_CACHE


def scan_source(source: str, rel_path: str, tree: ast.AST | None = None) -> list[tuple[str, int, str, str]]:
    if tree is None:
        if not _may_match_env_scan(source):
            return []
        tree = ast.parse(source, filename=rel_path)
    subproc_aliases: set[str] = set()
    os_aliases: set[str] = set()
    direct_subproc: set[str] = set()
    direct_os: set[str] = set()

    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name == "subprocess":
                    subproc_aliases.add(a.asname or a.name)
                elif a.name == "os":
                    os_aliases.add(a.asname or a.name)
        elif isinstance(n, ast.ImportFrom):
            if n.module == "subprocess":
                for a in n.names:
                    if a.name in SUBPROC_FUNCS:
                        direct_subproc.add(a.asname or a.name)
            elif n.module == "os":
                for a in n.names:
                    if (
                        a.name in OS_EXEC_ENV_POS
                        or a.name in OS_EXEC_LAST_ENV
                        or a.name.startswith(("exec", "spawn", "posix_spawn"))
                    ):
                        direct_os.add(a.asname or a.name)

    if not (subproc_aliases or os_aliases or direct_subproc or direct_os):
        return []

    violations: list[tuple[str, int, str, str]] = []
    seen_sites: set[tuple[int, int]] = set()

    def _check_call(call: ast.Call, scope_name: str, raw_vars: set[str]) -> None:
        site = (call.lineno, call.col_offset)
        if site in seen_sites:
            return
        func = call.func
        matched = None
        os_func = None
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            if func.value.id in subproc_aliases and func.attr in SUBPROC_FUNCS:
                matched = f"subprocess.{func.attr}"
            elif func.value.id in os_aliases and (
                func.attr in OS_EXEC_ENV_POS
                or func.attr in OS_EXEC_LAST_ENV
                or func.attr.startswith(("exec", "spawn", "posix_spawn"))
            ):
                matched = f"os.{func.attr}"
                os_func = func.attr
        elif isinstance(func, ast.Name):
            if func.id in direct_subproc:
                matched = f"subprocess.{func.id}"
            elif func.id in direct_os:
                matched = f"os.{func.id}"
                os_func = func.id
        if not matched:
            return

        env_node = None
        for kw in call.keywords:
            if kw.arg == "env":
                env_node = kw.value
                break
        if env_node is None:
            if matched == "subprocess.Popen" and len(call.args) > 10:
                env_node = call.args[10]
            elif os_func in OS_EXEC_ENV_POS and len(call.args) > OS_EXEC_ENV_POS[os_func]:
                env_node = call.args[OS_EXEC_ENV_POS[os_func]]
            elif os_func in OS_EXEC_LAST_ENV and call.args:
                env_node = call.args[-1]
        if env_node is None or (isinstance(env_node, ast.Constant) and env_node.value is None):
            return
        if _is_raw_unwrapped_dict(env_node, raw_vars):
            seen_sites.add(site)
            violations.append((rel_path, call.lineno, scope_name, f"{matched}(env={ast.unparse(env_node)})"))

    def _visit_scope(scope_node: ast.AST, scope_name: str) -> None:
        raw_vars: set[str] = set()
        for dec in getattr(scope_node, "decorator_list", ()):
            for call in _collect_calls(dec):
                _check_call(call, scope_name, raw_vars)

        def _walk_stmts(stmts: list[ast.stmt]) -> None:
            for st in stmts:
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _visit_scope(st, st.name)
                    continue
                if isinstance(st, ast.ClassDef):
                    _visit_scope(st, st.name)
                    continue

                for field, val in ast.iter_fields(st):
                    if field in ("body", "orelse", "finalbody", "handlers"):
                        continue
                    if isinstance(val, list):
                        for item in val:
                            if isinstance(item, ast.AST):
                                for call in _collect_calls(item):
                                    _check_call(call, scope_name, raw_vars)
                    elif isinstance(val, ast.AST):
                        for call in _collect_calls(val):
                            _check_call(call, scope_name, raw_vars)

                if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                    vname = st.targets[0].id
                    if _is_raw_unwrapped_dict(st.value, raw_vars):
                        raw_vars.add(vname)
                    else:
                        raw_vars.discard(vname)
                elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
                    vname = st.target.id
                    if _is_raw_unwrapped_dict(st.value, raw_vars):
                        raw_vars.add(vname)
                    else:
                        raw_vars.discard(vname)

                for attr in ("body", "orelse", "finalbody"):
                    child = getattr(st, attr, None)
                    if isinstance(child, list):
                        _walk_stmts(child)
                if isinstance(st, ast.Try):
                    for h in st.handlers:
                        _walk_stmts(h.body)

        _walk_stmts(getattr(scope_node, "body", []))

    _visit_scope(tree, "<module>")
    return violations


def scan_desktop_openers(source: str, rel_path: str, tree: ast.AST | None = None) -> list[tuple[str, int, str, str]]:
    """Flag direct desktop-opener invocations (webbrowser.*, os.startfile, subprocess/os.exec*/system)."""
    if tree is None:
        if not _may_match_opener_scan(source):
            return []
        tree = ast.parse(source, filename=rel_path)
    subproc_aliases: set[str] = set()
    os_aliases: set[str] = set()
    wb_aliases: set[str] = set()
    direct_subproc: set[str] = set()
    direct_os: set[str] = set()
    direct_wb: set[str] = set()

    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name == "subprocess":
                    subproc_aliases.add(a.asname or a.name)
                elif a.name == "os":
                    os_aliases.add(a.asname or a.name)
                elif a.name == "webbrowser":
                    wb_aliases.add(a.asname or a.name)
        elif isinstance(n, ast.ImportFrom):
            if n.module == "subprocess":
                for a in n.names:
                    if a.name in SUBPROC_FUNCS:
                        direct_subproc.add(a.asname or a.name)
            elif n.module == "os":
                for a in n.names:
                    if a.name in ("system", "startfile") or a.name.startswith(("exec", "spawn", "posix_spawn")):
                        direct_os.add(a.asname or a.name)
            elif n.module == "webbrowser":
                for a in n.names:
                    if a.name in WEBBROWSER_FUNCS:
                        direct_wb.add(a.asname or a.name)

    if not (subproc_aliases or os_aliases or wb_aliases or direct_subproc or direct_os or direct_wb):
        return []

    violations: list[tuple[str, int, str, str]] = []

    def _walk_calls(node: ast.AST, scope_name: str) -> None:
        stack = [node]
        while stack:
            cur = stack.pop()
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(cur, ast.Call):
                _check_call(cur, scope_name)
            stack.extend(ast.iter_child_nodes(cur))

    def _visit_scope(scope_node: ast.AST, scope_name: str) -> None:
        for dec in getattr(scope_node, "decorator_list", ()):
            _walk_calls(dec, scope_name)
        for st in getattr(scope_node, "body", ()):
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                _visit_scope(st, st.name)
                continue
            _walk_calls(st, scope_name)

    def _check_call(call: ast.Call, scope_name: str) -> None:
        func = call.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            mod, attr = func.value.id, func.attr
            if mod in wb_aliases and attr in WEBBROWSER_FUNCS:
                violations.append((rel_path, call.lineno, scope_name, f"webbrowser.{attr}(...)"))
                return
            if mod in os_aliases and attr == "startfile":
                violations.append((rel_path, call.lineno, scope_name, "os.startfile(...)"))
                return
            if mod in os_aliases and attr == "system" and call.args:
                s = _literal_str(call.args[0])
                hit = _opener_in_shell(s) if s else None
                if hit:
                    violations.append((rel_path, call.lineno, scope_name, f"os.system({hit})"))
                return
            if mod in os_aliases and attr.startswith(("exec", "spawn", "posix_spawn")) and call.args:
                idx = 1 if attr.startswith("spawn") else 0
                if len(call.args) > idx:
                    s = _literal_str(call.args[idx])
                    if s and _bin_base(s) in OPENER_BIN_NAMES:
                        violations.append((rel_path, call.lineno, scope_name, f"os.{attr}({s})"))
                        return
                return
            if mod in subproc_aliases and attr in SUBPROC_FUNCS and call.args:
                _check_subproc_args(call, f"subprocess.{attr}", scope_name)
                return
        elif isinstance(func, ast.Name):
            if func.id in direct_wb:
                violations.append((rel_path, call.lineno, scope_name, f"webbrowser.{func.id}(...)"))
                return
            if func.id in direct_os and func.id == "startfile":
                violations.append((rel_path, call.lineno, scope_name, "os.startfile(...)"))
                return
            if func.id in direct_subproc and call.args:
                _check_subproc_args(call, f"subprocess.{func.id}", scope_name)
                return

    def _check_subproc_args(call: ast.Call, label: str, scope_name: str) -> None:
        arg0 = call.args[0]
        argv = _literal_argv(arg0)
        if argv is not None:
            hit = _opener_in_argv(argv)
            if hit:
                violations.append((rel_path, call.lineno, scope_name, f"{label}({hit})"))
            return
        s = _literal_str(arg0)
        if s is not None:
            hit = _opener_in_shell(s)
            if hit:
                violations.append((rel_path, call.lineno, scope_name, f"{label}({hit})"))

    _visit_scope(tree, "<module>")
    return violations


def test_no_raw_unwrapped_env_passed_to_subprocess_or_exec_in_tests():
    """Every subprocess/os.exec*/os.spawn* call in tests/**/*.py must wrap hand-built envs in guarded_env()."""
    unexpected: list[str] = []
    seen_allowlisted: set[tuple[str, str]] = set()
    for rel, text, tree, want_env, _want_opener in _iter_test_files():
        if tree is None or not want_env:
            continue
        for v_rel, lineno, scope, desc in scan_source(text, rel, tree=tree):
            key = (v_rel, scope)
            if key in ALLOWLIST:
                seen_allowlisted.add(key)
            else:
                unexpected.append(f"{v_rel}:{lineno} [{scope}] {desc}")

    assert not unexpected, (
        "Raw unwrapped env dict passed to subprocess/os.exec*/os.spawn* "
        "(wrap in `guarded_env(...)`, `claude_isolation_env(...)`, or `IsolatedCliEnv`):\n  "
        + "\n  ".join(unexpected)
    )
    stale = set(ALLOWLIST) - seen_allowlisted
    assert not stale, f"Stale entries in ALLOWLIST (remove them): {sorted(stale)}"


def test_no_direct_unstubbed_desktop_opener_calls_in_tests():
    """No test in tests/**/*.py may directly invoke desktop openers or webbrowser.*/os.startfile."""
    unexpected: list[str] = []
    seen_allowlisted: set[tuple[str, str]] = set()
    for rel, text, tree, _want_env, want_opener in _iter_test_files():
        if tree is None or not want_opener:
            continue
        for v_rel, lineno, scope, desc in scan_desktop_openers(text, rel, tree=tree):
            key = (v_rel, scope)
            if key in OPENER_ALLOWLIST:
                seen_allowlisted.add(key)
            else:
                unexpected.append(f"{v_rel}:{lineno} [{scope}] {desc}")

    assert not unexpected, (
        "Direct desktop-opener call in tests/ (stub with monkeypatch instead of calling real openers):\n  "
        + "\n  ".join(unexpected)
    )
    stale = set(OPENER_ALLOWLIST) - seen_allowlisted
    assert not stale, f"Stale entries in OPENER_ALLOWLIST (remove them): {sorted(stale)}"


def test_ast_scanner_catches_raw_envs_and_allows_safe_wrappers():
    bad_snippets = [
        "import subprocess\ndef f(): subprocess.run(['x'], env={})",
        "import subprocess\ndef f(): subprocess.Popen(['x'], env={'PATH': '/usr/bin'})",
        "from subprocess import check_output\ndef f(): check_output(['x'], env=dict(HOME='/tmp'))",
        "import subprocess\ndef f():\n    e = {'PATH': '/usr/bin'}\n    subprocess.call(['x'], env=e)",
        "import os\ndef f(): os.posix_spawn('/bin/sh', ['/bin/sh'], {})",
        "import os\ndef f(): os.spawnvpe(os.P_WAIT, 'sh', ['sh'], {'PATH': '/usr/bin'})",
        "import os\ndef f(): os.execve('/bin/sh', ['/bin/sh'], dict(PATH='/usr/bin'))",
    ]
    for src in bad_snippets:
        assert scan_source(src, "tests/fake_bad.py"), f"Expected violation for:\n{src}"

    good_snippets = [
        "import subprocess\nfrom tests._netguard import guarded_env\ndef f(): subprocess.run(['x'], env=guarded_env({'PATH': '/usr/bin'}))",
        "import subprocess\nfrom tests.conftest import claude_isolation_env\ndef f(): subprocess.run(['x'], env=claude_isolation_env({}))",
        "import os, subprocess\ndef f(): subprocess.run(['x'], env={**os.environ, 'FOO': '1'})",
        "import os, subprocess\ndef f(): subprocess.run(['x'], env=dict(os.environ, FOO='1'))",
        "import subprocess\ndef f(): subprocess.run(['x'])",
        "import subprocess\ndef f(): subprocess.run(['x'], env=None)",
        "import subprocess\ndef f(cli_env): subprocess.run(['x'], env=cli_env.build_env())",
    ]
    for src in good_snippets:
        assert not scan_source(src, "tests/fake_good.py"), f"Unexpected violation for:\n{src}"


def test_ast_scanner_catches_direct_desktop_openers_and_allows_monkeypatch_stubs():
    bad_snippets = [
        "import subprocess\ndef f(): subprocess.Popen(['xdg-open', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['gio', 'open', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['wslview', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['wsl-open', 'https://x'])",
        "import subprocess\ndef f(): subprocess.Popen(['explorer.exe', 'https://x'])",
        "import subprocess\ndef f(): subprocess.Popen(['rundll32', 'url.dll,FileProtocolHandler', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['cmd', '/c', 'start', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['cmd.exe', '/c', 'start', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['start', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['/usr/bin/open', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['osascript', '-e', 'beep'])",
        "import subprocess\ndef f(): subprocess.run(['sensible-browser', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['x-www-browser', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['firefox', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['gnome-open', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['gvfs-open', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['kde-open5', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['setsid', '-w', 'xdg-open', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['timeout', '5', 'xdg-open', 'https://x'])",
        "import subprocess\ndef f(): subprocess.run(['powershell.exe', '-c', 'Start-Process https://x'])",
        "import subprocess\ndef f(): subprocess.run(['pwsh', '-c', 'Start-Process https://x'])",
        "import subprocess\ndef f(): subprocess.run(['sh', '-c', 'wslview https://x'])",
        "import os\ndef f(): os.system('xdg-open https://x')",
        "import os\ndef f(): os.startfile('https://x')",
        "import webbrowser\ndef f(): webbrowser.open('https://x')",
        "import webbrowser\ndef f(): webbrowser.open_new('https://x')",
        "import webbrowser\ndef f(): webbrowser.open_new_tab('https://x')",
        "import webbrowser\ndef f(): webbrowser.get()",
    ]
    for src in bad_snippets:
        assert scan_desktop_openers(src, "tests/fake_bad.py"), f"Expected opener violation for:\n{src}"

    good_snippets = [
        "import webbrowser\ndef f(mp): mp.setattr(webbrowser, 'open', lambda u: True)",
        "import os\ndef f(mp): mp.setattr(os, 'startfile', lambda u: None, raising=False)",
        "import subprocess\ndef f(): subprocess.run(['echo', 'open', 'start'])",
        "import subprocess\ndef f(): subprocess.run('echo open start', shell=True)",
        "import subprocess\ndef f(): subprocess.run(['gio', '--version'])",
        "import subprocess\ndef f(): subprocess.run(['cmd', '/c', 'echo', 'hi'])",
        "import subprocess\ndef f(): subprocess.run(['pwsh', '-NoProfile', '-Command', 'Write-Output 1'])",
    ]
    for src in good_snippets:
        assert not scan_desktop_openers(src, "tests/fake_good.py"), f"Unexpected opener violation for:\n{src}"
