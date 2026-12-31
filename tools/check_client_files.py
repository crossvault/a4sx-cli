#!/usr/bin/env python3
"""The client files in cli/ have to work on their own: they are installed as single files, without the rest of this repository.

    python -I tools/check_client_files.py [folder]      # default: cli/

It reads the files, it never runs them. Allowed are the standard library, the package `cryptography` and the other files in cli/.
An import by a name that isn't written out, and exec() or eval() of a string, are only allowed where they are listed below.
"""
import ast
import hashlib
import pathlib
import re
import sys

#: imports by name that are there on purpose, by the name each one gives
DYNAMIC = {"a4sx_browser_host", "a4sx_ipc_proxy_cstream"}
#: exec(compile(<variable>, <file name>, "exec")) that is there on purpose
EXEC = {("src", "<string>"), ("SU_START_ENTRY_PY", "a4sx-start-entry")}
#: loads the module that its argument names, on first use: its callers are checked like an import
LAZY = "_LazyModule"
IMPORTERS = {"__import__", "import_module", "spec_from_file_location", "run_path", "run_module"}


def problems(folder: pathlib.Path) -> list:
    files = sorted(folder.glob("*.py"))
    known = set(sys.stdlib_module_names) | {"cryptography", "cli"} | {f.stem for f in files}
    bad = []
    for f in files:
        tree = ast.parse(f.read_text(encoding="utf-8"))
        inside = {id(n) for c in ast.walk(tree) if isinstance(c, ast.ClassDef) and c.name == LAZY for n in ast.walk(c)}
        for n in ast.walk(tree):
            names = []
            if isinstance(n, ast.Import):
                names = [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom):
                names = [n.module] if not n.level else ["." * n.level + (n.module or "")]
            elif isinstance(n, ast.Call):
                fn = getattr(n.func, "id", None) or getattr(n.func, "attr", None)
                first = n.args[0] if n.args else None
                text = first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else None
                if isinstance(n.func, ast.Name) and fn in ("exec", "eval"):
                    c = first
                    if not (fn == "exec" and isinstance(c, ast.Call) and getattr(c.func, "id", None) == "compile" and len(c.args) == 3
                            and (getattr(c.args[0], "id", None), getattr(c.args[1], "value", None)) in EXEC):
                        bad.append(f"{f.name}:{n.lineno}: {fn}() of a string")
                elif fn == LAZY or (fn in IMPORTERS and id(n) not in inside):
                    if text is None:
                        bad.append(f"{f.name}:{n.lineno}: {fn}() of a name that isn't written out")
                    elif text not in DYNAMIC:
                        names = [text]
            bad += [f"{f.name}:{n.lineno}: {x} is not the standard library, `cryptography` or a file in cli/"
                    for x in names if x.split(".")[0] not in known]
    pin = re.search(r'^IPC_PROXY_SHA = "([0-9a-f]{64})"', (folder / "amdx.py").read_text(encoding="utf-8"), re.M)
    got = hashlib.sha256((folder / "ipc_proxy.py").read_bytes()).hexdigest()
    if not pin or pin.group(1) != got:
        bad.append(f"amdx.py names another ipc_proxy.py than the one here ({got}): run python tools/stamp_ipc_proxy_sha.py")
    return bad


def main() -> int:
    folder = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1] / "cli"
    bad = problems(folder)
    print("\n".join(bad) or f"{folder.name}/: the client files stand alone")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
