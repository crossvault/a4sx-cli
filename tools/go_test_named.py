#!/usr/bin/env python3
"""go_test_named.py GO test <arguments>: runs `go test` and names every test that skipped itself, with its reason. Plain `go test`
says "ok" for a package whose tests didn't run. Prints the usual lines (all output of a package that failed), then the list; ends
with go's own exit code. Standard library only."""
from __future__ import annotations

import json
import subprocess
import sys

HEAD = "Go tests that skipped themselves"


def main(argv: list[str]) -> int:
    at = argv.index("test") + 1
    p = subprocess.Popen([*argv[:at], "-json", *argv[at:]], stdout=subprocess.PIPE, text=True, errors="replace")
    said: dict[tuple[str, str], list[str]] = {}      # (package, test or ""): its output
    skipped, failed = [], []
    for line in p.stdout:
        try:
            e = json.loads(line)
            action, key = e["Action"], (e.get("Package") or e.get("ImportPath") or "", e.get("Test") or "")
        except (ValueError, KeyError, TypeError):
            print(line, end="")                      # not from the test runner: as it is
            continue
        if action in ("output", "build-output"):
            said.setdefault(key, []).append(e.get("Output") or "")
        elif action == "skip" and key[1]:
            skipped.append(key)
        elif action == "fail" and key[1]:
            failed.append(key)
    rc = p.wait()
    for key in [k for k in said if k in failed]:
        print("".join(said[key]), end="")
    for key, text in said.items():
        if not key[1]:                               # a package's own lines: ok, FAIL, a panic, a build error
            print("".join(text), end="")
    if skipped:
        print(f"{HEAD}: {len(skipped)}")
        for pkg, test in sorted(skipped):
            why = [x.strip() for x in said.get((pkg, test), []) if not x.lstrip().startswith(("=== ", "--- "))]
            print(f"  {pkg.split('/ipcproxy-go/')[-1]} {test}: {' '.join(w for w in why if w) or 'no reason given'}"[:300])
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
