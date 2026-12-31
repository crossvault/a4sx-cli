#!/usr/bin/env python3
"""Finds what gets into a public repository by accident: the home folder of a real person, a network share, a key file, a private key.
Tokens and passwords are the job of the secret scan (gitleaks, in .github/workflows/ci.yml).

    python -I tools/check_clean.py [folder]       # default: the files git knows here

It prints file, line and kind, never the text. If it finds a made-up name, use one of the names in SAMPLES instead.
"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SAMPLES = set("""a a4sx a4sx-test exampleuser abcdef ada adal alice alice2 alicesmith alicia all ana ann anna b ba bob c caller caller-example carl carol cc cell
charlie christian ck containeradministrator d dave default demo dev developer dir docs evil example fake fallback first foo frank grace henry
host j jane jdoe joe john johnsmith jo js k kim last lib linuxbrew m mallory marina max maxmustermann me mike name nobody nonadmin nul o ola other p
peer person profile public real real-person-example renée root runner runneradmin s sam secret secret-user seller shared smith someone somebody
standarduser synthetic t test tester testuser tom u user username victim vm w wsl x x-home- xc y you yourname z zoe""".split())
HOME = re.compile(r"(?:(?<![\w.~-])/home/|(?<![\w./-])/Users/|(?<![\w-])[A-Za-z]:(?:\\{1,4}|/{1,2})[Uu]sers(?:\\{1,4}|/{1,2}))([A-Za-z][\w.-]*)")
SHARE = re.compile(r"\b[D-Zd-z]:[\\/]+share\b")
KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\\n|\\r|\s)*[\"']?[A-Za-z0-9+/=]{60,}")
KEY_FILES = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"}
SKIP = ("ipcproxy-go/ui-spike/third_party/",)


def search(path: str, text: str) -> list:
    """[(line, kind)] of one file."""
    hits = [(m.start(), "home folder of a person") for m in HOME.finditer(text)
            if m[1].isascii() and not re.match("u[0-9a-f]{4}", m[1]) and not {m[1].lower().rstrip("."), m[1].lower().split(".")[0]} & SAMPLES]
    hits += [(m.start(), "network share") for m in SHARE.finditer(text)]
    hits += [(m.start(), "private key") for m in KEY.finditer(text)]
    if pathlib.PurePosixPath(path).suffix.lower() in KEY_FILES:
        hits.append((0, "key file"))
    return [(text.count("\n", 0, at) + 1, kind) for at, kind in sorted(hits)]


def main() -> int:
    if len(sys.argv) > 1:
        top = pathlib.Path(sys.argv[1])
        paths = [p.relative_to(top).as_posix() for p in sorted(top.rglob("*")) if p.is_file()]
    else:
        top = ROOT
        paths = subprocess.run(["git", "-C", str(top), "ls-files", "-z"], capture_output=True, check=True).stdout.decode("utf-8").split("\0")[:-1]
    bad = [f"{p}:{line}: {kind}" for p in paths if not p.startswith(SKIP)
           for line, kind in search(p, (top / p).read_bytes().decode("utf-8", "replace"))]
    print("\n".join(bad) or f"{len(paths)} files, nothing found")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
