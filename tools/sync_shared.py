#!/usr/bin/env python3
"""Generate the CLI's inlined copies of the `a4sx_shared/` blocks.

`a4sx_shared/` holds the code the server and the CLI share: the secret-scrub rules (`scrub_rules.py`, #813) and the
harness preset allow-lists (`harness_presets.py`). The server imports the package; the CLI (`cli/amdx.py`) is one
self-updating file and cannot import a package, so it carries a GENERATED copy of each source's block between that
block's BEGIN and END markers. Each CLI BEGIN marker records where its copy came from:

    # --- BEGIN SHARED <TITLE> (generated from a4sx_shared/<module>.py by tools/sync_shared.py; do not edit)
          SHARED_VERSION=<a4sx_shared.SHARED_VERSION> sha256=<sha256 of the block body> ---

(one line). The body is everything between the source's BEGIN line and its END marker, byte for byte; the
sha256 is over that body's UTF-8 bytes, so the CLI file alone shows whether its copy was edited.

    python tools/sync_shared.py                  # rewrite every block in cli/amdx.py
    python tools/sync_shared.py --check          # exit 1 if any block is out of date, in bytes or in behaviour
    python tools/sync_shared.py --block presets  # only one block (`scrub`, `presets`)

`tools/sync_scrub_rules.py` is the same generator for the `scrub` block only (P1a's command, kept working).

`--check` fails, per block, when:
- the marker's SHARED_VERSION or sha256 is not the source's (a version bump or an edit not regenerated);
- the inlined body is not the source's body, or its sha256 is not the marker's (a hand edit in cli/amdx.py);
- the two copies behave differently once loaded: every name the block defines must be the same value (a
  function: the same code) in the loaded CLI as in the loaded module, so a later rebinding in cli/amdx.py
  is caught, and a corpus of lines through the block's entry points must give the same results.
`--repo DIR` runs against another checkout (the tests use a scratch copy; the suite never rewrites cli/).
"""
from __future__ import annotations

import ast
import builtins
import hashlib
import importlib.util
import json
import random
import re
import symtable
import sys
import types
from pathlib import Path
from typing import Callable

REPO = Path(__file__).resolve().parents[1]
VERSION_FILE = Path("a4sx_shared") / "__init__.py"
TARGET = Path("cli") / "amdx.py"
GENERATOR = "tools/sync_shared.py"


class Block:
    """One shared block: its source module, its marker title, and how its two loaded copies are compared.
    (A plain class: the tests load this file without registering it in sys.modules, which a dataclass needs.)"""

    def __init__(self, name: str, title: str, source: Path, probes: tuple,
                 corpus: Callable[[types.ModuleType], list]):
        self.name = name            # `--block NAME`
        self.title = title          # the marker says `SHARED <title>`
        self.source = source
        self.probes = probes        # ((name, fn(module, line)), ...): the entry points the behaviour check runs
        self.corpus = corpus        # the lines the probes run on, from the loaded shared module

    @property
    def begin(self) -> str:
        return f"# --- BEGIN SHARED {self.title}"

    @property
    def end(self) -> str:
        return f"# --- END SHARED {self.title} ---"

    @property
    def marker_rx(self) -> re.Pattern:
        return re.compile(re.escape(self.begin) + r" \(generated from [^)]*\) SHARED_VERSION=(?P<version>\S+)"
                          r" sha256=(?P<sha>[0-9a-f]{64}) ---")


class SyncError(Exception):
    pass


def block(text: str, where: str, blk: Block) -> tuple[int, int, int]:
    """(start of the BEGIN line, start of the body, end of the END marker) of `blk` in `text`."""
    if text.count(blk.begin) != 1 or text.count(blk.end) != 1:
        raise SyncError(f"{where}: expected exactly one BEGIN and one END marker of the shared {blk.name} block")
    a = text.index(blk.begin)
    body = text.index("\n", a) + 1
    e = text.index(blk.end, a)
    return a, body, e + len(blk.end)


def body_of(text: str, where: str, blk: Block) -> str:
    _a, body, end = block(text, where, blk)
    return text[body:end - len(blk.end)]


def sha256(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def shared_version(repo: Path) -> str:
    """`SHARED_VERSION` of a4sx_shared, read without importing it."""
    for node in ast.parse((repo / VERSION_FILE).read_text(encoding="utf-8")).body:
        if (isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["SHARED_VERSION"]
                and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
            return node.value.value
    raise SyncError(f"{VERSION_FILE}: no SHARED_VERSION = \"...\" string")


def marker(version: str, body: str, blk: Block) -> str:
    return (f"{blk.begin} (generated from {blk.source.as_posix()} by {GENERATOR}; do not edit)"
            f" SHARED_VERSION={version} sha256={sha256(body)} ---")


def generated(source: str, target: str, version: str, blk: Block) -> str:
    """`target` with `blk` replaced by the source's block under a fresh marker."""
    body = body_of(source, str(blk.source), blk)
    a, _b, d = block(target, str(TARGET), blk)
    return target[:a] + marker(version, body, blk) + "\n" + body + blk.end + target[d:]


def byte_problems(source: str, target: str, version: str, blk: Block) -> list[str]:
    """Why the inlined copy of `blk` is not the generated one (empty: byte parity)."""
    body = body_of(source, str(blk.source), blk)
    a, b, d = block(target, str(TARGET), blk)
    line, got = target[a:b - 1], target[b:d - len(blk.end)]
    out = []
    where = f"{TARGET} ({blk.name} block)"
    m = blk.marker_rx.fullmatch(line)
    if not m:
        out.append(f"{where}: the BEGIN marker is not a generated one (SHARED_VERSION and sha256 missing)")
    else:
        if m["version"] != version:
            out.append(f"{where}: the marker says SHARED_VERSION={m['version']}, {VERSION_FILE} says {version}")
        if m["sha"] != sha256(body):
            out.append(f"{where}: the marker's sha256 is not the sha256 of the block in {blk.source}")
        if sha256(got) != m["sha"]:
            out.append(f"{where}: the inlined block does not hash to its marker's sha256 (edited by hand?)")
        if line != marker(version, body, blk):
            out.append(f"{where}: the BEGIN marker line is not the generated one")
    if got != body:
        out.append(f"{where}: the inlined block differs from {blk.source}")
    return out


# --- behavioural parity ---------------------------------------------------------------------------

def load(path: Path, name: str) -> types.ModuleType:
    """A fresh, private copy of the module at `path` (never the one in sys.modules)."""
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def block_names(body: str) -> list[str]:
    """The top-level names the shared block binds (assignments, defs, classes, imports)."""
    names: list[str] = []
    for node in ast.parse(body).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names += [a.asname or a.name.split(".")[0] for a in node.names]
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            for t in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                names += [n.id for n in ast.walk(t) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)]
    return list(dict.fromkeys(names))


def _code_fp(co: types.CodeType) -> tuple:
    return ("code", co.co_name, co.co_code, co.co_names, co.co_varnames, co.co_freevars, co.co_flags,
            tuple(_code_fp(c) if isinstance(c, types.CodeType) else _fp(c) for c in co.co_consts))


def _fp(obj, depth: int = 0):
    """A comparable fingerprint of a value: equal for the same value built by either copy of the block."""
    if depth > 12:
        return ("deep",)
    d = depth + 1
    if obj is None or isinstance(obj, (bool, int, float, complex, str, bytes)):
        return obj
    if isinstance(obj, types.FunctionType):
        cells = tuple(_fp(c.cell_contents, d) for c in obj.__closure__ or ())
        return ("fn", obj.__qualname__, _code_fp(obj.__code__), _fp(obj.__defaults__, d),
                _fp(obj.__kwdefaults__, d), cells)
    if hasattr(obj, "__wrapped__") and callable(obj):        # functools.lru_cache and friends
        return ("wrapped", type(obj).__name__, _fp(obj.__wrapped__, d))
    if type(obj).__name__ == "_LazyPattern" and hasattr(obj, "_get"):
        obj = obj._get()
    if isinstance(obj, re.Pattern):
        return ("re", obj.pattern, obj.flags)
    if isinstance(obj, types.ModuleType):
        return ("module", obj.__name__)
    if isinstance(obj, type):                                # its name, bases and own members
        skip = ("__module__", "__dict__", "__weakref__", "__doc__")
        own = tuple((k, _fp(v, d)) for k, v in vars(obj).items()
                    if k not in skip and not isinstance(v, types.MemberDescriptorType))
        return ("type", obj.__qualname__, tuple(b.__qualname__ for b in obj.__bases__), own)
    if isinstance(obj, dict):
        return ("dict", tuple((_fp(k, d), _fp(v, d)) for k, v in obj.items()))
    if isinstance(obj, (list, tuple)):
        return (type(obj).__name__, tuple(_fp(v, d) for v in obj))
    if isinstance(obj, (set, frozenset)):
        return (type(obj).__name__, tuple(sorted(repr(_fp(v, d)) for v in obj)))
    if hasattr(obj, "func") and hasattr(obj, "args"):        # functools.partial
        return ("partial", _fp(obj.func, d), _fp(obj.args, d), _fp(getattr(obj, "keywords", {}), d))
    return ("object", type(obj).__qualname__)     # a lock, a state object: the same kind only (module names differ)


def binding_problems(cli: types.ModuleType, shared: types.ModuleType, names: list[str]) -> list[str]:
    """Every name the block binds has the same value in both loaded copies (catches a rebinding after END)."""
    out = []
    for n in names:
        if not hasattr(cli, n) or not hasattr(shared, n):
            out.append(f"{n}: missing in the {'CLI' if not hasattr(cli, n) else 'shared module'}")
        elif _fp(getattr(cli, n)) != _fp(getattr(shared, n)):
            out.append(f"{n}: the CLI's value is not the shared module's (rebound in {TARGET}?)")
    return out


def free_globals(body: str) -> set[str]:
    """Builtin names the block's code reads (`len`, `min`, ...) and does not bind itself."""
    bound = set(block_names(body))
    out: set[str] = set()

    def walk(tab):
        for sym in tab.get_symbols():
            if sym.is_referenced() and (sym.is_global() or (tab.get_type() == "module" and not sym.is_assigned()
                                                             and not sym.is_imported())):
                out.add(sym.get_name())
        for child in tab.get_children():
            walk(child)
    walk(symtable.symtable(body, "block", "exec"))
    return (out - bound) & set(dir(builtins))


def shadow_problems(cli: types.ModuleType, shared: types.ModuleType, body: str) -> list[str]:
    """A name the block reads from builtins must not be rebound at the top of the CLI (after END, say)."""
    out = []
    for n in sorted(free_globals(body)):
        if n in vars(cli) and _fp(vars(cli)[n]) != _fp(vars(shared).get(n, getattr(builtins, n, None))):
            out.append(f"{n}: the CLI binds a name the shared block reads from builtins")
    return out


def _spans(rules, s: str):
    out = []
    for rule in rules:
        name, pat, check = rule[0], rule[1], rule[2]
        out.append((name, [check(m) if check else m.span() for m in pat.finditer(s)]))
    return out


# --- the scrub block: every entry point a consumer calls, on one line (rule lists built once per module) ---
SCRUB_PROBES = (
    ("sr_rules(raw_json=False)", lambda m, s: _spans(m.sr_rules(False), s)),
    ("sr_rules(raw_json=True)", lambda m, s: _spans(m.sr_rules(True), s)),
    ("sr_extra_rules(raw_json=False)",
     lambda m, s: _spans(m.sr_extra_rules(False, ("example.com",), r"example\.org"), s)),
    ("sr_extra_rules(raw_json=True)",
     lambda m, s: _spans(m.sr_extra_rules(True, ("example.com",), r"example\.org"), s)),
    ("sr_escaped_views", lambda m, s: m.sr_escaped_views(s)),
    ("sr_jwt_wrapped_spans", lambda m, s: (m.sr_jwt_wrapped_spans(s), m.sr_jwt_wrapped_spans(s, True))),
    ("sr_binary_spans", lambda m, s: m.sr_binary_spans(s)),
    ("sr_pem_opens", lambda m, s: m.sr_pem_opens(s)),
    ("sr_pem_raw_line", lambda m, s: _pem_lines(m, s)),
    ("sr_pem_list_redact", lambda m, s: m.sr_pem_list_redact(s)),
    ("sr_pem_concat_spans", lambda m, s: m.sr_pem_concat_spans(s)),
    ("sr_pem_orphan_spans", lambda m, s: m.sr_pem_orphan_spans(s)),
)


def _pem_lines(mod, s: str):
    """The lines of `s` through one key carry, as the CLI and the server walk raw lines, and the carry left."""
    carry = mod.SrPemCarry()
    out = [mod.sr_pem_raw_line(ln, carry) for ln in s.split("\n")]
    return out, _fp({k: getattr(carry, k, None) for k in type(carry).__slots__})


def _run(probe, mod, s):
    try:
        return probe(mod, s)
    except Exception as e:                                   # the same failure on both sides is parity too
        return ("raised", type(e).__name__)


# Lines that reach most rule kinds. Token-shaped values are built from parts, never real keys.
_Z = "Z9" * 20
SEEDS = (
    "ghp_" + "Z" * 36, "github_pat_" + "Ab1" * 20, "sk-" + "proj-" + _Z, "AKIA" + "Q" * 16, "xoxb-" + "1" * 12 + "-ab",
    "AIza" + "B" * 35, "ya29." + "c" * 40, "a4sx_mcl_" + "d" * 30, "a4sx_rt_" + "e" * 48, "tok_" + _Z,
    "Authorization: Bearer " + _Z, "Authorization: Basic " + "dXNlcjpwYXNzd29yZDEyMw==", "bearer " + _Z,
    "password=hunter2xyz", 'DB_PASSWORD = "S3cr3t-v4lue!"', '{"api_key": "' + _Z + '"}', "token: " + _Z,
    "curl -u node:s3cretpass https://h.example.org/x", "mysql -u root -pS3cretPw db", "https://user:pw123@host.io/",
    "https://" + "a1" * 10 + "@github.com/o/r.git", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ." + "s" * 43,
    "eyJhbGciOiJIUzI1NiJ9.\neyJzdWIiOiIxMjMifQ.\n" + "s" * 43,
    "-----BEGIN RSA PRIVATE KEY-----\nMIIE" + "q" * 64 + "\n-----END RSA PRIVATE KEY-----",
    "['-----BEGIN PRIVATE KEY-----', 'MIIE" + "r" * 40 + "', '-----END PRIVATE KEY-----']",
    '"-----BEGIN EC PRIVATE KEY-----\\n" + "MHc' + "t" * 40 + '"', "MIIE" + "u" * 40 + "\n-----END PRIVATE KEY-----",
    "mail bob.smith@example.net or 10.1.2.3 and fe80::1 and 00:1a:2b:3c:4d:5e", "/home/alice/.ssh/id_rsa",
    "C:\\Users\\Bob\\Documents\\x.txt", "/Users/carol/work and %2FUsers%2Fdan", "srv1.example.com:8080 vs example.com",
    "https://docs.google.com/spreadsheets/d/" + "1" * 44 + "/edit", '{"t": "{\\"secret\\": \\"' + _Z + '\\"}"}',
    "data:image/png;base64," + "iVBORw0KGgo" * 8, "\\u0067hp_" + "Y" * 36, "max_token=4096 input_tokens: 12",
    "the password is set in the vault", "",
    # one line per rule that the lines above never reach (each rule of sr_rules matches some line: a test pins it)
    "[REDACTED]Zq9Lm2Xp8Rt4", 'Authorization: Digest username="bob", realm="x", nonce="abc123", response="66'
    + "29fae49393a05397450978507c4ef1" + '"', "X-Amz-Signature=" + "fe5f80f77d5fa3be" * 4,
    "password = 'Zq9 Lm2Xp8Rt4Vb6N'", "smbclient -U bob%Hunter2Zebra99 //h/s", "mysql --password=Hunter2Zebra99",
    "pass=Hunter2Zebra99", ": ${API_KEY:=Hunter2Zebra99}",
    "MY_APP_AUTH=a1b2c3d4e5f60718293a4b5c6d7e8f90", "tool --api-cred a1b2c3d4e5f60718293a4b5c6d7e8f90",
)
# Long lines (3-5 KB): long values, runs and keys reach the size-bounded paths of the rules and walkers.
LONG = (
    '{"api_key": "' + "Zq9Lm2Xp8Rt4Vb6N" * 250 + '"}',
    "data:application/octet-stream;base64," + "iVBORw0KGgoAAAANSUhEUg" * 200,
    "-----BEGIN RSA PRIVATE KEY-----\n" + ("MIIE" + "q" * 60 + "\n") * 60 + "-----END RSA PRIVATE KEY-----",
    "password=" + "Hunter2Zebra" * 350,
    " ".join(SEEDS)[:4500],
    json.dumps({"c": " ".join(SEEDS)})[:5000],
)


def scrub_corpus(n: int = 200, seed: int = 813) -> list[str]:
    """The seeds, their raw-JSONL forms, and `n` seeded mixtures (joined, wrapped, escaped, cut)."""
    R = random.Random(seed)
    lines = list(SEEDS) + [json.dumps({"c": s}) for s in SEEDS] + list(LONG)
    seps = [" ", "\n", "_", "-", "=", ":", '"', "\\", "/", "%20", ""]
    for _ in range(n):
        s = R.choice(seps).join(R.sample(SEEDS, R.randint(1, 3)))
        r = R.random()
        if r < 0.3:
            s = json.dumps({"c": s})
        elif r < 0.45:
            s = json.dumps({"c": json.dumps({"d": s})})
        if R.random() < 0.3 and s:
            i, j = sorted(R.randrange(len(s) + 1) for _ in range(2))
            s = s[:i] + R.choice(seps) + s[j:]
        lines.append(s)
    return lines


# --- the harness presets block: the allow-lists and patterns both copies gate on ------------------

def _is_pattern(v) -> bool:
    return isinstance(v, re.Pattern) or (type(v).__name__ == "_LazyPattern" and hasattr(v, "_get"))


def _preset_pattern_names(mod) -> list[str]:
    return sorted(n for n, v in vars(mod).items() if _is_pattern(v) and n.startswith(("_HENV_", "_HARNESS_")))


def _preset_lookup(mod, s: str):
    """What the allow-lists say about `s` as an env key, a preset flag, a `-c` key and a tier name."""
    env = {h: mod.HARNESS_ENV_ALLOW[h].get(s) for h in sorted(mod.HARNESS_ENV_ALLOW)}
    flags = {h: (s in a["bare"], a["valued"].get(s), a["config"].get(s)) for h, a in sorted(mod.HARNESS_FLAG_ALLOW.items())}
    return env, flags, mod._HENV_TIER.get(s), s in mod._HARNESS_EFFORT, s in mod._HARNESS_EFFORT_FLAG


PRESET_PROBES = (
    ("allow-list lookup", _preset_lookup),
    ("patterns (fullmatch, search)", lambda m, s: [(n, bool(getattr(m, n).fullmatch(s)), bool(getattr(m, n).search(s)))
                                                   for n in _preset_pattern_names(m)]),
    ("note filter", lambda m, s: m._HENV_NOTE_BAD.sub(" ", s)),
    ("harnesses and stars", lambda m, s: (sorted(m.HARNESS_ENV_ALLOW), sorted(m.HARNESS_FLAG_ALLOW),
                                          s.count("*") <= m._HENV_MAX_STARS)),
)


def preset_corpus(shared: types.ModuleType | None = None, n: int = 300, seed: int = 2081) -> list[str]:
    """Every name the tables of `shared` know, refused names, ids, patterns, every character class the filters
    draw from, the length bounds, and `n` seeded strings over the charsets the patterns use."""
    shared = shared or load(REPO / PRESETS.source, "_a4sx_shared_presets_corpus")
    known = [k for h in shared.HARNESS_ENV_ALLOW.values() for k in h]
    for a in shared.HARNESS_FLAG_ALLOW.values():
        known += list(a["bare"]) + list(a["valued"]) + list(a["config"])
        known += [v for spec in list(a["valued"].values()) + list(a["config"].values())
                  if spec[0] == "enum" for v in spec[1]]
    known += list(shared._HENV_TIER) + shared._HARNESS_EFFORT + list(shared.HARNESS_ENV_ALLOW)
    lines = known + [k.lower() for k in known] + [k + "_X" for k in known] + [
        "PATH", "HOME", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "NODE_OPTIONS", "HTTPS_PROXY", "http_proxy",
        "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "CODEX_HOME", "GIT_SSH_COMMAND", "MY_SECRET",
        "DB_PASSWORD", "AWS_REGION", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_USE_BEDROCK", "SSL_CERT_FILE", "IS_SANDBOX",
        "claude-opus-4-5", "claude-sonnet-4-5[1m]", "gpt-5.1-codex", "org/model:tag@rev+x", "*opus*", "claude-*-4*",
        "*", "**", "a*b*c*d*e*f", "fleet-op", "team.route~1+x", "op/with/slash", "preset-1", "Preset_1", "a.b-c_d",
        "", " ", "-", "_", "1", "--verbose", "--effort", "-c", "--config", "x" * 64, "x" * 65, "x" * 128, "x" * 129,
        "9" * 10, "9" * 11, "line\nbreak", "tab\there",
        # flags and `-c` keys a preset must never add
        "--dangerously-skip-permissions", "--dangerously-bypass-approvals-and-sandbox", "--yolo", "--model",
        "--settings", "--mcp-config", "--add-dir", "--permission-mode", "--append-system-prompt", "sandbox_mode",
        "approval_policy", "model_provider", "shell_environment_policy", "model_providers", "profile",
    ]
    lines += [chr(cp) for cp in list(range(0, 0x80)) + list(range(0x80, 0xa1)) + [0x61c, 0x2028, 0x202e, 0xfeff]]
    lines += [f"ok {chr(cp)} x" for cp in list(range(0, 0x30)) + list(range(0x7e, 0xa1))
              + list(range(0x600, 0x620)) + list(range(0x2000, 0x2070)) + [0xfeff, 0xfffe]]
    R = random.Random(seed)
    alphabet = "AZaz09_-.:/[]@+*~ \x00\x7f\u202e" + "".join(chr(c) for c in range(0x41, 0x5b))
    for _ in range(n):
        lines.append("".join(R.choice(alphabet) for _ in range(R.randint(1, 140))))
    return lines


SCRUB = Block("scrub", "SCRUB RULES", Path("a4sx_shared") / "scrub_rules.py", SCRUB_PROBES, lambda _m: scrub_corpus())
PRESETS = Block("presets", "HARNESS PRESETS", Path("a4sx_shared") / "harness_presets.py", PRESET_PROBES,
                preset_corpus)
#: every block of a4sx_shared, in the order they sit in cli/amdx.py; a module of a4sx_shared that is not a
#: block's source is refused by tests/test_a4sx_shared_presets.py (no server-only code in the public package)
BLOCKS = (SCRUB, PRESETS)


def behaviour_problems(cli: types.ModuleType, shared: types.ModuleType, lines, limit: int = 5,
                       probes: tuple = SCRUB_PROBES) -> list[str]:
    """Lines on which an entry point of the block gives the CLI a different result (first `limit`)."""
    out = []
    for s in lines:
        for name, probe in probes:
            if _run(probe, cli, s) != _run(probe, shared, s):
                out.append(f"{name} differs on {s[:80]!r}")
                if len(out) >= limit:
                    return out
    return out


def parity_problems(repo: Path, blk: Block, lines=None) -> list[str]:
    source = (repo / blk.source).read_text(encoding="utf-8")
    shared = load(repo / blk.source, f"_a4sx_shared_{blk.name}_check")
    cli = load(repo / TARGET, f"_amdx_{blk.name}_check")
    body = body_of(source, str(blk.source), blk)
    out = binding_problems(cli, shared, block_names(body)) + shadow_problems(cli, shared, body)
    return out + behaviour_problems(cli, shared, blk.corpus(shared) if lines is None else lines, probes=blk.probes)


USAGE = "usage: sync_shared.py [--check] [--repo DIR] [--block NAME]"


def _value(argv: list[str], flag: str) -> str | None:
    i = argv.index(flag) + 1
    if i >= len(argv) or argv[i].startswith("-"):
        raise ValueError(flag)
    return argv[i]


def main(argv: list[str], blocks: tuple = BLOCKS, command: str = GENERATOR) -> int:
    repo = REPO
    try:
        if "--repo" in argv:
            repo = Path(_value(argv, "--repo")).resolve()
        if "--block" in argv:
            want = _value(argv, "--block")
            blocks = tuple(b for b in blocks if b.name == want)
            if not blocks:
                raise ValueError(want)
    except ValueError:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        target = (repo / TARGET).read_text(encoding="utf-8")
        version = shared_version(repo)
        sources = {b.name: (repo / b.source).read_text(encoding="utf-8") for b in blocks}
        if "--check" in argv:
            failed = False
            for b in blocks:
                problems = byte_problems(sources[b.name], target, version, b)
                if not problems:
                    problems = parity_problems(repo, b)
                if problems:
                    failed = True
                    print("\n".join(problems))
                    print(f"{TARGET} is out of date with {b.source}: run python {command}"
                          " (and never edit the block in the CLI by hand)")
            return 1 if failed else 0
        new = target
        for b in blocks:
            new = generated(sources[b.name], new, version, b)
    except (SyncError, OSError) as e:
        print(e)
        return 1
    if new != target:
        (repo / TARGET).write_text(new, encoding="utf-8")
        print(f"updated {TARGET}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
