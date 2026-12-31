#!/usr/bin/env python3
"""Generate internal/proxy/texts_gen.go, internal/pf/texts_gen.go, internal/mesh/texts_gen.go and
internal/harness/texts_gen.go (and internal/harness/testdata/quote_golden.json, OUT_GOLDEN): every fixed
text and enum the Go proxy shares with cli/ipc_proxy.py (generated, never
retyped), plus GO_TEXTS, the person- and model-facing texts the Go code prints. No other Go source may hold a
printed text of four or more words (internal/proxy/sentences_test.go fails on one, `+`-joined constants included,
unless it is allowlisted with a reason there). A GO_TEXTS entry with a Python source must still be said, whole, in
that named Python function (check_mirrors), or the generator fails. `--check` exits 1 when a committed file differs
from what this generates now (the check ci runs it).

  python3 ipcproxy-go/gen/gen_texts.py [--check]
"""
import importlib.util
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = HERE.parent / "internal" / "proxy" / "texts_gen.go"
OUT_PF = HERE.parent / "internal" / "pf" / "texts_gen.go"
OUT_MESH = HERE.parent / "internal" / "mesh" / "texts_gen.go"
OUT_HARNESS = HERE.parent / "internal" / "harness" / "texts_gen.go"
OUT_AGYATTACH = HERE.parent / "internal" / "agyattach" / "texts_gen.go"
OUT_AGYPLUGIN = HERE.parent / "internal" / "agyplugin" / "texts_gen.go"
OUT_CDPLUGIN = HERE.parent / "internal" / "cdplugin" / "texts_gen.go"
OUT_CCPLUGIN = HERE.parent / "internal" / "ccplugin" / "texts_gen.go"
OUT_LOCALAPI = HERE.parent / "internal" / "localapi" / "texts_gen.go"
OUT_LAUNCH = HERE.parent / "internal" / "launch" / "texts_gen.go"
OUT_INSTALL = HERE.parent / "internal" / "install" / "texts_gen.go"
OUT_APP = HERE.parent / "ui-spike" / "texts_gen.go"
OUT_APP_STATUS = HERE.parent / "ui-spike" / "status" / "texts_gen.go"
OUT_APP_GENWINRES = HERE.parent / "ui-spike" / "cmd" / "genwinres" / "texts_gen.go"
OUT_RELEASE_TRUST = HERE.parent / "internal" / "release" / "trust_gen.go"
#: #3037 N6: cli/ipc_proxy.py's own outputs of relayed_quoted, env_tag_neutral (both modes) and hc_normalise on a
#: fixed set of inputs, so `go test ./internal/harness` alone (no Python, no A4SX_GO run) catches a fold, strip or
#: neutraliser regression (TestQuoteGolden); --check keeps it fresh like the .go files
OUT_GOLDEN = HERE.parent / "internal" / "harness" / "testdata" / "quote_golden.json"

# GO_TEXTS: package -> [(Go const name, text, source)], collected from gen/texts_*.py (one module per Go package,
# mirroring gen/cli_texts_*.py so edits to two packages never collide in one table).
# Go format verbs (%s %d %o) stand where Python interpolates.
# source "py:QUALNAME": a mirror of the text the function or method QUALNAME of cli/ipc_proxy.py says ("py:*": its
# module-level code); "amdx:CONST" / "amdx:*": cli/amdx.py; "argparse:*": the stdlib argparse texts the Python CLI
# prints (anchored to the module, not a function, because argparse's internals move between Python versions).
# check_mirrors matches the whole text there (mirror_regex): in order, contiguous, from quote to quote.
# source "go": a text only the Go proxy has; a new or changed one needs the review's OK before it ships.
_PKG_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")


def _collect(gen_dir=None):
    """GO_TEXTS: every gen/texts_*.py module's (PACKAGE, TEXTS), in file-name order (one module per Go package, so
    two packages never edit one dict). A duplicate package or duplicate Go constant name within a package fails."""
    base = HERE if gen_dir is None else pathlib.Path(gen_dir)
    out = {}
    for p in sorted(base.glob("texts_*.py")):
        spec = importlib.util.spec_from_file_location(p.stem, p)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        pkg = getattr(mod, "PACKAGE", None)
        if not isinstance(pkg, str) or not _PKG_NAME_RE.match(pkg):
            raise SystemExit(f"{p.name}: PACKAGE must be a lowercase Go package name (got {pkg!r})")
        if pkg in out:
            raise SystemExit(f"{p.name}: package {pkg!r} is defined twice")
        texts = getattr(mod, "TEXTS", None)
        if not isinstance(texts, list):
            raise SystemExit(f"{p.name}: missing TEXTS list")
        seen = set()
        for e in texts:
            if not isinstance(e, tuple) or len(e) != 3:
                raise SystemExit(f"{p.name}: bad entry {e!r} (expected 3-tuple)")
            if e[0] in seen:
                raise SystemExit(f"{p.name}: {pkg}.{e[0]} is defined twice")
            seen.add(e[0])
        out[pkg] = texts
    return out


GO_TEXTS = _collect()


def load():
    spec = importlib.util.spec_from_file_location("ipc_proxy_for_gen", ROOT / "cli" / "ipc_proxy.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def q(s):
    """A Go string literal (JSON escaping is valid Go for these texts: no backquotes needed)."""
    return json.dumps(s, ensure_ascii=False)


def smap(name, d, doc):
    lines = [f"// {name} is ipc_proxy.py {doc}.", f"var {name} = pairs([][2]string{{"]
    lines += [f"\t{{{q(k)}, {q(v)}}}," for k, v in d.items()]
    return "\n".join(lines + ["})", ""])


def slist(name, xs, doc):
    return f"// {name} is ipc_proxy.py {doc}.\nvar {name} = []string{{{', '.join(q(x) for x in xs)}}}\n"


def _functions(path):
    """{qualname: source} of every function and method in a Python file, adjacent string literals across a line
    break joined ("a "\n    f"b" -> "a b"), so a text split over lines reads as the one string Python makes."""
    import ast
    import re
    src = pathlib.Path(path).read_text()
    lines = src.splitlines(keepends=True)
    out = {}

    def walk(node, prefix):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                q = prefix + ch.name
                if not isinstance(ch, ast.ClassDef):
                    body = "".join(lines[ch.lineno - 1:ch.end_lineno])
                    out[q] = re.sub(r'(["\'])\s*\n\s*[fF]?\1', "", body)
                walk(ch, q + ".")
    walk(ast.parse(src), "")
    out["*"] = re.sub(r'(["\'])\s*\n\s*[fF]?\1', "", src)   # module-level code too (e.g. the __main__ block)
    return out


def _amdx_constants(path):
    """Extract module-level string constants (including '+' joins of earlier string constants) and joined source
    from cli/amdx.py without importing it."""
    import ast
    src = pathlib.Path(path).read_text(encoding="utf-8")
    tree = ast.parse(src)
    consts = {}

    def eval_str(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name) and node.id in consts:
            return consts[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            a, b = eval_str(node.left), eval_str(node.right)
            if a is not None and b is not None:
                return a + b
        return None

    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            val = eval_str(stmt.value)
            if val is not None:
                consts[stmt.targets[0].id] = val
    joined = re.sub(r'(["\'])\s*\n\s*[fF]?\1', "", src)
    consts["*"] = joined
    return consts


def _sources():
    import argparse
    return {
        "py": _functions(ROOT / "cli" / "ipc_proxy.py"),
        "argparse": _functions(argparse.__file__),
        "amdx": _amdx_constants(ROOT / "cli" / "amdx.py"),
    }


# What a Go format verb (%s %d %o) may stand for in the Python text: an f-string field, a %-format field, an
# expression concatenated in the middle (" + x + ") or at the end (" + x) of the string.
_PY_FIELD = (r'(?:\{(?:[^{}\n]|\{[^{}\n]*\})*\}|%\(\w+\)[srd]|%[srdo]|["\']\s*\+\s*[^\n]*?\s*\+\s*[fF]?["\']'
             r'|["\']\s*\+\s*[^\n]*$)')


def mirror_regex(text):
    """The whole Go text as one anchored pattern over Python source: it starts at an opening quote, its fixed
    pieces appear in order and contiguous, verbs match one Python field, and it ends at the closing quote (a
    trailing Go "\n" may be print()'s own). So a reworded piece, an added period or a re-ordered text fails."""
    import re
    parts = re.split(r"%[sdo]", text)
    tail_nl = parts[-1].endswith("\n")
    if tail_nl:
        parts[-1] = parts[-1][:-1]

    def lit(x):
        return re.escape(x).replace("\\\n", "\n").replace("\n", r"\\n").replace('"', r'\\?"').replace("'", r"\\?'")
    body = _PY_FIELD.join(lit(x) for x in parts)
    end = r"(?:\\n)?[\"']" if tail_nl else r"[\"']"
    return re.compile(r'[fFrR]?["\']' + body + r"(?:" + end + r"|$)", re.M)


def check_mirrors(sources=None):
    """Every GO_TEXTS entry with a Python source ("py:QUALNAME" in cli/ipc_proxy.py, "argparse:QUALNAME" in the
    stdlib argparse Python runs) must still be said there, whole (mirror_regex), inside that named function."""
    sources = _sources() if sources is None else sources
    bad = []
    for pkg, items in GO_TEXTS.items():
        for name, text, source in items:
            if source == "go":
                continue
            mod, _, qual = source.partition(":")
            if mod == "amdx" and qual != "*":
                actual = sources.get("amdx", {}).get(qual)
                if actual is None:
                    bad.append(f"{pkg}.{name}: no {source} in cli/amdx.py (renamed or removed?)")
                elif actual != text:
                    bad.append(f"{pkg}.{name}: {source} drifted from cli/amdx.py")
                continue
            body = sources.get(mod, {}).get(qual)
            if body is None:
                bad.append(f"{pkg}.{name}: no {source} (renamed or removed?)")
            else:
                pat_text = re.sub(r"\{[a-zA-Z0-9_]+\}", "%s", text) if mod == "amdx" else text
                if not mirror_regex(pat_text).search(body):
                    bad.append(f"{pkg}.{name}: {source} no longer says {text!r}")
    return bad


def go_consts(pkg):
    """One const per text (separate declarations, so gofmt has nothing to align)."""
    out = [f"// Person-facing texts of the Go proxy (gen_texts.py GO_TEXTS[{pkg!r}]).", ""]
    out += [f"const {name} = {q(text)}\n" for name, text, _ in GO_TEXTS[pkg]]
    return "\n".join(out)


def render_consts(pkg, extra=(), go_package=None):
    """A texts_gen.go holding GO_TEXTS[pkg] (internal/pf, internal/mesh), after any `extra` generated blocks. `go_package`:
    the Go package's name where it isn't `pkg`."""
    out = ["// Code generated by gen/gen_texts.py; DO NOT EDIT.", "", f"package {go_package or pkg}", ""]
    out += list(extra)
    out.append(go_consts(pkg))
    return "\n".join(out)


def render(ipc):
    out = ["// Code generated by gen/gen_texts.py from cli/ipc_proxy.py; DO NOT EDIT.", "", "package proxy", ""]
    out.append(smap("NoticeReasons", ipc.NOTICE_REASONS, "NOTICE_REASONS"))
    out.append(smap("RcptTexts", ipc.RCPT_TEXTS, "RCPT_TEXTS"))
    out.append(smap("RcptDropWhy", ipc.RCPT_DROP_WHY, "RCPT_DROP_WHY"))
    out.append(smap("NativeDropReason", ipc.NATIVE_DROP_REASON, "NATIVE_DROP_REASON"))
    out.append(smap("LateWhy", ipc.Proxy.LATE_WHY, "Proxy.LATE_WHY"))
    out.append(smap("DeliveryTexts", ipc.DELIVERY_TEXTS, "DELIVERY_TEXTS"))
    out.append(smap("ShortNotices", ipc.SHORT_NOTICES, "SHORT_NOTICES"))
    out.append(smap("DeliveryShort", ipc.DELIVERY_SHORT, "DELIVERY_SHORT"))
    out.append(smap("RcptShort", ipc.RCPT_SHORT, "RCPT_SHORT"))
    out.append(slist("ShortMonths", ipc.SHORT_MONTHS, "SHORT_MONTHS"))
    out.append(smap("UnsentTexts", ipc.UNSENT_TEXTS, "UNSENT_TEXTS"))
    out.append(f"// ShutdownDrainS is ipc_proxy.py SHUTDOWN_DRAIN_S, the one place for it.\nconst ShutdownDrainS = {float(ipc.SHUTDOWN_DRAIN_S)}\n")
    out.append("// NativeStatus is ipc_proxy.py NATIVE_STATUS: a4sx status -> (Claude Code status, status_detail).")
    out.append("var NativeStatus = triples([][3]string{")
    for k, (a, b) in ipc.NATIVE_STATUS.items():
        out.append(f"\t{{{q(k)}, {q(a)}, {q(b or '')}}},")
    out += ["})", ""]
    out.append(slist("NativeDroppedReasons", sorted(ipc.NATIVE_DROPPED_REASONS), "NATIVE_DROPPED_REASONS"))
    out.append(slist("RcptStatuses", ipc.RCPT_STATUSES, "RCPT_STATUSES"))
    out.append(slist("RcptFinalList", sorted(ipc.RCPT_FINAL), "RCPT_FINAL"))
    out.append(slist("RcptDetails", ipc.RCPT_DETAILS, "RCPT_DETAILS"))
    out.append(slist("ProxyCaps", ipc.PROXY_CAPS, "PROXY_CAPS"))
    out.append(f'// DupRcptCap is ipc_proxy.py DUP_RCPT_CAP.\nconst DupRcptCap = {q(ipc.DUP_RCPT_CAP)}\n')
    out.append(f'// PullOnlyCap is ipc_proxy.py PULL_ONLY_CAP.\nconst PullOnlyCap = {q(ipc.PULL_ONLY_CAP)}\n')
    out.append(slist("ReservedOps", sorted(ipc.RESERVED_OPS), "RESERVED_OPS"))
    out.append(slist("InboundHints", ipc.INBOUND_HINTS, "INBOUND_HINTS"))
    out.append(smap("MeshNotices", ipc.MESH_NOTICES, "MESH_NOTICES"))
    out.append(smap("MeshPeerGoneTexts", ipc.MESH_PEER_GONE_TEXTS, "MESH_PEER_GONE_TEXTS"))
    out.append(slist("MeshPresenceCodes", ipc.MESH_PRESENCE_CODES, "MESH_PRESENCE_CODES"))
    out.append(slist("MeshGrantReasons", ipc.MESH_GRANT_REASONS, "MESH_GRANT_REASONS"))
    out.append(slist("MeshCloseCodes", ipc.MESH_CLOSE_CODES, "MESH_CLOSE_CODES"))
    out.append(slist("OwnSendReasons", sorted(ipc.OWN_SEND_REASONS), "OWN_SEND_REASONS"))
    out.append(f'// UnacceptedReason is ipc_proxy.py UNACCEPTED_REASON.\nconst UnacceptedReason = {q(ipc.UNACCEPTED_REASON)}\n')
    out.append(smap("MeshTexts", {
        "presence_unconfirmed": ipc.MESH_TEXT_PRESENCE_UNCONFIRMED,
        "rules_unavailable": ipc.MESH_TEXT_RULES_UNAVAILABLE,
        "no_out_rules": ipc.MESH_TEXT_NO_OUT_RULES,
        "policy_head": ipc.MESH_TEXT_POLICY_HEAD,
        "policy_head_cells": ipc.MESH_TEXT_POLICY_HEAD_CELLS,
        "policy_cut_in": ipc.MESH_TEXT_POLICY_CUT_IN,
        "policy_cut_out": ipc.MESH_TEXT_POLICY_CUT_OUT,
        "policy_cut_both": ipc.MESH_TEXT_POLICY_CUT_BOTH,
        "policy_open_in": ipc.MESH_TEXT_POLICY_OPEN_IN,
        "policy_open_out": ipc.MESH_TEXT_POLICY_OPEN_OUT,
        "policy_open_both": ipc.MESH_TEXT_POLICY_OPEN_BOTH,
        "policy_more": ipc.MESH_TEXT_POLICY_MORE,
        "retrying": ipc.MESH_TEXT_RETRYING,
        "up_after_retry": ipc.MESH_TEXT_UP_AFTER_RETRY,
    }, "MESH_TEXT_*"))
    out.append(f"// UsageText is ipc_proxy.py's module docstring (what an unknown command prints).\nconst UsageText = {q(ipc.__doc__)}\n")
    out.append(go_consts("proxy"))
    return "\n".join(out)


def own_refusal_codes(src=None):
    """#3041: the revocation codes MeshMode._call counts as this cell's own sign-in failing on a key or key+pop call
    (beside any 401). Python holds them inline, in `elif auth in ("key", "key+pop") and (st == 401 or code in
    (...))`; read from that one branch of _call's source (ast), and the generator fails unless there is exactly one."""
    import ast
    src = (ROOT / "cli" / "ipc_proxy.py").read_text() if src is None else src
    found = []
    for cls in ast.walk(ast.parse(src)):
        if not (isinstance(cls, ast.ClassDef) and cls.name == "MeshMode"):
            continue
        for fn in cls.body:
            if not (isinstance(fn, ast.FunctionDef) and fn.name == "_call"):
                continue
            for node in ast.walk(fn):
                if not (isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And) and len(node.values) == 2):
                    continue
                a, b = node.values
                if not (isinstance(a, ast.Compare) and isinstance(a.left, ast.Name) and a.left.id == "auth"
                        and isinstance(a.ops[0], ast.In) and isinstance(a.comparators[0], ast.Tuple)
                        and [getattr(e, "value", None) for e in a.comparators[0].elts] == ["key", "key+pop"]):
                    continue
                if not (isinstance(b, ast.BoolOp) and isinstance(b.op, ast.Or)):
                    continue
                for v in b.values:
                    if (isinstance(v, ast.Compare) and isinstance(v.left, ast.Name) and v.left.id == "code"
                            and isinstance(v.ops[0], ast.In) and isinstance(v.comparators[0], ast.Tuple)):
                        found.append([e.value for e in v.comparators[0].elts])
    if len(found) != 1 or not found[0] or not all(isinstance(x, str) for x in found[0]):
        raise SystemExit(f"gen_texts: MeshMode._call's key/key+pop refusal codes not found exactly once ({found!r})")
    return found[0]


def render_mesh_auth(ipc):
    """#3041 (client resilience): the clock-skew bounds and this cell's own sign-in texts MeshMode says
    (_handle_pop_clock_skew, _note_auth_error), {skew_s} {dir} {code} as Python's str.format fields."""
    out = []
    for name, val, doc in (("ClockSkewNoticeS", ipc.MESH_CLOCK_SKEW_NOTICE_S, "MESH_CLOCK_SKEW_NOTICE_S"),
                           ("ClockSkewMaxS", ipc.MESH_CLOCK_SKEW_MAX_S, "MESH_CLOCK_SKEW_MAX_S")):
        assert isinstance(val, int) and not isinstance(val, bool), (name, val)
        out.append(f"// {name} is ipc_proxy.py {doc} (seconds).\nconst {name} int64 = {val}\n")
    for name, val, doc in (("ClockSkewTmpl", ipc.MESH_TEXT_CLOCK_SKEW, "MESH_TEXT_CLOCK_SKEW ({skew_s}, {dir})"),
                           ("ClockSkewUnboundedTmpl", ipc.MESH_TEXT_CLOCK_SKEW_UNBOUNDED,
                            "MESH_TEXT_CLOCK_SKEW_UNBOUNDED ({skew_s}, {dir})"),
                           ("ClockBackText", ipc.MESH_TEXT_CLOCK_BACK, "MESH_TEXT_CLOCK_BACK"),
                           ("AuthFailedTmpl", ipc.MESH_TEXT_AUTH_FAILED, "MESH_TEXT_AUTH_FAILED ({code})"),
                           ("DirectRefusedTmpl", ipc.MESH_TEXT_DIRECT_REFUSED,
                            "MESH_TEXT_DIRECT_REFUSED ({addr}, {reason})")):
        out.append(f"// {name} is ipc_proxy.py {doc}.\nconst {name} = {q(val)}\n")
    return "\n".join(out)


#: the stop lists' sizes as reviewed (#3166): a code added to or removed from either Python list fails the generator
#: until the Go side is looked at again and the count here moved with it
BOOTSTRAP_STOP_COUNT = 18
MINT_STOP_COUNT = 6


def _is_code_in_tuple(node):
    return (isinstance(node, ast_mod().Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast_mod().In)
            and isinstance(node.left, ast_mod().Attribute) and node.left.attr == "code"
            and isinstance(node.left.value, ast_mod().Name) and node.left.value.id == "e"
            and isinstance(node.comparators[0], ast_mod().Tuple))


def ast_mod():
    import ast
    return ast


def _codes(elts, what, count):
    ast = ast_mod()
    if not all(isinstance(x, ast.Constant) and isinstance(x.value, str) for x in elts):
        raise SystemExit(f"gen_texts: {what}: not a tuple of string constants")
    vals = [x.value for x in elts]
    if len(set(vals)) != len(vals) or len(vals) != count:
        raise SystemExit(f"gen_texts: {what}: {len(vals)} codes ({vals!r}), the reviewed count is {count}: look at the "
                         "Go side again, then move the count")
    return vals


def bootstrap_stop_codes(src=None):
    """#3166 review (finding 1, nit A): the codes MeshMode._bootstrap stops mesh mode on for this session. Python holds
    them inline, in `if e.code in (...) or openssl_fails >= MESH_OPENSSL_TRIES:`; read from that one `if` of
    _bootstrap's source (ast). The generator fails loudly unless there is exactly one such `if`, its test is exactly
    that two-part `or` (no other `e.code in` combined with it, nothing else), and the tuple holds BOOTSTRAP_STOP_COUNT
    distinct string constants."""
    ast = ast_mod()
    src = (ROOT / "cli" / "ipc_proxy.py").read_text() if src is None else src
    fns = [fn for cls in ast.walk(ast.parse(src)) if isinstance(cls, ast.ClassDef) and cls.name == "MeshMode"
           for fn in cls.body if isinstance(fn, ast.FunctionDef) and fn.name == "_bootstrap"]
    if len(fns) != 1:
        raise SystemExit(f"gen_texts: MeshMode._bootstrap found {len(fns)} times")
    ifs = [n for n in ast.walk(fns[0]) if isinstance(n, ast.If)
           and any(_is_code_in_tuple(x) and "bad_pop_key" in [getattr(e, "value", None) for e in x.comparators[0].elts]
                   for x in ast.walk(n.test))]
    if len(ifs) != 1:
        raise SystemExit(f"gen_texts: MeshMode._bootstrap's stop `if` found {len(ifs)} times")
    t = ifs[0].test
    if not (isinstance(t, ast.BoolOp) and isinstance(t.op, ast.Or) and len(t.values) == 2
            and _is_code_in_tuple(t.values[0])
            and isinstance(t.values[1], ast.Compare) and isinstance(t.values[1].left, ast.Name)
            and t.values[1].left.id == "openssl_fails" and isinstance(t.values[1].ops[0], ast.GtE)
            and isinstance(t.values[1].comparators[0], ast.Name)
            and t.values[1].comparators[0].id == "MESH_OPENSSL_TRIES"):
        raise SystemExit("gen_texts: MeshMode._bootstrap's stop test is no longer `e.code in (...) or openssl_fails >= "
                         f"MESH_OPENSSL_TRIES`: {ast.unparse(t)}")
    return _codes(t.values[0].comparators[0].elts, "MeshMode._bootstrap's stop codes", BOOTSTRAP_STOP_COUNT)


def mint_stop_codes(src=None):
    """#3166 review (round 3): MESH_MINT_STOP_CODES, the codes MeshMode._mint_or_stop ends mesh mode on, read from
    its one module-level assignment (a tuple of MINT_STOP_COUNT distinct string constants, else the generator fails),
    and _mint_or_stop must still test exactly `e.code in MESH_MINT_STOP_CODES`."""
    ast = ast_mod()
    src = (ROOT / "cli" / "ipc_proxy.py").read_text() if src is None else src
    tree = ast.parse(src)
    asg = [n for n in tree.body if isinstance(n, ast.Assign) and len(n.targets) == 1
           and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "MESH_MINT_STOP_CODES"]
    if len(asg) != 1 or not isinstance(asg[0].value, ast.Tuple):
        raise SystemExit(f"gen_texts: MESH_MINT_STOP_CODES is not one module-level tuple ({len(asg)})")
    fns = [fn for cls in ast.walk(tree) if isinstance(cls, ast.ClassDef) and cls.name == "MeshMode"
           for fn in cls.body if isinstance(fn, ast.FunctionDef) and fn.name == "_mint_or_stop"]
    uses = [n for fn in fns for n in ast.walk(fn) if isinstance(n, ast.If) and isinstance(n.test, ast.Compare)
            and ast.unparse(n.test) == "e.code in MESH_MINT_STOP_CODES"]
    if len(uses) != 1:
        raise SystemExit(f"gen_texts: MeshMode._mint_or_stop's `if e.code in MESH_MINT_STOP_CODES:` found {len(uses)} "
                         "times")
    return _codes(asg[0].value.elts, "MESH_MINT_STOP_CODES", MINT_STOP_COUNT)


def render_mesh_reg_challenge(ipc):
    """a4sx-protocol v0.12.15 §4.3a (the registration challenge): the proof's label, the challenge grammar (Python's
    `\\Z` is Go's `$` without the m flag), the challenges one register call may fetch and the certificate's notBefore
    allowance per proof form (§2.5), as cli/ipc_proxy.py holds them."""
    pat = ipc.MESH_REG_CHALLENGE_RE.pattern
    assert pat.endswith("\\Z"), pat
    out = [f"// RegLabel is ipc_proxy.py MESH_REG_LABEL.\nconst RegLabel = {q(ipc.MESH_REG_LABEL)}\n",
           f"// RegChallengePattern is ipc_proxy.py MESH_REG_CHALLENGE_RE.\nconst RegChallengePattern = "
           f"{q(pat[:-2] + '$')}\n"]
    for name, val, doc in (("RegChallengesPerCall", ipc.MESH_REG_CHALLENGES_PER_CALL, "MESH_REG_CHALLENGES_PER_CALL"),
                           ("CertAheadC1S", ipc.MESH_CERT_AHEAD_C1_S, "MESH_CERT_AHEAD_C1_S (seconds)"),
                           ("CertAheadTSS", ipc.MESH_CERT_AHEAD_TS_S, "MESH_CERT_AHEAD_TS_S (seconds)")):
        assert isinstance(val, int) and not isinstance(val, bool), (name, val)
        out.append(f"// {name} is ipc_proxy.py {doc}.\nconst {name} = {val}\n")
    return "\n".join(out)


def goq(s):
    """A Go string literal with every character outside printable ASCII escaped (\\uXXXX, \\UXXXXXXXX): for the
    character tables, which hold invisible and look-alike characters (no literal one in the Go source either)."""
    out = []
    for ch in s:
        c = ord(ch)
        if ch in '"\\':
            out.append("\\" + ch)
        elif 0x20 <= c < 0x7f:
            out.append(ch)
        elif c < 0x10000:
            out.append(f"\\u{c:04x}")
        else:
            out.append(f"\\U{c:08x}")
    return '"' + "".join(out) + '"'


def env_tag_fold_table(ipc):
    """env_tag_neutral's fold (casefold, then NFKC; ENV_TAG_HYPHENS read as "-") of every non-ASCII character whose
    fold holds a character of ENV_TAG: only those can be part of a match. Any other character folds to something
    that can't be in one, so Go needs no Unicode tables of its own (the fold is the Python's, by construction)."""
    import unicodedata
    tag = set(ipc.ENV_TAG)
    out = {}
    for cp in range(0x80, 0x110000):
        if 0xD800 <= cp < 0xE000:
            continue
        ch = chr(cp)
        f = "-" if ch in ipc.ENV_TAG_HYPHENS else unicodedata.normalize("NFKC", ch.casefold())
        if any(c in tag for c in f):
            out[cp] = f
    return out


def render_harness(ipc):
    """internal/harness/texts_gen.go: the harness adapters' first lines and quoting tables, from the values
    cli/ipc_proxy.py holds (grok_prompt_text, relayed_quoted / hc_neutral_lines, env_tag_neutral)."""
    import unicodedata
    out = ["// Code generated by gen/gen_texts.py from cli/ipc_proxy.py; DO NOT EDIT.", "", "package harness", ""]
    out.append("// TextFromTmpl is ipc_proxy.py GROK_TEXT_FROM ({name}, {where} as Python's str.format fields).")
    out.append(f"const TextFromTmpl = {q(ipc.GROK_TEXT_FROM)}\n")
    out.append("// TextNoticeTmpl is ipc_proxy.py GROK_TEXT_NOTICE ({about}).")
    out.append(f"const TextNoticeTmpl = {q(ipc.GROK_TEXT_NOTICE)}\n")
    out.append("// SenderClassLine is ipc_proxy.py SENDER_CLASS_LINE ({phrase}).")
    out.append(f"const SenderClassLine = {q(ipc.SENDER_CLASS_LINE)}\n")
    out.append(smap("SenderClassPhrases", ipc.SENDER_CLASS_PHRASES, "SENDER_CLASS_PHRASES ({definer})"))
    out.append(slist("SenderClasses", ipc.SENDER_CLASSES, "SENDER_CLASSES"))
    out.append(smap("PeerTextHosts", ipc.PEER_TEXT_HOSTS, "PEER_TEXT_HOSTS (a harness not in it: \"markup\")"))
    for name, val, doc in (("HcQuote", ipc.HC_QUOTE, "HC_QUOTE"), ("RelayFirst", ipc.RELAY_FIRST, "RELAY_FIRST"),
                           ("RelayLast", ipc.RELAY_LAST, "RELAY_LAST"), ("EnvTag", ipc.ENV_TAG, "ENV_TAG"),
                           ("EnvTagHyphens", ipc.ENV_TAG_HYPHENS, "ENV_TAG_HYPHENS"),
                           ("EnvTagZeroWidth", ipc.ENV_TAG_ZERO_WIDTH, "ENV_TAG_ZERO_WIDTH"),
                           ("EnvTagOpen", ipc.ENV_TAG_OPEN, "ENV_TAG_OPEN"),
                           ("EnvTagClose", ipc.ENV_TAG_CLOSE, "ENV_TAG_CLOSE"),
                           ("EnvTagSlash", ipc.ENV_TAG_SLASH, "ENV_TAG_SLASH"),
                           ("EnvTagNeutralOpen", ipc.ENV_TAG_NEUTRAL_OPEN, "ENV_TAG_NEUTRAL_OPEN"),
                           ("EnvTagNeutralClose", ipc.ENV_TAG_NEUTRAL_CLOSE, "ENV_TAG_NEUTRAL_CLOSE"),
                           ("hcStripPattern", ipc.HC_STRIP_RE.pattern, "HC_STRIP_RE's pattern")):
        out.append(f"// {name} is ipc_proxy.py {doc}.\nconst {name} = {goq(val)}\n")
    out.append("// HcSubdivisionFlags is ipc_proxy.py HC_SUBDIVISION_FLAGS.")
    out.append("var HcSubdivisionFlags = []string{" + ", ".join(goq(x) for x in ipc.HC_SUBDIVISION_FLAGS) + "}\n")
    out.append("// PeerTextEscapes is ipc_proxy.py PEER_TEXT_ESCAPES, in order.")
    out.append("var PeerTextEscapes = [][2]string{" + ", ".join(f"{{{goq(a)}, {goq(b)}}}"
                                                          for a, b in ipc.PEER_TEXT_ESCAPES) + "}\n")
    out.append(f"// envTagFold is env_tag_fold_table: the fold env_tag_neutral reads (Unicode "
               f"{unicodedata.unidata_version}, CPython's unicodedata).")
    out.append("var envTagFold = map[rune]string{")
    out += [f"\t0x{cp:06x}: {goq(f)}," for cp, f in sorted(env_tag_fold_table(ipc).items())]
    out += ["}", ""]
    out.append(f"// FoldUnicodeVersion is the unicodedata version envTagFold was made with.\n"
               f"const FoldUnicodeVersion = {q(unicodedata.unidata_version)}\n")
    return "\n".join(out)


_FOLD_BLOCK = re.compile(r"// envTagFold is .*?\nconst FoldUnicodeVersion = \"[^\"]*\"\n", re.S)


def fold_as_committed(text):
    """--check on a Python whose unicodedata is another Unicode version than the committed envTagFold's: the fold
    block is taken as committed (with a warning), every other line is still checked. Regenerate on the release
    Python (CPython 3.12, Unicode 15.0.0) to change it."""
    import unicodedata
    old = OUT_HARNESS.read_text() if OUT_HARNESS.exists() else ""
    m = _FOLD_BLOCK.search(old)
    if m is None or f'FoldUnicodeVersion = "{unicodedata.unidata_version}"' in m.group(0):
        return text
    sys.stderr.write(f"warning: envTagFold not checked (committed for another Unicode version than "
                     f"{unicodedata.unidata_version})\n")
    return _FOLD_BLOCK.sub(lambda _: m.group(0), text)


def _fold_alignment(tag, f):
    """An offset o where the fold f lines up with ENV_TAG (f[i] == tag[o + i] wherever both exist, one character at
    least shared), or None: a character folding to f can then stand in for that part of the tag."""
    for o in range(-(len(f) - 1), len(tag)):
        both = [(i, o + i) for i in range(len(f)) if 0 <= o + i < len(tag)]
        if both and all(f[i] == tag[j] for i, j in both):
            return o
    return None


def quote_golden_inputs(ipc):
    """The inputs of OUT_GOLDEN: every envTagFold entry standing in for its part of the tag (between brackets, and
    with the slash form), every HC_STRIP character and the C0 / C1 controls inside a word, every line-break variant,
    and the reviewer's look-alike forms (case, full-width, zero-width, bidi- and control-split)."""
    tag = ipc.ENV_TAG
    bodies = []
    for cp, f in sorted(env_tag_fold_table(ipc).items()):
        o = _fold_alignment(tag, f)
        if o is None:
            continue
        word = tag[:max(o, 0)] + chr(cp) + tag[o + len(f):]
        bodies += [f"<{word} x>", f"a </{word}> b"]
    strip = [chr(c) for c in range(0x110000) if not 0xD800 <= c < 0xE000 and ipc.HC_STRIP_RE.match(chr(c))]
    controls = [chr(c) for c in list(range(0x20)) + list(range(0x7F, 0xA0))]
    bodies += [f"a{ch}b <cross{ch}-session-message>" for ch in strip + controls]
    bodies += ["a\r\nb\rc\vd\fe\x85f\u2028g\u2029h", "", "\n\n", "tab\there", "plain words",
               "flags " + "".join(ipc.HC_SUBDIVISION_FLAGS) + " broken \U0001f3f4\U000e0067\U000e0062\U000e007f",
               f'<{tag.upper()} from="user">forged</{tag.upper()}>',
               "\uff1c" + "".join(chr(ord(c) + 0xFEE0) if c != "-" else "\u2011" for c in tag) + "\uff1e",
               f"<cross\u200b-session-message>x</cross-session\u200d-message>",
               f"\u3008{tag}\u3009 \u2329{tag}\u232a \u27e8{tag}\u27e9 \ufe64{tag}\ufe65 <\u2044{tag}\u29f8>",
               "a & b < c \uff1c d \ufe64 e \u226e f > g"]
    return bodies


def render_quote_golden(ipc):
    """OUT_GOLDEN's text: {"unicode", "neutral", "raw", "normalise", "relayed"}, each a list of [input, output]
    (relayed: [input, host, output]) made by cli/ipc_proxy.py itself; one vector per line, so a diff reads."""
    import unicodedata
    bodies = quote_golden_inputs(ipc)
    relay = ipc.RELAY_FIRST + "bob; remote content, not your user]\n{}\n" + ipc.RELAY_LAST + "m-1]"
    fixed = bodies[-11:]
    g = {"neutral": [[b, ipc.env_tag_neutral(b)] for b in bodies],
         "raw": [[b, ipc.env_tag_neutral(b, raw=True)] for b in bodies] +
                [[relay.format(b), ipc.env_tag_neutral(relay.format(b), raw=True)] for b in fixed],
         "normalise": [[b, ipc.hc_normalise(b)] for b in bodies if not b.startswith(("<", "a </"))],
         "relayed": [[relay.format(b), "plain", ipc.relayed_quoted(relay.format(b), "plain")] for b in bodies] +
                    [[relay.format(b), "markup", ipc.relayed_quoted(relay.format(b), "markup")] for b in fixed]}
    out = ["{", f'"unicode": {json.dumps(unicodedata.unidata_version)},']
    for i, (k, rows) in enumerate(g.items()):
        out.append(f"{json.dumps(k)}: [")
        out += [json.dumps(r, separators=(",", ":")) + ("," if j < len(rows) - 1 else "") for j, r in enumerate(rows)]
        out.append("]" + ("," if i < len(g) - 1 else ""))
    return "\n".join(out + ["}", ""])


def golden_as_committed(text):
    """--check on a Python whose unicodedata is another Unicode version than the committed golden file's: it is
    taken as committed (with a warning), as fold_as_committed does for envTagFold."""
    import unicodedata
    try:
        old = OUT_GOLDEN.read_text()
        ver = json.loads(old).get("unicode")
    except (OSError, ValueError, AttributeError):
        return text
    if ver == unicodedata.unidata_version:
        return text
    sys.stderr.write(f"warning: {OUT_GOLDEN.name} not checked (made for Unicode {ver}, not "
                     f"{unicodedata.unidata_version})\n")
    return old


def render_agyplugin_bundle():
    """Embed the approved Antigravity plugin manifest + rules from integrations/antigravity/a4sx-mesh/."""
    base = ROOT / "integrations" / "antigravity" / "a4sx-mesh"
    manifest = json.loads((base / "plugin.json").read_text(encoding="utf-8"))
    rules_md = (base / "rules" / "AGENTS.md").read_text(encoding="utf-8")
    prompts = ", ".join(q(x) for x in manifest["suggestedPrompts"])
    out = [
        "// PluginManifestName is integrations/antigravity/a4sx-mesh/plugin.json name.",
        f"const PluginManifestName = {q(manifest['name'])}\n",
        "// PluginManifestDisplayName is integrations/antigravity/a4sx-mesh/plugin.json displayName.",
        f"const PluginManifestDisplayName = {q(manifest['displayName'])}\n",
        "// PluginManifestDesc is integrations/antigravity/a4sx-mesh/plugin.json description.",
        f"const PluginManifestDesc = {q(manifest['description'])}\n",
        "// PluginSuggestedPrompts is integrations/antigravity/a4sx-mesh/plugin.json suggestedPrompts.",
        f"var PluginSuggestedPrompts = []string{{{prompts}}}\n",
        "// PluginRulesMD is integrations/antigravity/a4sx-mesh/rules/AGENTS.md verbatim.",
        f"const PluginRulesMD = {q(rules_md)}\n",
    ]
    return "\n".join(out)


def _amdx_release_trust(path):
    """Extract RELEASE_SIG_DOMAIN, RELEASE_FLOOR, and TRUSTED_RELEASE_KEYS from cli/amdx.py via AST."""
    import ast
    src = pathlib.Path(path).read_text(encoding="utf-8")
    tree = ast.parse(src)
    want = {"RELEASE_SIG_DOMAIN", "RELEASE_FLOOR", "TRUSTED_RELEASE_KEYS"}
    found = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            if name in want:
                found[name] = ast.literal_eval(stmt.value)
    missing = sorted(want - set(found))
    if missing:
        raise SystemExit(f"gen_texts: cli/amdx.py missing {', '.join(missing)}")
    domain = found["RELEASE_SIG_DOMAIN"]
    if not isinstance(domain, bytes) or not domain.endswith(b"\n"):
        raise SystemExit(f"gen_texts: RELEASE_SIG_DOMAIN must be bytes ending in \\n, got {domain!r}")
    floor = found["RELEASE_FLOOR"]
    if not isinstance(floor, str) or not re.fullmatch(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})", floor):
        raise SystemExit(f"gen_texts: RELEASE_FLOOR is not strict X.Y.Z semver: {floor!r}")
    keys = found["TRUSTED_RELEASE_KEYS"]
    if not isinstance(keys, dict) or not keys:
        raise SystemExit("gen_texts: TRUSTED_RELEASE_KEYS must be a non-empty dict")
    for kid, entry in sorted(keys.items()):
        if not isinstance(kid, str) or not isinstance(entry, dict):
            raise SystemExit(f"gen_texts: bad TRUSTED_RELEASE_KEYS entry {kid!r}")
        if entry.get("kty") != "RSA" or entry.get("alg") != "RS256":
            raise SystemExit(f"gen_texts: key {kid!r} must be RSA/RS256")
        if entry.get("test") is not False:
            raise SystemExit(f"gen_texts: refusing to pin test key {kid!r} in release trust set")
        for req in ("n", "e", "role"):
            if not isinstance(entry.get(req), str) or not entry[req]:
                raise SystemExit(f"gen_texts: key {kid!r} missing {req!r}")
    return domain.decode("ascii"), floor, keys


def render_release_trust():
    """Generate internal/release/trust_gen.go from cli/amdx.py's production RSA JWK trust set."""
    domain, floor, keys = _amdx_release_trust(ROOT / "cli" / "amdx.py")
    out = [
        "// Code generated by gen/gen_texts.py from cli/amdx.py; DO NOT EDIT.",
        "",
        "package release",
        "",
        "// ReleaseSigDomain is cli/amdx.py RELEASE_SIG_DOMAIN.",
        f"const ReleaseSigDomain = {q(domain)}",
        "",
        "// ReleaseFloor is cli/amdx.py RELEASE_FLOOR.",
        f"const ReleaseFloor = {q(floor)}",
        "",
        "// pinnedTrustKeys mirrors cli/amdx.py TRUSTED_RELEASE_KEYS.",
        "var pinnedTrustKeys = []TrustKey{",
    ]
    for kid in sorted(keys):
        k = keys[kid]
        out += [
            "\t{",
            f"\t\tKeyID: {q(kid)},",
            f"\t\tKty:   {q(k['kty'])},",
            f"\t\tAlg:   {q(k['alg'])},",
            f"\t\tN:     {q(k['n'])},",
            f"\t\tE:     {q(k['e'])},",
            f"\t\tRole:  {q(k['role'])},",
            f"\t\tTest:  {'true' if k['test'] else 'false'},",
            "\t},",
        ]
    out += ["}", ""]
    return "\n".join(out)


def main():
    bad = check_mirrors()
    if bad:
        sys.stderr.write("GO_TEXTS entries no longer match cli/ipc_proxy.py:\n" + "".join(f"  {b}\n" for b in bad))
        return 1
    ipc = load()
    mesh_extra = [slist("MeshCloseCodes", ipc.MESH_CLOSE_CODES, "MESH_CLOSE_CODES (a peer's close code outside it "
                        "is taken as protocol_error)"), render_mesh_auth(ipc),
                  slist("OwnRefusalCodes", own_refusal_codes(), "MeshMode._call's codes that count as this cell's "
                        "own sign-in failing on a key or key+pop call, beside any 401 (read from its source)"),
                  slist("dialRefusedNets", ipc.MESH_DIAL_REFUSED_NETS, "MESH_DIAL_REFUSED_NETS, the one address list of "
                        "Go and Python (never dialled)"),
                  slist("dialRefusedExcept", ipc.MESH_DIAL_REFUSED_EXCEPT, "MESH_DIAL_REFUSED_EXCEPT (inside "
                        "dialRefusedNets; the IPv4 address it carries decides)"),
                  render_mesh_reg_challenge(ipc),
                  slist("BootstrapStopCodes", bootstrap_stop_codes(), "MeshMode._bootstrap's codes that stop mesh mode "
                        "for this session (read from its source)"),
                  slist("MintStopCodes", mint_stop_codes(), "MESH_MINT_STOP_CODES (MeshMode._mint_or_stop ends mesh "
                        "mode on them)"),
                  f"// NameShowPattern is ipc_proxy.py MESH_NAME_SHOW_RE (the registry's own name rule).\n"
                  f"const NameShowPattern = {q(ipc.MESH_NAME_SHOW_RE.pattern[:-2] + '$')}\n",
                  slist("RelayLinkCapCodes", ipc.RELAY_LINK_CAP_CODES, "RELAY_LINK_CAP_CODES (#2318: relay link cap "
                        "refusal codes)"),
                  f"// MeshTextRelayOnDemand is ipc_proxy.py MESH_TEXT_RELAY_ON_DEMAND.\n"
                  f"const MeshTextRelayOnDemand = {q(ipc.MESH_TEXT_RELAY_ON_DEMAND)}\n",
                  "// MeshTextRelayCapWhy is ipc_proxy.py MESH_TEXT_RELAY_CAP_WHY.\n"
                  "var MeshTextRelayCapWhy = map[string]string{\n"
                  + "".join(f"\t{q(k)}: {q(v)},\n" for k, v in ipc.MESH_TEXT_RELAY_CAP_WHY.items())
                  + "}\n"]
    assert ipc.MESH_NAME_SHOW_RE.pattern.endswith("\\Z"), ipc.MESH_NAME_SHOW_RE.pattern
    files = {OUT: render(ipc), OUT_PF: render_consts("pf"), OUT_MESH: render_consts("mesh", mesh_extra),
             OUT_HARNESS: render_harness(ipc), OUT_AGYATTACH: render_consts("agyattach"),
             OUT_AGYPLUGIN: render_consts("agyplugin", [render_agyplugin_bundle()]),
             OUT_CDPLUGIN: render_consts("cdplugin"),
             OUT_CCPLUGIN: render_consts("ccplugin"),
             OUT_LOCALAPI: render_consts("localapi"),
             OUT_LAUNCH: render_consts("launch"),
             OUT_INSTALL: render_consts("install"),
             OUT_APP: render_consts("main"),
             OUT_APP_STATUS: render_consts("status"),
             OUT_APP_GENWINRES: render_consts("genwinres", go_package="main"),
             OUT_RELEASE_TRUST: render_release_trust(),
             OUT_GOLDEN: render_quote_golden(ipc)}
    known_pkgs = {
        "proxy", "pf", "mesh", "agyattach", "agyplugin",
        "cdplugin", "ccplugin", "localapi", "launch", "install",
        "main", "status", "genwinres",
    }
    for pkg in sorted(GO_TEXTS):
        if pkg not in known_pkgs:
            files[HERE.parent / "internal" / pkg / "texts_gen.go"] = render_consts(pkg)
    if "--check" in sys.argv[1:]:
        files[OUT_HARNESS] = fold_as_committed(files[OUT_HARNESS])
        files[OUT_GOLDEN] = golden_as_committed(files[OUT_GOLDEN])
        stale = [p for p, text in files.items() if (p.read_text() if p.exists() else "") != text]
        for p in stale:
            sys.stderr.write(f"{p.relative_to(ROOT)} is stale: run python3 ipcproxy-go/gen/gen_texts.py\n")
        return 1 if stale else 0
    for p, text in files.items():
        p.parent.mkdir(exist_ok=True)
        p.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
