#!/usr/bin/env python3
"""Stamp shared secret patterns, HAP DRAFT 0.3 validators, and rate gate into self-contained targets.

Never import across install boundaries at runtime; instead, stamp verified stdlib-only
snapshots from three shared sources of truth:
  1. `cli/amdx.py` (AST-extracted allowlist of `_SR_V2*` / `_SR_CLASSIC*` / `_SR_A4SX*` secret patterns;
     hashed by extracted slice ONLY so unrelated CLI bumps never cause false drift).
  2. `integrations/shared/hap/peer_part.py` (whole-file SHA-256; placed inside clearly delimited
     temporary HAP markers so it removes cleanly once `ipc_proxy` validates HAP directly).
  3. `integrations/shared/rate_gate.py` (whole-file SHA-256).

Usage:
  python tools/stamp_integrations_shared.py          # stamp all registered targets in place
  python tools/stamp_integrations_shared.py --check  # exit 1 if any target is stale or missing
"""
from __future__ import annotations

import ast
import builtins
from dataclasses import dataclass
import hashlib
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
from typing import Iterable

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI_AMDX = ROOT / "cli" / "amdx.py"
HAP_PEER_PART = ROOT / "integrations" / "shared" / "hap" / "peer_part.py"
RATE_GATE = ROOT / "integrations" / "shared" / "rate_gate.py"

VALID_SECTIONS: frozenset[str] = frozenset({
    "amdx_sr_v2",
    "amdx_env_creds",
    "hap_peer_part",
    "rate_gate",
})


@dataclass(frozen=True)
class StampTarget:
    """Declarative per-target stamp configuration so plugins can share a subset of sections."""

    name: str
    output_path: pathlib.Path
    sections: tuple[str, ...]
    parity_symbols: tuple[str, ...]
    optional: bool = False


# Explicit, dependency-closed allowlist of top-level symbols extracted from cli/amdx.py.
AMDX_SECRET_ALLOWLIST: tuple[str, ...] = (
    "_SR_V2_PFX",
    "_SR_CLASSIC_PFX",
    "_SR_V2_HEADS",
    "_SR_NOT_V2",
    "_sr_cb",
    "_sr_cbr",
    "_SR_V2_KEYS",
    "_SR_AGE_KEY",
    "_SR_CLASSIC_KEYS",
    "_SR_GLUED",
    "_SR_CLS_US_BODY",
    "_SR_CLASSIC_KEYS_US",
    "_SR_V2_US_BODY",
    "_SR_V2_KEYS_US",
    "_SR_V2_TAIL",
    "_SR_V2_NB_BODY",
    "_SR_V2_KEYS_NB",
    "_SR_KEY_RUN",
    "_SR_V2_PFX_RE",
    "_SR_UPPER",
    "_SR_LOWER",
    "_SR_DIGIT",
    "_sr_key_like_body",
    "SR_MESH_CODE_PATTERN",
    "SR_A4SX_RT_PATTERN",
    "_SR_A4SX_TOKEN",
)

# Explicit, dependency-closed allowlist of env-credential symbols extracted from cli/amdx.py
# so sdk-cell (and future plugins like a4sx-mesh) share the exact same credential scrub list.
AMDX_ENV_CRED_ALLOWLIST: tuple[str, ...] = (
    "BRAND_SLUG",
    "ENV_PREFIX",
    "ENV_PREFIXES",
    "ENV_RETIRED_PREFIXES",
    "MESH_ENV_CRED_NAMES",
    "MESH_ENV_CRED_EXTRA",
    "_mesh_env_cred_vars",
)

# Per-target stamp registry: each target declares its own output path, section subset,
# behavioral parity symbols, and optionality (e.g. a4sx-mesh can register with
# sections=("amdx_env_creds",) and zero duplicate tool logic).
TARGET_REGISTRY: tuple[StampTarget, ...] = (
    StampTarget(
        name="sdk-cell",
        output_path=ROOT / "integrations" / "antigravity" / "sdk-cell" / "_vendored_shared.py",
        sections=("amdx_sr_v2", "amdx_env_creds", "hap_peer_part", "rate_gate"),
        parity_symbols=AMDX_SECRET_ALLOWLIST + AMDX_ENV_CRED_ALLOWLIST,
        optional=False,
    ),
)

TARGETS: tuple[pathlib.Path, ...] = tuple(t.output_path for t in TARGET_REGISTRY)

# Stdlib names declared in the generated header available to extracted cli/amdx.py slices.
ALLOWED_AMDX_HEADER_NAMES: frozenset[str] = frozenset({"_sr_re", "re"})
BUILTIN_NAMES: frozenset[str] = frozenset(dir(builtins))

# Stdlib modules allowed inside integrations/shared/*.py sources.
ALLOWED_SHARED_IMPORT_MODULES: frozenset[str] = frozenset({
    "__future__",
    "collections",
    "json",
    "re",
    "time",
    "typing",
})

# Exact names imported in the generated `_vendored_shared.py` header.
GENERATED_HEADER_NAMES: frozenset[str] = frozenset({
    "annotations",
    "deque",
    "json",
    "re",
    "_sr_re",
    "time",
    "Any",
    "Callable",
    "Mapping",
})


class StampExtractionError(RuntimeError):
    """Raised loudly when an allowlisted symbol is missing, duplicated, or has unmet dependencies."""


def _collect_bound_names(target: ast.AST, out: set[str]) -> None:
    if isinstance(target, ast.Name):
        out.add(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            _collect_bound_names(elt, out)
    elif isinstance(target, ast.Starred):
        _collect_bound_names(target.value, out)


def _free_names_in_expr(node: ast.AST, bound: frozenset[str]) -> set[str]:
    """Return all Name(Load) identifiers referenced in `node` not bound by `bound` or inner scopes."""
    free: set[str] = set()

    def _visit(n: ast.AST, scope: frozenset[str]) -> None:
        if isinstance(n, ast.Name):
            if isinstance(n.ctx, ast.Load) and n.id not in scope:
                free.add(n.id)
            return
        if isinstance(n, ast.ClassDef):
            for dec in n.decorator_list:
                _visit(dec, scope)
            for base in n.bases:
                _visit(base, scope)
            for kw in n.keywords:
                _visit(kw.value, scope)
            cls_local = set(scope) | {n.name}
            for stmt in n.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    cls_local.add(stmt.name)
                elif isinstance(stmt, ast.Assign):
                    for t in stmt.targets:
                        _collect_bound_names(t, cls_local)
                elif isinstance(stmt, ast.AnnAssign) and stmt.target is not None:
                    _collect_bound_names(stmt.target, cls_local)
            inner = frozenset(cls_local)
            for stmt in n.body:
                _visit(stmt, inner)
            return
        if isinstance(n, ast.AnnAssign):
            if n.value is not None:
                _visit(n.value, scope)
            return
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in n.decorator_list:
                _visit(dec, scope)
            for d in n.args.defaults:
                _visit(d, scope)
            for d in n.args.kw_defaults:
                if d is not None:
                    _visit(d, scope)
            local = set(scope)
            for arg in (
                *n.args.posonlyargs,
                *n.args.args,
                *n.args.kwonlyargs,
                *([n.args.vararg] if n.args.vararg else []),
                *([n.args.kwarg] if n.args.kwarg else []),
            ):
                local.add(arg.arg)
            # Pre-scan local bindings inside function body
            for stmt in ast.walk(n):
                if isinstance(stmt, ast.Assign):
                    for t in stmt.targets:
                        _collect_bound_names(t, local)
                elif isinstance(stmt, ast.AnnAssign) and stmt.target is not None:
                    _collect_bound_names(stmt.target, local)
                elif isinstance(stmt, ast.AugAssign):
                    _collect_bound_names(stmt.target, local)
                elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                    _collect_bound_names(stmt.target, local)
                elif isinstance(stmt, ast.ExceptHandler) and stmt.name:
                    local.add(stmt.name)
                elif isinstance(stmt, ast.With):
                    for item in stmt.items:
                        if item.optional_vars is not None:
                            _collect_bound_names(item.optional_vars, local)
                elif isinstance(stmt, ast.NamedExpr):
                    _collect_bound_names(stmt.target, local)
            inner_scope = frozenset(local)
            for bstmt in n.body:
                _visit(bstmt, inner_scope)
            return
        if isinstance(n, ast.Lambda):
            for d in n.args.defaults:
                _visit(d, scope)
            local = set(scope)
            for arg in (*n.args.posonlyargs, *n.args.args, *n.args.kwonlyargs):
                local.add(arg.arg)
            if n.args.vararg:
                local.add(n.args.vararg.arg)
            if n.args.kwarg:
                local.add(n.args.kwarg.arg)
            _visit(n.body, frozenset(local))
            return
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            cur = set(scope)
            for gen in n.generators:
                _visit(gen.iter, frozenset(cur))
                _collect_bound_names(gen.target, cur)
                for cond in gen.ifs:
                    _visit(cond, frozenset(cur))
            if isinstance(n, ast.DictComp):
                _visit(n.key, frozenset(cur))
                _visit(n.value, frozenset(cur))
            else:
                _visit(n.elt, frozenset(cur))
            return
        for child in ast.iter_child_nodes(n):
            _visit(child, scope)

    _visit(node, bound)
    return free


def extract_amdx_slice(
    source_text: str,
    allowlist: Iterable[str] = AMDX_SECRET_ALLOWLIST,
) -> str:
    """Extract allowlisted top-level Assign/FunctionDef nodes from `cli/amdx.py` with strict dependency checks."""
    allow_tuple = tuple(allowlist)
    if not allow_tuple:
        raise StampExtractionError("allowlist must not be empty")
    if len(set(allow_tuple)) != len(allow_tuple):
        raise StampExtractionError("duplicate name in allowlist")
    allow_set = frozenset(allow_tuple)

    try:
        tree = ast.parse(source_text)
    except SyntaxError as exc:
        raise StampExtractionError(f"failed to parse source AST: {exc}") from exc

    found: dict[str, list[ast.stmt]] = {}
    for node in tree.body:
        name: str | None = None
        if isinstance(node, ast.FunctionDef):
            name = node.name
        elif isinstance(node, ast.Assign):
            if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                name = node.targets[0].id
            else:
                # Also detect ambiguous multi-target assignment touching an allowlisted symbol
                for tgt in node.targets:
                    names: set[str] = set()
                    _collect_bound_names(tgt, names)
                    overlap = names & allow_set
                    if overlap:
                        raise StampExtractionError(
                            f"ambiguous multi-target assignment for allowlisted symbol(s): {sorted(overlap)}"
                        )
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name = node.target.id

        if name is not None and name in allow_set:
            found.setdefault(name, []).append(node)

    missing = [n for n in allow_tuple if n not in found]
    if missing:
        raise StampExtractionError(
            f"missing allowlisted symbol(s) in cli/amdx.py: {', '.join(missing)}"
        )

    duplicated = [n for n in allow_tuple if len(found[n]) > 1]
    if duplicated:
        raise StampExtractionError(
            f"duplicate/ambiguous top-level definition(s) in cli/amdx.py: {', '.join(duplicated)}"
        )

    # Sort extracted nodes by source order so definitions stay in exact evaluation order.
    ordered_pairs = sorted(
        ((name, found[name][0]) for name in allow_tuple),
        key=lambda item: item[1].lineno,
    )

    # Strict dependency check: every free module-level reference must be extracted,
    # declared in the generated header, or a Python builtin — and defined before use for Assigns.
    defined_so_far: set[str] = set()
    allowed_globals = allow_set | ALLOWED_AMDX_HEADER_NAMES | BUILTIN_NAMES
    for name, node in ordered_pairs:
        if isinstance(node, ast.Assign):
            free = _free_names_in_expr(node.value, frozenset())
        elif isinstance(node, ast.AnnAssign):
            free = _free_names_in_expr(node.value, frozenset()) if node.value is not None else set()
        else:
            free = _free_names_in_expr(node, frozenset({name}))

        unknown = sorted(free - allowed_globals)
        if unknown:
            raise StampExtractionError(
                f"allowlisted symbol {name!r} references unextracted module-level name(s): {', '.join(unknown)}"
            )
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            forward = sorted((free & allow_set) - defined_so_far)
            if forward:
                raise StampExtractionError(
                    f"allowlisted assignment {name!r} references later symbol(s): {', '.join(forward)}"
                )
        defined_so_far.add(name)

    # Split strictly on ASCII line endings (\r\n, \r, \n) to match Python AST lineno semantics
    # (str.splitlines() also splits on \x0c/\u2028/\u2029 and drifts on large files).
    lines = source_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    segments: list[str] = []
    for _name, node in ordered_pairs:
        if node.lineno is None or node.end_lineno is None:
            raise StampExtractionError("AST node missing line span")
        seg = "\n".join(lines[node.lineno - 1 : node.end_lineno])
        segments.append(seg)

    extracted = "\n\n".join(segments).strip() + "\n"
    if not extracted.strip():
        raise StampExtractionError("extracted cli/amdx.py slice is empty")
    return extracted


def _extract_shared_module_body(source_text: str, label: str) -> str:
    """Validate stdlib-only imports AND full AST dependency closure in a shared source file."""
    try:
        tree = ast.parse(source_text)
    except SyntaxError as exc:
        raise StampExtractionError(f"failed to parse {label}: {exc}") from exc

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top not in ALLOWED_SHARED_IMPORT_MODULES:
                    raise StampExtractionError(f"{label} imports disallowed module {alias.name!r}")
                bound_as = alias.asname or alias.name.split(".")[0]
                if bound_as not in GENERATED_HEADER_NAMES:
                    raise StampExtractionError(
                        f"{label} imports symbol {bound_as!r} not declared in generated header"
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0 or not node.module:
                raise StampExtractionError(f"{label} uses relative import (forbidden in stamped sources)")
            top = node.module.split(".")[0]
            if top not in ALLOWED_SHARED_IMPORT_MODULES:
                raise StampExtractionError(f"{label} imports disallowed module {node.module!r}")
            for alias in node.names:
                bound_as = alias.asname or alias.name
                if bound_as not in GENERATED_HEADER_NAMES:
                    raise StampExtractionError(
                        f"{label} imports symbol {bound_as!r} from {node.module!r} not declared in generated header"
                    )

    # Collect all top-level module-defined symbols (after leading docstring/imports).
    skip_end_lineno = 0
    body_stmts: list[ast.stmt] = []
    in_header = True
    for idx, stmt in enumerate(tree.body):
        if in_header and idx == 0 and isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            skip_end_lineno = stmt.end_lineno or stmt.lineno
            continue
        if in_header and isinstance(stmt, (ast.Import, ast.ImportFrom)):
            skip_end_lineno = stmt.end_lineno or stmt.lineno
            continue
        in_header = False
        body_stmts.append(stmt)

    module_defined: set[str] = set()
    for stmt in body_stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            module_defined.add(stmt.name)
        elif isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                _collect_bound_names(tgt, module_defined)
        elif isinstance(stmt, ast.AnnAssign) and stmt.target is not None:
            _collect_bound_names(stmt.target, module_defined)

    # Strict AST dependency closure check: every free runtime name referenced in the shared
    # module MUST be defined in the module, declared in GENERATED_HEADER_NAMES, or a builtin.
    allowed_globals = module_defined | GENERATED_HEADER_NAMES | BUILTIN_NAMES
    for stmt in body_stmts:
        if isinstance(stmt, ast.Assign):
            free = _free_names_in_expr(stmt.value, frozenset())
        elif isinstance(stmt, ast.AnnAssign):
            free = _free_names_in_expr(stmt.value, frozenset()) if stmt.value is not None else set()
        else:
            free = _free_names_in_expr(stmt, frozenset())
        unknown = sorted(free - allowed_globals)
        if unknown:
            raise StampExtractionError(
                f"{label} references symbol(s) not declared in generated header or module: {', '.join(unknown)}"
            )

    # Split strictly on ASCII line endings (\r\n, \r, \n) to match Python AST lineno semantics
    # (str.splitlines() also splits on \x0c/\u2028/\u2029 and drifts on large files).
    lines = source_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    body = "\n".join(lines[skip_end_lineno:]).lstrip("\n").rstrip() + "\n"
    if not body.strip():
        raise StampExtractionError(f"{label} has empty body")
    return body


def verify_behavioral_parity(
    *,
    amdx_path: pathlib.Path = CLI_AMDX,
    vendored_path: pathlib.Path = TARGETS[0],
    allowlist: Iterable[str] | None = None,
    env_cred_allowlist: Iterable[str] | None = None,
    parity_symbols: Iterable[str] | None = None,
    check_mesh_env_cred_call: bool | None = None,
) -> None:
    """Behaviorally compare live runtime values in `amdx_path` vs isolated `python -I` `vendored_path`.

    Catches later runtime mutations in `cli/amdx.py` (e.g. `_SR_V2_KEYS += ...` or
    redefining `_mesh_env_cred_vars`) that static AST extraction would not see!
    """
    if parity_symbols is not None:
        all_names = list(parity_symbols)
        check_env_call = (
            "_mesh_env_cred_vars" in all_names
            if check_mesh_env_cred_call is None
            else check_mesh_env_cred_call
        )
    else:
        a_list = list(AMDX_SECRET_ALLOWLIST if allowlist is None else allowlist)
        e_list = list(AMDX_ENV_CRED_ALLOWLIST if env_cred_allowlist is None else env_cred_allowlist)
        all_names = a_list + e_list
        check_env_call = (
            "_mesh_env_cred_vars" in all_names
            if check_mesh_env_cred_call is None
            else check_mesh_env_cred_call
        )

    if not all_names and not check_env_call:
        return

    # Load live runtime values from cli/amdx.py
    spec = importlib.util.spec_from_file_location("_amdx_live_parity", amdx_path)
    if spec is None or spec.loader is None:
        raise StampExtractionError(f"cannot load {amdx_path} for behavioral parity check")
    amdx_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(amdx_mod)

    # Load live runtime values from vendored_path in an isolated `python -I` subprocess
    probe = (
        "import importlib.util, json, re\n"
        f"spec = importlib.util.spec_from_file_location('_vs_live', {str(vendored_path)!r})\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "out = {}\n"
        f"for k in {all_names!r}:\n"
        "    v = getattr(mod, k)\n"
        "    if isinstance(v, str):\n"
        "        out[k] = ['str', v]\n"
        "    elif isinstance(v, tuple):\n"
        "        out[k] = ['tuple', list(v)]\n"
        "    elif isinstance(v, re.Pattern):\n"
        "        out[k] = ['pattern', v.pattern, v.flags]\n"
        "    elif callable(v):\n"
        "        out[k] = ['callable']\n"
        f"if {check_env_call!r}:\n"
        "    out['__mesh_env_cred_vars_result__'] = list(mod.mesh_env_cred_vars())\n"
        "print(json.dumps(out))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-c", probe],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise StampExtractionError(
            f"isolated import of {vendored_path} failed during behavioral check: {proc.stderr.strip()}"
        )
    vendored_vals = json.loads(proc.stdout)

    mismatches: list[str] = []
    for name in all_names:
        if not hasattr(amdx_mod, name):
            mismatches.append(f"{name} missing at runtime in {amdx_path.name}")
            continue
        live_val = getattr(amdx_mod, name)
        v_entry = vendored_vals.get(name)
        if isinstance(live_val, str):
            if v_entry != ["str", live_val]:
                mismatches.append(f"{name} runtime string differs from {amdx_path.name}")
        elif isinstance(live_val, tuple):
            if v_entry != ["tuple", list(live_val)]:
                mismatches.append(f"{name} runtime tuple differs from {amdx_path.name}")
        elif isinstance(live_val, re.Pattern):
            if v_entry != ["pattern", live_val.pattern, live_val.flags]:
                mismatches.append(f"{name} runtime compiled pattern differs from {amdx_path.name}")
        elif callable(live_val):
            if v_entry != ["callable"]:
                mismatches.append(f"{name} is not callable in {vendored_path.name}")

    if check_env_call:
        live_cred_vars = list(amdx_mod._mesh_env_cred_vars())
        if vendored_vals.get("__mesh_env_cred_vars_result__") != live_cred_vars:
            mismatches.append(
                f"_mesh_env_cred_vars() result differs from {amdx_path.name}"
            )

    if mismatches:
        raise StampExtractionError(
            "behavioral parity drift between cli/amdx.py and vendored target: " + "; ".join(mismatches)
        )


def render_target(
    target: StampTarget,
    *,
    amdx_text: str | None = None,
    hap_text: str | None = None,
    rate_gate_text: str | None = None,
) -> tuple[str, dict[str, str]]:
    """Render strictly the sections declared by `target.sections` and return `(content, digests)`."""
    if not target.sections:
        raise StampExtractionError(f"target {target.name!r} declares no sections")
    unknown_sec = [s for s in target.sections if s not in VALID_SECTIONS]
    if unknown_sec:
        raise StampExtractionError(f"target {target.name!r} declares unknown section(s): {', '.join(unknown_sec)}")

    sections_set = set(target.sections)
    amdx_src = (
        (CLI_AMDX.read_text(encoding="utf-8") if amdx_text is None else amdx_text)
        if (sections_set & {"amdx_sr_v2", "amdx_env_creds"})
        else ""
    )

    hashes: dict[str, str] = {}
    body_blocks: list[str] = []

    if "amdx_sr_v2" in sections_set:
        amdx_slice = extract_amdx_slice(amdx_src, AMDX_SECRET_ALLOWLIST)
        amdx_slice_sha = hashlib.sha256(amdx_slice.encode("utf-8")).hexdigest()
        hashes["AMDX_SLICE_SHA256"] = amdx_slice_sha
        body_blocks.append(
            "# === BEGIN AMDX SECRET PATTERNS SLICE (cli/amdx.py) ===\n"
            f"{amdx_slice}"
            "# === END AMDX SECRET PATTERNS SLICE ===\n"
        )

    if "amdx_env_creds" in sections_set:
        amdx_env_cred_slice = extract_amdx_slice(amdx_src, AMDX_ENV_CRED_ALLOWLIST)
        amdx_env_cred_sha = hashlib.sha256(amdx_env_cred_slice.encode("utf-8")).hexdigest()
        hashes["AMDX_ENV_CRED_SLICE_SHA256"] = amdx_env_cred_sha
        body_blocks.append(
            "# === BEGIN AMDX ENV CREDENTIAL VARS SLICE (cli/amdx.py) ===\n"
            f"{amdx_env_cred_slice}"
            "\n"
            "mesh_env_cred_vars = _mesh_env_cred_vars\n"
            "# === END AMDX ENV CREDENTIAL VARS SLICE ===\n"
        )

    if "hap_peer_part" in sections_set:
        hap_src = HAP_PEER_PART.read_text(encoding="utf-8") if hap_text is None else hap_text
        hap_body = _extract_shared_module_body(hap_src, "integrations/shared/hap/peer_part.py")
        hap_sha = hashlib.sha256(hap_src.encode("utf-8")).hexdigest()
        hashes["HAP_PEER_PART_SHA256"] = hap_sha
        body_blocks.append(
            "# === BEGIN TEMPORARY HAP SECTION (removes when ipc_proxy validates HAP) ===\n"
            f"{hap_body}"
            "# === END TEMPORARY HAP SECTION ===\n"
        )

    if "rate_gate" in sections_set:
        rate_src = RATE_GATE.read_text(encoding="utf-8") if rate_gate_text is None else rate_gate_text
        rate_body = _extract_shared_module_body(rate_src, "integrations/shared/rate_gate.py")
        rate_sha = hashlib.sha256(rate_src.encode("utf-8")).hexdigest()
        hashes["RATE_GATE_SHA256"] = rate_sha
        body_blocks.append(
            "# === BEGIN RATE GATE SECTION (integrations/shared/rate_gate.py) ===\n"
            f"{rate_body}"
            "# === END RATE GATE SECTION ===\n"
        )

    # Emit only the stdlib imports needed by the target's sections.
    import_lines: list[str] = ["from __future__ import annotations", ""]
    if "rate_gate" in sections_set:
        import_lines.append("from collections import deque")
    if "hap_peer_part" in sections_set:
        import_lines.append("import json")
    if sections_set & {"amdx_env_creds", "hap_peer_part", "amdx_sr_v2"}:
        import_lines.append("import re")
    if "amdx_sr_v2" in sections_set:
        import_lines.append("import re as _sr_re")
    if "rate_gate" in sections_set:
        import_lines.append("import time")
    if sections_set & {"hap_peer_part", "rate_gate"}:
        import_lines.append("from typing import Any, Callable, Mapping")

    key_width = max(len(k) for k in hashes) + 1
    doc_digest_lines = "\n".join(f"  {(k + ':'):<{key_width}} {v}" for k, v in hashes.items())
    const_digest_lines = "\n".join(f'{k} = "{v}"' for k, v in hashes.items())

    rendered = (
        '"""GENERATED — DO NOT EDIT.\n'
        "\n"
        f"Target: {target.name} (sections: {', '.join(target.sections)})\n"
        "Stamped by `tools/stamp_integrations_shared.py`.\n"
        "Re-generate after editing any shared source with:\n"
        "  python tools/stamp_integrations_shared.py\n"
        "\n"
        "Source digests:\n"
        f"{doc_digest_lines}\n"
        '"""\n'
        + "\n".join(import_lines)
        + "\n\n"
        + const_digest_lines
        + "\n\n"
        + "\n".join(body_blocks)
    )
    return rendered, hashes


def render_vendored_shared(
    *,
    amdx_text: str | None = None,
    hap_text: str | None = None,
    rate_gate_text: str | None = None,
) -> tuple[str, dict[str, str]]:
    """Build the default `sdk-cell` stamped `_vendored_shared.py` content and its SHA-256 digests."""
    return render_target(
        TARGET_REGISTRY[0],
        amdx_text=amdx_text,
        hap_text=hap_text,
        rate_gate_text=rate_gate_text,
    )


def stamp_target(
    target: StampTarget,
    *,
    amdx_text: str | None = None,
    hap_text: str | None = None,
    rate_gate_text: str | None = None,
) -> dict[str, str]:
    """Render and write a single registered target in place."""
    rendered, hashes = render_target(
        target,
        amdx_text=amdx_text,
        hap_text=hap_text,
        rate_gate_text=rate_gate_text,
    )
    rendered_bytes = rendered.encode("utf-8")
    target.output_path.parent.mkdir(parents=True, exist_ok=True)
    if not target.output_path.is_file() or target.output_path.read_bytes() != rendered_bytes:
        target.output_path.write_bytes(rendered_bytes)
    return hashes


def _verify_target_ast_stdlib_only(target_path: pathlib.Path, target_name: str) -> None:
    """Verify every import in a stamped target file is stdlib-only and non-relative."""
    try:
        tree = ast.parse(target_path.read_text(encoding="utf-8"))
    except SyntaxError as exc:
        raise StampExtractionError(f"{target_name}: syntax error in stamped target: {exc}") from exc
    stdlib_names = set(sys.stdlib_module_names) | {"__future__"}
    forbidden_local = {"amdx", "integrations", "cli"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top not in stdlib_names or top in forbidden_local:
                    raise StampExtractionError(
                        f"{target_name}: non-stdlib or forbidden import in stamped target: {alias.name!r}"
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0 or not node.module:
                raise StampExtractionError(
                    f"{target_name}: relative import forbidden in stamped target"
                )
            top = node.module.split(".")[0]
            if top not in stdlib_names or top in forbidden_local:
                raise StampExtractionError(
                    f"{target_name}: non-stdlib or forbidden from-import in stamped target: {node.module!r}"
                )


def check_target(
    target: StampTarget,
    *,
    amdx_path: pathlib.Path = CLI_AMDX,
    amdx_text: str | None = None,
    hap_text: str | None = None,
    rate_gate_text: str | None = None,
) -> tuple[bool, str]:
    """Verify freshness, AST stdlib-only self-containment, AND live behavioral parity for a single `StampTarget`."""
    if not target.output_path.is_file():
        if target.optional and not target.output_path.parent.exists():
            return True, f"{target.name} (optional, absent)"
        return False, f"{target.name}: {target.output_path} (missing)"

    _verify_target_ast_stdlib_only(target.output_path, target.name)

    rendered, _ = render_target(
        target,
        amdx_text=amdx_text,
        hap_text=hap_text,
        rate_gate_text=rate_gate_text,
    )
    if target.output_path.read_bytes() != rendered.encode("utf-8"):
        return False, f"{target.name}: {target.output_path} (stale)"

    if target.parity_symbols or "amdx_env_creds" in target.sections:
        verify_behavioral_parity(
            amdx_path=amdx_path,
            vendored_path=target.output_path,
            parity_symbols=target.parity_symbols,
            check_mesh_env_cred_call="amdx_env_creds" in target.sections,
        )
    return True, f"{target.name}: ok"


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    check_only = "--check" in args

    if check_only:
        failures: list[str] = []
        for target in TARGET_REGISTRY:
            try:
                ok, msg = check_target(target)
            except (OSError, StampExtractionError) as exc:
                print(f"stamp_integrations_shared: ERROR ({target.name}): {exc}", file=sys.stderr)
                return 1
            if not ok:
                failures.append(msg)
        if failures:
            print(
                "stamp_integrations_shared: STALE targets: "
                + ", ".join(failures)
                + "; run `python tools/stamp_integrations_shared.py`",
                file=sys.stderr,
            )
            return 1
        return 0

    for target in TARGET_REGISTRY:
        if target.optional and not target.output_path.parent.exists():
            continue
        try:
            hashes = stamp_target(target)
        except (OSError, StampExtractionError) as exc:
            print(f"stamp_integrations_shared: ERROR ({target.name}): {exc}", file=sys.stderr)
            return 2
        rel = (
            target.output_path.relative_to(ROOT)
            if target.output_path.is_relative_to(ROOT)
            else target.output_path
        )
        print(f"stamped {rel} ({target.name})")
        for k, v in hashes.items():
            print(f"  {k}={v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
