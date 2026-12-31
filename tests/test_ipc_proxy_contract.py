"""The ipc-proxy's cross-implementation contract (Go ipc-proxy M0, #2154): the declared proxy.log events and the
stderr lines the launcher greps (tests/ipc_proxy_contract.py), and the golden vectors of every signed or hashed
byte string (tests/fixtures/ipc_proxy_golden/v1.json, written by tools/export_ipc_proxy_vectors.py).

Static checks against cli/ipc_proxy.py and cli/amdx.py: renaming a declared event, dropping a declared field at a
call site, changing a grepped stderr line on one side only, or changing canonical bytes without regenerating the
vectors fails here first, instead of in a mixed Go/Python mesh."""
from __future__ import annotations

import ast
import base64
import hashlib
import json
import pathlib
import re
import subprocess
import sys

import pytest
from tests._builders import load_python_module

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ipc_proxy_contract as C  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROXY = ROOT / "cli" / "ipc_proxy.py"
AMDX = ROOT / "cli" / "amdx.py"
VECTORS = ROOT / "tests" / "fixtures" / "ipc_proxy_golden" / "v1.json"
EXPORT = ROOT / "tools" / "export_ipc_proxy_vectors.py"


def _event_sites():
    """{event name: [set of keyword names, or None when the call splats **kwargs]} for every `<x>.event("name", ...)`
    call with a literal name (or `"a" if c else "b"`) in ipc_proxy.py. A `**splat` adds nothing: the declared fields must
be explicit keywords (only `outcome`, whose fields come from its row dict, is checked separately)."""
    sites = {}
    for node in ast.walk(ast.parse(PROXY.read_text())):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "event"):
            continue
        if not node.args:
            continue
        a0 = node.args[0]
        names = [a0] if isinstance(a0, ast.Constant) else [a0.body, a0.orelse] if isinstance(a0, ast.IfExp) else []
        kws = node.keywords
        for n in names:
            if isinstance(n, ast.Constant) and isinstance(n.value, str):
                sites.setdefault(n.value, []).append({k.arg for k in kws if k.arg is not None})
    return sites


SITES = _event_sites()


# ---- proxy.log events -----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", sorted(C.EVENTS))
def test_every_declared_event_is_written_with_its_fields(name):
    assert name in SITES, f"proxy.log event {name!r} is declared in tests/ipc_proxy_contract.py but never written"
    need = set(C.EVENTS[name])
    if name == "outcome":      # `**row`: checked by test_the_outcome_row_carries_the_declared_fields
        return
    for kws in SITES[name]:
        assert need <= kws, f"a call site of {name!r} lacks {sorted(need - kws)}"


def test_the_outcome_row_carries_the_declared_fields():
    src = PROXY.read_text()
    m = re.search(r"def outcome\(self, way, peer_name, peer_id, msg_id, status, reason=None\):.*?row = (\{.*?\})\n",
                  src, re.S)
    assert m, "Proxy.outcome changed shape: update tests/ipc_proxy_contract.py EVENTS['outcome']"
    for f in C.EVENTS["outcome"]:
        assert f'"{f}"' in m.group(1)


def test_py_only_events_are_not_also_declared():
    assert not set(C.PY_ONLY_EVENTS) & set(C.EVENTS)
    assert set(C.PY_ONLY_EVENTS) <= set(SITES)


def test_the_base_fields_are_what_event_writes():
    src = PROXY.read_text()
    assert 'json.dumps({"t": time.time(), "proxy": self.id, "ev": kind, **kw})' in src
    assert C.EVENT_BASE == ("t", "proxy", "ev")


def test_outcome_statuses_cover_what_the_proxy_records():
    src = PROXY.read_text()
    used = set(re.findall(r'self\.outcome\("(?:in|out)", [^,]+, [^,]+, [^,]+, "([a-z_]+)"', src))
    used |= set(re.findall(r'track_done\([^,]+, "([a-z_]+)"', src))
    assert used and used <= set(C.OUTCOME_STATUSES), sorted(used - set(C.OUTCOME_STATUSES))
    # sites that pass the status as a variable take it from the receipt statuses
    rcpt = re.search(r'^RCPT_STATUSES = \(([^)]*)\)', src, re.M)
    assert rcpt and set(re.findall(r'"([a-z_]+)"', rcpt.group(1))) <= set(C.OUTCOME_STATUSES)


def test_the_local_aid_formula_the_vectors_use_is_the_proxys():
    """The exporter recomputes local aids (ensure_identity mints a random key); this pins that the proxy still
    derives them the same way, so the vectors can't go stale silently."""
    src = PROXY.read_text()
    assert 'canon = json.dumps(inception, sort_keys=True, separators=(",", ":")).encode()\n    aid = "I" + ' \
           'base64.urlsafe_b64encode(hashlib.sha256(canon).digest()).decode().rstrip("=")' in src


def _amdx_value(name):
    for node in ast.parse(AMDX.read_text()).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node.value
    raise AssertionError(f"amdx.py has no {name}")


def test_the_events_cell_diagnose_reads_are_the_declared_ones():
    v = _amdx_value("CELL_DIAG_ERROR_EVENTS")      # frozenset((...))
    assert isinstance(v, ast.Call) and ast.unparse(v.func) == "frozenset"
    assert set(ast.literal_eval(v.args[0])) == set(C.DIAGNOSE_EVENTS)
    assert len(set(C.DIAGNOSE_EVENTS)) == len(C.DIAGNOSE_EVENTS)
    assert ast.literal_eval(_amdx_value("_CELL_DIAG_FIELDS")) == C.DIAGNOSE_FIELDS
    assert f'kind == "{C.DIAGNOSE_RULES_EVENT}"' in AMDX.read_text()


@pytest.mark.parametrize("name", sorted(set(C.DIAGNOSE_EVENTS) | {C.DIAGNOSE_RULES_EVENT}))
def test_every_event_cell_diagnose_reads_is_written(name):
    assert name in SITES, f"`a4sx cell diagnose` reads proxy.log event {name!r}, but ipc_proxy.py never writes it"


# ---- stderr lines the launcher greps --------------------------------------------------------------------------------
def _amdx_constant(name):
    for node in ast.parse(AMDX.read_text()).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            v = node.value
            if isinstance(v, ast.Call):        # re.compile(r"...")
                v = v.args[0]
            return v.value
    raise AssertionError(f"amdx.py has no {name}")


def test_the_launchers_patterns_are_the_declared_ones():
    assert _amdx_constant("_MESH_OFF_RE") == C.STDERR["mesh_off_re"]
    assert _amdx_constant("_MESH_RETRY_TAIL") == C.STDERR["mesh_retry_tail"]
    assert _amdx_constant("_MESH_RETRY_TAIL_SENTENCE") == C.STDERR["mesh_retry_tail_sentence"]
    assert _amdx_constant("_MESH_UP_RE") == C.STDERR["mesh_up_re"]


def test_the_examples_match_the_way_the_launcher_reads_them():
    off, up, tail = re.compile(C.STDERR["mesh_off_re"]), re.compile(C.STDERR["mesh_up_re"]), C.STDERR["mesh_retry_tail"]
    for k in ("off", "off_session"):
        m = off.match(C.STDERR_EXAMPLES[k])
        assert m and tail not in C.STDERR_EXAMPLES[k][m.end(1):]
    m = off.match(C.STDERR_EXAMPLES["retry"])
    assert m and m.group(1) == "registry_unreachable: timed out" and tail in C.STDERR_EXAMPLES["retry"][m.end(1):]
    assert up.match(C.STDERR_EXAMPLES["up_after_retry"]) and not off.match(C.STDERR_EXAMPLES["up_after_retry"])
    # A reason ending in a full stop, then the tail as its own sentence
    stail = C.STDERR["mesh_retry_tail_sentence"]
    m = off.match(C.STDERR_EXAMPLES["retry_sentence"])
    assert m and m.group(1).startswith("challenge_invalid: The session's") and m.group(1).endswith("a new one.")
    assert C.STDERR_EXAMPLES["retry_sentence"][m.end(1):].startswith(stail)
    m = off.match(C.STDERR_EXAMPLES["off_session_sentence"])
    assert m and m.group(1).endswith("wasn't accepted.") and stail not in C.STDERR_EXAMPLES["off_session_sentence"]
    assert ".;" not in C.STDERR_EXAMPLES["retry_sentence"] + C.STDERR_EXAMPLES["off_session_sentence"]
    # never a sentence tail after a reason without a full stop: the regex wants the full stop before it
    assert not off.match("ipc-proxy: mesh: x: y Mesh mode is off for this session.")


def test_the_proxy_writes_the_lines_the_examples_show():
    ipc = load_python_module(PROXY, "ipc_proxy_contract_texts", cache=False)
    src = PROXY.read_text()
    assert 'sys.stderr.write(f"ipc-proxy: mesh: {mesh_printable(text)}\\n")' in src            # MeshMode.say
    assert 'sys.stderr.write(f"ipc-proxy: mesh: {e.code}: {mesh_printable(e)}; mesh mode is off (local peers keep working)\\n")' in src
    assert 'self.say(f"{e.code}: {e}; mesh mode is off for this session (local peers keep working)")' in src
    assert 'self.say(f"{e.code}: {e}; {MESH_TEXT_RETRYING}")' in src
    assert 'self.say(f"{e.code}: {str(e).rstrip()} {MESH_TEXT_RETRYING_SENTENCE}")' in src
    assert 'self.say(f"{e.code}: {str(e).rstrip()} {MESH_TEXT_OFF_SESSION_SENTENCE}")' in src
    assert "ipc-proxy: mesh: challenge_invalid: " + ipc.MESH_TEXT_CHALLENGE_INVALID + " " \
        + ipc.MESH_TEXT_RETRYING_SENTENCE == C.STDERR_EXAMPLES["retry_sentence"]
    assert "ipc-proxy: mesh: x: y; " + ipc.MESH_TEXT_RETRYING == \
        C.STDERR_EXAMPLES["retry"].replace("registry_unreachable: timed out", "x: y")
    assert "ipc-proxy: mesh: " + ipc.MESH_TEXT_UP_AFTER_RETRY == C.STDERR_EXAMPLES["up_after_retry"]


# ---- golden vectors -------------------------------------------------------------------------------------------------
def test_the_vectors_are_current():
    r = subprocess.run([sys.executable, str(EXPORT), "--check"], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr


def test_the_vectors_explain_themselves():
    """Independent recomputation of what can be recomputed without the proxy: a reader (the Go tests) can trust
    the file's structure, and a wrong exporter shows up here."""
    d = json.loads(VECTORS.read_text())
    assert d["v"] == 1
    for v in d["vmsg"]:
        canon = base64.b64decode(v["msg_canon"])
        assert canon == json.dumps(v["msg"], sort_keys=True, separators=(",", ":")).encode()
        lines = base64.b64decode(v["bytes"]).decode().split("\n")
        assert lines[0] == "a4sx-mesh-vmsg/1" and lines[-1] == hashlib.sha256(canon).hexdigest()
        assert lines[1:8] == [v["vs"], v["from_mesh"], v["from_ins"], v["to_mesh"], v["to_ins"], str(v["ctr"]),
                              str(v["ts"])]
    for r in d["registration"]:
        got = base64.b64decode(r["bytes"])
        assert got == json.dumps({k: x for k, x in r["body"].items() if k != "proof"}, sort_keys=True,
                                 separators=(",", ":"), ensure_ascii=True).encode()
        assert got.isascii() and b"proof" not in got
    for p in d["pop"]:
        want = "\n".join(["a4sx-mesh-pop/1", p["method"].upper(), p["path"], str(p["ts"]), p["nonce"],
                          hashlib.sha256(base64.b64decode(p["body"])).hexdigest()]).encode()
        assert base64.b64decode(p["bytes"]) == want
    for m in d["marker"]:
        assert m["tag"] == hashlib.sha256(m["msg_id"].encode()).hexdigest()[:8]
    for e in d["envelope"]:
        assert e["parsed"] == [e["attrs"], e["body"]]
    # the cases a Go encoder gets wrong by default are really in there
    raw = b"".join(base64.b64decode(r["bytes"]) for r in d["registration"])
    assert b"\\ud83d\\ude00" in raw and b"<script>&amp;" in raw and b"\\u2028" in raw and b"1e-07" in raw
