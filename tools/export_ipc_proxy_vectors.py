#!/usr/bin/env python3
"""Golden vectors for the byte-exact parts of the ipc-proxy (Go ipc-proxy M0, #2154; conformance plan §3 C15).

Wherever the proxy signs or hashes JSON or a text transcript, a second implementation must produce the very same
bytes as `cli/ipc_proxy.py`, or a mixed mesh breaks (coexistence.md §4). This writes those bytes, computed by the
Python functions themselves, for fixed inputs chosen to hit the differences between JSON encoders: non-ASCII and
astral characters (Python escapes them as \\uXXXX surrogate pairs with ensure_ascii), `<>&/` (Go's encoder escapes
`<>&` by default), control characters, key order, integers vs floats, empty containers and nested lists.

    python3 tools/export_ipc_proxy_vectors.py            # rewrite tests/fixtures/ipc_proxy_golden/v1.json
    python3 tools/export_ipc_proxy_vectors.py --check    # exit 1 when the file is stale

tests/test_ipc_proxy_contract.py fails when the file is stale; the Go unit tests read the same file.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROXY = ROOT / "cli" / "ipc_proxy.py"
OUT = ROOT / "tests" / "fixtures" / "ipc_proxy_golden" / "v1.json"

#: JSON values whose canonical bytes differ between encoders unless they're done exactly as Python does
TRICKY = [
    {},
    {"b": 1, "a": 2, "A": 3, "_": 4, "aa": [], "a b": {}},
    {"text": "plain ascii"},
    {"text": "Grüße, «mesh» — ok"},
    {"text": "astral 😀 and 𝄞"},
    {"text": "<script>&amp; a/b \\ \"quoted\""},
    {"text": "ctl \u0000\u0001\t\n\r\u001f\u007f\u0085\u2028\u2029 end"},
    {"n": [0, -1, 1, 2 ** 31, 2 ** 53, -2 ** 53], "t": True, "f": False, "z": None},
    {"floats": [0.5, 1.0, 1e-7, 123456789.125, 1e21]},
    {"nested": {"z": [{"b": 2, "a": 1}, [3, [4, {"y": "ü"}]]], "a": {"c": {}, "b": []}}},
]


def load_proxy():
    spec = importlib.util.spec_from_file_location("ipc_proxy_golden", PROXY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def vectors(ipc) -> dict:
    out = {"v": 1, "source": "cli/ipc_proxy.py", "notes": [
        "bytes are base64 (standard, padded); text fields are the exact str the function returned",
        "registration: the bytes the registration `proof` signs (body without `proof`, sorted keys, compact, "
        "ensure_ascii) — mesh_registration_body_bytes",
        "vmsg: the via message signature input; its last line is sha256 of the msg as json.dumps(sort_keys, compact, "
        "ensure_ascii default) — mesh_vmsg_input",
    ]}
    # registration proof body (spec.md B §1.4)
    reg = []
    for i, v in enumerate(TRICKY):
        body = {"aid": "I" + "A" * 43, "name": "cell-1", "isolation": "reduced", "pop_spki": "MCowBQYDK2VwAyEA",
                "extra": v, "proof": "v1.new.1.x.y"}
        reg.append({"body": body, "bytes": b64(ipc.mesh_registration_body_bytes(body))})
    out["registration"] = reg
    # via message input and its digest (spec.md B §3.8)
    vm = []
    for i, msg in enumerate(TRICKY):
        args = ("vs_" + "a" * 22, "msh_" + "1" * 32, "ins_" + "2" * 32, "msh_" + "3" * 32, "ins_" + "4" * 32, 7 + i,
                1795000000000 + i, msg)
        vm.append({"vs": args[0], "from_mesh": args[1], "from_ins": args[2], "to_mesh": args[3], "to_ins": args[4],
                   "ctr": args[5], "ts": args[6], "msg": msg,
                   "msg_canon": b64(json.dumps(msg, sort_keys=True, separators=(",", ":")).encode()),
                   "bytes": b64(ipc.mesh_vmsg_input(*args))})
    out["vmsg"] = vm
    # PoP header input (spec.md B §1.2)
    out["pop"] = [{"method": m, "path": p, "ts": ts, "nonce": n, "body": b64(bd),
                   "bytes": b64(ipc.mesh_pop_input(m, p, ts, n, bd))}
                  for m, p, ts, n, bd in (("post", "/meshes/msh_x/credential", 1795000000, "n" * 22, b'{"a":1}'),
                                          ("GET", "/meshes/msh_x/revocations?wait=25&since=3", 1795000001, "N" * 22,
                                           b""),
                                          ("ECHO", "/echo", 1, "0" * 22, b""))]
    # the TLS hello, island and via transcripts (spec.md B §4.3, §3.9, §3.8)
    out["tls_client"] = [{"args": a, "bytes": b64(ipc.mesh_tls_client_input(*a))} for a in (
        ["s" * 43, "c" * 43, "n" * 22, 1795000000, "msh_" + "1" * 32, "ins_" + "2" * 32, "msh_" + "1" * 32,
         "ins_" + "3" * 32],)]
    out["island"] = [{"args": a, "bytes": b64(ipc.mesh_island_input(*a))} for a in (
        ["i", "n1", "n2", "s1", "s2", "m1", "m2", "i1", "i2"], ["r", "n1", "n2", "s1", "s2", "m1", "m2", "i1", "i2"])]
    out["via_transcript"] = [{"args": a, "text": ipc.mesh_via_transcript(*a)} for a in (
        ["vs", "msh_a", "ins_a", "msh_b", "ins_b", "ins_r", "n3", "n1"],)]
    # mesh aid from an Ed25519 SPKI (spec.md B §2.3), and a local aid from its inception (spec.md A §4.8)
    aids = []
    for seed in ("a", "b", "c"):
        raw = hashlib.sha256(seed.encode()).digest()
        spki = ipc.MESH_ED25519_SPKI_PREFIX + raw
        aids.append({"spki": b64(spki), "aid": ipc.mesh_aid_from_spki(spki), "spki_s256": ipc.mesh_spki_s256(spki)})
    out["mesh_aid"] = aids
    loc = []
    for k in ("0" * 64, "f" * 64):
        inception = {"v": "a4sx-icp-0", "k": [k], "nt": [], "bt": 0, "b": []}
        canon = json.dumps(inception, sort_keys=True, separators=(",", ":")).encode()
        loc.append({"inception": inception, "canon": b64(canon),
                    "aid": "I" + base64.urlsafe_b64encode(hashlib.sha256(canon).digest()).decode().rstrip("=")})
    out["local_aid"] = loc
    # the per-message tag in notices and relayed texts (spec.md A §3.8)
    out["marker"] = [{"msg_id": m, "tag": ipc.marker(m)} for m in
                     ("01JD0000000000000000000000.0123456789abcdef", "x", "ü")]
    # Claude Code envelopes (spec.md A §3.8): build, and parse of what was built
    env = []
    for attrs, body in (({"from": "uds:/r/cc-socks/1.sock", "from-name": "alice", "from-mode": "prompting"}, "hi"),
                        ({"from": "uds:/r/2.sock", "from-name": "bob (unverified)", "from-mode": "bypass"},
                         "two\nlines «ü» 😀"),
                        ({"from": "uds:/r/3.sock", "from-name": "c"}, "")):
        text = ipc.build_envelope(attrs, body)
        env.append({"attrs": attrs, "body": body, "text": text, "parsed": list(ipc.parse_envelope(text))})
    out["envelope"] = env
    return out


def render(ipc) -> str:
    return json.dumps(vectors(ipc), indent=1, sort_keys=True, ensure_ascii=True) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="exit 1 when the committed file is stale")
    a = ap.parse_args(argv)
    text = render(load_proxy())
    if a.check:
        cur = OUT.read_text() if OUT.exists() else ""
        if cur != text:
            print(f"{OUT.relative_to(ROOT)} is stale: run python3 tools/export_ipc_proxy_vectors.py", file=sys.stderr)
            return 1
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
