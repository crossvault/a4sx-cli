"""Writes `human-cell-cell-key-words.json`, the shared vectors of the cell-key words of spec mesh-registry v0.12 §34.5:
the eight words of `SHA-256("a4sx-cell-key/1" ‖ 0x00 ‖ lp(mesh_id) ‖ lp(instance_id) ‖ instance public key)` that
`a4sx mesh me cells` and the You tab show (lp: a 2-byte big-endian length, then the UTF-8 bytes, §34.6.1; the key raw,
32 bytes, as in `ksig`; words: 11 bits each from the most significant end into the BIP-39 English list, §34.3).
Standard library only, nothing from cli/. The inputs are the vector cell of `human-cell-v1.json`. Usage:

    python -I tests/vectors/make_human_cell_cell_key_words.py BIP39_ENGLISH_TXT

BIP39_ENGLISH_TXT: the BIP-39 English word list (its SHA-256 is pinned in the output).
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).parent
OUT = HERE / "human-cell-cell-key-words.json"
BIP39_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")   # DER SPKI header of a raw Ed25519 key


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def lp(s: str) -> bytes:
    b = s.encode("utf-8")
    return len(b).to_bytes(2, "big") + b


def case(what: str, mesh_id: str, instance_id: str, inst_pk: bytes, wl: list[str]) -> dict:
    assert len(inst_pk) == 32
    msg = b"a4sx-cell-key/1" + b"\x00" + lp(mesh_id) + lp(instance_id) + inst_pk
    full = hashlib.sha256(msg).digest()
    bits = "".join(f"{b:08b}" for b in full)
    idx = [int(bits[11 * i:11 * i + 11], 2) for i in range(8)]
    return {"what": what, "mesh_id": mesh_id, "instance_id": instance_id, "inst_pk_hex": inst_pk.hex(),
            "pop_spki": b64u(ED25519_SPKI_PREFIX + inst_pk), "input_hex": msg.hex(), "hash_hex": full.hex(),
            "indices": idx, "words": [wl[i] for i in idx]}


def main(bip39_path: str) -> None:
    wl_raw = Path(bip39_path).read_bytes()
    assert hashlib.sha256(wl_raw).hexdigest() == BIP39_SHA256
    wl = wl_raw.decode().split()
    assert len(wl) == 2048
    v1 = json.loads((HERE / "human-cell-v1.json").read_text("utf-8"))
    mesh, iid = v1["HC-4"]["mesh_id"], v1["keys"]["cell"]["instance_id"]
    pk = base64.urlsafe_b64decode(v1["keys"]["cell"]["sign_pk"] + "=")
    out = {"v": 1, "spec": "mesh-registry v0.12 §34.5 (the cell-key words, eight)",
           "bip39_english_sha256": BIP39_SHA256,
           "label": "a4sx-cell-key/1", "cases": [
               case("the vector cell of human-cell-v1.json (HC-6): its mesh, its instance id, its raw instance key",
                    mesh, iid, pk, wl),
               case("the same key and instance id in another mesh: other words (the mesh id is bound)",
                    "msh_" + "e5" * 16, iid, pk, wl),
               case("the same key under another instance id: other words (the instance id is bound)",
                    mesh, "ins_" + "f6" * 16, pk, wl)]}
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
