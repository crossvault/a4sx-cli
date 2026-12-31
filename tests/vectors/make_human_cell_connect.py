"""Writes `human-cell-connect.json` (mesh-registry v0.12.43 §34.22). Deterministic: a new run gives the same file.

    python -m tests.vectors.make_human_cell_connect OUT_JSON
"""
from __future__ import annotations

import hashlib
import json
import sys

from tests.vectors import human_cell_connect_ref as ref

NOW = 1_800_000_000


def _b(label: str) -> bytes:
    return hashlib.sha256(("a4sx-connect-vectors/1:" + label).encode()).digest()


def _spki(label: str) -> str:
    return ref.b64u(bytes.fromhex("302a300506032b6570032100") + _b(label))


def _suite(name: str, kseq: int) -> dict:
    """An entry of the keys document (§34.15.5) in its shape; the signatures aren't real, the MAC doesn't check them."""
    return {"suite": name, "sign_pk": ref.b64u(_b(name + " sign")), "seal_pk": ref.b64u(_b(name + " seal")), "kseq": kseq,
            "bind": ref.b64u(_b(name + " bind") * 2), "ksig": ref.b64u(_b(name + " ksig") * 2)}


def build() -> dict:
    key = _b("K")
    h32 = lambda x: "0000" + _b(x).hex()[:28]                      # ids nobody can take for real ones  # noqa: E731
    mesh, cell = "msh_" + h32("mesh"), "ins_" + h32("cell")
    root = {"mesh_id": mesh, "member_id": "mbr_" + h32("member"), "human_iid": "ins_" + h32("human"),
            "root_sign_pk": ref.b64u(_b("root sign")), "root_seal_pk": ref.b64u(_b("root seal")), "key_origin": "key.a4sx.example"}
    person = {**root, "id": f"{mesh}.{cell}", "cell_iid": cell, "dev": "dev_" + h32("dev")[:16], "here": True, "approve": "any", "rev": NOW - 60}
    back = {"id": person["id"], "mesh_id": mesh, "human_iid": root["human_iid"], "cell_iid": cell, "pop_spki": _spki("inst"),
            "suites": [_suite("a4sx-hc-pqk1", 3), _suite("a4sx-hc-pq1", 1)]}
    other = {"id": f"{mesh}.ins_{h32('other cell')}", "mesh_id": "msh_" + h32("other mesh"), "member_id": "mbr_" + h32("other member"),
             "cell_iid": "ins_" + h32("other cell"), "human_iid": "ins_" + h32("other human"), "root_sign_pk": ref.b64u(_b("false root")),
             "root_seal_pk": ref.b64u(_b("false seal")), "key_origin": "key.evil.example", "dev": "dev_" + h32("other dev")[:16], "here": False,
             "approve": "strong", "rev": NOW}
    cells = {"id": other["id"], "mesh_id": other["mesh_id"], "human_iid": other["human_iid"], "cell_iid": other["cell_iid"], "pop_spki": _spki("false inst"),
             "suites": [{**back["suites"][0], "seal_pk": other["root_seal_pk"]}, back["suites"][1]]}
    good = ref.check_value({**root, "approve": "any", "rev": NOW - 60, "made": NOW - 60})

    def cmd(what: str, *, approve: str = "any", rev: int = NOW - 60, made: int = NOW - 60, value: str | None = None, at: dict | None = None) -> dict:
        v = value or ref.check_value({**root, "approve": approve, "rev": rev, "made": made})
        r = {**root, **(at or {})}
        ok, rule = ref.check_command(v, r, NOW)
        return {"what": what, "value": v, "root": r, "confirmed": ok, "rule": rule}

    return {
        "v": 1, "spec": "mesh-registry v0.12.43 §34.22.1, §34.22.2 (person_chat)", "now": NOW, "key": ref.b64u(key),
        "link": ref.link(root["key_origin"], person["id"], key),
        "person": {"fields": person, "mac": ref.person_mac(key, person),
                   "other_label_mac": ref._mac(key, ref.CONNECT_CELL, {"v": 1, **person}),
                   # each differs in one field only and must not match
                   "changed": [{"field": k, "fields": {**person, k: other[k]}} for k in sorted(other)]},
        "person_without_rule": {"fields": {**person, "here": False, "rev": 0}, "mac": ref.person_mac(key, {**person, "here": False, "rev": 0})},
        "cell": {"fields": back, "mac": ref.cell_mac(key, back), "other_label_mac": ref._mac(key, ref.CONNECT, {"v": 1, **back}),
                 "changed": [{"field": k, "fields": {**back, k: cells[k]}} for k in sorted(cells)]
                 # the list as it stands in the document: another order or one entry less isn't the same
                 + [{"field": "suites", "fields": {**back, "suites": s}} for s in (back["suites"][::-1], back["suites"][:1])]},
        "commands": [
            cmd("fresh, any"), cmd("fresh, strong", approve="strong"), cmd("no rule was ever set", rev=0),
            cmd("made 24 hours ago", made=NOW - 86400), cmd("older: the identity counts, the rule doesn't", made=NOW - 86401),
            cmd("made 120 s ahead", made=NOW + 120), cmd("made further ahead", made=NOW + 121),
            cmd("rev 120 s ahead", rev=NOW + 120), cmd("rev further ahead", rev=NOW + 121),
            cmd("another root", at={"root_sign_pk": other["root_sign_pk"]}), cmd("another member", at={"member_id": other["member_id"]}),
            cmd("another key origin", at={"key_origin": other["key_origin"]}), cmd("another mesh", at={"mesh_id": other["mesh_id"]}),
            cmd("the rule's letter changed", value=good.replace("a4sx-hc1-s", "a4sx-hc1-a").replace("a4sx-hc1-a", "a4sx-hc1-s")),
            cmd("made changed", value=good.replace(f".{NOW - 60}.{NOW - 60}.", f".{NOW - 60}.{NOW - 59}.")),
            cmd("a leading zero", value=good.replace(f"-a.{NOW - 60}", f"-a.0{NOW - 60}")), cmd("a line break after it", value=good + "\n"),
            cmd("cut short", value=good[:-1]), cmd("another version", value=good.replace("a4sx-hc1-", "a4sx-hc2-")),
        ],
        "bad_links": [
            {"what": "another host", "link": ref.link(other["key_origin"], person["id"], key)},
            {"what": "http", "link": ref.link(root["key_origin"], person["id"], key).replace("https:", "http:")},
            {"what": "a short key", "link": ref.link(root["key_origin"], person["id"], key)[:-1]},
            {"what": "no key", "link": f"https://{root['key_origin']}/connect#i={person['id']}"},
            {"what": "two keys", "link": ref.link(root["key_origin"], person["id"], key) + "&k=" + ref.b64u(_b("K2"))},
            {"what": "one field more", "link": ref.link(root["key_origin"], person["id"], key) + "&x=1"},
            {"what": "the key as a query", "link": ref.link(root["key_origin"], person["id"], key).replace("#", "?")},
            {"what": "an id that isn't one", "link": ref.link(root["key_origin"], "javascript:alert(1)", key)},
        ],
    }


if __name__ == "__main__":
    with open(sys.argv[1], "w", encoding="utf-8") as f:
        f.write(json.dumps(build(), ensure_ascii=False, indent=1) + "\n")
