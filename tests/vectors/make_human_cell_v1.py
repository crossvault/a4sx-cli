"""Writes `human-cell-v1.json`, the shared test vectors of spec mesh-registry v0.12 §34.12 (run once; HPKE sealing is
randomized in pyca, so a new run gives new `enc` / `ct` that open the same way — the checked-in file is the
reference). Usage:

    python -m tests.vectors.make_human_cell_v1 RFC9180_VECTORS_JSON BIP39_ENGLISH_TXT
    python -m tests.vectors.make_human_cell_v1 --extend     # adds what a version added, re-sealing nothing

RFC9180_VECTORS_JSON: the CFRG HPKE draft repository's `test-vectors.json` (two cases are copied in);
BIP39_ENGLISH_TXT: the BIP-39 English word list (its SHA-256 is pinned in the output).
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

from tests.vectors import human_cell_v1_ref as hc

OUT = Path(__file__).with_name("human-cell-v1.json")
BIP39_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
NOW = 1796256000                                   # 2026-12-03T00:00:00Z, the vectors' clock
MESH = "msh_" + "a1" * 16
MEMBER = "mbr_" + "b2" * 16
CELL = "ins_" + "c3" * 16
HOLD_EXP = NOW + 900
#: the spec version these vectors were last checked against (§16: the file's own `v` and the wire versions don't move
#: with it); the c1 bytes are those of v0.12, unchanged since
SPEC = "mesh-registry v0.12.5 §34"


def seed(label: str) -> bytes:
    return hashlib.sha256(b"a4sx-hc-vectors/1:" + label.encode()).digest()


def main(rfc_path: str, bip39_path: str) -> None:
    wl_raw = Path(bip39_path).read_bytes()
    assert hashlib.sha256(wl_raw).hexdigest() == BIP39_SHA256
    wl = wl_raw.decode().split()
    assert len(wl) == 2048
    out: dict = {"v": 1, "spec": SPEC, "now": NOW, "bip39_english_sha256": BIP39_SHA256}

    # --- RFC 9180 A.1.1 / A.2.1, first encryption (sequence 0), from the CFRG test-vectors.json
    allv = json.loads(Path(rfc_path).read_text())
    out["rfc9180"] = []
    for aead, sec in ((1, "A.1.1"), (3, "A.2.1")):
        c = next(x for x in allv if (x["mode"], x["kem_id"], x["kdf_id"], x["aead_id"]) == (0, 32, 1, aead))
        e = c["encryptions"][0]
        out["rfc9180"].append({"section": sec, "mode": 0, "kem_id": 32, "kdf_id": 1, "aead_id": aead,
                               "skRm": c["skRm"], "pkRm": c["pkRm"], "enc": c["enc"], "info": c["info"],
                               "aad": e["aad"], "ct": e["ct"], "pt": e["pt"]})

    # --- keys
    cell_sign = hc.ed_sk(seed("cell.sign"))
    cell_seal = seed("cell.seal")
    devs = {}
    for name in ("d1", "d2", "d3", "d4"):
        devs[name] = {"dev": "dev_" + hashlib.sha256(name.encode()).hexdigest()[:16],
                      "sign": hc.ed_sk(seed(name + ".sign")), "seal": seed(name + ".seal")}
    pk = {n: (hc.ed_pk_raw(d["sign"]), hc.x_pk_raw(hc.x_sk(d["seal"]))) for n, d in devs.items()}
    out["keys"] = {"cell": {"instance_id": CELL, "sign_seed": seed("cell.sign").hex(),
                            "sign_pk": hc.b64u(hc.ed_pk_raw(cell_sign)), "seal_sk": cell_seal.hex(),
                            "seal_pk": hc.b64u(hc.x_pk_raw(hc.x_sk(cell_seal)))},
                   **{n: {"dev": d["dev"], "sign_seed": seed(n + ".sign").hex(), "sign_pk": hc.b64u(pk[n][0]),
                          "seal_sk": d["seal"].hex(), "seal_pk": hc.b64u(pk[n][1])} for n, d in devs.items()}}

    # --- HC-4 the chain: root d1 (read+decide), add d2 (read) by d1, add d3 (read+decide) by d1, remove d2 by d2
    hiid = hc.human_iid(MESH, MEMBER, *pk["d1"])
    root = hc.sign_rec({"v": 1, "t": "root", "mesh_id": MESH, "member_id": MEMBER, "human_iid": hiid, "seq": 0,
                        "dev": devs["d1"]["dev"], "sign_pk": hc.b64u(pk["d1"][0]), "seal_pk": hc.b64u(pk["d1"][1]),
                        "caps": ["read", "decide"], "label": "laptop browser", "at": NOW - 3600}, devs["d1"]["sign"])
    recs = [root]

    def add(t, signer, **f):
        rec = {"v": 1, "t": t, "mesh_id": MESH, "human_iid": hiid, "seq": len(recs), "prev": hc.rec_hash(recs[-1]),
               **f}
        recs.append(hc.sign_rec(rec, signer))

    add("add", devs["d1"]["sign"], dev=devs["d2"]["dev"], sign_pk=hc.b64u(pk["d2"][0]), seal_pk=hc.b64u(pk["d2"][1]),
        caps=["read"], label="a4sx mesh me", by=devs["d1"]["dev"], at=NOW - 3000)
    add("add", devs["d1"]["sign"], dev=devs["d3"]["dev"], sign_pk=hc.b64u(pk["d3"][0]), seal_pk=hc.b64u(pk["d3"][1]),
        caps=["read", "decide"], label="phone browser", by=devs["d1"]["dev"], at=NOW - 2000)
    add("remove", devs["d2"]["sign"], dev=devs["d2"]["dev"], by=devs["d2"]["dev"], at=NOW - 1000)
    ch = hc.verify_chain(recs, mesh_id=MESH, member_id=MEMBER)
    out["HC-4"] = {"what": "chain: root, add (read), add (read+decide), remove (self)", "mesh_id": MESH,
                   "member_id": MEMBER, "human_iid": hiid, "records": recs,
                   "signing_inputs_hex": [hc.chain_sig_input(r).hex() for r in recs],
                   "prev_of_next": [hc.rec_hash(r) for r in recs], "head": ch["head"], "seq": ch["seq"],
                   "live": sorted(ch["live"])}

    # --- HC-5 fingerprints and the derived id
    F = hc.root_fingerprint(MESH, MEMBER, *pk["d1"])
    D = hc.device_fingerprint(hiid, devs["d3"]["dev"], *pk["d3"])
    out["HC-5"] = {"what": "root fingerprint (eight words), human_iid, device check",
                   "human_iid": hiid, "F_hex": F.hex(), "F_words8": hc.words(F, 8, wl),
                   "F_indices8": [wl.index(w) for w in hc.words(F, 8, wl)],
                   "D_dev": devs["d3"]["dev"], "D_hex": D.hex(), "D_words8": hc.words(D, 8, wl)}

    # --- HC-1 / HC-2: cell -> human, one frame per live device (d1, d3)
    item = {"id": "m_" + "7" * 20, "sender": {"instance_id": "ins_" + "d4" * 16, "name": "reviewer",
                                              "person": "Bob (person)"}, "where": "lab", "mode": "prompting",
            "text": "Please merge #12 after the tests pass."}
    item_h = hc.b64u(hc.sha(hc.jcs(item)))
    areq = {"v": 1, "t": "approval_request", "hold_id": "h_" + "Q" * 22, "item": item, "item_sha256": item_h,
            "hold_exp": HOLD_EXP, "chain_seq": ch["seq"], "chain_head": ch["head"]}
    body = hc.jcs(areq)
    for vid, suite in (("HC-1", "x25519-sha256-chacha20poly1305"), ("HC-2", "x25519-sha256-aes128gcm")):
        frames = []
        msg_id = hc.b64u(hc.sha(vid.encode())[:16])
        exp = NOW + 900
        hdr = hc.hdr_bytes(MESH, CELL, "", hiid, msg_id, exp)
        for n in ("d1", "d3"):
            frames.append(hc.seal(suite, body, cell_sign, pk[n][1], mesh_id=MESH, from_iid=CELL, from_dev="",
                                  to_iid=hiid, msg_id=msg_id, exp=exp, rcpt_dev=devs[n]["dev"]))
        sig = cell_sign.sign(hc.sig_input(hdr, body))
        out[vid] = {"what": f"approval request cell -> human, {suite}, one frame per live device", "suite": suite,
                    "body_jcs": body.decode(), "hdr_hex": hdr.hex(), "sig_input_hex": hc.sig_input(hdr, body).hex(),
                    "sig": hc.b64u(sig), "pt_hex": hc.pt_bytes(body, sig).hex(),
                    "info_hex": {devs[n]["dev"]: hc.info_bytes(hdr, devs[n]["dev"]).hex() for n in ("d1", "d3")},
                    "frames": frames}

    # --- HC-3: device d3 -> cell, the decision
    dmsg = hc.b64u(hc.sha(b"HC-3")[:16])
    dexp = NOW + 600
    dec = {"v": 1, "t": "decision", "mesh_id": MESH, "cell_iid": CELL, "hold_id": areq["hold_id"],
           "item_sha256": item_h, "decision": "deliver", "exp": dexp, "chain_seq": ch["seq"], "chain_head": ch["head"]}
    dbody = hc.jcs(dec)
    dfr = hc.seal("x25519-sha256-aes128gcm", dbody, devs["d3"]["sign"], hc.x_pk_raw(hc.x_sk(cell_seal)),
                  mesh_id=MESH, from_iid=hiid, from_dev=devs["d3"]["dev"], to_iid=CELL, msg_id=dmsg, exp=dexp,
                  rcpt_dev="cell")
    dhdr = hc.hdr_bytes(MESH, hiid, devs["d3"]["dev"], CELL, dmsg, dexp)
    out["HC-3"] = {"what": "decision device -> cell (deliver), aes128gcm", "item": item, "item_jcs": hc.jcs(item).decode(),
                   "item_sha256": item_h, "hold_id": areq["hold_id"], "hold_exp": HOLD_EXP, "body_jcs": dbody.decode(),
                   "hdr_hex": dhdr.hex(), "info_hex": hc.info_bytes(dhdr, "cell").hex(), "frame": dfr}

    # --- HC-6: device PoP header, the WebSocket device auth, a cell's signed keys
    ts, nonce = NOW, hc.b64u(hc.sha(b"HC-6 nonce")[:16])
    path_q = f"/meshes/{MESH}/human/{hiid}/chain"
    rb = hc.jcs({"record": "…"})
    psig = devs["d1"]["sign"].sign(hc.pop_input("POST", path_q, ts, nonce, rb))
    anonce = hc.sha(b"HC-6 challenge")
    asig = devs["d1"]["sign"].sign(hc.auth_input(MESH, hiid, devs["d1"]["dev"], anonce))
    kin = hc.cell_keys_input(MESH, CELL, 3, hc.ed_pk_raw(cell_sign), hc.x_pk_raw(hc.x_sk(cell_seal)))
    out["HC-6"] = {"what": "device PoP (HTTP), device auth (after the WebSocket upgrade), a cell's signed keys",
                   "pop": {"method": "POST", "path_and_query": path_q, "ts": ts, "nonce": nonce, "body": rb.decode(),
                           "input": hc.pop_input("POST", path_q, ts, nonce, rb).decode(),
                           "header": f"v1.{hiid}.{devs['d1']['dev']}.{ts}.{nonce}.{hc.b64u(psig)}"},
                   "auth": {"challenge_nonce": hc.b64u(anonce),
                            "input_hex": hc.auth_input(MESH, hiid, devs["d1"]["dev"], anonce).hex(),
                            "sig": hc.b64u(asig)},
                   "cell_keys": {"instance_id": CELL, "kseq": 3, "input_hex": kin.hex(),
                                 "ksig": hc.b64u(cell_sign.sign(kin))}}

    # --- negatives (§34.12 HC-N): data the verifiers must refuse, with the step that refuses it
    neg = []
    good = out["HC-1"]["frames"][0]

    def n(nid, what, step, **data):
        neg.append({"id": nid, "what": what, "step": step, **data})

    n("HC-N1", "frame header names another mesh", "mesh_id", frame={**good, "mesh_id": "msh_" + "e" * 32},
      rcpt="d1", sender="cell")
    n("HC-N2", "frame to another cell", "recipient", frame={**good, "to_iid": "ins_" + "e" * 32}, rcpt="d1",
      sender="cell")
    n("HC-N3", "another msg_id in the cleartext header", "open", frame={**good, "msg_id": hc.b64u(b"x" * 16)},
      rcpt="d1", sender="cell")
    n("HC-N4", "d1's ciphertext relabelled for d3", "open",
      frame={**good, "rcpt_dev": devs["d3"]["dev"]}, rcpt="d3", sender="cell")
    flip = bytearray(hc.unb64u(good["ct"]))
    flip[-1] ^= 1
    n("HC-N5", "a flipped tag bit", "open", frame={**good, "ct": hc.b64u(bytes(flip))}, rcpt="d1", sender="cell")
    n("HC-N6", "expired frame (now = exp + 121 s)", "expired", frame=good, rcpt="d1", sender="cell",
      now=good["exp"] + 121)
    n("HC-N7", "the same frame twice", "replay", frame=good, rcpt="d1", sender="cell", twice=True)
    trail = hc.seal("x25519-sha256-chacha20poly1305", body, cell_sign, pk["d1"][1], mesh_id=MESH, from_iid=CELL,
                    from_dev="", to_iid=hiid, msg_id=hc.b64u(b"N8" * 8), exp=NOW + 900, rcpt_dev=devs["d1"]["dev"],
                    pt_override=hc.pt_bytes(body, cell_sign.sign(hc.sig_input(
                        hc.hdr_bytes(MESH, CELL, "", hiid, hc.b64u(b"N8" * 8), NOW + 900), body))) + b"\x00")
    n("HC-N8", "plaintext with a trailing byte", "pt_length", frame=trail, rcpt="d1", sender="cell")
    short = struct.pack(">I", len(body) + 1) + body + cell_sign.sign(b"x")
    shortfr = hc.seal("x25519-sha256-chacha20poly1305", body, cell_sign, pk["d1"][1], mesh_id=MESH, from_iid=CELL,
                      from_dev="", to_iid=hiid, msg_id=hc.b64u(b"N9" * 8), exp=NOW + 900, rcpt_dev=devs["d1"]["dev"],
                      pt_override=short)
    n("HC-N9", "plaintext length field off by one", "pt_length", frame=shortfr, rcpt="d1", sender="cell")
    n("HC-N10", "frame exp beyond the delivery limit (24 h + skew)", "exp_too_far",
      frame={**good, "exp": NOW + 86400 + 121}, rcpt="d1", sender="cell")
    sigL = bytearray(hc.unb64u(recs[1]["sig"]))
    L = 2 ** 252 + 27742317777372353535851937790883648493
    s_ = int.from_bytes(sigL[32:], "little") + L
    n("HC-N11", "chain record signature with S + L (malleated)", "signature",
      records=[recs[0], {**recs[1], "sig": hc.b64u(bytes(sigL[:32]) + s_.to_bytes(32, "little"))}])
    bad_prev = [recs[0], {**recs[1], "prev": hc.b64u(b"\x00" * 32)}]
    n("HC-N12", "a chain with a wrong prev", "prev", records=bad_prev)
    n("HC-N13", "a rolled-back chain (pinned seq 3, served seq 2)", "rollback", records=recs[:3],
      pinned={"human_iid": hiid, "root_sign_pk": root["sign_pk"], "root_seal_pk": root["seal_pk"], "seq": 3,
              "head": ch["heads"][3]})
    other = hc.ed_sk(seed("intruder.sign"))
    oseal = hc.x_pk_raw(hc.x_sk(seed("intruder.seal")))
    ohiid = hc.human_iid(MESH, MEMBER, hc.ed_pk_raw(other), oseal)
    oroot = hc.sign_rec({**{k: v for k, v in root.items() if k != "sig"}, "human_iid": ohiid,
                         "sign_pk": hc.b64u(hc.ed_pk_raw(other)), "seal_pk": hc.b64u(oseal)}, other)
    n("HC-N14", "a different root for the same person than the pinned one", "pin_mismatch", records=[oroot],
      pinned={"human_iid": hiid, "root_sign_pk": root["sign_pk"], "root_seal_pk": root["seal_pk"], "seq": 0,
              "head": ch["heads"][0]})
    # an add signed by d2 after d2 removed itself
    late = hc.sign_rec({"v": 1, "t": "add", "mesh_id": MESH, "human_iid": hiid, "seq": 4, "prev": ch["head"],
                        "dev": devs["d4"]["dev"], "sign_pk": hc.b64u(pk["d4"][0]), "seal_pk": hc.b64u(pk["d4"][1]),
                        "caps": ["read"], "by": devs["d2"]["dev"], "at": NOW}, devs["d2"]["sign"])
    n("HC-N15", "an add signed by a removed device", "by_not_live", records=recs + [late])
    reuse = hc.sign_rec({"v": 1, "t": "add", "mesh_id": MESH, "human_iid": hiid, "seq": 4, "prev": ch["head"],
                         "dev": devs["d4"]["dev"], "sign_pk": hc.b64u(pk["d2"][0]), "seal_pk": hc.b64u(pk["d4"][1]),
                         "caps": ["read"], "by": devs["d1"]["dev"], "at": NOW}, devs["d1"]["sign"])
    n("HC-N16", "a removed device's key reused under a new device id", "key_reused", records=recs + [reuse])
    ident = bytes([1]) + bytes(31)
    small = hc.sign_rec({"v": 1, "t": "add", "mesh_id": MESH, "human_iid": hiid, "seq": 4, "prev": ch["head"],
                         "dev": devs["d4"]["dev"], "sign_pk": hc.b64u(ident), "seal_pk": hc.b64u(pk["d4"][1]),
                         "caps": ["read"], "by": devs["d1"]["dev"], "at": NOW}, devs["d1"]["sign"])
    n("HC-N17", "a small-order Ed25519 key (the identity) in an add", "bad_key", records=recs + [small])
    zero = hc.sign_rec({"v": 1, "t": "add", "mesh_id": MESH, "human_iid": hiid, "seq": 4, "prev": ch["head"],
                        "dev": devs["d4"]["dev"], "sign_pk": hc.b64u(pk["d4"][0]), "seal_pk": hc.b64u(bytes(32)),
                        "caps": ["read"], "by": devs["d1"]["dev"], "at": NOW}, devs["d1"]["sign"])
    n("HC-N18", "an all-zero (small-order) X25519 key in an add", "bad_key", records=recs + [zero])
    n("HC-N19", "identity key with an all-zero signature (accepted by a non-strict verifier)", "strict",
      sign_pk=hc.b64u(ident), sig=hc.b64u(ident + bytes(32)), msg_hex=b"anything".hex())

    def dneg(nid, what, step, sender_dev="d3", chain_len=4, **change):
        b = {**dec, **change}
        mid = hc.b64u(hc.sha(nid.encode())[:16])
        fexp = change.get("_fexp", dexp)
        b.pop("_fexp", None)
        bb = hc.jcs(b)
        fr = hc.seal("x25519-sha256-chacha20poly1305", bb, devs[sender_dev]["sign"], hc.x_pk_raw(hc.x_sk(cell_seal)),
                     mesh_id=MESH, from_iid=hiid, from_dev=devs[sender_dev]["dev"], to_iid=CELL, msg_id=mid,
                     exp=fexp, rcpt_dev="cell")
        n(nid, what, step, decision_frame=fr, sender=sender_dev, chain_len=chain_len)

    dneg("HC-N20", "decision with another item_sha256", "item_sha256", item_sha256=hc.b64u(hc.sha(b"other")))
    dneg("HC-N21", "decision naming another cell", "cell_iid", cell_iid="ins_" + "e" * 32)
    dneg("HC-N22", "decision for another hold", "hold_id", hold_id="h_" + "Z" * 22)
    dneg("HC-N23", "decision exp past the hold", "exp_cap", exp=HOLD_EXP + 1, _fexp=HOLD_EXP + 1)
    dneg("HC-N24", "decision exp past its frame's exp", "exp_cap", exp=dexp, _fexp=dexp - 10)
    dneg("HC-N25", "decision from a read-only device (d2 before removal: use the 3-record chain)",
         "device_cannot_decide", sender_dev="d2", chain_len=3)
    n("HC-N26", "the HC-3 decision frame replayed", "replay", decision_frame=dfr, sender="d3", twice=True, chain_len=4)
    dneg("HC-N27", "decision from a removed device (d2, 4-record chain)", "device_not_live", sender_dev="d2")
    n("HC-N28", "device PoP replayed (same nonce within 5 minutes)", "pop_replay", pop=out["HC-6"]["pop"], twice=True)
    n("HC-N29", "device PoP outside the ±120 s window", "pop_window", pop=out["HC-6"]["pop"], now=NOW + 121)
    n("HC-N30", "a decision while the pin is unconfirmed", "unconfirmed", decision_frame=dfr, sender="d3",
      chain_len=4, gate={"confirmed": False})
    n("HC-N31", "a decision with a stale chain (fetched 61 s ago): fail closed", "stale_chain", decision_frame=dfr,
      sender="d3", chain_len=4, gate={"fetched_at": NOW - 61})
    dneg("HC-N32", "decision whose chain_seq is above the proxy's chain", "chain_ahead", chain_seq=5)
    n("HC-N33", "a decision from a paused human cell", "paused", decision_frame=dfr, sender="d3", chain_len=4,
      gate={"paused": True})
    n("HC-N34", "a frame whose enc is a small-order point (all zeros)", "bad_enc",
      frame={**good, "enc": hc.b64u(bytes(32))}, rcpt="d1", sender="cell")
    k2 = hc.cell_keys_input(MESH, CELL, 2, hc.ed_pk_raw(cell_sign), hc.x_pk_raw(hc.x_sk(cell_seal)))
    n("HC-N35", "a cell's keys with a valid ksig but a kseq below the pinned one", "kseq_rollback",
      cell_keys={"pop_spki": "", "seal_pk": hc.b64u(hc.x_pk_raw(hc.x_sk(cell_seal))), "kseq": 2,
                 "ksig": hc.b64u(cell_sign.sign(k2))},
      pinned={"sign_pk": hc.b64u(hc.ed_pk_raw(cell_sign)), "kseq": 3})
    out["negatives"] = neg + v0125_negatives(good)
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")


def v0125_negatives(good: dict) -> list[dict]:
    """v0.12.5: the delivery skew of sealed frames and decisions is 60 s (§34.6.4), so a frame whose `exp` passed 61
    to 120 s ago is refused; a verifier that applies the ±120 s PoP window to `exp` accepts both."""
    return [{"id": "HC-N36", "what": "expired frame, now = exp + 61 s (the delivery skew is 60 s, not 120)",
             "step": "expired", "frame": good, "rcpt": "d1", "sender": "cell", "now": good["exp"] + 61},
            {"id": "HC-N37", "what": "expired frame, now = exp + 120 s (inside a 120 s window, outside the 60 s one)",
             "step": "expired", "frame": good, "rcpt": "d1", "sender": "cell", "now": good["exp"] + 120}]


def extend() -> None:
    """Brings the checked-in file to this generator's version without re-sealing anything (`--extend`): the header,
    the HC-5 description and the v0.12.5 negatives, which need no new ciphertext."""
    out = json.loads(OUT.read_text())
    out["spec"] = SPEC
    out["HC-5"]["what"] = "root fingerprint (eight words), human_iid, device check"
    new = v0125_negatives(out["HC-1"]["frames"][0])
    ids = {n["id"] for n in new}
    out["negatives"] = [n for n in out["negatives"] if n["id"] not in ids] + new
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    if sys.argv[1:] == ["--extend"]:
        extend()
    else:
        main(sys.argv[1], sys.argv[2])
