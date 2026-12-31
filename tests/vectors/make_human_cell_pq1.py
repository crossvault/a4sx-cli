"""Writes `human-cell-pq1.json`, the shared vectors of the hybrid post-quantum suite `a4sx-hc-pq1` and of suite
selection (spec mesh-registry v0.12 §34.15), with the approval levels of v0.12.1 (§34.17, the vectors change of
§34.17.7: `reg/2`, `presence.level`, the leaf OU, level-1 / level-3 / bootstrap / B-1 / I-2 cases). HPKE sealing
and ML-DSA signing are randomized in pyca, so a new run gives new `enc` / `ct` / signatures that verify the same
way; the checked-in file is the reference. Usage:

    python -m tests.vectors.make_human_cell_pq1 XWING_JSON HPKE_PQ_JSON COMPOSITE_JSON BIP39_ENGLISH_TXT RFC9180_JSON
    python -m tests.vectors.make_human_cell_pq1 --extend    # adds what a version added to the checked-in file

XWING_JSON: `spec/test-vectors.json` of draft-connolly-cfrg-xwing-kem (commit 5cb311dc7c77, SHA-256 pinned below);
HPKE_PQ_JSON: `test-vectors.json` of draft-ietf-hpke-pq (hpkewg/hpke-pq, commit 11b5b9541e99);
COMPOSITE_JSON: `src/testvectors.json` of draft-ietf-lamps-pq-composite-sigs, published as RFC 10073
(lamps-wg/draft-composite-sigs, commit f0627ab34acf);
BIP39_ENGLISH_TXT: the BIP-39 English word list (as for `make_human_cell_v1`);
RFC9180_JSON: the CFRG HPKE repository's `test-vectors.json` (commit 5f503c564da0), for its X25519 / HKDF-SHA256 /
AES-256-GCM base case: draft-ietf-hpke-pq has no `0x647a` case with AES-256-GCM, and the AEAD layer is the same.
The c1 frame and root used by the downgrade negatives come from the checked-in `human-cell-v1.json`.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from pathlib import Path

from tests.vectors import human_cell_pq1_ref as pq
from tests.vectors import human_cell_v1_ref as hc
from tests.vectors.make_human_cell_v1 import BIP39_SHA256, CELL, HOLD_EXP, MEMBER, MESH, NOW, seed

OUT = Path(__file__).with_name("human-cell-pq1.json")
V1 = Path(__file__).with_name("human-cell-v1.json")
SOURCES = {
    "xwing": ("draft-connolly-cfrg-xwing-kem spec/test-vectors.json @ 5cb311dc7c7761c2b82d2f4a0037da2c2c7af8f3",
              "409efe197550b22985b4a0419418a0c5f2c2b193426c55bd998399ec8d3e614d"),
    "hpke_pq": ("draft-ietf-hpke-pq test-vectors.json @ 11b5b9541e9976fc9ce25902011d20dacc089066",
                "35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c"),
    "composite": ("RFC 10073 (draft-ietf-lamps-pq-composite-sigs) src/testvectors.json @ "
                  "f0627ab34acfe1aee0abce4bee91ed2b577eab76",
                  "a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0"),
    "rfc9180": ("draft-irtf-cfrg-hpke test-vectors.json @ 5f503c564da00b0687b3de75f1dfbdfc4079ad31",
                "61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6"),
}
S = pq.PQ1
#: the spec version these vectors were last checked against (§16); objects made for earlier versions keep their bytes
SPEC = "mesh-registry v0.12.8 §34.15, §34.16, §34.17, §34.19"


def _load(path: str, which: str) -> bytes:
    raw = Path(path).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SOURCES[which][1], which
    return raw


def comp(label: str) -> pq.CompSK:
    return pq.CompSK(seed(f"pq1:{label}.mldsa"), seed(f"pq1:{label}.ed"))


def main(xwing_path: str, hpke_pq_path: str, composite_path: str, bip39_path: str, rfc9180_path: str) -> None:
    wl_raw = Path(bip39_path).read_bytes()
    assert hashlib.sha256(wl_raw).hexdigest() == BIP39_SHA256
    wl = wl_raw.decode().split()
    v1 = json.loads(V1.read_text())
    out: dict = {"v": 1, "spec": SPEC, "suite": S, "now": NOW,
                 "bip39_english_sha256": BIP39_SHA256, "sources": {k: v[0] for k, v in SOURCES.items()}}

    # --- standard vectors the primitives must pass (copied from the drafts' machine-readable files)
    xw = json.loads(_load(xwing_path, "xwing"))
    hp = json.loads(_load(hpke_pq_path, "hpke_pq"))
    cv = json.loads(_load(composite_path, "composite"))
    c = next(x for x in hp if (x["mode"], x["kem_id"], x["kdf_id"], x["aead_id"]) == (0, 0x647a, 1, 3))
    e = c["encryptions"][0]
    t = next(x for x in cv["tests"] if x["tcId"] == "id-MLDSA65-Ed25519-SHA512")
    out["standard"] = {
        "xwing": [{k: x[k] for k in ("seed", "pk", "ct", "ss")} for x in xw],
        "hpke_pq": {"mode": 0, "kem_id": 0x647a, "kdf_id": 1, "aead_id": 3, "skRm": c["skRm"], "pkRm": c["pkRm"],
                    "enc": c["enc"], "info": c["info"], "aad": e["aad"], "ct": e["ct"], "pt": e["pt"]},
        "composite": {"tcId": t["tcId"], "pk": t["pk"], "sk": t["sk"], "m": cv["m"], "ctx": cv["ctx"], "s": t["s"],
                      "sWithContext": t["sWithContext"]},
    }
    rv = json.loads(_load(rfc9180_path, "rfc9180"))
    c2 = next(x for x in rv if (x["mode"], x["kem_id"], x["kdf_id"], x["aead_id"]) == (0, 32, 1, 2))
    e2 = c2["encryptions"][0]
    out["standard"]["rfc9180_aes256gcm"] = {"mode": 0, "kem_id": 32, "kdf_id": 1, "aead_id": 2, "skRm": c2["skRm"],
                                            "pkRm": c2["pkRm"], "enc": c2["enc"], "info": c2["info"],
                                            "aad": e2["aad"], "ct": e2["ct"], "pt": e2["pt"]}

    # --- keys: the cell's instance key is the v1 one (c1's signing key IS the instance key); pq1 keys are fresh
    inst = hc.ed_sk(seed("cell.sign"))
    inst_pk = hc.ed_pk_raw(inst)
    cell_sign = comp("cell")
    cell_seal_seed = seed("pq1:cell.seal")
    devs = {n: {"dev": "dev_" + hashlib.sha256(n.encode()).hexdigest()[:16], "sign": comp(n),
                "seal_seed": seed(f"pq1:{n}.seal")} for n in ("d1", "d2", "d3", "d4")}
    pk = {n: (d["sign"].pk(), pq.xwing_pk(d["seal_seed"])) for n, d in devs.items()}

    def keyrec(label, sk, seal_seed):
        return {"mldsa_seed": seed(f"pq1:{label}.mldsa").hex(), "ed_seed": seed(f"pq1:{label}.ed").hex(),
                "sign_pk": hc.b64u(sk.pk()), "seal_seed": seal_seed.hex(), "seal_pk": hc.b64u(pq.xwing_pk(seal_seed))}

    out["keys"] = {"cell": {"instance_id": CELL, "instance_pk": hc.b64u(inst_pk), **keyrec("cell", cell_sign,
                                                                                          cell_seal_seed)},
                   **{n: {"dev": d["dev"], **keyrec(n, d["sign"], d["seal_seed"])} for n, d in devs.items()}}

    # --- PQ-4 the chain (same story as HC-4): root d1, add d2 [read], add d3 [read, decide], remove d2 by d2
    hiid = pq.human_iid2(S, MESH, MEMBER, *pk["d1"])

    # --- a test FIDO MDS snapshot (§34.16.1): one root, attestation leaves per AAGUID, an allow-list
    t0 = datetime.datetime.fromtimestamp(NOW - 365 * 86400, datetime.timezone.utc)
    t1 = datetime.datetime.fromtimestamp(NOW + 3650 * 86400, datetime.timezone.utc)

    def cert(subject, key, issuer, issuer_key, serial, ca, aaguid=None, ou=None):
        names = [x509.NameAttribute(NameOID.COMMON_NAME, subject)]
        if ou:                                   # an attestation leaf: subject OU "Authenticator Attestation"
            names.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou))
        b = (x509.CertificateBuilder().subject_name(x509.Name(names))
             .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)])).public_key(key.public_key())
             .serial_number(serial).not_valid_before(t0).not_valid_after(t1)
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        if aaguid:
            b = b.add_extension(x509.UnrecognizedExtension(pq.AAGUID_OID, b"\x04\x10" + aaguid), critical=False)
        return b.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    root_key = pq.p256_sk(seed("mds:root"))
    root_der = cert("a4sx test MDS root", root_key, "a4sx test MDS root", root_key, 1, True)
    rogue_key = pq.p256_sk(seed("mds:rogue-root"))
    AAG = {"tpm": hashlib.sha256(b"aaguid:platform-tpm").digest()[:16],
           "key": hashlib.sha256(b"aaguid:security-key").digest()[:16],
           "other": hashlib.sha256(b"aaguid:certified-not-allowed").digest()[:16]}
    att_keys = {k: pq.p256_sk(seed(f"mds:att:{k}")) for k in AAG}
    OU = "Authenticator Attestation"
    leaves = {k: cert(f"attestation {k}", att_keys[k], "a4sx test MDS root", root_key, 10 + i, False, AAG[k], OU)
              for i, k in enumerate(AAG)}
    rogue_leaf = cert("attestation key (rogue)", att_keys["key"], "a4sx test MDS root", rogue_key, 99, False,
                      AAG["key"], OU)
    no_ou_leaf = cert("attestation key (no OU)", att_keys["key"], "a4sx test MDS root", root_key, 98, False,
                      AAG["key"])
    mds = {"v": 1, "no": 1, "source": "test snapshot (not FIDO's)", "next_update": "2027-01-01",
           "allow": [AAG["tpm"].hex(), AAG["key"].hex()],
           "roots": {a.hex(): [hc.b64u(root_der)] for a in AAG.values()}}
    out["mds"] = mds
    psk: dict = {}
    pcount: dict = {}

    def mkcred(name, kind, authenticator, uv=True, count=0, h=None, model=None, level=2):
        """A presence credential (P-256) at an approval level (§34.17.1; None: no `level`, a v0.12 record);
        `count` < 0 means an authenticator that always reports 0."""
        sk = pq.p256_sk(seed(f"pq1:{name}.p256"))
        rp, origin = pq.binding(kind, h or hiid)
        psk[name] = sk
        pcount[name] = count
        models[name] = model or ("tpm" if authenticator == "platform" else "key")
        cred = {"kind": kind, "authenticator": authenticator, "rp_id": rp, "origin": origin,
                "cred_id": hc.b64u(hc.sha(f"cred:{name}".encode())[:16]), "alg": -7, "pk": hc.b64u(pq.p256_pk(sk)),
                "uv": uv}
        return cred if level is None else {**cred, "level": level}

    def asrt(name, cred, challenge, *, flags=pq.UP | pq.UV, count=None, rp=None, origin=None, cred_id=None):
        if count is None:
            if pcount[name] >= 0:
                pcount[name] += 1
            count = max(pcount[name], 0)
        return pq.make_assertion(psk[name], hc.unb64u(cred_id or cred["cred_id"]), rp or cred["rp_id"],
                                 origin or cred["origin"], challenge, flags=flags, count=count)

    models: dict = {}

    def with_reg(name, cred, r, suite=S, h=None, fmt="packed", flags=pq.UP | pq.UV | pq.AT, leaf=None,
                 self_att=False, model=None, reg1=False):
        """The credential's registration: its create() over the `reg/2` challenge (§34.16.1), attested (`packed`,
        level 2) or not (`none`, levels 1 and 3: the AAGUID is zeroed as a client does for `none`). `reg1`: over
        v0.12's `reg/1` challenge instead (refused since v0.12.1)."""
        sp, xp = hc.unb64u(r["sign_pk"]), hc.unb64u(r["seal_pk"])
        ch_ = (pq.presence_reg_challenge1(suite, h or hiid, r["dev"], sp, xp, hc.unb64u(cred["cred_id"]),
                                          hc.unb64u(cred["pk"])) if reg1
               else pq.presence_reg_challenge(suite, h or hiid, r["dev"], sp, xp))
        m = model or models[name]
        if pcount[name] >= 0:
            pcount[name] += 1
        att = pq.make_attestation(fmt, psk[name], hc.unb64u(cred["cred_id"]), bytes(16) if fmt == "none" else AAG[m],
                                  cred["rp_id"], cred["origin"], ch_, att_sk=att_keys[m],
                                  x5c=None if self_att else [leaf or leaves[m]], flags=flags,
                                  count=max(pcount[name], 0))
        return {**r, "presence": {**cred, "attestation": att}}

    creds = {"d1": mkcred("d1", "browser", "platform", count=-1),       # always reports 0: no clone detection
             "d3": mkcred("d3", "browser", "roaming", count=2)}

    def by_signed(r, signer, sk=None):
        """An add or another device's remove: the signer's presence over the record, then its signature."""
        r = {**r, "by_presence": asrt(signer, creds[signer], pq.presence_chain_challenge(r))}
        return pq.sign_rec2(r, sk or devs[signer]["sign"])

    root = pq.sign_rec2(with_reg("d1", creds["d1"], {
        "v": 2, "suite": S, "t": "root", "mesh_id": MESH, "member_id": MEMBER, "human_iid": hiid, "seq": 0,
        "dev": devs["d1"]["dev"], "sign_pk": hc.b64u(pk["d1"][0]), "seal_pk": hc.b64u(pk["d1"][1]),
        "caps": ["read", "decide"], "keystore": "webcrypto", "label": "laptop browser", "at": NOW - 3600}),
        devs["d1"]["sign"])
    recs = [root]

    def rec(t_, **f):
        return {"v": 2, "suite": S, "t": t_, "mesh_id": MESH, "human_iid": hiid, "seq": len(recs),
                "prev": hc.rec_hash(recs[-1]), **f}

    def add_dev(n, caps, label, by, at, keystore="webcrypto"):
        return rec("add", dev=devs[n]["dev"], sign_pk=hc.b64u(pk[n][0]), seal_pk=hc.b64u(pk[n][1]), caps=caps,
                   keystore=keystore, label=label, by=devs[by]["dev"], at=at)

    recs.append(by_signed(add_dev("d2", ["read"], "a4sx mesh me", "d1", NOW - 3000, "secret-service"), "d1"))
    recs.append(by_signed(with_reg("d3", creds["d3"], add_dev("d3", ["read", "decide"], "phone browser", "d1",
                                                               NOW - 2000)), "d1"))
    recs.append(pq.sign_rec2(rec("remove", dev=devs["d2"]["dev"], by=devs["d2"]["dev"], at=NOW - 1000),
                             devs["d2"]["sign"]))
    ch = pq.verify_chain2(recs, mesh_id=MESH, member_id=MEMBER, mds=mds, now=NOW)
    out["PQ-4"] = {"what": "pq1 chain: root, add (read), add (read+decide), remove (self)", "mesh_id": MESH,
                   "member_id": MEMBER, "human_iid": hiid, "records": recs,
                   "signing_inputs_sha256": [hc.sha(pq.chain_sig_input2(r)).hex() for r in recs],
                   "record_bytes": [len(hc.jcs(r)) for r in recs],
                   "prev_of_next": [hc.rec_hash(r) for r in recs], "head": ch["head"], "seq": ch["seq"],
                   "live": sorted(ch["live"])}

    # --- PQ-5 fingerprints
    F = pq.root_fingerprint2(S, MESH, MEMBER, *pk["d1"])
    D = pq.device_fingerprint2(S, hiid, devs["d3"]["dev"], *pk["d3"], presence=creds["d3"])
    out["PQ-5"] = {"what": "pq1 root fingerprint (8 words), device check", "F_hex": F.hex(),
                   "F_words8": hc.words(F, 8, wl), "D_dev": devs["d3"]["dev"], "D_hex": D.hex(),
                   "D_words8": hc.words(D, 8, wl)}

    # --- PQ-1 / PQ-2 cell -> human, one frame per live device (d1, d3)
    item = {"id": "m_" + "7" * 20, "sender": {"instance_id": "ins_" + "d4" * 16, "name": "reviewer",
                                              "person": "Bob (person)"}, "where": "lab", "mode": "prompting",
            "text": "Please merge #12 after the tests pass."}
    item_h = hc.b64u(hc.sha(hc.jcs(item)))
    areq = {"v": 1, "t": "approval_request", "hold_id": "h_" + "Q" * 22, "item": item, "item_sha256": item_h,
            "hold_exp": HOLD_EXP, "chain_seq": ch["seq"], "chain_head": ch["head"]}
    body = hc.jcs(areq)
    for vid, aead in (("PQ-1", "chacha20poly1305"), ("PQ-2", "aes256gcm")):
        msg_id = hc.b64u(hc.sha(vid.encode())[:16])
        exp = NOW + 900
        hdr = pq.hdr2(S, aead, MESH, CELL, "", hiid, msg_id, exp)
        frames = [pq.seal2(S, aead, body, cell_sign, pk[n][1], mesh_id=MESH, from_iid=CELL, from_dev="",
                           to_iid=hiid, msg_id=msg_id, exp=exp, rcpt_dev=devs[n]["dev"]) for n in ("d1", "d3")]
        sig = pq.comp_sign(cell_sign, pq.sig_input2(hdr, body), S.encode())
        out[vid] = {"what": f"approval request cell -> human, {S} / {aead}, one frame per live device", "aead": aead,
                    "body_jcs": body.decode(), "hdr_hex": hdr.hex(), "sig_input_hex": pq.sig_input2(hdr, body).hex(),
                    "sig": hc.b64u(sig),
                    "info_hex": {devs[n]["dev"]: pq.info2(hdr, devs[n]["dev"]).hex() for n in ("d1", "d3")},
                    "frames": frames}

    # --- PQ-3 decision d3 -> cell
    dmsg = hc.b64u(hc.sha(b"PQ-3")[:16])
    dexp = NOW + 600
    dec = {"v": 2, "t": "decision", "mesh_id": MESH, "cell_iid": CELL, "hold_id": areq["hold_id"],
           "item_sha256": item_h, "decision": "deliver", "exp": dexp, "chain_seq": ch["seq"], "chain_head": ch["head"]}

    def dframe(body_, msg_id, aead="aes256gcm", dev="d3", fexp=dexp):
        return pq.seal2(S, aead, hc.jcs(body_), devs[dev]["sign"], pq.xwing_pk(cell_seal_seed), mesh_id=MESH,
                        from_iid=hiid, from_dev=devs[dev]["dev"], to_iid=CELL, msg_id=msg_id, exp=fexp,
                        rcpt_dev="cell")

    def dhash(body_, msg_id, dev="d3"):
        return pq.decision_hash(S, {"mesh_id": MESH, "from_iid": hiid, "from_dev": devs[dev]["dev"],
                                    "msg_id": msg_id}, body_)

    dec = {**dec, "presence": asrt("d3", creds["d3"], dhash(dec, dmsg))}
    dbody = hc.jcs(dec)
    dfr = dframe(dec, dmsg)
    dhdr = pq.hdr2(S, "aes256gcm", MESH, hiid, devs["d3"]["dev"], CELL, dmsg, dexp)
    out["PQ-3"] = {"what": "decision device -> cell (deliver), pq1 / aes256gcm, with d3's presence assertion",
                   "decision_hash": dhash(dec, dmsg).hex(),
                   "item": item, "item_sha256": item_h, "hold_id": areq["hold_id"], "hold_exp": HOLD_EXP,
                   "body_jcs": dbody.decode(), "hdr_hex": dhdr.hex(), "info_hex": pq.info2(dhdr, "cell").hex(),
                   "frame": dfr}

    # --- PQ-6 PoP header, WebSocket auth, a cell's keys (the list form)
    ts, nonce = NOW, hc.b64u(hc.sha(b"PQ-6 nonce")[:16])
    path_q = f"/meshes/{MESH}/human/{hiid}/chain"
    rb = hc.jcs({"record": "…"})
    pin = pq.pop_input2(S, "POST", path_q, ts, nonce, rb)
    psig = pq.comp_sign(devs["d1"]["sign"], pin, S.encode())
    header = f"v2.{S}.{hiid}.{devs['d1']['dev']}.{ts}.{nonce}.{hc.b64u(psig)}"
    anonce = hc.sha(b"PQ-6 challenge")
    ain = pq.auth_input2(S, MESH, hiid, devs["d1"]["dev"], anonce)
    asig = pq.comp_sign(devs["d1"]["sign"], ain, S.encode())
    cspk, cxpk = cell_sign.pk(), pq.xwing_pk(cell_seal_seed)
    bind_in = pq.cell_bind_input(S, MESH, CELL, inst_pk, cspk)
    kin = pq.cell_keys_input2(S, MESH, CELL, 3, inst_pk, cspk, cxpk)
    v1keys = v1["HC-6"]["cell_keys"]
    c1_entry = {"suite": pq.C1, "seal_pk": v1["keys"]["cell"]["seal_pk"], "kseq": v1keys["kseq"],
                "ksig": v1keys["ksig"]}
    pq1_entry = {"suite": S, "sign_pk": hc.b64u(cspk), "seal_pk": hc.b64u(cxpk), "kseq": 3,
                 "bind": hc.b64u(inst.sign(bind_in)), "ksig": hc.b64u(pq.comp_sign(cell_sign, kin, S.encode()))}
    keys = {"pop_spki": "MCowBQYDK2VwAyEA" + hc.b64u(inst_pk), "kseq": 3, "suites": [pq1_entry, c1_entry]}
    keys_ref = {"hash": pq.keys_hash(keys), "kseq": 3}
    out["PQ-6"] = {"what": "device PoP v2 (HTTP), device auth v2, a cell's keys with a pq1 and a c1 entry",
                   "pop": {"method": "POST", "path_and_query": path_q, "ts": ts, "nonce": nonce, "body": rb.decode(),
                           "input": pin.decode(), "header": header, "header_bytes": len(header)},
                   "auth": {"challenge_nonce": hc.b64u(anonce), "input_hex": ain.hex(), "sig": hc.b64u(asig),
                            "message_bytes": len(json.dumps({"t": "auth", "v": 2, "suite": S, "human_iid": hiid,
                                                             "dev": devs["d1"]["dev"], "sig": hc.b64u(asig)}))},
                   "cell_keys": {"instance_id": CELL, "keys": keys, "keys_ref": keys_ref,
                                 "bind_input_hex": bind_in.hex(),
                                 "ksig_input_sha256": hc.sha(kin).hex(),
                                 "keys_bytes": len(json.dumps(keys, separators=(",", ":")))}}

    # --- PQ-7 sizes; PQ-8 selection
    big = b"x" * pq.body_max(S)
    long_ids = dict(mesh_id=MESH, from_iid=CELL, from_dev="", to_iid=hiid, msg_id=hc.b64u(b"\xff" * 16),
                    exp=NOW + 86400, rcpt_dev="dev_" + "f" * 16)
    maxfr = pq.seal2(S, "chacha20poly1305", big, cell_sign, pk["d1"][1], **long_ids)
    fields = {k: v for k, v in maxfr.items() if k not in ("enc", "ct")}
    out["PQ-7"] = {"what": "sizes (bytes) and the body cap at the default frame_max",
                   "frame_max": 65536, "listen_notice": 256, "frame_fields_reserve": 1024,
                   "c1": {"enc": 32, "sig": 64, "sign_pk": 32, "seal_pk": 32, "body_max": pq.body_max(pq.C1)},
                   "pq1": {"enc": pq.XWING_ENC, "sig": pq.COMP_SIG, "sign_pk": pq.COMP_PK, "seal_pk": pq.XWING_PK,
                           "body_max": pq.body_max(S), "body_max_at_16KiB": pq.body_max(S, 16384),
                           "record_max": pq.RECORD_MAX, "max_records": pq.REGISTRY[S]["max_records"]},
                   "max_frame_bytes": pq.frame_len(maxfr),
                   "max_frame_fields_bytes": len(json.dumps(fields, separators=(",", ":")))}
    assert out["PQ-7"]["max_frame_bytes"] + 256 <= 65536 and out["PQ-7"]["max_frame_fields_bytes"] <= 1024
    out["PQ-8"] = {"what": "suite selection: the strongest suite the sender holds and every recipient advertises",
                   "cases": []}
    for sender, rcpts in (([S, pq.C1], [[S], [S]]), ([S, pq.C1], [[pq.C1]]), ([pq.C1], [[S]]),
                          ([S, "a4sx-hc-pq9"], [[S, "a4sx-hc-pq9"]]), ([S], [[S], [pq.C1]])):
        try:
            got = pq.strongest_common(sender, rcpts)
        except hc.Refused as ex:
            got = "refused:" + ex.step
        out["PQ-8"]["cases"].append({"sender": sender, "recipients": rcpts, "expected": got})

    # --- negatives
    neg = []

    def n(nid, what, step, **data):
        neg.append({"id": nid, "what": what, "step": step, **data})

    good = out["PQ-1"]["frames"][0]
    n("PQ-N1", "a c1 frame (HC-1, sealed for c1's d1 key) at a pq1 device", "suite_downgrade",
      frame=v1["HC-1"]["frames"][0], rcpt="d1")
    n("PQ-N2", "a v2 frame naming an unregistered suite", "suite_unknown", frame={**good, "suite": "a4sx-hc-pq9"},
      rcpt="d1")
    n("PQ-N3", "the aead relabelled in the cleartext (chacha20poly1305 -> aes256gcm)", "open",
      frame={**good, "aead": "aes256gcm"}, rcpt="d1")

    def bad_sig_frame(nid, sig):
        mid = hc.b64u(hc.sha(nid.encode())[:16])
        h = pq.hdr2(S, "chacha20poly1305", MESH, CELL, "", hiid, mid, NOW + 900)
        return pq.seal2(S, "chacha20poly1305", body, cell_sign, pk["d1"][1], mesh_id=MESH, from_iid=CELL,
                        from_dev="", to_iid=hiid, msg_id=mid, exp=NOW + 900, rcpt_dev=devs["d1"]["dev"],
                        pt_override=pq.pt2(body, sig(h)))

    def sig_mldsa_bad(h):
        s = bytearray(pq.comp_sign(cell_sign, pq.sig_input2(h, body), S.encode()))
        s[100] ^= 1
        return bytes(s)

    def sig_ed_bad(h):
        s = bytearray(pq.comp_sign(cell_sign, pq.sig_input2(h, body), S.encode()))
        s[pq.MLDSA65_SIG + 10] ^= 1
        return bytes(s)

    n("PQ-N4", "composite signature: ML-DSA-65 half invalid, Ed25519 half valid", "signature",
      frame=bad_sig_frame("PQ-N4", sig_mldsa_bad), rcpt="d1")
    n("PQ-N5", "composite signature: Ed25519 half invalid, ML-DSA-65 half valid", "signature",
      frame=bad_sig_frame("PQ-N5", sig_ed_bad), rcpt="d1")
    n("PQ-N6", "composite signature made with ctx a4sx-hc-c1 (the wrong suite id)", "signature",
      frame=bad_sig_frame("PQ-N6", lambda h: pq.comp_sign(cell_sign, pq.sig_input2(h, body), b"a4sx-hc-c1")),
      rcpt="d1")
    zs = bytearray(hc.unb64u(recs[1]["sig"]))
    zs[pq.MLDSA65_SIG:] = bytes(64)
    n("PQ-N7", "chain record whose Ed25519 half is zeroed (ML-DSA half valid)", "signature",
      records_base=1, records_append=[{**recs[1], "sig": hc.b64u(bytes(zs))}])
    n("PQ-N8", "a c1 (v: 1) record appended to a pq1 chain", "suite_mixed",
      records_base=4, records_append=[{**v1["HC-4"]["records"][1], "seq": 4, "prev": ch["head"], "human_iid": hiid}])
    pin_pq = {"human_iid": hiid, "root_sign_pk": root["sign_pk"], "root_seal_pk": root["seal_pk"], "seq": 0,
              "head": ch["heads"][0], "suite_floor": S}
    n("PQ-N9", "a c1 root (HC-4's) served for a person pinned at pq1", "suite_downgrade",
      records=v1["HC-4"]["records"][:1], pinned=pin_pq)
    pinned_cell = {"suites": {S: {"sign_pk": pq1_entry["sign_pk"], "seal_pk": pq1_entry["seal_pk"], "kseq": 3},
                              pq.C1: {}}}
    n("PQ-N10", "a cell's keys without the pq1 entry the device pinned (c1 only)", "suite_downgrade",
      cell_keys={"pop_spki": keys["pop_spki"], "suites": [c1_entry]}, pinned=pinned_cell)
    other = hc.ed_sk(seed("intruder.sign"))
    n("PQ-N11", "a pq1 entry whose bind is not by the instance key", "bind",
      cell_keys={**keys, "suites": [{**pq1_entry, "bind": hc.b64u(other.sign(bind_in))}, c1_entry]}, pinned=None)
    seal2_seed = seed("pq1:cell.seal.2")
    x2 = pq.xwing_pk(seal2_seed)
    k3b = pq.cell_keys_input2(S, MESH, CELL, 3, inst_pk, cspk, x2)
    n("PQ-N12", "a new seal_pk under the pinned kseq (valid ksig)", "kseq_rollback",
      cell_keys={**keys, "suites": [{**pq1_entry, "seal_pk": hc.b64u(x2),
                                     "ksig": hc.b64u(pq.comp_sign(cell_sign, k3b, S.encode()))}, c1_entry]},
      pinned=pinned_cell)
    ident = bytes([1]) + bytes(31)
    d4 = devs["d4"]

    def add_d4(sign_pk_b, seal_pk_b, signer="d1"):
        return by_signed({"v": 2, "suite": S, "t": "add", "mesh_id": MESH, "human_iid": hiid, "seq": 4,
                          "prev": ch["head"], "dev": d4["dev"], "sign_pk": hc.b64u(sign_pk_b),
                          "seal_pk": hc.b64u(seal_pk_b), "caps": ["read"], "keystore": "webcrypto",
                          "by": devs[signer]["dev"], "at": NOW}, signer)

    n("PQ-N13", "an add whose composite key has a small-order (identity) Ed25519 half", "bad_key",
      records_base=4, records_append=[add_d4(pk["d4"][0][:pq.MLDSA65_PK] + ident, pk["d4"][1])])
    n("PQ-N14", "an add whose X-Wing key has an all-zero X25519 half", "bad_key",
      records_base=4, records_append=[add_d4(pk["d4"][0], pk["d4"][1][:1184] + bytes(32))])
    n("PQ-N15", "an add reusing removed d2's ML-DSA half with a fresh Ed25519 half", "key_reused",
      records_base=4, records_append=[add_d4(pk["d2"][0][:pq.MLDSA65_PK] + pk["d4"][0][pq.MLDSA65_PK:], pk["d4"][1])])
    enc = hc.unb64u(good["enc"])
    n("PQ-N16", "a frame whose enc has a small-order (all-zero) X25519 half", "bad_enc",
      frame={**good, "enc": hc.b64u(enc[:1088] + bytes(32))}, rcpt="d1")
    n("PQ-N17", "a body one byte over the pq1 cap: the sender refuses", "body_too_large",
      seal={"body_len": pq.body_max(S) + 1, "frame_max": 65536})
    over = pq.seal2(S, "chacha20poly1305", b"x" * 50000, cell_sign, pk["d1"][1], mesh_id=MESH, from_iid=CELL,
                    from_dev="", to_iid=hiid, msg_id=hc.b64u(b"N18" * 5 + b"!"), exp=NOW + 900,
                    rcpt_dev=devs["d1"]["dev"], frame_max=131072)
    n("PQ-N18", "a frame longer than frame_max (sealed for a 128 KiB relay, received at 64 KiB)", "frame_too_large",
      frame=over, rcpt="d1")
    long = list(recs)
    extra = 0
    while len(long) <= pq.REGISTRY[S]["max_records"]:
        lbl = f"x{extra}"
        xs = comp(lbl)
        xdev = "dev_" + hashlib.sha256(lbl.encode()).hexdigest()[:16]
        r = {"v": 2, "suite": S, "t": "add", "mesh_id": MESH, "human_iid": hiid, "seq": len(long),
             "prev": hc.rec_hash(long[-1]), "dev": xdev, "sign_pk": hc.b64u(xs.pk()),
             "seal_pk": hc.b64u(pq.xwing_pk(seed(f"pq1:{lbl}.seal"))), "caps": ["read"], "keystore": "file",
             "by": devs["d1"]["dev"], "at": NOW}
        long.append(by_signed(r, "d1"))
        if len(long) <= pq.REGISTRY[S]["max_records"]:
            long.append(by_signed({"v": 2, "suite": S, "t": "remove", "mesh_id": MESH, "human_iid": hiid,
                                   "seq": len(long), "prev": hc.rec_hash(long[-1]), "dev": xdev,
                                   "by": devs["d1"]["dev"], "at": NOW}, "d1"))
        extra += 1
    n("PQ-N19", f"a pq1 chain of {len(long)} records (cap {pq.REGISTRY[S]['max_records']})", "chain_size",
      records_base=4, records_append=long[4:])
    n("PQ-N20", "a device PoP naming c1 for a device of a pq1 chain", "suite_downgrade",
      pop={**out["PQ-6"]["pop"], "header": "v2.a4sx-hc-c1." + header.split(".", 2)[2]})
    wrong = pq.comp_sign(devs["d1"]["sign"], hc.auth_input(MESH, hiid, devs["d1"]["dev"], anonce), S.encode())
    n("PQ-N21", "a device auth signed over the c1 input layout", "signature",
      auth={"challenge_nonce": hc.b64u(anonce), "sig": hc.b64u(wrong)})
    rmid = hc.b64u(hc.sha(b"PQ-N22")[:16])
    rfr = dframe({k: v for k, v in dec.items() if k != "presence"}, rmid, aead="chacha20poly1305", dev="d2")
    n("PQ-N22", "a pq1 decision from a read-only device (d2, 3-record chain)", "device_cannot_decide",
      decision_frame=rfr, sender="d2", chain_len=3)
    n("PQ-N23", "the PQ-3 decision frame replayed", "replay", decision_frame=dfr, sender="d3", chain_len=4,
      twice=True)
    n("PQ-N24", "a cell whose a4sx holds only c1 messaging a pq1 human cell: nothing is sent", "no_common_suite",
      select={"sender": [pq.C1], "recipients": [[S], [S]]})

    # --- presence negatives (§34.16)
    def pneg(nid, what, step, pres):
        mid = hc.b64u(hc.sha(nid.encode())[:16])
        b = {k: v for k, v in dec.items() if k != "presence"}
        a = pres(b, mid)
        if a is not None:
            b["presence"] = a
        n(nid, what, step, decision_frame=dframe(b, mid, aead="chacha20poly1305"), sender="d3", chain_len=4)

    c3 = creds["d3"]
    rogue = mkcred("rogue", "browser", "platform")
    n("PQ-N25", "an add granting decide without a presence credential", "presence_required",
      records_base=4, records_append=[by_signed({**add_d4(pk["d4"][0], pk["d4"][1]), "caps": ["read", "decide"]}
                                                | {"by_presence": None}, "d1")])
    cli = mkcred("d4c", "cli", "platform")
    n("PQ-N26", "a CLI device on Secret Service claiming decide with a non-roaming credential", "decide_needs_presence",
      records_base=4, records_append=[by_signed(with_reg("d4c", cli, {
          k: v for k, v in add_d4(pk["d4"][0], pk["d4"][1]).items() if k not in ("sig", "by_presence")}
          | {"caps": ["read", "decide"], "keystore": "secret-service"}), "d1")])
    n("PQ-N27", "an add without the signer's presence assertion", "presence_required",
      records_base=4, records_append=[pq.sign_rec2({k: v for k, v in add_d4(pk["d4"][0], pk["d4"][1]).items()
                                                    if k not in ("sig", "by_presence")}, devs["d1"]["sign"])])
    pneg("PQ-N28", "a pq1 decision without a presence assertion", "presence_required", lambda b, m: None)
    pneg("PQ-N29", "presence assertion with the UP flag false", "presence_up",
         lambda b, m: asrt("d3", c3, dhash(b, m), flags=pq.UV))
    pneg("PQ-N30", "presence assertion over another decision hash (decline instead of deliver)", "presence_challenge",
         lambda b, m: asrt("d3", c3, dhash({**b, "decision": "decline"}, m)))
    pneg("PQ-N31", "presence assertion by a credential not registered in the chain", "presence_unregistered",
         lambda b, m: asrt("rogue", rogue, dhash(b, m)))
    pneg("PQ-N32", "presence assertion made for another rpId (a website)", "presence_binding",
         lambda b, m: asrt("d3", c3, dhash(b, m), rp="example.com"))
    pneg("PQ-N33", "presence assertion whose clientDataJSON origin is another site", "presence_binding",
         lambda b, m: asrt("d3", c3, dhash(b, m), origin="https://example.com"))
    pneg("PQ-N34", "presence assertion whose signCount doesn't increase (3 after 3)", "presence_counter",
         lambda b, m: asrt("d3", c3, dhash(b, m), count=3))
    pneg("PQ-N35", "presence assertion without UV from a credential registered with UV", "presence_uv",
         lambda b, m: asrt("d3", c3, dhash(b, m), flags=pq.UP))

    # --- PQ-9: an interim pqk1 human cell, one device upgraded in the chain to pq1
    member2 = "mbr_" + "b3" * 16
    e = {n_: {"dev": "dev_" + hashlib.sha256(n_.encode()).hexdigest()[:16],
              "ed": hc.ed_sk(seed(f"pqk1:{n_}.ed")), "seal_seed": seed(f"pqk1:{n_}.seal")} for n_ in ("e1", "e2")}
    epk = {n_: (hc.ed_pk_raw(x["ed"]), pq.xwing_pk(x["seal_seed"])) for n_, x in e.items()}
    hiid2 = pq.human_iid2(pq.PQK1, MESH, member2, *epk["e1"])
    creds["e1"] = mkcred("e1", "browser", "platform", count=10, h=hiid2)
    r0 = pq.sign_rec2(with_reg("e1", creds["e1"], {
        "v": 2, "suite": pq.PQK1, "t": "root", "mesh_id": MESH, "member_id": member2, "human_iid": hiid2, "seq": 0,
        "dev": e["e1"]["dev"], "sign_pk": hc.b64u(epk["e1"][0]), "seal_pk": hc.b64u(epk["e1"][1]),
        "caps": ["read", "decide"], "keystore": "webcrypto", "at": NOW - 900}, suite=pq.PQK1, h=hiid2), e["e1"]["ed"])
    erecs = [r0]
    erecs.append(by_signed({"v": 2, "suite": pq.PQK1, "t": "add", "mesh_id": MESH, "human_iid": hiid2, "seq": 1,
                            "prev": hc.rec_hash(r0), "dev": e["e2"]["dev"], "sign_pk": hc.b64u(epk["e2"][0]),
                            "seal_pk": hc.b64u(epk["e2"][1]), "caps": ["read"], "keystore": "file",
                            "by": e["e1"]["dev"], "at": NOW - 800}, "e1", sk=e["e1"]["ed"]))
    up_sk = comp("e1up")
    up_seal = pq.xwing_pk(seed("pq1:e1up.seal"))
    # the upgrade registers e1's OWN credential again, over the new keys (§34.17.1; never another credential)
    up_base = {"v": 2, "suite": S, "t": "upgrade", "from_suite": pq.PQK1, "mesh_id": MESH, "human_iid": hiid2,
               "seq": 2, "prev": hc.rec_hash(erecs[1]), "dev": e["e1"]["dev"], "by": e["e1"]["dev"],
               "sign_pk": hc.b64u(up_sk.pk()), "seal_pk": hc.b64u(up_seal), "caps": ["read", "decide"],
               "keystore": "webcrypto", "at": NOW - 700}
    up = with_reg("e1", creds["e1"], dict(up_base), suite=S, h=hiid2)
    up_np = dict(up)
    up = {**up, "by_presence": asrt("e1", creds["e1"], pq.presence_chain_challenge(up))}
    erecs.append(pq.sign_upgrade(up, e["e1"]["ed"], up_sk))
    ech = pq.verify_chain2(erecs, mesh_id=MESH, member_id=member2, mds=mds, now=NOW)
    cell_k_ed = hc.ed_sk(seed("pqk1:cell.ed"))
    cell_k_seal = seed("pqk1:cell.seal")
    kfr = pq.seal2(pq.PQK1, "chacha20poly1305", body, cell_k_ed, epk["e2"][1], mesh_id=MESH, from_iid=CELL,
                   from_dev="", to_iid=hiid2, msg_id=hc.b64u(hc.sha(b"PQ-9")[:16]), exp=NOW + 900,
                   rcpt_dev=e["e2"]["dev"])
    out["PQ-9"] = {"what": "interim pqk1 chain (root e1 decide, add e2 read), then e1 upgraded in the chain to pq1 "
                           "(signed by the old and the new key); a pqk1 frame for e2",
                   "member_id": member2, "human_iid": hiid2, "records": erecs,
                   "suite_after": ech["suite"], "live_suites": {d: r["suite"] for d, r in ech["live"].items()},
                   "upgrade_old_input_sha256": hc.sha(pq.upgrade_old_input(erecs[2])).hex(),
                   "keys": {"e1": {"dev": e["e1"]["dev"], "ed_seed": seed("pqk1:e1.ed").hex(),
                                   "seal_seed": e["e1"]["seal_seed"].hex()},
                            "e2": {"dev": e["e2"]["dev"], "ed_seed": seed("pqk1:e2.ed").hex(),
                                   "seal_seed": e["e2"]["seal_seed"].hex()},
                            "e1_up": {"mldsa_seed": seed("pq1:e1up.mldsa").hex(), "ed_seed": seed("pq1:e1up.ed").hex(),
                                      "seal_seed": seed("pq1:e1up.seal").hex()},
                            "cell_pqk1": {"ed_seed": seed("pqk1:cell.ed").hex(),
                                          "sign_pk": hc.b64u(hc.ed_pk_raw(cell_k_ed)),
                                          "seal_seed": cell_k_seal.hex()}},
                   "frame_pqk1": kfr, "body_jcs": body.decode(),
                   "body_max_pqk1": pq.body_max(pq.PQK1)}
    wrong_old = hc.ed_sk(seed("intruder.sign"))
    n("PQ-N36", "an upgrade signed by the new key only (the old-key signature is by another key)",
      "upgrade_signature", chain="PQ-9", records=erecs[:2] + [pq.sign_upgrade(up, wrong_old, up_sk)])
    down = {"v": 2, "suite": pq.PQK1, "t": "upgrade", "from_suite": S, "mesh_id": MESH, "human_iid": hiid, "seq": 4,
            "prev": ch["head"], "dev": devs["d1"]["dev"], "by": devs["d1"]["dev"],
            "sign_pk": hc.b64u(hc.ed_pk_raw(hc.ed_sk(seed("pqk1:d1down.ed")))),
            "seal_pk": hc.b64u(pq.xwing_pk(seed("pqk1:d1down.seal"))), "caps": ["read", "decide"],
            "keystore": "webcrypto", "at": NOW}
    n("PQ-N37", "an upgrade record to a lower suite (pq1 -> pqk1)", "upgrade_not_higher", records_base=4,
      records_append=[pq.sign_upgrade(down, devs["d1"]["sign"], hc.ed_sk(seed("pqk1:d1down.ed")))])

    # --- a cell's keys: the no-reuse checker, the keys_ref hash, and PQ-10 (retiring c1 breaks nobody)
    reuse_ed = {**pq1_entry, "sign_pk": hc.b64u(cspk[:pq.MLDSA65_PK] + inst_pk)}
    n("PQ-N38", "a cell's pq1 entry whose Ed25519 half is the instance key", "key_reused",
      cell_keys={**keys, "suites": [reuse_ed, c1_entry]}, pinned=None)
    reuse_x = {**pq1_entry, "seal_pk": hc.b64u(cxpk[:1184] + hc.unb64u(c1_entry["seal_pk"]))}
    n("PQ-N39", "a cell's pq1 entry whose X25519 half is the c1 entry's seal_pk", "key_reused",
      cell_keys={**keys, "suites": [reuse_x, c1_entry]}, pinned=None)
    n("PQ-N40", "a keys document that doesn't match the peer record's keys_ref hash", "keys_hash",
      cell_keys={**keys, "suites": [pq1_entry]}, pinned=None, keys_ref=keys_ref)
    kfr1 = pq.seal2(pq.PQK1, "chacha20poly1305", body, cell_k_ed, pk["d1"][1], mesh_id=MESH, from_iid=CELL,
                    from_dev="", to_iid=hiid, msg_id=hc.b64u(hc.sha(b"PQ-N41")[:16]), exp=NOW + 900,
                    rcpt_dev=devs["d1"]["dev"])
    n("PQ-N41", "a pqk1 frame (quantum-safe encryption, classical signature) at a pq1 device", "suite_downgrade",
      frame=kfr1, rcpt="d1")
    # --- attestation and upgrade negatives
    def add_decide(nid, **kw):
        base = {k: v for k, v in add_d4(pk["d4"][0], pk["d4"][1]).items() if k not in ("sig", "by_presence")}
        name = "d4" + nid
        cr = mkcred(name, "browser", kw.pop("authenticator", "roaming"))
        return by_signed(with_reg(name, cr, {**base, "caps": ["read", "decide"]}, **kw), "d1")

    n("PQ-N42", "a decide registration with attestation \"none\" (a virtual authenticator)", "attestation_none",
      records_base=4, records_append=[add_decide("N42", fmt="none")])
    n("PQ-N43", "a decide registration with self attestation (no x5c)", "attestation_self",
      records_base=4, records_append=[add_decide("N43", self_att=True)])
    n("PQ-N44", "a decide registration by an AAGUID that MDS certifies but the allow-list doesn't name",
      "aaguid_not_allowed", records_base=4, records_append=[add_decide("N44", model="other")])
    n("PQ-N45", "a decide registration of a synced passkey (BE and BS set)", "attestation_synced",
      records_base=4, records_append=[add_decide("N45", flags=pq.UP | pq.UV | pq.AT | pq.BE | pq.BS)])
    n("PQ-N46", "a decide registration whose attestation certificate chains to a root not in the snapshot",
      "attestation_chain", records_base=4, records_append=[add_decide("N46", leaf=rogue_leaf)])
    n("PQ-N47", "an upgrade without the current credential's by_presence", "presence_required", chain="PQ-9",
      records=erecs[:2] + [pq.sign_upgrade(up_np, e["e1"]["ed"], up_sk)])
    v1d1 = hc.ed_sk(bytes.fromhex(v1["keys"]["d1"]["sign_seed"]))
    c1up_sk = hc.ed_sk(seed("pqk1:d1c1up.ed"))
    c1up = {"v": 2, "suite": pq.PQK1, "t": "upgrade", "from_suite": pq.C1, "mesh_id": MESH,
            "human_iid": v1["HC-4"]["human_iid"], "seq": 4, "prev": v1["HC-4"]["head"], "dev": v1["keys"]["d1"]["dev"],
            "by": v1["keys"]["d1"]["dev"], "sign_pk": hc.b64u(hc.ed_pk_raw(c1up_sk)),
            "seal_pk": hc.b64u(pq.xwing_pk(seed("pqk1:d1c1up.seal"))), "caps": ["read", "decide"],
            "keystore": "webcrypto", "at": NOW}
    n("PQ-N48", "a c1 -> pqk1 upgrade that claims decide (a c1 device keeps only read)", "upgrade_caps",
      chain="HC-4", records=v1["HC-4"]["records"] + [pq.sign_upgrade(c1up, v1d1, c1up_sk)])
    c1ok = {**c1up, "caps": ["read"]}
    out["PQ-11"] = {"what": "the c1 chain HC-4 with d1 upgraded to pqk1, read only (decide needs a grant later)",
                    "records": v1["HC-4"]["records"] + [pq.sign_upgrade(c1ok, v1d1, c1up_sk)]}
    out["PQ-9"]["pin_after_upgrade"] = {"human_iid": hiid2, "root_sign_pk": r0["sign_pk"], "root_seal_pk": r0["seal_pk"],
                                        "seq": 2, "head": ech["heads"][2], "suite_floor": S}
    keys_no_c1 = {**keys, "suites": [pq1_entry]}
    out["PQ-10"] = {"what": "a pq1 device that pinned pq1 and c1 accepts the cell's keys once c1 is retired",
                    "keys": keys_no_c1, "keys_ref": {"hash": pq.keys_hash(keys_no_c1), "kseq": 3},
                    "pinned": pinned_cell}

    # --- v0.12.1 approval levels (§34.17): PQ-12 a level-1 phone passkey, PQ-13 a read-only (level-3) root and the
    # bootstrap, PQ-14 a c1 device removing itself in a mixed chain (G6); their negatives PQ-N49 … PQ-N59
    K1 = pq.PQK1
    SYNCED = pq.UP | pq.UV | pq.AT | pq.BE | pq.BS              # a synced passkey: backup eligible and backed up

    def pqk1_devs(names):
        ds = {n_: {"dev": "dev_" + hashlib.sha256(n_.encode()).hexdigest()[:16], "ed": hc.ed_sk(seed(f"pqk1:{n_}.ed")),
                   "seal_seed": seed(f"pqk1:{n_}.seal")} for n_ in names}
        return ds, {n_: (hc.ed_pk_raw(x["ed"]), pq.xwing_pk(x["seal_seed"])) for n_, x in ds.items()}

    def lrec(recs_, h, t_, **f):
        return {"v": 2, "suite": K1, "t": t_, "mesh_id": MESH, "human_iid": h, "seq": len(recs_),
                "prev": hc.rec_hash(recs_[-1]), **f}

    def ladd(recs_, h, ds, dpk, n_, caps, by, keystore="webcrypto", label=None):
        return lrec(recs_, h, "add", dev=ds[n_]["dev"], sign_pk=hc.b64u(dpk[n_][0]), seal_pk=hc.b64u(dpk[n_][1]),
                    caps=caps, keystore=keystore, **({"label": label} if label else {}), by=ds[by]["dev"], at=NOW - 100)

    # PQ-12: root f1 (level 2, platform TPM) adds f2, a level-1 phone passkey (fmt none, BE / BS set, counter 0);
    # f2 (level 1, the same chain authority as level 2) adds f3, a level-3 passkey of the computer (read only)
    member3 = "mbr_" + "c4" * 16
    f, fpk = pqk1_devs(("f1", "f2", "f3"))
    hiid3 = pq.human_iid2(K1, MESH, member3, *fpk["f1"])
    creds["f1"] = mkcred("f1", "browser", "platform", count=5, h=hiid3)
    creds["f2"] = mkcred("f2", "browser", "phone", count=-1, h=hiid3, level=1)
    creds["f3"] = mkcred("f3", "browser", "platform", count=-1, h=hiid3, level=3)
    frecs = [pq.sign_rec2(with_reg("f1", creds["f1"], {
        "v": 2, "suite": K1, "t": "root", "mesh_id": MESH, "member_id": member3, "human_iid": hiid3, "seq": 0,
        "dev": f["f1"]["dev"], "sign_pk": hc.b64u(fpk["f1"][0]), "seal_pk": hc.b64u(fpk["f1"][1]),
        "caps": ["read", "decide"], "keystore": "webcrypto", "label": "laptop Windows Hello", "at": NOW - 600},
        suite=K1, h=hiid3), f["f1"]["ed"])]
    frecs.append(by_signed(with_reg("f2", creds["f2"], ladd(frecs, hiid3, f, fpk, "f2", ["read", "decide"], "f1",
                                                            label="phone"),
                                    suite=K1, h=hiid3, fmt="none", flags=SYNCED), "f1", sk=f["f1"]["ed"]))
    frecs.append(by_signed(with_reg("f3", creds["f3"], ladd(frecs, hiid3, f, fpk, "f3", ["read"], "f2",
                                                            label="laptop Touch ID"),
                                    suite=K1, h=hiid3, fmt="none", flags=SYNCED), "f2", sk=f["f2"]["ed"]))
    fch = pq.verify_chain2(frecs, mesh_id=MESH, member_id=member3, mds=mds, now=NOW)
    out["PQ-12"] = {"what": "level 1 (v0.12.1): a level-2 root adds a phone passkey (fmt none, BE and BS set, counter "
                            "0); the level-1 device adds a level-3 passkey of the computer (read only)",
                    "member_id": member3, "human_iid": hiid3, "records": frecs, "head": fch["head"],
                    "levels": {d: fch["levels"][d] for d in sorted(fch["levels"])}}

    # PQ-13: a read-only root g1 (a level-3 passkey of the computer); under the bootstrap it adds g2 (read, no
    # passkey) and then g3, a level-1 phone passkey: the first deciding device, which ends the bootstrap for good
    member4 = "mbr_" + "d5" * 16
    g, gpk = pqk1_devs(("g1", "g2", "g3", "g4"))
    hiid4 = pq.human_iid2(K1, MESH, member4, *gpk["g1"])
    creds["g1"] = mkcred("g1", "browser", "platform", count=-1, h=hiid4, level=3)
    creds["g3"] = mkcred("g3", "browser", "phone", count=-1, h=hiid4, level=1)
    grecs = [pq.sign_rec2(with_reg("g1", creds["g1"], {
        "v": 2, "suite": K1, "t": "root", "mesh_id": MESH, "member_id": member4, "human_iid": hiid4, "seq": 0,
        "dev": g["g1"]["dev"], "sign_pk": hc.b64u(gpk["g1"][0]), "seal_pk": hc.b64u(gpk["g1"][1]),
        "caps": ["read"], "keystore": "webcrypto", "label": "laptop Touch ID", "at": NOW - 600},
        suite=K1, h=hiid4, fmt="none", flags=SYNCED), g["g1"]["ed"])]
    grecs.append(by_signed(ladd(grecs, hiid4, g, gpk, "g2", ["read"], "g1", keystore="file", label="a4sx mesh me"),
                           "g1", sk=g["g1"]["ed"]))
    grecs.append(by_signed(with_reg("g3", creds["g3"], ladd(grecs, hiid4, g, gpk, "g3", ["read", "decide"], "g1",
                                                            label="phone"),
                                    suite=K1, h=hiid4, fmt="none", flags=SYNCED), "g1", sk=g["g1"]["ed"]))
    gch = pq.verify_chain2(grecs, mesh_id=MESH, member_id=member4, mds=mds, now=NOW)
    out["PQ-13"] = {"what": "a read-only root (level 3) and the bootstrap (v0.12.1): the root adds a read device, then "
                            "a level-1 phone passkey, the first deciding device; the bootstrap is over from then on",
                    "member_id": member4, "human_iid": hiid4, "records": grecs, "head": gch["head"],
                    "levels": {d: gch["levels"][d] for d in sorted(gch["levels"])}, "bootstrap_seqs": [1, 2]}

    # PQ-14: G6, a c1 device removes itself (a `v: 1` record) after the chain holds a v2 record (PQ-11's upgrade)
    v1d3 = hc.ed_sk(bytes.fromhex(v1["keys"]["d3"]["sign_seed"]))
    p11 = out["PQ-11"]["records"]
    d3_1 = v1["keys"]["d3"]["dev"]
    c1_self = hc.sign_rec({"v": 1, "t": "remove", "mesh_id": MESH, "human_iid": v1["HC-4"]["human_iid"],
                           "seq": len(p11), "prev": hc.rec_hash(p11[-1]), "dev": d3_1, "by": d3_1, "at": NOW}, v1d3)
    out["PQ-14"] = {"what": "in a chain that holds a v2 record, a c1 device removes itself with a v: 1 "
                            "record (PQ-11, then d3's own removal)", "chain": "PQ-11", "member_id": MEMBER,
                    "records": p11 + [c1_self]}

    def lneg(nid, what, step, chain_, member_, records_):
        n(nid, what, step, chain=chain_, member_id=member_, records=records_)

    f4, f4pk = pqk1_devs(("f4",))
    f["f4"], fpk["f4"] = f4["f4"], f4pk["f4"]

    def f4_add(nid, caps, cred_kw, reg_kw, keystore="webcrypto"):
        name = "f4" + nid
        creds[name] = mkcred(name, "browser", cred_kw.pop("authenticator", "phone"), h=hiid3, count=-1, **cred_kw)
        r_ = with_reg(name, creds[name], ladd(frecs[:2], hiid3, f, fpk, "f4", caps, "f1", keystore=keystore),
                      suite=K1, h=hiid3, **reg_kw)
        return frecs[:2] + [by_signed(r_, "f1", sk=f["f1"]["ed"])]

    lneg("PQ-N49", "decide with a level-3 passkey of the computer", "presence_level", "PQ-12", member3,
         f4_add("N49", ["read", "decide"], {"authenticator": "platform", "level": 3},
                {"fmt": "none", "flags": SYNCED}))
    lneg("PQ-N50", "read with a level-1 phone passkey", "presence_level", "PQ-12", member3,
         f4_add("N50", ["read"], {"level": 1}, {"fmt": "none", "flags": SYNCED}))
    lneg("PQ-N51", "a level-1 phone passkey registered without user verification (uv false)", "presence_uv",
         "PQ-12", member3, f4_add("N51", ["read", "decide"], {"level": 1, "uv": False},
                                  {"fmt": "none", "flags": pq.UP | pq.AT | pq.BE | pq.BS}))
    lneg("PQ-N52", "a level-1 phone passkey whose creation lacks the UV flag", "presence_uv", "PQ-12", member3,
         f4_add("N52", ["read", "decide"], {"level": 1}, {"fmt": "none", "flags": pq.UP | pq.AT | pq.BE | pq.BS}))
    lneg("PQ-N53", "a credential without presence.level", "presence_level", "PQ-12", member3,
         f4_add("N53", ["read", "decide"], {"authenticator": "roaming", "level": None}, {"model": "key"}))
    # B-1: an upgrade never adds a credential (a c1 device moving to pqk1 with a level-3 passkey)
    c1l3_sk = hc.ed_sk(seed("pqk1:d1c1l3.ed"))
    c1l3 = {**c1up, "caps": ["read"], "sign_pk": hc.b64u(hc.ed_pk_raw(c1l3_sk)),
            "seal_pk": hc.b64u(pq.xwing_pk(seed("pqk1:d1c1l3.seal")))}
    creds["c1l3"] = mkcred("c1l3", "browser", "platform", count=-1, h=v1["HC-4"]["human_iid"], level=3)
    c1l3 = with_reg("c1l3", creds["c1l3"], c1l3, suite=K1, h=v1["HC-4"]["human_iid"], fmt="none", flags=SYNCED)
    lneg("PQ-N54", "an upgrade of a c1 device that adds a level-3 passkey (an upgrade never adds a credential)",
         "presence_unexpected", "HC-4", MEMBER, v1["HC-4"]["records"] + [pq.sign_upgrade(c1l3, v1d1, c1l3_sk)])
    c1_other = hc.sign_rec({"v": 1, "t": "remove", "mesh_id": MESH, "human_iid": v1["HC-4"]["human_iid"],
                            "seq": len(p11), "prev": hc.rec_hash(p11[-1]), "dev": v1["keys"]["d1"]["dev"],
                            "by": d3_1, "at": NOW}, v1d3)
    lneg("PQ-N55", "a c1 device removing another device in a chain that holds a v2 record", "suite_mixed", "PQ-11",
         MEMBER, p11 + [c1_other])
    # I-2: removing the only deciding device never re-arms the bootstrap
    g_rm = pq.sign_rec2(lrec(grecs, hiid4, "remove", dev=g["g3"]["dev"], by=g["g3"]["dev"], at=NOW - 50),
                        g["g3"]["ed"])
    g_after = grecs + [g_rm]
    lneg("PQ-N56", "a level-3 device signing an add after a level-1 device was added and removed again",
         "by_cannot_sign", "PQ-13", member4,
         g_after + [by_signed(ladd(g_after, hiid4, g, gpk, "g4", ["read"], "g1", keystore="file"), "g1",
                              sk=g["g1"]["ed"])])
    creds["g2"] = mkcred("g2", "browser", "phone", count=-1, h=hiid4, level=1)
    g_grant = with_reg("g2", creds["g2"], lrec(grecs[:2], hiid4, "grant", dev=g["g2"]["dev"], by=g["g1"]["dev"],
                                               sign_pk=grecs[1]["sign_pk"], seal_pk=grecs[1]["seal_pk"],
                                               caps=["read", "decide"], keystore="webcrypto", at=NOW - 80),
                       suite=K1, h=hiid4, fmt="none", flags=SYNCED)
    g_grant = {k: v for k, v in g_grant.items() if k not in ("sign_pk", "seal_pk")}
    lneg("PQ-N57", "a level-3 device signing a grant (never, also under the bootstrap)", "by_cannot_sign", "PQ-13",
         member4, grecs[:2] + [by_signed(g_grant, "g1", sk=g["g1"]["ed"])])
    n("PQ-N58", "a level-2 registration whose attestation leaf lacks the subject OU \"Authenticator Attestation\"",
      "attestation_chain", records_base=4, records_append=[add_decide("N58", leaf=no_ou_leaf)])
    n("PQ-N59", "a level-2 registration whose challenge isn't the reg/2 value",
      "presence_challenge", records_base=4, records_append=[add_decide("N59", reg1=True)])
    # #2634 review: an upgrade may not register a DIFFERENT credential (no phone ticket, no announcement would cover it)
    creds["e1up"] = mkcred("e1up", "browser", "platform", count=0, h=hiid2)
    swap = with_reg("e1up", creds["e1up"], dict(up_base), suite=S, h=hiid2)
    swap = {**swap, "by_presence": asrt("e1", creds["e1"], pq.presence_chain_challenge(swap))}
    n("PQ-N60", "an upgrade that registers a different credential at the same level (approved by the old one)",
      "presence_unexpected", chain="PQ-9", member_id=member2,
      records=erecs[:2] + [pq.sign_upgrade(swap, e["e1"]["ed"], up_sk)])
    # #2634 delta review: the shape refusal's name is `presence_registration` (§34.17.1) in every verifier; the shape
    # check runs before the signature, so PQ-12's level-3 add with another COSE alg is refused there
    lneg("PQ-N61", "a credential registered with a COSE alg other than -7 (ES256)", "presence_registration", "PQ-12",
         member3, frecs[:2] + [{**frecs[2], "presence": {**frecs[2]["presence"], "alg": -8}}])
    out["negatives"] = neg
    v0125_vectors(out)
    v0126_vectors(out)
    v0126_strict_pad(out)
    v0126_wire_wins(out)
    v0127_errata(out)
    v0127_smallest_step(out)
    v0127_presentation(out)
    v0128_frame_layer(out)
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")


def v0125_vectors(out: dict) -> None:
    """v0.12.5, added to `out` from the deterministic seeds and the PQ-4 chain already in it (no other object changes):
    PQ-N62, a pq1 frame 61 s past its `exp` (the delivery skew is 60 s, §34.6.4); PQ-15, a level-2 add whose
    credential attests with `fmt: "fido-u2f"` (WebAuthn §8.6, §34.16.1), with the snapshot's ACKI fields; and the U2F
    negatives PQ-N63 to PQ-N69. ECDSA and ML-DSA signing are randomized, so a new run gives new signatures."""
    import datetime as _dt
    recs = out["PQ-4"]["records"][:4]
    hiid = out["PQ-4"]["human_iid"]
    head = hc.rec_hash(recs[3])
    d1 = recs[0]
    d1_sk = comp("d1")
    d1_psk = pq.p256_sk(seed("pq1:d1.p256"))                  # d1's credential always reports counter 0
    d4_dev = "dev_" + hashlib.sha256(b"d4").hexdigest()[:16]
    d4_sign, d4_seal = comp("d4").pk(), pq.xwing_pk(seed("pq1:d4.seal"))
    t0 = _dt.datetime.fromtimestamp(NOW - 365 * 86400, _dt.timezone.utc)
    t1 = _dt.datetime.fromtimestamp(NOW + 3650 * 86400, _dt.timezone.utc)

    def u2f_cert(cn, key, issuer_key, serial):
        """Like a YubiKey 4 / NEO attestation certificate: no OU, no BasicConstraints, issued by a test root."""
        return (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
                .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a4sx test MDS root")]))
                .public_key(key.public_key()).serial_number(serial).not_valid_before(t0).not_valid_after(t1)
                .sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))

    root_key = pq.p256_sk(seed("mds:root"))
    root_b64 = out["mds"]["roots"][next(iter(out["mds"]["roots"]))][0]
    att = {k: pq.p256_sk(seed(f"u2f:att:{k}")) for k in ("ok", "unlisted", "compromised")}
    leaf = {k: u2f_cert(f"Test U2F EE {k}", att[k], root_key, 200 + i) for i, k in enumerate(att)}
    rogue_leaf = u2f_cert("Test U2F EE ok (rogue root)", att["ok"], pq.p256_sk(seed("mds:rogue-root")), 299)
    acki = {k: pq.acki_of(x509.load_der_x509_certificate(v)) for k, v in leaf.items()}
    out["mds"]["allow_acki"] = [acki["ok"], acki["compromised"]]
    out["mds"]["compromised_acki"] = [acki["compromised"]]
    out["mds"]["roots_acki"] = {acki[k]: [root_b64] for k in ("ok", "unlisted", "compromised")}

    out["negatives"] = [n for n in out["negatives"] if int(n["id"].removeprefix("PQ-N")) < 62]
    good = out["PQ-1"]["frames"][0]
    out["negatives"].append({"id": "PQ-N62", "what": "a pq1 frame 61 s past its exp (the delivery skew is 60 s, "
                             "not the PoP window's 120 s)", "step": "expired", "frame": good, "rcpt": "d1",
                             "now": good["exp"] + 61})

    def u2f_add(name, *, att_key="ok", x5c=None, aaguid=bytes(16), count=0, uv=False, bad_sig=False):
        csk = pq.p256_sk(seed(f"pq1:{name}.p256"))
        rp, origin = pq.binding("browser", hiid)
        cred = {"kind": "browser", "authenticator": "roaming", "rp_id": rp, "origin": origin,
                "cred_id": hc.b64u(hc.sha(f"cred:{name}".encode())[:16]), "alg": -7,
                "pk": hc.b64u(pq.p256_pk(csk)), "uv": uv, "level": 2}
        ch_ = pq.presence_reg_challenge(S, hiid, d4_dev, d4_sign, d4_seal)
        a = pq.make_attestation("fido-u2f", csk, hc.unb64u(cred["cred_id"]), aaguid, rp, origin, ch_,
                                att_sk=att[att_key], x5c=x5c or [leaf[att_key]], flags=pq.UP | pq.AT, count=count)
        if bad_sig:                                            # signed by another attestation key
            a = {**a, "sig": pq.make_attestation("fido-u2f", csk, hc.unb64u(cred["cred_id"]), aaguid, rp, origin,
                                                  ch_, att_sk=att["unlisted"], x5c=[leaf[att_key]],
                                                  flags=pq.UP | pq.AT)["sig"]}
        r = {"v": 2, "suite": S, "t": "add", "mesh_id": MESH, "human_iid": hiid, "seq": 4, "prev": head,
             "dev": d4_dev, "sign_pk": hc.b64u(d4_sign), "seal_pk": hc.b64u(d4_seal), "caps": ["read", "decide"],
             "keystore": "webcrypto", "label": "security key (U2F)", "by": d1["dev"], "at": NOW,
             "presence": {**cred, "attestation": a}}
        r["by_presence"] = pq.make_assertion(d1_psk, hc.unb64u(d1["presence"]["cred_id"]), d1["presence"]["rp_id"],
                                             d1["presence"]["origin"], pq.presence_chain_challenge(r),
                                             flags=pq.UP | pq.UV, count=0)
        return pq.sign_rec2(r, d1_sk)

    out["PQ-15"] = {"what": "a level-2 add of a U2F-only security key: fmt fido-u2f, touch only (uv false), "
                            "AAGUID zero and counter 0, the batch named by its ACKI in the snapshot",
                    "records_base": 4, "records_append": [u2f_add("u2f")], "acki": acki["ok"]}
    for nid, what, step, kw in (
            ("PQ-N63", "a fido-u2f registration with a non-zero AAGUID", "attestation_mismatch",
             {"aaguid": hashlib.sha256(b"aaguid:security-key").digest()[:16]}),
            ("PQ-N64", "a fido-u2f registration with a non-zero counter", "attestation_mismatch", {"count": 5}),
            ("PQ-N65", "a fido-u2f credential registered with uv true (U2F can't verify the user)", "presence_uv",
             {"uv": True}),
            ("PQ-N66", "a fido-u2f registration whose ACKI the snapshot doesn't allow", "aaguid_not_allowed",
             {"att_key": "unlisted"}),
            ("PQ-N67", "a fido-u2f registration whose ACKI is on allow_acki and compromised_acki (compromised wins)",
             "aaguid_not_allowed", {"att_key": "compromised"}),
            ("PQ-N68", "a fido-u2f certificate issued by a root the snapshot doesn't list for its ACKI",
             "attestation_chain", {"x5c": [rogue_leaf]}),
            ("PQ-N69", "a fido-u2f signature by another attestation key than the certificate's",
             "attestation_signature", {"bad_sig": True})):
        out["negatives"].append({"id": nid, "what": what, "step": step, "records_base": 4,
                                 "records_append": [u2f_add("u2f" + nid, **kw)]})


def v0126_vectors(out: dict) -> None:
    """v0.12.6, the person's chat (§34.19), added from deterministic seeds and the checked-in PQ-12 chain (a pqk1
    human cell: f1 and f2 decide, f3 reads); no other object changes. PQ-16 the setting (two cells with pqk1 keys
    documents: A of the same person, B of another person), PQ-17 to PQ-21 the `msg` and `ack` frames both ways, PQ-22
    the sizes, PQ-N70 to PQ-N75 the refused ones. HPKE sealing is randomized, so a new run gives new `enc` / `ct`
    that open the same way (Ed25519 signatures are deterministic)."""
    K1 = pq.PQK1
    recs = out["PQ-12"]["records"]
    hiid = out["PQ-12"]["human_iid"]
    person_p = out["PQ-12"]["member_id"]
    person_q = "mbr_" + "e6" * 16
    ch = pq.verify_chain2(recs, mesh_id=MESH, member_id=person_p, mds=out["mds"], now=NOW)
    assert set(ch["live"]) == {"dev_" + hashlib.sha256(n.encode()).hexdigest()[:16] for n in ("f1", "f2", "f3")}
    dev = {n: {"dev": "dev_" + hashlib.sha256(n.encode()).hexdigest()[:16], "ed": hc.ed_sk(seed(f"pqk1:{n}.ed")),
               "seal_seed": seed(f"pqk1:{n}.seal")} for n in ("f1", "f2", "f3")}
    for n, d in dev.items():
        assert ch["live"][d["dev"]]["sign_pk"] == hc.b64u(hc.ed_pk_raw(d["ed"]))

    def cell(label, member):
        iid = "ins_" + hashlib.sha256(f"chat:{label}".encode()).hexdigest()[:32]
        inst = hc.ed_sk(seed(f"chat:{label}.inst"))
        ed = hc.ed_sk(seed(f"chat:{label}.ed"))
        xs = seed(f"chat:{label}.seal")
        ipk, spk, xpk = hc.ed_pk_raw(inst), hc.ed_pk_raw(ed), pq.xwing_pk(xs)
        entry = {"suite": K1, "sign_pk": hc.b64u(spk), "seal_pk": hc.b64u(xpk), "kseq": 1,
                 "bind": hc.b64u(inst.sign(pq.cell_bind_input(K1, MESH, iid, ipk, spk))),
                 "ksig": hc.b64u(ed.sign(pq.cell_keys_input2(K1, MESH, iid, 1, ipk, spk, xpk)))}
        keys = {"pop_spki": "MCowBQYDK2VwAyEA" + hc.b64u(ipk), "kseq": 1, "suites": [entry]}
        pq.check_cell_keys2(keys, mesh_id=MESH, instance_id=iid, inst_pk=ipk, pinned=None, my_suite=K1)
        return {"instance_id": iid, "member_id": member, "inst": inst, "ed": ed, "seal_seed": xs, "keys": keys,
                "pub": {"instance_id": iid, "member_id": member, "instance_seed": seed(f"chat:{label}.inst").hex(),
                        "instance_pk": hc.b64u(ipk), "ed_seed": seed(f"chat:{label}.ed").hex(),
                        "sign_pk": hc.b64u(spk), "seal_seed": xs.hex(), "seal_pk": hc.b64u(xpk), "keys": keys,
                        "keys_ref": {"hash": pq.keys_hash(keys), "kseq": 1}}}

    A, B = cell("cellA", person_p), cell("cellB", person_q)
    out["PQ-16"] = {
        "what": "the chat setting: person P's pqk1 human cell (PQ-12: f1 and f2 decide, f3 reads; all three live), "
                "cell A of the same person P and cell B of another person Q, each with a pqk1 keys document",
        "chain": "PQ-12", "suite": K1, "mesh_id": MESH, "human_iid": hiid, "person_p": person_p, "person_q": person_q,
        "delivery_limit_s": 900,
        "keys": {"cellA": A["pub"], "cellB": B["pub"],
                 **{n: {"dev": d["dev"], "ed_seed": seed(f"pqk1:{n}.ed").hex(),
                        "sign_pk": hc.b64u(hc.ed_pk_raw(d["ed"])), "seal_seed": d["seal_seed"].hex(),
                        "seal_pk": hc.b64u(pq.xwing_pk(d["seal_seed"]))} for n, d in dev.items()}},
        "expected": "both keys documents verify for a pqk1 device (check_cell_keys2, no pin yet)"}

    def mid(label):
        return hc.b64u(hc.sha(label.encode())[:16])

    def to_cell(c, n, raw, msg_id, aead, exp, signer=None):
        return pq.seal2(K1, aead, raw, signer or dev[n]["ed"], pq.xwing_pk(c["seal_seed"]), mesh_id=MESH,
                        from_iid=hiid, from_dev=dev[n]["dev"], to_iid=c["instance_id"], msg_id=msg_id, exp=exp,
                        rcpt_dev="cell")

    def to_dev(c, n, raw, msg_id, aead, exp, signer=None):
        return pq.seal2(K1, aead, raw, signer or c["ed"], pq.xwing_pk(dev[n]["seal_seed"]), mesh_id=MESH,
                        from_iid=c["instance_id"], from_dev="", to_iid=hiid, msg_id=msg_id, exp=exp,
                        rcpt_dev=dev[n]["dev"])

    def frame_info(raw, fr):
        hdr = pq.hdr2(K1, fr["aead"], MESH, fr["from_iid"], fr["from_dev"], fr["to_iid"], fr["msg_id"], fr["exp"])
        return {"body_jcs": raw.decode(), "body_len": len(raw), "hdr_hex": hdr.hex(),
                "sig_input_hex": pq.sig_input2(hdr, raw).hex()}

    # PQ-17: P (phone f2) -> its own cell A, starting a conversation (the device picks `conv`)
    conv1 = pq.ulid(NOW * 1000, hc.sha(b"chat:conv1")[:10])
    m17, e17 = mid("PQ-17"), NOW + 900
    b17 = pq.pad_msg({"v": 1, "t": "msg", "text": "Please run the tests and tell me when they pass.", "conv": conv1,
                      "ts": NOW}, K1)
    f17 = to_cell(A, "f2", b17, m17, "aes256gcm", e17)
    out["PQ-17"] = {"what": "msg, person -> own cell: P's device f2 starts a conversation with P's cell A "
                            "(pqk1 / aes256gcm, padded to 2 048 bytes)",
                    "from": "f2", "to": "cellA", **frame_info(b17, f17), "frame": f17,
                    "expected": {"opens": True, "own_person": True, "authority": "user", "person_hold": "skip",
                                 "rules": "the pair's own rules (§26.6 receiving checks; no unattended rule between "
                                          "cells of one member; no reply budget: message both ways)",
                                 "ack_back": "PQ-21"}}

    # PQ-18: P (f1) -> another person's cell B: untrusted at B, §26.6 receiving checks for H at B
    conv2 = pq.ulid(NOW * 1000 + 1, hc.sha(b"chat:conv2")[:10])
    m18, e18 = mid("PQ-18"), NOW + 900
    b18 = pq.pad_msg({"v": 1, "t": "msg", "text": "Grüße! Could your agent send me the release notes for 0.9?",
                      "conv": conv2, "ts": NOW}, K1)
    f18 = to_cell(B, "f1", b18, m18, "chacha20poly1305", e18)
    out["PQ-18"] = {"what": "msg, person -> another person's cell: P's device f1 starts a conversation with Q's cell B "
                            "(pqk1 / chacha20poly1305; non-ASCII text, its UTF-8 bytes counted)",
                    "from": "f1", "to": "cellB", **frame_info(b18, f18), "frame": f18,
                    "expected": {"opens": True, "own_person": False, "authority": "none",
                                 "person_hold": "as any peer message",
                                 "rules": "B's signed rules must give `in` for the human cell (`in_named` when B is "
                                          "unattended, §26.7); else refused `not_granted` / `unattended`, ack "
                                          "`refused`. P's own reach grant (POST /me/mesh/human/reach) never opens it."}}

    # PQ-19: cell A -> P, one frame per live device (f1, f2, f3), the same msg_id; a reply in conv1
    m19, e19 = mid("PQ-19"), NOW + 930
    b19 = pq.pad_msg({"v": 1, "t": "msg", "text": "The tests pass (412 passed). Anything else?", "conv": conv1,
                      "reply": True, "in_reply_to": m17, "ts": NOW + 30}, K1)
    f19 = [to_dev(A, n, b19, m19, "aes256gcm", e19) for n in ("f1", "f2", "f3")]
    out["PQ-19"] = {"what": "msg, cell -> person: cell A answers in conv1, one frame for each live device f1, f2, f3 "
                            "(read devices too), the same msg_id (pqk1 / aes256gcm)",
                    "from": "cellA", "to": ["f1", "f2", "f3"], **frame_info(b19, f19[0]), "frames": f19,
                    "info_hex": {dev[n]["dev"]: pq.info2(pq.hdr2(K1, "aes256gcm", MESH, A["instance_id"], "", hiid,
                                                                 m19, e19), dev[n]["dev"]).hex()
                                 for n in ("f1", "f2", "f3")},
                    "expected": {"opens": True, "each_device_acks": "PQ-20 (f2's)"}}

    # PQ-20: f2 -> A, ack of PQ-19 (a device received it; never "read")
    m20, e20 = mid("PQ-20"), NOW + 960
    b20 = pq.padded({"v": 1, "t": "ack", "of": m19}, pq.ACK_SIZE)
    f20 = to_cell(A, "f2", b20, m20, "aes256gcm", e20)
    out["PQ-20"] = {"what": "ack, person -> cell: f2 received PQ-19 (padded to 2 048 bytes; it never means read)",
                    "from": "f2", "to": "cellA", **frame_info(b20, f20), "frame": f20,
                    "expected": {"opens": True, "of": m19, "native_receipt": "inbox, once per msg_id"}}

    # PQ-21: A -> f2 (the device that sent PQ-17 only), ack of PQ-17 with its status
    m21, e21 = mid("PQ-21"), NOW + 900
    b21 = pq.padded({"v": 1, "t": "ack", "of": m17, "status": "inbox"}, pq.ACK_SIZE)
    f21 = to_dev(A, "f2", b21, m21, "aes256gcm", e21)
    out["PQ-21"] = {"what": "ack, cell -> person: A took PQ-17 into its harness's inbox; sent to the sending device "
                            "f2 only (padded to 2 048 bytes)",
                    "from": "cellA", "to": "f2", **frame_info(b21, f21), "frame": f21,
                    "expected": {"opens": True, "of": m17, "status": "inbox"}}

    # PQ-22: sizes
    cap = pq.chat_cap(K1)
    big_base = {"v": 1, "t": "msg", "conv": conv1, "ts": NOW}
    room = cap - len(hc.jcs({**big_base, "text": "", "pad": ""}))
    big = pq.pad_msg({**big_base, "text": "x" * room}, K1)
    assert len(big) == cap
    big_fr = to_cell(A, "f2", big, mid("PQ-22"), "aes256gcm", NOW + 900)
    out["PQ-22"] = {"what": "chat sizes (pqk1): the padded steps (every body between a device and a cell) at frame_max 65 536 and 16 384 (the chat cap is the "
                            "body cap at frame_max - 1 280, what a device may send), the ack size, and the largest "
                            "msg frame (a text that pads to the cap exactly), sent by a device",
                    "msg_sizes": {"65536": pq.msg_sizes(K1), "16384": pq.msg_sizes(K1, 16384)},
                    "ack_size": pq.ACK_SIZE, "first_step": pq.BODY_MIN, "chat_cap": cap, "body_cap_proxy_frame": pq.body_max(K1), "largest_text_len": room,
                    "largest_frame_bytes": pq.frame_len(big_fr), "device_frame_max": 65536 - 1280}
    assert out["PQ-22"]["largest_frame_bytes"] <= 65536 - 1280

    # PQ-23 (v0.12.6, the 1 KiB minimum): A holds a message from B for P; approval request A -> f1, decision f1 -> A
    # with `pad` (JCS without presence exactly 1 024) and f1's presence, decision_result A -> f1, withdrawn A -> f1
    # v0.12.8: the item as the proxy writes it: `id` the held message's id (a ULID, `.`, the sending proxy's 16-hex
    # launch), `person` the sender's per-mesh handle (`uid_h`: `h_` + 16 base64url)
    item = {"id": pq.ulid(NOW * 1000 - 5000, hc.sha(b"chat:item")[:10]) + "." + hc.sha(b"chat:launchB").hex()[:16],
            "sender": {"instance_id": B["instance_id"], "name": "release-bot",
                       "person": "h_" + hc.b64u(hc.sha(b"chat:uid_h:q")[:12])}, "where": "lab", "mode": "prompting",
            "text": "Ship 0.9 now?"}
    item_h = hc.b64u(hc.sha(hc.jcs(item)))
    hold = {"hold_id": "h_" + "R" * 22, "item": item, "hold_exp": NOW + 900}
    areq = {"v": 1, "t": "approval_request", "hold_id": hold["hold_id"], "item": item, "item_sha256": item_h,
            "hold_exp": hold["hold_exp"], "chain_seq": ch["seq"], "chain_head": ch["head"]}
    b_req = pq.pad_step(areq, K1)
    f_req = to_dev(A, "f1", b_req, mid("PQ-23 request"), "aes256gcm", NOW + 900)
    m_dec, e_dec = mid("PQ-23 decision"), NOW + 600
    dec = pq.pad_decision({"v": 2, "t": "decision", "mesh_id": MESH, "cell_iid": A["instance_id"],
                           "hold_id": hold["hold_id"], "item_sha256": item_h, "decision": "deliver", "exp": e_dec,
                           "chain_seq": ch["seq"], "chain_head": ch["head"]})
    f1rec = next(r for r in recs if r.get("dev") == dev["f1"]["dev"] and "presence" in r)
    cred = f1rec["presence"]
    dh = pq.decision_hash(K1, {"mesh_id": MESH, "from_iid": hiid, "from_dev": dev["f1"]["dev"], "msg_id": m_dec},
                          dec)
    dec["presence"] = pq.make_assertion(pq.p256_sk(seed("pq1:f1.p256")), hc.unb64u(cred["cred_id"]), cred["rp_id"],
                                        cred["origin"], dh, flags=pq.UP | pq.UV,
                                        count=ch["counts"].get(dev["f1"]["dev"], 0) + 1)
    dec = pq.pad_presence(dec, K1)
    b_dec = hc.jcs(dec)
    f_dec = to_cell(A, "f1", b_dec, m_dec, "aes256gcm", e_dec)
    pq.check_decision2(dec, f_dec, hold=hold, chain=ch, now=NOW)
    b_res = pq.padded({"v": 1, "t": "decision_result", "of": m_dec, "outcome": "accepted"}, pq.BODY_MIN)
    f_res = to_dev(A, "f1", b_res, mid("PQ-23 result"), "aes256gcm", e_dec)
    b_wd = pq.padded({"v": 1, "t": "withdrawn", "hold_id": hold["hold_id"], "outcome": "released",
                      "item_sha256": item_h}, pq.BODY_MIN)
    f_wd = to_dev(A, "f1", b_wd, mid("PQ-23 withdrawn"), "aes256gcm", NOW + 900)
    out["PQ-23"] = {"what": "the shared steps (v0.12.6) on the approval path, pqk1: approval_request A -> f1 padded to "
                            "2 048, decision f1 -> A (hashed pad: 512 without presence; presence.pad: the whole "
                            "body 2 048, with f1's level-2 presence), decision_result and withdrawn A -> f1, each "
                            "exactly 2 048",
                    "hold": hold, "item_sha256": item_h,
                    "decision_hash": dh.hex(),
                    "bodies": {"approval_request": b_req.decode(), "decision": b_dec.decode(),
                               "decision_result": b_res.decode(), "withdrawn": b_wd.decode()},
                    "body_lens": {"approval_request": len(b_req), "decision": len(b_dec),
                                  "decision_without_presence": len(hc.jcs({k: x for k, x in dec.items()
                                                                           if k != "presence"})),
                                  "decision_result": len(b_res), "withdrawn": len(b_wd)},
                    "frames": {"approval_request": f_req, "decision": f_dec, "decision_result": f_res,
                               "withdrawn": f_wd},
                    "frame_lens": {k: pq.frame_len(v) for k, v in (("approval_request", f_req), ("decision", f_dec),
                                                                   ("decision_result", f_res), ("withdrawn", f_wd))},
                    "expected": "every frame opens; the decision passes §34.9 step 5 and §34.16.3 against PQ-12 and "
                                "the hold; every body is exactly 2 048 bytes"}

    # negatives PQ-N70 … PQ-N75
    neg = [n for n in out["negatives"] if int(n["id"].removeprefix("PQ-N")) < 70]
    neg.append({"id": "PQ-N70", "what": "PQ-17's msg frame received twice at cell A", "step": "replay",
                "chat_frame": f17, "rcpt": "cellA", "sender": "f2", "twice": True})
    neg.append({"id": "PQ-N71", "what": "PQ-17's msg frame 61 s past its exp", "step": "expired",
                "chat_frame": f17, "rcpt": "cellA", "sender": "f2", "now": e17 + 61})
    neg.append({"id": "PQ-N72", "what": "a msg whose padded body would be one byte over the pqk1 cap: the sender "
                                        "refuses, never splits", "step": "body_too_large",
                "chat_pad": {**big_base, "text_len": room + 1}})
    bad = to_cell(A, "f2", b17, mid("PQ-N73"), "aes256gcm", e17, signer=dev["f3"]["ed"])
    neg.append({"id": "PQ-N73", "what": "a msg frame from f2 signed with f3's key (f3 is live, the wrong signer)",
                "step": "signature", "chat_frame": bad, "rcpt": "cellA", "sender": "f2"})
    bad2 = to_dev(A, "f1", b19, mid("PQ-N74"), "aes256gcm", e19, signer=A["inst"])
    neg.append({"id": "PQ-N74", "what": "a cell -> person msg signed with the cell's instance key, not its pqk1 "
                                        "sign_pk", "step": "signature", "chat_frame": bad2, "rcpt": "f1",
                "sender": "cellA"})
    raw75 = hc.jcs({"v": 1, "t": "msg", "text": "unpadded", "conv": conv1, "ts": NOW})
    f75 = to_cell(A, "f2", raw75, mid("PQ-N75"), "aes256gcm", e17)
    neg.append({"id": "PQ-N75", "what": "a msg body without pad (not one of the padded sizes): it opens, then the "
                                        "body check drops it", "step": "bad_body", "chat_frame": f75,
                "rcpt": "cellA", "sender": "f2", "body_check": "to_cell"})
    out["negatives"] = neg


def v0126_strict_pad(out: dict) -> None:
    """PQ-N76 (v0.12.6, the strict pad rule of §34.6.5): PQ-23's decision with one space of `presence.pad` replaced by
    `x`, re-sealed to cell A (same length; the frame signature and the presence assertion still verify, since the
    pad is outside both): refused at the decision's shape check. Built from the checked-in PQ-23."""
    if any(n["id"] == "PQ-N76" for n in out["negatives"]):
        return                                              # --extend: an existing PQ-N76 keeps its bytes
    v = out["PQ-23"]
    dec = json.loads(v["bodies"]["decision"])
    pp = dec["presence"]["pad"]
    dec["presence"]["pad"] = "x" + pp[1:]
    raw = hc.jcs(dec)
    assert len(raw) == len(v["bodies"]["decision"].encode())
    fr = v["frames"]["decision"]
    k = out["PQ-16"]["keys"]
    f1 = hc.ed_sk(bytes.fromhex(k["f1"]["ed_seed"]))
    bad = pq.seal2(pq.PQK1, fr["aead"], raw, f1, hc.unb64u(k["cellA"]["seal_pk"]), mesh_id=fr["mesh_id"],
                   from_iid=fr["from_iid"], from_dev=fr["from_dev"], to_iid=fr["to_iid"], msg_id=fr["msg_id"],
                   exp=fr["exp"], rcpt_dev="cell")
    out["negatives"].append({"id": "PQ-N76", "what": "PQ-23's decision with one space of presence.pad replaced by "
                                                     "'x' (same length; the assertion still verifies): pad must be "
                                                     "spaces only", "step": "shape", "chat_decision": bad,
                             "rcpt": "cellA", "sender": "f1"})


def v0126_wire_wins(out: dict) -> None:
    """PQ-N77 (v0.12.6, "the wire wins", §34.6.5): PQ-23's decision without `presence.pad`, re-sealed to cell A: off the
    steps, so the frame layer drops it (`bad_frame`) although the decision itself would verify. Built from the
    checked-in PQ-23; with --extend an existing PQ-N77 keeps its bytes."""
    if any(n["id"] == "PQ-N77" for n in out["negatives"]):
        return
    v = out["PQ-23"]
    dec = json.loads(v["bodies"]["decision"])
    del dec["presence"]["pad"]
    raw = hc.jcs(dec)
    fr = v["frames"]["decision"]
    k = out["PQ-16"]["keys"]
    bad = pq.seal2(pq.PQK1, fr["aead"], raw, hc.ed_sk(bytes.fromhex(k["f1"]["ed_seed"])),
                   hc.unb64u(k["cellA"]["seal_pk"]), mesh_id=fr["mesh_id"], from_iid=fr["from_iid"],
                   from_dev=fr["from_dev"], to_iid=fr["to_iid"], msg_id=fr["msg_id"], exp=fr["exp"], rcpt_dev="cell")
    out["negatives"].append({"id": "PQ-N77", "what": "PQ-23's decision without presence.pad (off the steps): dropped "
                                                     "at the frame layer, before any decision logic; the decision "
                                                     "itself would verify", "step": "bad_frame", "frame_body": bad,
                             "rcpt": "cellA", "sender": "f1"})


def v0127_errata(out: dict) -> None:
    """v0.12.7 (errata): PQ-N75's expected step is the frame layer's `bad_frame` ("the wire wins", §34.6.5); its
    frame keeps its bytes. Only the step, the description and the check key change."""
    n = next(x for x in out["negatives"] if x["id"] == "PQ-N75")
    n["step"] = "bad_frame"
    n["what"] = ("a msg body without pad (not one of the steps): it opens, then the frame layer drops it (v0.12.7: "
                 "the expected step was bad_body before the wire wins)")
    n.pop("body_check", None)
    n["frame_check"] = True


def v0127_smallest_step(out: dict) -> None:
    """PQ-N78 (v0.12.7, SF3): PQ-17's msg body padded to 4 096 bytes instead of the 2 048 that holds it, sealed again
    f2 -> A: one step too big, dropped at the frame layer (`bad_frame`). Built from the checked-in PQ-17; with
    --extend an existing PQ-N78 keeps its bytes."""
    if any(n["id"] == "PQ-N78" for n in out["negatives"]):
        return
    v = out["PQ-17"]
    body = json.loads(v["body_jcs"])
    raw = pq.padded({k: x for k, x in body.items() if k != "pad"}, 4096)
    fr = v["frame"]
    k = out["PQ-16"]["keys"]
    bad = pq.seal2(pq.PQK1, fr["aead"], raw, hc.ed_sk(bytes.fromhex(k["f2"]["ed_seed"])),
                   hc.unb64u(k["cellA"]["seal_pk"]), mesh_id=fr["mesh_id"], from_iid=fr["from_iid"],
                   from_dev=fr["from_dev"], to_iid=fr["to_iid"], msg_id=hc.b64u(hc.sha(b"PQ-N78")[:16]),
                   exp=fr["exp"], rcpt_dev="cell")
    out["negatives"].append({"id": "PQ-N78", "what": "PQ-17's msg padded to 4 096 bytes instead of 2 048 (one step "
                                                     "too big): dropped at the frame layer", "step": "bad_frame",
                             "frame_body": bad, "rcpt": "cellA", "sender": "f2"})


def v0127_presentation(out: dict) -> None:
    """SF12 presentation fixtures; expected output is checked by the reference presentation function."""
    cases = [
      ("PQ-24", "positive gbeng flag", "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f", "> \U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f"),
      ("PQ-25", "positive gbsct flag", "\U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f", "> \U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f"),
      ("PQ-26", "positive gbwls flag", "\U0001f3f4\U000e0067\U000e0062\U000e0077\U000e006c\U000e0073\U000e007f", "> \U0001f3f4\U000e0067\U000e0062\U000e0077\U000e006c\U000e0073\U000e007f"),
      ("PQ-N79", "black flag + gbeng + extra ustx + cancel", "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f\U000e0075\U000e0073\U000e0074\U000e0078\U000e007f", "> \U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f"),
      ("PQ-N80", "unterminated gbsct", "\U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074", "> \U0001f3f4"),
      ("PQ-N81", "pseudo-flag ustx + cancel", "\U0001f3f4\U000e0075\U000e0073\U000e0074\U000e0078\U000e007f", "> \U0001f3f4"),
      ("PQ-N82", "bare tag run", "\U000e0067\U000e0073\U000e0062", "> "),
      ("PQ-N83", "line breaks", "a\r\nb\u2028c\u0085d", "> a\n> b\n> c\n> d"),
      ("PQ-N84", "bidi control", "x\u202ey", "> xy"),
    ]
    out["PQ-24"]={"what":"SF12 presentation fixtures (three RGI flags)","cases":[{"id":i,"raw":r,"expected":e,"what":w} for i,w,r,e in cases[:3]]}
    if any(n["id"] == "PQ-N79" for n in out["negatives"]):
        return                                              # --extend: the fixtures are already in the file
    for i,w,r,e in cases[3:]: out["negatives"].append({"id":i,"what":"SF12 presentation fixture: "+w,"step":"presentation","raw":r,"expected":e})


def v0128_frame_layer(out: dict) -> None:
    """PQ-N85 … PQ-N98 (v0.12.8, §34.6.5): one negative per new frame-layer rule, each a body of the right step that the
    v0.12.7 frame layer let through, sealed again to cell A by its real sender, so it opens and the frame layer drops
    it (`bad_frame`): canonical bytes (a duplicate `pad` key; keys out of JCS order), closed field sets (an unknown field
    on a `msg`, a missing required field, an unknown field inside an approval request's `item`), `presence` only on a
    decision (`presence.pad` on an `ack`), and the kind's `v` (a decision with `v: 1`, a `msg` with `v: 2`). Built from the checked-in PQ-17, PQ-20 and PQ-23; with --extend an existing id keeps its
    bytes."""
    have = {n["id"] for n in out["negatives"]}
    k = out["PQ-16"]["keys"]
    cell_a = hc.unb64u(k["cellA"]["seal_pk"])

    def reseal(nid, raw, base, sender):
        fr = out[base]["frame"] if "frame" in out[base] else out[base]["frames"]["decision"]
        return pq.seal2(pq.PQK1, fr["aead"], raw, hc.ed_sk(bytes.fromhex(k[sender]["ed_seed"])), cell_a,
                        mesh_id=fr["mesh_id"], from_iid=fr["from_iid"], from_dev=fr["from_dev"], to_iid=fr["to_iid"],
                        msg_id=hc.b64u(hc.sha(nid.encode())[:16]), exp=fr["exp"], rcpt_dev="cell")

    def add(nid, what, raw, base, sender):
        if nid in have:
            return
        assert len(raw) == 2048, (nid, len(raw))
        try:                                                   # the v0.12.8 frame layer drops it
            pq.check_frame_body(raw, pq.PQK1)
        except hc.Refused as e:
            assert e.step == "bad_frame"
        else:
            raise AssertionError(f"{nid} passes the frame layer")
        out["negatives"].append({"id": nid, "what": what, "step": "bad_frame", "body_len": len(raw),
                                 "frame_body": reseal(nid, raw, base, sender), "rcpt": "cellA", "sender": sender})

    b17 = json.loads(out["PQ-17"]["body_jcs"])
    core17 = {x: y for x, y in b17.items() if x != "pad"}
    # PQ-N85: two `pad` keys; the first carries chosen content, the second (which a last-key-wins parser keeps) spaces
    chosen = "SIDE-CHANNEL " * 40
    j = hc.jcs({**core17, "pad": "@"}).decode()
    two = j.replace('"pad":"@"', '"pad":"' + chosen + '","pad":"@"')
    raw85 = two.replace('"pad":"@"', '"pad":"' + " " * (2048 - len(two.encode()) + 1) + '"').encode()
    room = 2048 - len(two.encode()) + 1
    assert len(raw85) == 2048 and json.loads(raw85)["pad"] == " " * room
    add("PQ-N85", "PQ-17's msg as a 2 048-byte body with two pad keys (the first holds chosen text, the second "
                  "spaces): not JCS, dropped at the frame layer (v0.12.8)", raw85, "PQ-17", "f2")
    # PQ-N86: an unknown field on a msg, canonical and padded to 2 048
    raw86 = pq.padded({**core17, "note": "an unknown field carrying chosen content"}, 2048)
    add("PQ-N86", "PQ-17's msg with an unknown field (canonical, 2 048 bytes): the msg's field set is closed, "
                  "dropped at the frame layer (v0.12.8)", raw86, "PQ-17", "f2")
    # PQ-N87: presence.pad on an ack (person -> cell)
    b20 = json.loads(out["PQ-20"]["body_jcs"])
    core20 = {x: y for x, y in b20.items() if x != "pad"}
    base87 = len(hc.jcs({**core20, "presence": {"pad": ""}, "pad": ""}))
    raw87 = hc.jcs({**core20, "presence": {"pad": " " * 1500}, "pad": " " * (2048 - base87 - 1500)})
    add("PQ-N87", "PQ-20's ack with a presence object holding a 1 500-byte presence.pad (2 048 bytes, canonical): "
                  "presence exists only on a decision, dropped at the frame layer (v0.12.8)", raw87, "PQ-20", "f2")
    # PQ-N88: PQ-17's own body with its keys out of JCS order (same bytes otherwise, same length)
    order = ["v", "t", "text", "conv", "ts", "pad"]
    raw88 = json.dumps({x: b17[x] for x in order}, separators=(",", ":"), ensure_ascii=False).encode()
    assert len(raw88) == 2048 and json.loads(raw88) == b17 and raw88 != hc.jcs(b17)
    add("PQ-N88", "PQ-17's msg with its keys in a non-canonical order (same fields and length): not JCS, dropped at "
                  "the frame layer (v0.12.8)", raw88, "PQ-17", "f2")
    # PQ-N89: PQ-23's decision with v: 1 (same length; the decision layer would answer `shape`)
    dec = json.loads(out["PQ-23"]["bodies"]["decision"])
    raw89 = hc.jcs({**dec, "v": 1})
    add("PQ-N89", "PQ-23's decision with v: 1 instead of the decision's 2 (same length): dropped at the frame layer "
                  "(v0.12.8)", raw89, "PQ-23", "f1")
    # PQ-N90: PQ-17's msg with v: 2 (same length; the chat layer would answer `bad_body`)
    raw90 = hc.jcs({**b17, "v": 2})
    add("PQ-N90", "PQ-17's msg with v: 2 instead of a msg's 1 (same length): dropped at the frame layer (v0.12.8)",
        raw90, "PQ-17", "f2")
    # PQ-N91: a missing required field: PQ-17's msg without `conv`, padded back to 2 048 (balanced)
    raw91 = pq.padded({x: y for x, y in core17.items() if x != "conv"}, 2048)
    add("PQ-N91", "PQ-17's msg without its required conv, padded back to 2 048 bytes: the field set is exact, "
                  "dropped at the frame layer (v0.12.8)", raw91, "PQ-17", "f2")
    # PQ-N92: the sets are closed at every level: PQ-23's approval_request (cell A -> f1) with an unknown field inside
    # `item`, its pad shrunk so the body stays exactly 2 048 bytes
    if "PQ-N92" not in have:
        req = json.loads(out["PQ-23"]["bodies"]["approval_request"])
        core = {x: y for x, y in req.items() if x != "pad"}
        raw92 = pq.padded({**core, "item": {**core["item"], "note": "an unknown field inside item"}}, 2048)
        assert len(raw92) == 2048
        try:
            pq.check_frame_body(raw92, pq.PQK1)
        except hc.Refused as e:
            assert e.step == "bad_frame"
        else:
            raise AssertionError("PQ-N92 passes the frame layer")
        fr = out["PQ-23"]["frames"]["approval_request"]
        bad = pq.seal2(pq.PQK1, fr["aead"], raw92, hc.ed_sk(bytes.fromhex(k["cellA"]["ed_seed"])),
                       hc.unb64u(k["f1"]["seal_pk"]), mesh_id=fr["mesh_id"], from_iid=fr["from_iid"],
                       from_dev=fr["from_dev"], to_iid=fr["to_iid"], msg_id=hc.b64u(hc.sha(b"PQ-N92")[:16]),
                       exp=fr["exp"], rcpt_dev=fr["rcpt_dev"])
        out["negatives"].append({"id": "PQ-N92", "what": "PQ-23's approval_request with an unknown field inside item, "
                                                         "pad shrunk to keep 2 048 bytes: the field sets are closed at "
                                                         "every level, dropped at the frame layer (v0.12.8)",
                                 "step": "bad_frame", "body_len": 2048, "frame_body": bad, "rcpt": "f1",
                                 "sender": "cellA"})
    # PQ-N93 / PQ-N94: `reply` and `in_reply_to` together or not at all, `reply` always `true` (balanced, f2 -> A)
    m19 = out["PQ-19"]["frames"][0]["msg_id"]                 # the cell's msg that f2 answers
    add("PQ-N93", "PQ-17's msg with in_reply_to but no reply, padded back to 2 048 bytes: together or not at all, "
                  "dropped at the frame layer (v0.12.8)", pq.padded({**core17, "in_reply_to": m19}, 2048), "PQ-17", "f2")
    add("PQ-N94", "PQ-17's msg with reply: false and in_reply_to, padded back to 2 048 bytes: reply is always true, "
                  "dropped at the frame layer (v0.12.8)",
        pq.padded({**core17, "reply": False, "in_reply_to": m19}, 2048), "PQ-17", "f2")
    # PQ-N95: a free-string reason on a decision_result (A -> f1), 2 048 bytes
    if "PQ-N95" not in have:
        res = json.loads(out["PQ-23"]["bodies"]["decision_result"])
        raw95 = pq.padded({**{x: y for x, y in res.items() if x != "pad"}, "outcome": "refused",
                           "reason": "a free string chosen by the cell"}, 2048)
        try:
            pq.check_frame_body(raw95, pq.PQK1)
        except hc.Refused as e:
            assert e.step == "bad_frame"
        else:
            raise AssertionError("PQ-N95 passes the frame layer")
        fr = out["PQ-23"]["frames"]["decision_result"]
        bad95 = pq.seal2(pq.PQK1, fr["aead"], raw95, hc.ed_sk(bytes.fromhex(k["cellA"]["ed_seed"])),
                         hc.unb64u(k["f1"]["seal_pk"]), mesh_id=fr["mesh_id"], from_iid=fr["from_iid"],
                         from_dev=fr["from_dev"], to_iid=fr["to_iid"], msg_id=hc.b64u(hc.sha(b"PQ-N95")[:16]),
                         exp=fr["exp"], rcpt_dev=fr["rcpt_dev"])
        out["negatives"].append({"id": "PQ-N95", "what": "PQ-23's decision_result with outcome refused and a "
                                                         "free-string reason (2 048 bytes): reason is one of the "
                                                         "listed codes, dropped at the frame layer (v0.12.8)",
                                 "step": "bad_frame", "body_len": 2048, "frame_body": bad95, "rcpt": "f1",
                                 "sender": "cellA"})
    # PQ-N96 / PQ-N97: values off their format, refused by the layer that reads the body (a device: `bad_body`), never
    # ignored: PQ-23's approval_request with a hold_id one character short, and with an item.sender.name off the
    # instance-name pattern; each passes the frame layer
    req = json.loads(out["PQ-23"]["bodies"]["approval_request"])
    core = {x: y for x, y in req.items() if x != "pad"}
    for nid, what, body in (
            ("PQ-N96", "PQ-23's approval_request with a hold_id of h_ + 21 characters (2 048 bytes): off its format, "
                       "refused by the device (v0.12.8)", {**core, "hold_id": core["hold_id"][:-1]}),
            ("PQ-N97", "PQ-23's approval_request with item.sender.name 'Release Bot!' (off the instance-name pattern, "
                       "2 048 bytes): refused by the device (v0.12.8)",
             {**core, "item": {**core["item"], "sender": {**core["item"]["sender"], "name": "Release Bot!"}}})):
        if nid in have:
            continue
        raw = pq.padded(body, 2048)
        pq.check_frame_body(raw, pq.PQK1)                    # the frame layer passes it
        try:
            pq.check_padded(raw)
        except hc.Refused as e:
            assert e.step == "bad_body"
        else:
            raise AssertionError(f"{nid} passes the device's check")
        fr = out["PQ-23"]["frames"]["approval_request"]
        sealed = pq.seal2(pq.PQK1, fr["aead"], raw, hc.ed_sk(bytes.fromhex(k["cellA"]["ed_seed"])),
                          hc.unb64u(k["f1"]["seal_pk"]), mesh_id=fr["mesh_id"], from_iid=fr["from_iid"],
                          from_dev=fr["from_dev"], to_iid=fr["to_iid"], msg_id=hc.b64u(hc.sha(nid.encode())[:16]),
                          exp=fr["exp"], rcpt_dev=fr["rcpt_dev"])
        out["negatives"].append({"id": nid, "what": what, "step": "bad_body", "body_len": 2048, "cell_body": sealed,
                                 "rcpt": "f1", "sender": "cellA"})
    # PQ-N98: a lone surrogate (the JSON escape \ud800) in a msg's text: valid JSON, but no UTF-8 and so no JCS
    # form; the frame layer drops it (bad_frame), never an error. The body is 2 048 bytes of ASCII.
    if "PQ-N98" not in have:
        ph = "SURROGATEXX"                                     # 11 bytes, as long as \ud800 plus five letters
        raw98 = pq.padded({**core17, "text": ph}, 2048).replace(ph.encode(), b"\\ud800abcde")
        assert len(raw98) == 2048 and "\ud800" in json.loads(raw98)["text"]
        try:
            pq.check_frame_body(raw98, pq.PQK1)
        except hc.Refused as e:
            assert e.step == "bad_frame"
        else:
            raise AssertionError("PQ-N98 passes the frame layer")
        add_raw = reseal("PQ-N98", raw98, "PQ-17", "f2")
        out["negatives"].append({"id": "PQ-N98", "what": "PQ-17's msg whose text holds a lone surrogate (the JSON escape "
                                                         "\\ud800), 2 048 bytes: no UTF-8, so no JCS form; dropped at "
                                                         "the frame layer, never an error (v0.12.8)",
                                 "step": "bad_frame", "body_len": 2048, "frame_body": add_raw, "rcpt": "cellA",
                                 "sender": "f2"})


def extend() -> None:
    """Brings the checked-in file to this generator's version without regenerating it (`--extend`): the header and
    the objects the newest version added (`v0126_vectors`); every other object keeps its bytes. (Each version's
    `--extend` adds only its own objects: running an older version's function again would re-sign its randomized
    objects, so v0.12.5's `v0125_vectors` runs only in a full regeneration.)"""
    out = json.loads(OUT.read_text())
    out["spec"] = SPEC
    before = json.loads(json.dumps(out))
    v0126_vectors(out)
    # v0.12.6 was extended in passes (the vectors, the review's padding, the shared steps, the strict pad rule).
    # This pass only ADDS: every object already in the file keeps its bytes, and PQ-N76 is built from the
    # checked-in PQ-23
    # v0.12.8 regenerates PQ-23 (its item in the proxy's formats: item.id and sender.person) and the negatives built
    # from it; every other object keeps its bytes
    REBUILT = {"PQ-N76", "PQ-N77", "PQ-N89", "PQ-N92", "PQ-N95"}
    if before["PQ-23"]["hold"]["item"]["sender"]["person"] == "q":
        before.pop("PQ-23")
        before["negatives"] = [n for n in before["negatives"] if n["id"] not in REBUILT]
    for k, v in before.items():
        if k not in ("spec", "negatives"):
            out[k] = v
    old_neg = {n["id"]: n for n in before["negatives"]}
    out["negatives"] = [old_neg.get(n["id"], n) for n in out["negatives"]]
    # Any later errata must preserve every existing negative byte-for-byte; the newest functions add only their id.
    for n in before["negatives"]:
        if n["id"] not in {x["id"] for x in out["negatives"]}:
            out["negatives"].append(n)
    v0126_strict_pad(out)
    v0126_wire_wins(out)
    v0127_errata(out)
    v0127_smallest_step(out)
    v0127_presentation(out)
    v0128_frame_layer(out)
    out["negatives"].sort(key=lambda n: int(n["id"].removeprefix("PQ-N")))
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    if sys.argv[1:] == ["--extend"]:
        extend()
    else:
        main(*sys.argv[1:6])
