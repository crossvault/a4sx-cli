"""The ipc-proxy side of R-2 and S4 (spec mesh-registry v0.12, v0.12.3; final wording v0.12.4, PR #2687).

R-2 (§34.6.2, §34.15.4, §34.15.8 "Native"): a native-path browser device can't open ChaCha20-Poly1305, so a proxy seals
to every device whose record says `keystore: "webcrypto"` with the suite's AES AEAD (`aes256gcm` in pqk1 and pq1,
`x25519-sha256-aes128gcm` in c1) until a frame from that device passed every check (§34.6.4 checks 1-10); from then on
with the AEAD of that device's last such frame. Per device. A frame that failed any check never changes it. What
resets it: a later good frame (its AEAD wins), a suite upgrade (the noted AEAD isn't one of the new suite's), a
forgotten pin (the next pin starts empty).

S4 (§34.9 step 1, §34.16.1): a credentialed level-2 device on a same-user keystore (`secret-service`,
`kernel-keyring`, `dpapi`, `vscode-secretstorage`, `file`) with a `roaming` credential is asked like every level-2
device; level 1 or 3 there, a non-roaming credential, a c1 device, an inert one, one not valid at first sight and one
below the pin's floor still get no request.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import time

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")
pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the person hold is Linux only")

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_ipc_proxy_human_approval_h4 as h4  # noqa: E402
import test_ipc_proxy_human_levels_h4 as lv  # noqa: E402
import test_ipc_proxy_human_result_g2_g7 as g7  # noqa: E402

from tests.vectors import human_cell_v1_ref as hcref  # noqa: E402

ipc, wait_for = h4.ipc, h4.wait_for
clean_store, short_tmp, reg, pair, human = h4.clean_store, h4.short_tmp, h4.reg, h4.pair, h4.human   # fixtures
K, S, HIID, MESH, MEMBER = h4.K, h4.S, h4.HIID, h4.MESH, h4.MEMBER
D1, D3 = K["d1"]["dev"], K["d3"]["dev"]
SAME_USER = ("secret-service", "kernel-keyring", "dpapi", "vscode-secretstorage", "file")


# --- R-2: the AEAD rule itself -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("suite,aes", [(ipc.HC_PQ1, "aes256gcm"), (ipc.HC_PQK1, "aes256gcm"),
                                       (ipc.HC_C1, "x25519-sha256-aes128gcm")])
def test_a_webcrypto_device_defaults_to_the_suites_aes_aead(suite, aes):
    assert ipc.hc_reply_aead(suite, {"keystore": "webcrypto"}, None) == aes
    for junk in ("", "aes128gcm", "x25519-sha256-chacha20poly1305" if suite != ipc.HC_C1 else "chacha20poly1305", 1):
        assert ipc.hc_reply_aead(suite, {"keystore": "webcrypto"}, junk) == aes   # nothing valid noted: the default


@pytest.mark.parametrize("ks", [None, "windows-hello", "macos-keychain", *SAME_USER])
def test_every_other_keystore_defaults_to_chacha(ks):
    rec = {} if ks is None else {"keystore": ks}
    assert ipc.hc_reply_aead(ipc.HC_PQK1, rec, None) == "chacha20poly1305"
    assert ipc.hc_reply_aead(ipc.HC_C1, rec, None) == "x25519-sha256-chacha20poly1305"
    assert ipc.hc_reply_aead(ipc.HC_PQK1, rec, "aes256gcm") == "aes256gcm"      # its last good frame's AEAD


def test_the_noted_aead_wins_and_a_suite_upgrade_resets_it():
    wc = {"keystore": "webcrypto"}
    assert ipc.hc_reply_aead(ipc.HC_PQK1, wc, "chacha20poly1305") == "chacha20poly1305"   # a bundled-path device
    assert ipc.hc_reply_aead(ipc.HC_C1, wc, "x25519-sha256-chacha20poly1305") == "x25519-sha256-chacha20poly1305"
    # noted in c1, the device now on pqk1: the c1 name isn't a pqk1 AEAD, so the default again (AES)
    assert ipc.hc_reply_aead(ipc.HC_PQK1, wc, "x25519-sha256-chacha20poly1305") == "aes256gcm"


# --- R-2 end to end: the proxy's frames to the vectors' webcrypto devices (d1, d3) ------------------------------------

def _aead_to(h, dev):
    """The AEAD of the next frame this proxy seals to `dev` (seal_all, as every request, withdrawn and result)."""
    ch = h.hc.fetch()
    out = h.hc.seal_all(ch, {dev: ch["live"][dev]}, ipc.hc_jcs({"v": 1, "t": "msg", "text": "r2"}),
                        hcref.b64u(os.urandom(16)), int(time.time()) + 300)
    assert len(out) == 1 and out[0]["rcpt_dev"] == dev
    return out[0]["aead"]


def _noted(h):
    return dict((h.hc.pins().pin(MESH, MEMBER) or {}).get("aead") or {})


def test_the_first_request_to_a_browser_device_is_aes_and_opens_on_the_native_path(human):
    h = human
    assert all(r["keystore"] == "webcrypto" for r in h.hc.fetch()["live"].values())
    assert _noted(h) == {}
    req = h4._held_request(h, "r2 first request")
    frames = [f for f in h.fm.frames if f["rcpt_dev"] in (D1, D3)]
    assert {f["rcpt_dev"] for f in frames} == {D1, D3}
    assert all(f["aead"] == "aes256gcm" for f in frames)                # never ChaCha20-Poly1305 before a good frame
    assert h.d1.inbox()[0] == req and h.d3.inbox()[0] == req


def test_a_good_chacha_frame_switches_only_that_device(human):
    h = human
    h.b.p.host_hold.deliver = lambda hid, **kw: "not_now"
    req = h4._held_request(h, "r2 chacha good")
    hid = next(iter(h.b.p.host_hold.held))
    rec = h.hc.requests[hid]
    h.hc.on_frame(HIID, h.d3.decision(req, aead="chacha20poly1305"))    # d3 is on the bundled path
    assert wait_for(lambda: rec.get("approved") == "deliver"), h4._refused(h)
    assert _noted(h) == {D3: "chacha20poly1305"}
    assert _aead_to(h, D3) == "chacha20poly1305"
    assert _aead_to(h, D1) == "aes256gcm"                               # per device: d1 sent nothing yet
    h.hc.tick()                                                          # its decision_result went out with it too
    res = [f for f in h.fm.frames if f["rcpt_dev"] == D3 and json.loads(g7._open(h.d3, f))["t"] == "decision_result"]
    assert res and all(f["aead"] == "chacha20poly1305" for f in res)


def test_a_later_good_aes_frame_switches_it_back(human):
    h = human
    h.hc.pins().update(MESH, MEMBER, aead={D3: "chacha20poly1305"})
    req = h4._held_request(h, "r2 back to aes")
    assert [f["aead"] for f in h.fm.frames if f["rcpt_dev"] == D3] == ["chacha20poly1305"]
    h.hc.on_frame(HIID, h.d3.decision(req, "decline", aead="aes256gcm"))
    assert wait_for(lambda: _noted(h).get(D3) == "aes256gcm"), h4._refused(h)
    assert _aead_to(h, D3) == "aes256gcm"


def _forged(h, req):
    """Frames from d3 in ChaCha20-Poly1305 that each fail one check of §34.6.4 (or carry a body that isn't one)."""
    now = int(time.time())
    out = []
    bad = h.d3.decision(req, aead="chacha20poly1305")
    out.append(("open", {**bad, "ct": bad["ct"][:-4] + ("AAAA" if bad["ct"][-4:] != "AAAA" else "BBBB")}))
    imp = h4.Device(h.fm, "d1")                                          # d1's keys, claiming to be d3
    imp.dev, imp.cred = D3, h.d3.cred
    out.append(("signature", imp.decision(req, aead="chacha20poly1305")))
    out.append(("expired", h.d3.decision(req, exp=now - 200, aead="chacha20poly1305")))
    out.append(("recipient", {**h.d3.decision(req, aead="chacha20poly1305"), "rcpt_dev": D3}))
    out.append(("shape", {**h.d3.decision(req, aead="chacha20poly1305"), "aead": "aes128gcm"}))
    out.append(("mesh_id", {**h.d3.decision(req, aead="chacha20poly1305"), "mesh_id": "msh_" + "0" * 32}))
    # v0.12.6 §34.6.5: an off-step decision (no presence.pad) opens and verifies, and the frame layer drops it BEFORE
    # its AEAD is noted
    out.append(("bad_frame", h.d3.decision(req, aead="chacha20poly1305", ppad=False)))
    sk = h4.pq.CompSK(bytes.fromhex(K["d3"]["mldsa_seed"]), bytes.fromhex(K["d3"]["ed_seed"]))

    def raw(body):
        return h4.pq.seal2(S, "chacha20poly1305", body, sk, hcref.unb64u(h.d3.cell_entry()["seal_pk"]), mesh_id=MESH,
                           from_iid=HIID, from_dev=D3, to_iid=h.fm.iid, msg_id=hcref.b64u(os.urandom(16)),
                           exp=now + 300, rcpt_dev="cell")
    # v0.12.8 §34.6.5 ("All bodies are JCS objects"): a body that isn't JSON, and one that is JSON but not an object,
    # are the FRAME layer's. Both used to reach the handler — `shape` (which still sent a `decision_result`) and
    # `not_a_decision` — which put the kind of the body at the wrong layer, like the length and the pads before them.
    out.append(("bad_frame", raw(b"not json")))                          # opens and verifies; the body isn't JSON
    out.append(("bad_frame", raw(hcref.jcs(["decision"]))))              # JSON, but a list: no body at all
    # a kind the frame layer knows, sent the wrong way, stays the handler's
    out.append(("not_a_decision", raw(ipc.hc_pad_step({"v": 1, "t": "approval_request"}, S))))   # no device body
    out.append(("bad_frame", raw(hcref.jcs({"v": 1, "t": "approval_request"}))))   # v0.12.6 §34.6.5: off-step
    return out


def test_a_forged_or_failing_frame_never_unseals(human):
    h = human
    req = h4._held_request(h, "r2 forged")
    for step, fr in _forged(h, req):
        with pytest.raises(ipc.HcRefused) as ei:
            h.hc.decide(HIID, fr)
        assert ei.value.step == step, (step, ei.value.step)
        assert _noted(h) == {}, step
        assert _aead_to(h, D3) == "aes256gcm", step
    good = h.d3.decision(req, "decline", aead="chacha20poly1305")
    h.hc.on_frame(HIID, good)
    assert wait_for(lambda: _noted(h) == {D3: "chacha20poly1305"}), h4._refused(h)
    # the good frame again (step 5, replay), and an AES frame carrying its ciphertext (step 7, open): the noted AEAD
    # stays the good frame's
    with pytest.raises(ipc.HcRefused) as ei:
        h.hc.decide(HIID, good)
    assert ei.value.step == "replay" and _aead_to(h, D3) == "chacha20poly1305"
    with pytest.raises(ipc.HcRefused) as ei:
        h.hc.decide(HIID, {**h.d3.decision(req, aead="aes256gcm"), "ct": good["ct"], "enc": good["enc"]})
    assert ei.value.step == "open" and _aead_to(h, D3) == "chacha20poly1305"


def test_a_frame_from_another_device_doesnt_change_this_ones(human):
    h = human
    req = h4._held_request(h, "r2 other device")
    d2 = h4.Device(h.fm, "d2")                                            # removed from the chain (PQ-4)
    d2.cred = h.d3.cred
    with pytest.raises(ipc.HcRefused) as ei:
        h.hc.decide(HIID, d2.decision(req, aead="chacha20poly1305"))
    assert ei.value.step == "device_not_live" and _noted(h) == {}
    assert (_aead_to(h, D1), _aead_to(h, D3)) == ("aes256gcm", "aes256gcm")


def test_a_forgotten_pin_starts_over_in_aes(human):
    h = human
    h.hc.pins().update(MESH, MEMBER, aead={D1: "chacha20poly1305", D3: "chacha20poly1305"})
    assert _aead_to(h, D3) == "chacha20poly1305"
    assert h.hc.request({"op": "forget_pin"})["ok"]
    words = h4.V2["PQ-5"]["F_words8"]
    assert h.hc.request({"op": "pin_check"})["ok"]
    assert h.hc.request({"op": "pin_confirm", "words": list(words)})["ok"]   # §34.3 (#2693): all eight words
    assert _noted(h) == {}
    assert (_aead_to(h, D1), _aead_to(h, D3)) == ("aes256gcm", "aes256gcm")


def test_a_non_browser_device_keeps_chacha_by_default(human, monkeypatch):
    h = human
    real = h.hc.fetch

    def fetch():
        ch = real()
        return {**ch, "live": {**ch["live"], D3: {**ch["live"][D3], "keystore": "windows-hello"}}}
    monkeypatch.setattr(h.hc, "fetch", fetch)
    assert (_aead_to(h, D1), _aead_to(h, D3)) == ("aes256gcm", "chacha20poly1305")


# --- S4: a credentialed level-2 device on a same-user keystore is asked ----------------------------------------------

@pytest.mark.parametrize("ks", SAME_USER)
def test_s4_a_level2_security_key_on_a_same_user_keystore_is_asked(ks):
    a, k, x = lv.Dev("s4a"), lv.Dev("s4k"), lv.Dev("s4x")
    v = lv.verify(lv.Chain(a, 2).add(k, a, 2, keystore=ks).add(x, a, None, keystore=ks))   # x: read only
    assert v["levels"][k.dev] == 2 and v["live"][k.dev]["presence"]["authenticator"] == "roaming"
    hc = ipc.HumanCellClient.__new__(ipc.HumanCellClient)
    assert set(hc.deciders(v, {"suite_floor": lv.S})) == {a.dev, k.dev}        # never its level-3 neighbour
    assert hc.deciders(v, {"suite_floor": ipc.HC_PQ1}) == {}                     # never below the pin's floor


@pytest.mark.parametrize("ks", SAME_USER)
def test_s4_a_same_user_decider_without_a_roaming_credential_is_refused_by_the_chain(ks):
    a, k = lv.Dev("s4a"), lv.Dev("s4p")
    lv.refused(lv.Chain(a, 2).add(k, a, 2, keystore=ks, auth="platform"), "decide_needs_presence")


def _ch(rec, level, auth=True, inert=False):
    d = "dev_" + "5" * 16
    return d, {"live": {d: rec}, "levels": {d: level}, "auth": {d: auth}, "inert": {d} if inert else set()}


def _rec(ks, authenticator="roaming", kind="cli", suite=ipc.HC_PQK1, caps=("read", "decide")):
    return {"suite": suite, "keystore": ks, "caps": list(caps),
            "presence": {"kind": kind, "authenticator": authenticator, "level": 2}}


@pytest.mark.parametrize("ks", SAME_USER)
@pytest.mark.parametrize("kind", ["cli", "browser"])
def test_s4_deciders_ask_a_level2_roaming_device_there(ks, kind):
    hc = ipc.HumanCellClient.__new__(ipc.HumanCellClient)
    d, ch = _ch(_rec(ks, kind=kind), 2)
    assert set(hc.deciders(ch, {"suite_floor": ipc.HC_PQK1})) == {d}


@pytest.mark.parametrize("ks", SAME_USER)
@pytest.mark.parametrize("why,rec,level,kw", [
    ("platform", {"authenticator": "platform"}, 2, {}),
    ("phone", {"authenticator": "phone"}, 2, {}),
    ("no_presence", {"authenticator": None}, 2, {}),
    ("level1", {}, 1, {}),
    ("level3", {}, 3, {}),
    ("read_only", {"caps": ("read",)}, 2, {}),
    ("c1", {"suite": ipc.HC_C1}, 2, {}),
    ("not_valid_at_first_sight", {}, 2, {"auth": False}),
    ("inert", {}, 2, {"inert": True}),
])
def test_s4_still_excluded_on_a_same_user_keystore(ks, why, rec, level, kw):
    hc = ipc.HumanCellClient.__new__(ipc.HumanCellClient)
    r = _rec(ks, **rec)
    if why == "no_presence":
        del r["presence"]
    _d, ch = _ch(r, level, **kw)
    assert hc.deciders(ch, {"suite_floor": ipc.HC_C1}) == {}, why


def test_s4_end_to_end_the_request_reaches_a_level2_security_key_on_secret_service(human, monkeypatch):
    h = human
    req, rec = g7._hold(h, "s4 secret service")
    new = g7._with_new_device(h, monkeypatch, level=2, keystore="secret-service", base="d3")   # d3: roaming
    assert h.hc.fetch()["live"][g7.NEW]["presence"]["authenticator"] == "roaming"
    g7._at(h, rec["hold_exp"] - 300)
    h.hc.tick()
    assert [r for r in new.inbox() if r["t"] == "approval_request"] == [req]
    frames = [f for f in h.fm.frames if f["rcpt_dev"] == g7.NEW]
    assert frames and all(f["aead"] == "chacha20poly1305" for f in frames)   # not a browser device: the default


def test_s4_end_to_end_a_level2_platform_credential_on_a_same_user_keystore_gets_nothing(human, monkeypatch):
    h = human
    _req, rec = g7._hold(h, "s4 platform")
    n = len(h.fm.frames)
    g7._with_new_device(h, monkeypatch, level=2, keystore="file", base="d1")        # d1: platform
    g7._at(h, rec["hold_exp"] - 300)
    h.hc.tick()
    assert [f for f in h.fm.frames[n:] if f["rcpt_dev"] == g7.NEW] == [] and g7.NEW not in rec["sent"]
