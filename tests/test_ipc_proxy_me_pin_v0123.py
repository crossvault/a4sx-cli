"""`a4sx mesh me pin` / `forget-pin`, the proxy's side (spec mesh-registry v0.12.3 §34.3, wording v0.12.4):

- the person types ALL eight words (no sample of them is ever accepted);
- every pin carries a random 128-bit `pin_id`, made when the pin is written;
- the confirmed mark is SHA-256(JCS(o)) over exactly {v, human_iid, root_sign_pk, root_seal_pk, key_origin, pin_id},
  and a pin counts as confirmed only while it hashes to it;
- the 15-minute window counts from the committing fetch; past it, what was typed is discarded, the chain is fetched
  again, and a changed root or key_origin is refused (`pin_mismatch`, counted);
- the pin's root is written with an exclusive create, so two writers never both pin (the loser compares);
- forget-pin deletes the pin, its pin_id, the mark, the failure count and the lock; the suite floor stays unless the
  person allowed a legacy suite.
The CLI's side is in test_cli_mesh_me_pin_h4.py.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")

from tests import test_ipc_proxy_human_chain_h4 as H  # noqa: E402

ipc, V2 = H.ipc, H.V2
RECS = V2["PQ-4"]["records"]
WORDS = V2["PQ-5"]["F_words8"]
KO, KO2 = "key.a4sx.example", "keys.other.example"


@pytest.fixture(autouse=True)
def _mp(monkeypatch):
    H._MP = monkeypatch
    yield


class Clock:
    def __init__(self, wall):
        self.wall, self.mono = float(wall), 1000.0

    def advance(self, s):
        self.wall += s
        self.mono += s


def _client(tmp_path, ko=KO):
    hc, m, p = H._client(tmp_path, RECS)
    m.ko = ko
    plain = m._call

    def call(method, path, **kw):   # the chain answer names the key origin (§34.2)
        st, r = plain(method, path, **kw)
        return st, ({**r, "key_origin": m.ko} if m.ko is not None else r)
    m._call = call
    clk = Clock(V2["now"])
    hc.clock, hc.mono = (lambda: clk.wall), (lambda: clk.mono)
    return hc, m, p, clk


def _jcs_by_hand(human_iid, sign_pk, seal_pk, key_origin, pin_id):
    """RFC 8785 for this object, written out: keys sorted, no spaces (all values ASCII strings, or null)."""
    ko = "null" if key_origin is None else json.dumps(key_origin)
    return ('{"human_iid":%s,"key_origin":%s,"pin_id":%s,"root_seal_pk":%s,"root_sign_pk":%s,"v":1}' % (
        json.dumps(human_iid), ko, json.dumps(pin_id), json.dumps(seal_pk), json.dumps(sign_pk))).encode()


def _fails(hc, m):
    return len(hc.pins().pin(m.mesh_id, m.member).get("fails") or [])


# --- the confirmed mark and pin_id -----------------------------------------------------------------------------------
def test_the_mark_is_sha256_of_the_jcs_object_with_pin_id_and_key_origin():
    pin = {"human_iid": "ins_" + "ab" * 16, "root_sign_pk": "c2lnbg", "root_seal_pk": "c2VhbA", "key_origin": KO,
           "pin_id": "AAECAwQFBgcICQoLDA0ODw", "seq": 7, "head": "x", "confirmed": True}   # extras aren't hashed
    want = hashlib.sha256(_jcs_by_hand(pin["human_iid"], "c2lnbg", "c2VhbA", KO, pin["pin_id"])).hexdigest()
    assert ipc.hc_pin_mark(pin) == want
    assert ipc.hc_pin_mark({**pin, "key_origin": None}) == hashlib.sha256(
        _jcs_by_hand(pin["human_iid"], "c2lnbg", "c2VhbA", None, pin["pin_id"])).hexdigest()
    for k, v in (("pin_id", "AAECAwQFBgcICQoLDA0OEA"), ("key_origin", KO2), ("root_seal_pk", "c2VhbB"),
                 ("root_sign_pk", "c2lnbh"), ("human_iid", "ins_" + "cd" * 16)):
        assert ipc.hc_pin_mark({**pin, k: v}) != want, k


def test_every_pin_gets_a_random_pin_id_and_the_mark_is_stored_hashed(tmp_path):
    hc, m, _p, _c = _client(tmp_path)
    assert hc.request({"op": "pin_check"})["ok"]
    pin = hc.pins().pin(m.mesh_id, m.member)
    assert len(ipc.hc_unb64u(pin["pin_id"])) == 16 and pin["key_origin"] == KO and pin["confirmed"] is False
    assert hc.request({"op": "pin_confirm", "words": list(WORDS)}) == {"ok": True, "confirmed": True}
    doc = json.loads((tmp_path / ipc.HC_PIN_FILE).read_text())
    entry = doc["pins"][f"{m.mesh_id} {m.member}"]
    assert entry["confirm_mark"] == ipc.hc_pin_mark(pin) and "confirmed" not in entry
    rp = hc.pins().root_path(m.mesh_id, m.member)
    assert oct(os.stat(rp).st_mode & 0o777) == "0o600" and json.loads(open(rp).read())["pin_id"] == pin["pin_id"]
    first = pin["pin_id"]
    hc.request({"op": "forget_pin"})
    assert not os.path.exists(rp)
    assert hc.request({"op": "pin_check"})["confirmed"] is False             # pinned anew ...
    again = hc.pins().pin(m.mesh_id, m.member)
    assert again["pin_id"] != first and again["confirmed"] is False          # ... with a new pin_id


def test_a_surviving_mark_never_confirms_a_re_pin_or_a_changed_root_file(tmp_path):
    hc, m, _p, _c = _client(tmp_path)
    hc.request({"op": "pin_check"})
    hc.request({"op": "pin_confirm", "words": list(WORDS)})
    old_mark = hc.pins().pin(m.mesh_id, m.member)["confirm_mark"]
    hc.request({"op": "forget_pin"})
    hc.request({"op": "pin_check"})
    s = hc.pins()
    s.doc["pins"][f"{m.mesh_id} {m.member}"]["confirm_mark"] = old_mark      # a mark that survived somewhere
    assert s.pin(m.mesh_id, m.member)["confirmed"] is False
    s.update(m.mesh_id, m.member, confirmed=True)                             # confirmed (the words typed)
    assert s.pin(m.mesh_id, m.member)["confirmed"] is True
    rp = s.root_path(m.mesh_id, m.member)
    root = json.loads(open(rp).read())
    with open(rp, "w") as f:                                                  # another key origin on disk
        json.dump({**root, "key_origin": KO2}, f)
    assert s.pin(m.mesh_id, m.member)["confirmed"] is False                   # confirmed only while it hashes
    with pytest.raises(ValueError):
        s.update(m.mesh_id, m.member, key_origin=KO)                          # the root is written once


# --- all eight words, the 15-minute window -------------------------------------------------------------------------
def test_only_all_eight_words_in_the_tabs_order_confirm(tmp_path):
    hc, m, _p, _c = _client(tmp_path)
    for bad in (list(WORDS[:4]), list(WORDS[:7]), list(WORDS) + ["wife"], WORDS[1:] + WORDS[:1]):
        hc.request({"op": "pin_check"})
        r = hc.request({"op": "pin_confirm", "words": bad})
        assert r["ok"] is False and r["err"] in ("bad_request", "mismatch"), bad
    assert hc.pins().pin(m.mesh_id, m.member)["confirmed"] is False
    assert _fails(hc, m) == 1                                                 # only the wrong order was a try
    hc.request({"op": "pin_check"})
    assert hc.request({"op": "pin_confirm", "words": [w.title() for w in WORDS]})["ok"]


def test_the_window_is_15_minutes_from_the_committing_fetch(tmp_path):
    hc, m, _p, clk = _client(tmp_path)
    t0 = clk.wall
    got = hc.request({"op": "pin_check"})
    assert got["expires_at"] == int(t0 + 900) and ipc.HC_WORDS_WINDOW_S == 900
    clk.advance(899)
    assert hc.request({"op": "pin_confirm", "words": list(WORDS)})["ok"]      # just inside


def test_past_the_window_the_words_are_discarded_and_a_new_window_opens_over_the_same_root(tmp_path):
    hc, m, p, clk = _client(tmp_path)
    hc.request({"op": "pin_check"})
    calls = len(m.calls)
    clk.advance(901)
    r = hc.request({"op": "pin_confirm", "words": list(WORDS)})               # right words, too late
    assert r == {"ok": False, "err": "window_expired", "expires_at": int(clk.wall + 900)}
    assert len(m.calls) == calls + 1                                          # fetched again, the same way
    assert hc.pins().pin(m.mesh_id, m.member)["confirmed"] is False and _fails(hc, m) == 0
    clk.advance(600)
    assert hc.request({"op": "pin_confirm", "words": list(WORDS)})["ok"]      # inside the new window


def test_past_the_window_a_changed_key_origin_is_a_counted_pin_mismatch(tmp_path):
    hc, m, p, clk = _client(tmp_path)
    hc.request({"op": "pin_check"})
    clk.advance(901)
    m.ko = KO2
    r = hc.request({"op": "pin_confirm", "words": list(WORDS)})
    assert r == {"ok": False, "err": "pin_mismatch"} and _fails(hc, m) == 1
    assert hc.pins().pin(m.mesh_id, m.member)["confirmed"] is False
    assert hc.pins().pin(m.mesh_id, m.member)["key_origin"] == KO             # the pin never takes it
    assert hc.request({"op": "pin_confirm", "words": list(WORDS)})["err"] == "no_challenge"
    assert ("human_pin_mismatch", {"human": V2["PQ-4"]["human_iid"], "fails": 1, "locked": False,
                                   "why": "pin_mismatch"}) in p.events


def test_past_the_window_a_changed_root_is_a_counted_pin_mismatch_and_three_lock(tmp_path):
    hc, m, _p, clk = _client(tmp_path)
    s = hc.pins()
    rp = s.root_path(m.mesh_id, m.member)
    for k in range(3):
        if k:
            with open(rp, "w") as f:
                json.dump(root, f)                                            # the pin as it was
        assert hc.request({"op": "pin_check"})["ok"]
        root = json.loads(open(rp).read())
        with open(rp, "w") as f:   # the server now serves another root than the one committed: here, as the pin's
            json.dump({**root, "root_seal_pk": V2["keys"]["d3"]["seal_pk"]}, f)
        clk.advance(901)
        r = hc.request({"op": "pin_confirm", "words": list(WORDS)})
        assert r["err"] == ("locked" if k == 2 else "pin_mismatch"), (k, r)
    with open(rp, "w") as f:
        json.dump(root, f)
    assert hc.request({"op": "pin_check"}) == {"ok": False, "err": "locked"}
    hc.request({"op": "forget_pin"})                                          # the lock and the count go with it
    assert hc.request({"op": "pin_check"})["ok"] and _fails(hc, m) == 0


def test_a_later_pin_run_compares_against_the_stored_root(tmp_path):
    hc, m, _p, _c = _client(tmp_path)
    hc.fetch()                                                                # the proxy pinned at first sight
    m.ko = KO2                                                                # the pin command's fetch differs
    assert hc.request({"op": "pin_check"}) == {"ok": False, "err": "pin_mismatch"} and _fails(hc, m) == 1
    m.ko = KO
    assert hc.request({"op": "pin_check"})["ok"]


# --- the exclusive create ---------------------------------------------------------------------------------------------
def _chain():
    return H._v2chain()


def test_a_pin_that_appeared_meanwhile_is_re_read_and_compared_never_overwritten(tmp_path, monkeypatch):
    path = str(tmp_path / ipc.HC_PIN_FILE)
    a, b = ipc.HcPinStore(path), ipc.HcPinStore(path)
    mesh, mbr, ch = V2["PQ-4"]["mesh_id"], V2["PQ-4"]["member_id"], _chain()
    won = a.put(mesh, mbr, ch, key_origin=KO)
    seen = []
    real = b.root

    def stale_root(*args):   # b looked before a wrote: no pin yet
        seen.append(1)
        return None if len(seen) == 1 else real(*args)
    monkeypatch.setattr(b, "root", stale_root)
    got = b.put(mesh, mbr, ch, key_origin=KO2)
    assert got["pin_id"] == won["pin_id"] and got["key_origin"] == KO          # a's pin, unchanged
    other = {**ch, "root": {**ch["root"], "seal_pk": V2["keys"]["d3"]["seal_pk"]}}
    c = ipc.HcPinStore(path)
    monkeypatch.setattr(c, "root", lambda *args, _n=[]: None if not _n and not _n.append(1) else real(*args))
    with pytest.raises(ipc.HcRefused) as ei:
        c.put(mesh, mbr, other, key_origin=KO)
    assert ei.value.step == "pin_mismatch"
    assert json.loads(open(a.root_path(mesh, mbr)).read())["root_seal_pk"] == ch["root"]["seal_pk"]


def test_writers_racing_for_the_first_pin_end_with_one_pin(tmp_path):
    path = str(tmp_path / ipc.HC_PIN_FILE)
    mesh, mbr = V2["PQ-4"]["mesh_id"], V2["PQ-4"]["member_id"]
    root = {"human_iid": V2["PQ-4"]["human_iid"], "root_sign_pk": "c2lnbg", "root_seal_pk": "c2VhbA",
            "root_suite": ipc.HC_PQ1, "key_origin": KO}
    stores = [ipc.HcPinStore(path) for _ in range(8)]
    go, out = threading.Barrier(8), []

    def race(s):
        go.wait()
        out.append(s.create_root(mesh, mbr, root)["pin_id"])
    ts = [threading.Thread(daemon=True, target=race, args=(s,)) for s in stores]
    for t in ts:
        t.start()
    for t in ts:
        t.join(10)
    on_disk = json.loads(open(stores[0].root_path(mesh, mbr)).read())["pin_id"]
    assert len(out) == 8 and set(out) == {on_disk}
    assert [n for n in os.listdir(tmp_path) if n.endswith(".tmp")] == []


def test_the_root_is_written_to_an_o_excl_temp_then_linked_exclusively(tmp_path, monkeypatch):
    s = ipc.HcPinStore(str(tmp_path / ipc.HC_PIN_FILE))
    mesh, mbr = V2["PQ-4"]["mesh_id"], V2["PQ-4"]["member_id"]
    rp = s.root_path(mesh, mbr)
    made, linked = [], []
    real_create, real_link = ipc.pf_create_private, os.link

    def link(src, dst):
        assert json.loads(open(src).read())["v"] == 1          # complete and fsynced before it becomes visible
        linked.append((src, dst))
        return real_link(src, dst)
    monkeypatch.setattr(ipc, "pf_create_private", lambda p: made.append(p) or real_create(p))
    monkeypatch.setattr(ipc.os, "link", link)
    s.put(mesh, mbr, _chain(), key_origin=None)
    made = [p for p in made if "-root-" in p]                   # (the doc's own temp is made the same way)
    assert len(made) == 1 and made[0].startswith(rp + ".") and made[0].endswith(".tmp")   # O_EXCL, 0600
    assert linked == [(made[0], rp)] and not os.path.exists(made[0])
    with pytest.raises(FileExistsError):
        real_link(rp, rp)                                     # link(2) refuses an existing name


def test_a_crash_mid_write_leaves_the_old_or_the_new_file(tmp_path, monkeypatch):
    s = ipc.HcPinStore(str(tmp_path / ipc.HC_PIN_FILE))
    mesh, mbr = V2["PQ-4"]["mesh_id"], V2["PQ-4"]["member_id"]

    class Killed(BaseException):
        pass

    def die(*a, **k):
        raise Killed()
    with monkeypatch.context() as mp:                           # killed after the temp, before the link
        mp.setattr(ipc.os, "link", die)
        with pytest.raises(Killed):
            s.create_root(mesh, mbr, {"human_iid": "ins_" + "ab" * 16, "root_sign_pk": "c2lnbg",
                                      "root_seal_pk": "c2VhbA", "root_suite": ipc.HC_PQ1, "key_origin": KO})
    assert s.root(mesh, mbr) is None                            # no root: the old state (none), not a half one
    pin = s.put(mesh, mbr, _chain(), key_origin=KO)             # the next pin works
    doc_before = (tmp_path / ipc.HC_PIN_FILE).read_bytes()
    with monkeypatch.context() as mp:                           # killed after the doc's temp, before the rename
        mp.setattr(ipc, "pf_replace", die)
        with pytest.raises(Killed):
            s.update(mesh, mbr, confirmed=True)
    assert (tmp_path / ipc.HC_PIN_FILE).read_bytes() == doc_before   # the old doc, whole
    assert ipc.HcPinStore(str(tmp_path / ipc.HC_PIN_FILE)).pin(mesh, mbr)["pin_id"] == pin["pin_id"]
    assert ipc.HcPinStore(str(tmp_path / ipc.HC_PIN_FILE)).pin(mesh, mbr)["confirmed"] is False
    s.update(mesh, mbr, confirmed=True)                         # and the new doc, whole
    assert ipc.HcPinStore(str(tmp_path / ipc.HC_PIN_FILE)).pin(mesh, mbr)["confirmed"] is True
    with open(s.root_path(mesh, mbr)) as f:
        assert ipc.hc_pin_root_ok(json.load(f))


def test_a_root_with_an_unknown_suite_is_damage():
    r = {"v": 1, "human_iid": "ins_" + "ab" * 16, "root_sign_pk": "c2lnbg", "root_seal_pk": "c2VhbA",
         "root_suite": ipc.HC_PQ1, "key_origin": None, "pin_id": "AAECAwQFBgcICQoLDA0ODw"}
    assert ipc.hc_pin_root_ok(r) and not ipc.hc_pin_root_ok({**r, "root_suite": "pq9"})


def test_forget_pin_that_cant_delete_the_root_changes_nothing(tmp_path, monkeypatch):
    hc, m, _p, _c = _client(tmp_path)
    hc.request({"op": "pin_check"})
    hc.request({"op": "pin_confirm", "words": list(WORDS)})
    real = os.unlink

    def held(p, *a, **k):   # Windows: another process holds the root file open
        if "-root-" in str(p) and not str(p).endswith(".tmp"):
            raise PermissionError(13, "in use")
        return real(p, *a, **k)
    monkeypatch.setattr(ipc.os, "unlink", held)
    assert hc.request({"op": "forget_pin"}) == {"ok": False, "err": "pin_in_use"}
    assert hc.pins().pin(m.mesh_id, m.member)["confirmed"] is True


# --- races on the mark and the failure count (#2693 review M1, L1) ---------------------------------------------------
def test_the_mark_never_lands_on_a_pin_that_replaced_the_checked_one(tmp_path, monkeypatch):
    hc, m, _p, _c = _client(tmp_path)
    hc.request({"op": "pin_check"})
    old_id = hc.pins().pin(m.mesh_id, m.member)["pin_id"]
    real_words = hc.words

    def words_then_repin(pin):   # between the compare and the mark: forget-pin, and a fetch pins anew
        out = real_words(pin)
        hc.pins().forget(m.mesh_id, m.member)
        hc.pins().put(m.mesh_id, m.member, _chain(), key_origin=KO)
        return out
    monkeypatch.setattr(hc, "words", words_then_repin)
    assert hc.request({"op": "pin_confirm", "words": list(WORDS)}) == {"ok": False, "err": "no_challenge"}
    new = hc.pins().pin(m.mesh_id, m.member)
    assert new["pin_id"] != old_id and new["confirmed"] is False and "confirm_mark" not in new


def test_a_lock_that_lands_between_the_compare_and_the_mark_stops_the_mark(tmp_path, monkeypatch):
    hc, m, _p, _c = _client(tmp_path)
    hc.request({"op": "pin_check"})
    real_words = hc.words

    def words_then_lock(pin):   # another caller's third failure, between the compare and the mark
        out = real_words(pin)
        hc.pins().update(m.mesh_id, m.member, locked=True)
        return out
    monkeypatch.setattr(hc, "words", words_then_lock)
    assert hc.request({"op": "pin_confirm", "words": list(WORDS)}) == {"ok": False, "err": "no_challenge"}
    pin = hc.pins().pin(m.mesh_id, m.member)
    assert pin["confirmed"] is False and pin["locked"] is True
    root = (pin["pin_id"], (pin["human_iid"], pin["root_sign_pk"], pin["root_seal_pk"], pin["key_origin"]))
    assert hc.pins().update(m.mesh_id, m.member, expect=root, confirmed=True) is None   # the check itself
    hc.pins().update(m.mesh_id, m.member, locked=False)
    assert hc.pins().update(m.mesh_id, m.member, expect=root, confirmed=True)["confirmed"] is True


def test_concurrent_first_calls_get_the_one_store(tmp_path, monkeypatch):
    hc, _m, _p, _c = _client(tmp_path)
    real = ipc.HcPinStore

    def slow(path):   # widen the window between "no store yet" and "store set"
        time.sleep(0.05)
        return real(path)
    monkeypatch.setattr(ipc, "HcPinStore", slow)
    go, out = threading.Barrier(8), []

    def first():
        go.wait()
        out.append(hc.pins())
    ts = [threading.Thread(daemon=True, target=first) for _ in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(10)
    assert len(out) == 8 and len({id(x) for x in out}) == 1


def test_the_link_never_follows_a_symlink(tmp_path, monkeypatch):
    s = ipc.HcPinStore(str(tmp_path / ipc.HC_PIN_FILE))
    seen = []
    real = os.link

    def link(src, dst, **kw):
        seen.append(kw)
        return real(src, dst, **kw)
    monkeypatch.setattr(ipc.os, "link", link)
    monkeypatch.setattr(ipc.os, "supports_follow_symlinks", {link})
    s.put(V2["PQ-4"]["mesh_id"], V2["PQ-4"]["member_id"], _chain(), key_origin=None)
    assert seen == [{"follow_symlinks": False}]


def test_forget_pin_whose_doc_cant_be_saved_answers_pin_in_use(tmp_path, monkeypatch):
    hc, m, _p, _c = _client(tmp_path)
    hc.request({"op": "pin_check"})
    hc.request({"op": "pin_confirm", "words": list(WORDS)})

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(ipc, "pf_write_private", full)
    assert hc.request({"op": "forget_pin"}) == {"ok": False, "err": "pin_in_use"}
    monkeypatch.undo()
    assert ipc.HcPinStore(str(tmp_path / ipc.HC_PIN_FILE)).pin(m.mesh_id, m.member) is None   # fails safe


def test_concurrent_failures_are_all_counted(tmp_path):
    hc, m, _p, _c = _client(tmp_path)
    hc.request({"op": "pin_check"})
    pin = hc.pins().pin(m.mesh_id, m.member)
    go = threading.Barrier(12)

    def fail():
        go.wait()
        hc._pin_fail(pin, "words")
    ts = [threading.Thread(daemon=True, target=fail) for _ in range(12)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(10)
    got = hc.pins().pin(m.mesh_id, m.member)
    assert len(got["fails"]) == 12 and got["locked"] is True


def test_a_lock_on_a_confirmed_pin_refuses_pin_runs_but_the_pin_stays_in_use(tmp_path):
    hc, m, _p, clk = _client(tmp_path)
    hc.request({"op": "pin_check"})
    assert hc.request({"op": "pin_confirm", "words": list(WORDS)})["ok"]
    m.ko = KO2                                                  # three `pin` runs that don't match: counted
    for k in range(3):
        assert hc.request({"op": "pin_check"})["err"] == ("locked" if k == 2 else "pin_mismatch")
    m.ko = KO
    pin = hc.pins().pin(m.mesh_id, m.member)
    assert pin["locked"] is True and pin["confirmed"] is True   # locked, still confirmed
    assert hc.request({"op": "pin_check"}) == {"ok": False, "err": "locked"}   # `pin` is refused
    m.lists[m.mesh_id] = {"exp": clk.wall + 300, "entries": []}
    assert hc.gate(V2["PQ-4"]["human_iid"])["human_iid"] == V2["PQ-4"]["human_iid"]   # decisions still pass the pin
    assert hc.fingerprint()["confirmed"] is True


def test_a_damaged_root_file_pins_nothing_until_forget_pin(tmp_path):
    hc, m, _p, _c = _client(tmp_path)
    hc.request({"op": "pin_check"})
    rp = hc.pins().root_path(m.mesh_id, m.member)
    with open(rp, "w") as f:
        f.write("{")
    assert hc.pins().pin(m.mesh_id, m.member) is None
    assert hc.request({"op": "pin_check"})["err"] == "shape"
    hc.request({"op": "forget_pin"})
    assert hc.request({"op": "pin_check"})["ok"]


def test_a_pin_from_before_the_root_file_moves_there_unconfirmed(tmp_path):
    ch = _chain()
    mesh, mbr = V2["PQ-4"]["mesh_id"], V2["PQ-4"]["member_id"]
    (tmp_path / ipc.HC_PIN_FILE).write_text(json.dumps({"v": 1, "floors": {f"{mesh} {mbr}": ipc.HC_PQ1}, "pins": {
        f"{mesh} {mbr}": {"human_iid": ch["human_iid"], "root_sign_pk": ch["root"]["sign_pk"],
                          "root_seal_pk": ch["root"]["seal_pk"], "root_suite": ch["root_suite"], "seq": 3,
                          "head": ch["head"], "suite": ipc.HC_PQ1, "suite_floor": ipc.HC_PQ1, "confirmed": True,
                          "key_origin": KO, "fails": [V2["now"] - 60], "locked": True}}}))
    p = ipc.HcPinStore(str(tmp_path / ipc.HC_PIN_FILE)).pin(mesh, mbr)
    assert p["confirmed"] is False and p["seq"] == 3 and p["key_origin"] == KO and len(p["pin_id"]) == 22
    again = ipc.HcPinStore(str(tmp_path / ipc.HC_PIN_FILE)).pin(mesh, mbr)   # after a restart: the same, kept
    assert again["pin_id"] == p["pin_id"] and again["seq"] == 3 and again["head"] == ch["head"]
    assert again["locked"] is True and again["fails"] == [V2["now"] - 60]     # a legacy lock stays


# --- forget-pin ----------------------------------------------------------------------------------------------------
def test_forget_pin_deletes_pin_id_mark_fails_and_lock_and_keeps_the_floor(tmp_path):
    hc, m, _p, _c = _client(tmp_path)
    hc.request({"op": "pin_check"})
    hc.request({"op": "pin_confirm", "words": list(reversed(WORDS))})        # one failure
    s, k = hc.pins(), f"{m.mesh_id} {m.member}"
    s.update(m.mesh_id, m.member, confirmed=True, locked=True)
    assert s.doc["pins"][k]["fails"] and s.doc["pins"][k]["confirm_mark"]
    rp = s.root_path(m.mesh_id, m.member)
    hc.request({"op": "forget_pin"})
    doc = json.loads((tmp_path / ipc.HC_PIN_FILE).read_text())
    assert k not in doc["pins"] and not os.path.exists(rp)
    assert doc["floors"][k] == ipc.HC_PQ1                                     # the suite floor stays
    hc.request({"op": "pin_check"})
    hc.request({"op": "forget_pin", "allow_legacy": True})                    # the person typed yes in the CLI
    assert k not in json.loads((tmp_path / ipc.HC_PIN_FILE).read_text())["floors"]
