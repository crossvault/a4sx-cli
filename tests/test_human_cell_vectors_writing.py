"""`tests/vectors/human-cell-writing.json` (mesh-registry v0.12.47 §34.21.12) and the proxy's part of it: what opens the person's
writing, what ends it, that nothing opens a second time, and which line was signed under it."""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

import pytest

from tests.test_ipc_proxy_human_chat_c1 import DEV, HIID, KOH, P, cell, ipc  # noqa: F401
from tests.test_ipc_proxy_person_questions_mode import qc  # noqa: F401
from tests.test_ipc_proxy_person_questions_send import ac  # noqa: F401
from tests.vectors import make_human_cell_writing as make

V = json.loads((Path(__file__).parent / "vectors" / "human-cell-writing.json").read_text(encoding="utf-8"))
W = {w["what"]: w for w in V["writing"]}
L = {x["what"]: x for x in V["lines"]}
NOW, HOUR = V["now"], 3600
WHY = {"shape": 11, "presence_level": 2, "exp_cap": 1, "expired": 2, "ended": 2, "cell_iid": 1, "presence_challenge": 3,
       "presence_unregistered": 1, "presence_uv": 1, "device_not_live": 1, None: 10}


def test_the_file_is_what_the_generator_writes():
    assert make.build() == V


def test_every_case_has_the_reason_it_is_there_for():
    got = [w["reason"] for w in V["writing"]]
    assert {r: got.count(r) for r in set(got)} == WHY
    assert [x["what"] for x in V["lines"] if x["fits"]] == ["a signed line", "a signed line of another device"]


# --- the check ----------------------------------------------------------------------------------------------------------
@pytest.fixture
def chain(ac):  # noqa: F811
    mds, _ = ipc.hc_load_mds(ac.hs.mds_path)
    return ac.hs.c, dict(ac.hs.gate(HIID)), mds


def take(chain, w, **kw):
    c, ch, mds = chain
    b = json.loads(w["body_jcs"])
    return ipc.hc_check_writing(c, b, w["frame"], **{
        "chain": {**ch, "resumed_at": w["resumed_at"]}, "now": w["now"], "rule": w["rule"], "asked_on": ipc.HumanCellClient.asked_on_keystore,
        "key_origin_host": KOH, "mds": mds, "ended": lambda dev, level: w["ended"], "prompts": w["prompts"], **kw})


@pytest.mark.parametrize("w", V["writing"], ids=lambda w: w["what"])
def test_the_proxy_says_what_every_example_says(chain, w):
    if w["reason"]:
        with pytest.raises(ipc.HcRefused) as e:
            take(chain, w)
        assert e.value.step == w["reason"]
        return
    got, count = take(chain, w)
    b = json.loads(w["body_jcs"])
    if "end" in b:
        assert got == {"dev": b["dev"], "at": b["at"], "end": True} and count is None
    else:
        assert (got["dev"], got["at"], got["until"], ipc.hc_b64u(got["pk"])) == (b["dev"], b["at"], b["until"], b["write_pk"])
        assert got["level"] == V["devices"][w["from"]]["level"] and type(count) is int
        assert ipc.hc_b64u(ipc.hc_writing_hash(w["frame"]["suite"], b["mesh_id"], w["frame"]["from_iid"], b)) == w["writing_hash"]


def test_an_unknown_mode_opens_nothing_after_the_hour(chain):
    for prompts in (None, "yes", 1):
        with pytest.raises(ipc.HcRefused) as e:
            take(chain, W["in its last second"], prompts=prompts)
        assert e.value.step == "expired"


@pytest.mark.parametrize("change,why", [({"mesh_id": "\ud800"}, "shape"), ({"dev": "dev_" + "9" * 16}, "device_not_live")])
def test_what_no_page_sends_is_refused_and_is_no_error(chain, change, why):
    w = V["writing"][0]
    fr = {**w["frame"], **({"from_dev": change["dev"]} if "dev" in change else {})}
    with pytest.raises(ipc.HcRefused) as e:
        take(chain, {**w, "frame": fr, "body_jcs": json.dumps({**json.loads(w["body_jcs"]), **change})})
    assert e.value.step == why


def test_more_people_than_the_file_holds_are_refused_not_written(two, monkeypatch):
    a, _ = two
    a.w.end(DEV["f1"], NOW)
    was = a.shared.read_bytes()
    monkeypatch.setattr(ipc, "HC_ENDED_MAX", len(was) + 5)
    a.w.end(DEV["f2"], NOW)
    assert a.shared.read_bytes() == was and a.opens("f2") == "internal"


def test_ended_times_that_cant_be_read_open_nothing(chain):
    def broken(dev, level):
        raise OSError("damaged")
    with pytest.raises(ipc.HcRefused) as e:
        take(chain, V["writing"][0], ended=broken)
    assert e.value.step == "internal"


# --- the open keys ------------------------------------------------------------------------------------------------------
class Cell:
    """One proxy with its own file of ended times; `folder` is what the cells of a computer share."""

    def __init__(self, folder, name, c):
        self.now, self.ms, self.events = [NOW], [1_000_000], []
        (folder / name).mkdir(mode=0o700, exist_ok=True)
        self.shared, self.own = folder / "people" / "m.json", folder / name / ipc.HC_ENDED_FILE
        self.args = (c, P, ipc.HcEnded(str(self.shared), private_dir=True), ipc.HcEnded(str(self.own)), lambda: self.now[0], lambda: self.ms[0],
                     lambda kind, **kw: self.events.append((kind, kw)))
        self.start()

    def start(self):
        self.w = ipc.HcWriting(*self.args)

    def go(self, s, ms=None):
        self.now[0] += s
        self.ms[0] += s * 1000 if ms is None else ms

    def opens(self, dev="f1", at=NOW, lasts=12 * HOUR, pk=None):
        d = V["devices"][dev]
        try:
            return self.w.open({"dev": d["dev"], "at": at, "until": at + lasts, "pk": ipc.hc_unb64u(pk or d["write_pk"]), "level": d["level"]})
        except ipc.HcRefused as e:
            return e.step

    def line(self, what="a signed line", prompts=True):
        return self.w.confirms(L[what]["frame"], json.loads(L[what]["body_jcs"]), prompts)


@pytest.fixture
def two(tmp_path):
    c = ipc.hc_crypto()
    os.chmod(tmp_path, 0o700)
    return Cell(tmp_path, "a", c), Cell(tmp_path, "b", c)


F3 = "a signed line of another device"


@pytest.mark.parametrize("x", V["lines"], ids=lambda x: x["what"])
def test_only_the_line_that_was_signed_is_confirmed(two, x):
    a, _ = two
    assert a.line(x["what"]) is False                            # nothing is open
    dev = next(n for n, d in DEV.items() if d == x["frame"]["from_dev"])
    assert a.opens(dev) is True and a.line(x["what"]) is x["fits"]


@pytest.mark.parametrize("sig", [None, 7, "", "=", "A" * 86, ["x"], {}])
def test_a_signature_that_is_none_confirms_nothing(two, sig):
    a, _ = two
    a.opens()
    x = L["a signed line"]
    body = json.loads(x["body_jcs"])
    assert a.w.confirms(x["frame"], {**body, "write_sig": sig}, True) is False
    body.pop("write_sig")
    assert a.w.confirms(x["frame"], body, True) is False


def test_the_same_one_again_changes_nothing_and_a_later_one_replaces_it(two):
    a, _ = two
    assert a.opens() is True and a.opens() is False
    assert a.opens(lasts=HOUR) == a.opens(pk=V["devices"]["f2"]["write_pk"]) == "ended" and a.line()
    assert a.opens(at=NOW + 5, pk=V["devices"]["f2"]["write_pk"]) is True and not a.line()
    assert a.opens() == "ended"                                  # the earlier one is over, also for the next start
    a.start()
    assert a.opens() == "ended" and a.opens(at=NOW + 1) is True


def test_two_devices_dont_end_each_other(two):
    a, _ = two
    assert a.opens("f1") and a.opens("f3") and a.line() and a.line(F3)
    a.w.end(DEV["f1"], NOW)
    assert not a.line() and a.line(F3)
    assert [x["dev"] for x in a.w.listing(True)] == [DEV["f3"]]


@pytest.mark.parametrize("how", ["until", "the clock nobody sets"])
def test_it_ends_with_its_time_and_stays_ended(two, how):
    a, b = two
    a.opens()
    if how == "until":
        a.go(12 * HOUR - 1)
        assert a.line()
        a.go(1)
    else:
        a.go(0, ms=12 * HOUR * 1000 - 1)
        assert a.line()
        a.go(0, ms=1)
    assert not a.line() and a.w.listing(True) == []
    a.now[0] = NOW                                               # somebody sets the clock back
    assert a.opens() == b.opens() == "ended"


def test_the_hour_of_a_cell_that_acts_without_asking_is_its_own(two):
    a, b = two
    a.opens(), b.opens()
    assert a.w.listing(False) == [{"dev": DEV["f1"], "at": NOW, "until": NOW + HOUR}]
    a.go(HOUR - 1), b.go(HOUR - 1)
    assert a.line(prompts=False)
    a.go(1), b.go(1)
    assert a.line(prompts=True)                                  # nobody looked while it acted without asking
    assert not a.line(prompts=False) and not a.line(prompts=True)   # for good, also when the mode changes back
    a.start()
    assert a.opens() == "ended" and b.line()


@pytest.mark.parametrize("mode", [None, False, 1, "yes"])
def test_an_unknown_mode_counts_as_without_asking(two, mode):
    a, _ = two
    a.opens()
    a.go(HOUR)
    assert not a.line(prompts=mode)


def test_a_pause_ends_every_device_at_every_cell(two):
    a, b = two
    a.opens("f1"), a.opens("f3", at=NOW + 60)
    a.w.end_all()
    assert not a.line() and not a.line(F3) and a.w.listing(True) == []
    assert b.opens("f2") == b.opens("f3", at=NOW + 120) == "ended" and b.opens("f3", at=NOW + 121) is True   # nothing signed ahead opens


def test_the_strict_rule_ends_only_the_computers(two):
    a, b = two
    a.opens("f1"), a.opens("f3")
    a.w.end_computers()
    assert a.line() and not a.line(F3)
    assert b.opens("f3") == "ended" and b.opens("f1") is True and b.opens("f2") is True


def test_a_device_that_went_ends_and_an_unknown_list_ends_nothing(two):
    a, _ = two
    a.opens()
    a.w.look(True)
    assert a.line()
    a.w.look(True, live={DEV["f2"]})
    assert not a.line() and a.opens() == "ended"


def test_an_end_for_a_writing_that_never_came_here_counts_too(two):
    a, b = two
    a.w.end(DEV["f1"], NOW + 10)
    assert b.opens(at=NOW + 130) == "ended" and b.opens(at=NOW + 131) is True
    a.w.end(DEV["f1"], NOW)                                      # an older end takes nothing back
    a.start()
    assert a.opens(at=NOW + 130) == "ended"


@pytest.mark.parametrize("how", ["end", "pause", "the file is damaged"])
def test_what_ends_at_one_cell_ends_at_the_others_before_their_next_line(two, how):
    a, b = two
    a.opens(), b.opens(), b.opens("f3")
    assert b.line()
    if how == "end":
        a.w.end(DEV["f1"], NOW)
    elif how == "pause":
        a.w.end_all()
    else:
        a.w.end(DEV["f2"], NOW)
        a.shared.write_bytes(b"{")
    assert not b.line() and b.line(F3) is (how == "end")


@pytest.mark.parametrize("n", [2, 0])
def test_access_that_was_ended_while_no_cell_ran_ends_writing_too(two, n):
    a, b = two
    a.w.heard_ends(1)
    assert a.opens() is True and a.line()                        # the first count ends nothing
    a.start(), b.start()
    a.w.heard_ends(n)
    assert a.opens() == b.opens() == "ended"
    b.w.heard_ends(n)
    assert b.opens(at=NOW + 121) is True


def test_another_count_ends_what_is_open_and_nothing_opens_until_it_is_written(two, monkeypatch):
    a, _ = two
    a.w.heard_ends(1)
    a.w.heard_ends(None)                                         # a server that doesn't count
    assert a.opens() is True
    real = ipc.pf_write_private
    monkeypatch.setattr(ipc, "pf_write_private", lambda *_a: (_ for _ in ()).throw(OSError(28, "no space")))
    a.w.heard_ends(2)
    assert not a.line() and a.opens("f2", at=NOW + 200) == "internal"
    monkeypatch.setattr(ipc, "pf_write_private", real)
    a.w.heard_ends(2)
    assert a.opens("f2") == "ended" and a.opens("f2", at=NOW + 121) is True


# --- the file -----------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("raw", [b"", b"{", b"[]", b"null", b'{"v":1}', b'{"v":1,"people":[]}', b'{"v":2,"people":{}}', b'{"v":1,"people":{"m":{"all":1}}}',
                                 b'{"v":1,"people":{"m":{"all":-1,"computers":0,"devs":{},"ends":1}}}', b'{"v":1,"people":{"m":{"all":0,"computers":true,"devs":{},"ends":1}}}',
                                 b'{"v":1,"people":{"m":{"all":0,"computers":0,"devs":{"x":1},"ends":1}}}', b'{"v":1,"people":{"m":{"all":0,"computers":0,"devs":{}}}}',
                                 b'{"v":1,"people":{"m":{"all":0,"computers":0,"devs":{},"ends":"1"}}}', b" " * 70000])
def test_a_damaged_file_opens_nothing_and_isnt_written_over(two, raw):
    a, _ = two
    a.shared.parent.mkdir(mode=0o700)
    a.shared.write_bytes(raw)
    a.shared.chmod(0o600)
    assert a.opens() == "internal"
    a.w.end(DEV["f1"], NOW)
    assert a.shared.read_bytes() == raw and a.events[-1][0] == "writing_end_unwritten"
    a.shared.unlink()                                            # somebody repaired it: the end that waited is written first
    assert a.opens() == "ended" and json.loads(a.shared.read_text())["people"][P]["devs"] == {DEV["f1"]: NOW + 120}


def test_an_end_that_cant_be_written_still_ends_and_blocks(two, monkeypatch):
    a, _ = two
    a.opens(), a.opens("f3")
    real = ipc.pf_write_private

    def full(path, data):
        raise OSError(28, "no space")
    monkeypatch.setattr(ipc, "pf_write_private", full)
    a.w.end(DEV["f1"], NOW)
    assert not a.line() and a.line(F3) and a.opens("f2") == "internal"
    assert a.opens("f3", at=NOW + 1) == "internal" and not a.line(F3)
    monkeypatch.setattr(ipc, "pf_write_private", real)
    assert a.opens("f2") is True and a.opens("f1") == a.opens("f3") == "ended"


def test_a_file_others_can_read_is_not_believed(two):
    a, _ = two
    a.w.end(DEV["f2"], NOW)
    assert (a.shared.stat().st_mode & 0o777, a.shared.parent.stat().st_mode & 0o777) == (0o600, 0o700)
    a.shared.chmod(0o666)
    assert a.opens() == "internal"


def test_a_full_file_forgets_no_end(two):
    a, _ = two
    for i in range(ipc.HC_ENDED_DEVS + 3):
        a.w.end(f"dev_{i:016x}", NOW + i)
    p = json.loads(a.shared.read_text())["people"][P]
    assert len(p["devs"]) == ipc.HC_ENDED_DEVS and p["all"] == NOW + 122
    assert a.opens(at=NOW + 122) == "ended" and a.opens(at=NOW + 123) is True


def test_two_cells_that_end_at_once_lose_nothing(two):
    a, b = two
    ts = [threading.Thread(target=x.w.end, args=(f"dev_{n:015x}{i}", NOW)) for i in range(8) for n, x in enumerate((a, b))]
    [t.start() for t in ts]
    [t.join(30) for t in ts]
    assert len(json.loads(a.shared.read_text())["people"][P]["devs"]) == 16 and not a.events and not b.events
