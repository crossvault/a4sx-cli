"""The client's side of connecting a computer to its person (mesh-registry §34.22.1 as in the draft of v0.12.43, §34.22.2): every vector of
`tests/vectors/human-cell-connect.json`, and the steps of `tests/fixtures/human-connect-cases.json`. The Go proxy runs the
same two files (ipcproxy-go/internal/humanconnect)."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
V = json.loads((ROOT / "tests" / "vectors" / "human-cell-connect.json").read_text(encoding="utf-8"))
CASES = json.loads((ROOT / "tests" / "fixtures" / "human-connect-cases.json").read_text(encoding="utf-8"))["cases"]
P, C = V["person"]["fields"], V["cell"]["fields"]
CLAIM = "clm_" + "0a" * 16
OTHER_KEY = b"\x07" * 32


def _load():
    spec = importlib.util.spec_from_file_location("ipc_proxy_human_connect", ROOT / "cli" / "ipc_proxy.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ipc = _load()
K = ipc.hc_unb64u(V["key"])


def _person_mac(key, f):
    return ipc.hc_connect_person_mac(key, f, f["key_origin"], f["cell_iid"], f)


# --- the vectors ---------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("side,mac", [("person", _person_mac),
                                      ("cell", lambda k, f: ipc.hc_connect_cell_mac(k, f["id"], f["human_iid"], f))])
def test_the_mac_and_every_changed_field(side, mac):
    d = V[side]
    assert mac(K, d["fields"]) == d["mac"]
    assert mac(OTHER_KEY, d["fields"]) != d["mac"]
    assert re.fullmatch(r"[\w-]{43}", d["other_label_mac"]) and mac(K, d["fields"]) != d["other_label_mac"]
    assert len(d["changed"]) >= len(d["fields"])
    for c in d["changed"]:
        assert mac(K, c["fields"]) != d["mac"], c["field"]


def test_the_mac_of_a_person_without_a_rule():
    assert _person_mac(K, V["person_without_rule"]["fields"]) == V["person_without_rule"]["mac"]


@pytest.mark.parametrize("c", V["commands"], ids=lambda c: c["what"])
def test_the_check_value(c):
    ok, rule, rev = ipc.hc_check_command(c["value"], c["root"], c["root"]["key_origin"], V["now"])
    assert (ok, rule) == (c["confirmed"], c["rule"])
    assert rev == (int(c["value"].split(".")[1]) if rule != "unknown" else 0)


@pytest.mark.parametrize("value", [None, 7, "", "x"])
def test_no_check_value(value):
    assert ipc.hc_check_command(value, P, P["key_origin"], V["now"]) == (False, "unknown", 0)


def test_a_client_without_a_setting_confirms_no_command():
    assert ipc.hc_check_command(V["commands"][0]["value"], P, None, V["now"]) == (False, "unknown", 0)


def test_the_link(tmp_path):
    c = ipc.HcConnect(str(tmp_path / "c.json"), P["key_origin"], rand=lambda n: K)
    link, why = c.link(P["id"], P["key_origin"], 2)
    assert (link, why) == (V["link"], None)
    assert link not in [b["link"] for b in V["bad_links"]]


@pytest.mark.parametrize("ident", ["", "x", CLAIM + "\n", CLAIM + "&k=1", None])
def test_no_link_for_what_is_no_id(tmp_path, ident):
    c = ipc.HcConnect(str(tmp_path / "c.json"), P["key_origin"])
    with pytest.raises(ValueError):
        c.link(ident, P["key_origin"], 2)


# --- the steps, the same in Go -------------------------------------------------------------------------------------------
class World:
    def __init__(self, path, case):
        self.path, self.setting = path, case.get("setting", P["key_origin"])
        self.boot, self.boot_id, self.wall = 1_000_000, case.get("boot", "b1"), V["now"] * 1000
        self.keys, self.named, self.rule = {"other": OTHER_KEY}, {}, None
        self.start()

    def start(self):
        self.c = ipc.HcConnect(str(self.path), self.setting, boot_ms=lambda: self.boot, boot_id=lambda: self.boot_id,
                               wall=lambda: self.wall / 1000, rand=self.rand)

    def rand(self, n):
        k = bytes([len(self.keys)]) * n
        self.last = len(self.keys)
        self.keys[self.last] = k
        return k

    def link(self, s):
        got, why = self.c.link({"claim": CLAIM}.get(s.get("id"), P["id"]), s.get("offered", P["key_origin"]),
                               s.get("version", 2))
        assert why == s.get("why")
        assert (got is None) == ("why" in s)

    def obj(self, s):
        o = {k: P[k] for k in ipc.HC_CONNECT_OBJ_KEYS if k != "mac"}
        o.update(s.get("set", {}))
        if o["id"] == "claim":
            o["id"] = CLAIM
        key = self.keys[s.get("by", max([k for k in self.keys if k != "other"], default="other"))]
        o["mac"] = ipc.hc_connect_person_mac(key, P, P["key_origin"], P["cell_iid"], o)
        o.update(s.get("tamper", {}))
        return o

    def handle(self, s, o):
        self.rule = None

        def chain():
            if s.get("fails") == "chain":
                raise ipc.HcRefused("fork")
            self.boot += s.get("chain_takes", 0)
            if s.get("chain_forgets"):
                self.c.forgotten()
            return {**P, **s.get("root", {})}, ([P["dev"]] if s.get("live", True) else [])

        def confirm(rule):
            if s.get("fails") == "confirm":
                raise OSError("disk full")
            self.rule = rule
        if s["out"] == "error":
            with pytest.raises((ipc.HcRefused, OSError)):
                self.c.handle(chain, C, confirm)
            return
        out, ans, tell = self.c.handle(chain, C, confirm, waits=s.get("waits"))
        assert out == s["out"]
        assert tell is s.get("tell", out == "different")
        assert (self.rule is not None) == (out == "equal")
        if "rule" in s:
            assert self.rule == {**s["rule"], "dev": P["dev"]}
        if out in ("ignored", "later"):
            assert ans is None
        elif out in ("different", "refused"):
            assert ans == {"id": o["id"], "ok": False, "re": o["mac"]}
        else:
            if out == "equal":
                self.mac = ipc.hc_connect_cell_mac(self.keys[s.get("by", self.last)], o["id"], P["human_iid"], C)
            want = {"id": o["id"], "ok": True, "mac": self.mac, "re": o["mac"]}
            assert ans == ({**want, "waits": s["waits"]} if "waits" in s else want)

    def take(self, s, o):
        wait = self.c.offer(o)
        if wait is None:
            assert s["out"] == "ignored"
            return
        self.boot += wait
        self.handle(s, o)

    def step(self, s):
        do = s["do"]
        if do == "link":
            self.link(s)
        elif do == "take":
            o = self.obj(s)
            self.named[s.get("name")] = o
            self.take(s, o)
        elif do == "resend":
            self.take(s, self.named[s["name"]])
        elif do == "offer":
            self.named[s["name"]] = o = self.obj(s)
            assert self.c.offer(o) == s["wait"]
        elif do == "handle":
            self.handle(s, self.named.get(s.get("name")))
        elif do == "again":
            assert self.c.again(self.named[s["name"]]) == s["wait"]
        elif do == "clock":
            self.boot = None if s.get("none") else self.boot + s.get("boot", 0)
            self.wall += s.get("wall", 0)
        elif do == "restart":
            self.start()
        elif do == "reboot":
            self.boot, self.boot_id = 5000, s["id"]
        elif do == "forgotten":
            self.c.forgotten()
        else:
            raise AssertionError(do)
        if "file" in s:
            d = json.loads(self.path.read_text()) if self.path.exists() else {}
            assert [k for k in ("k", "mac", "gone") if k in d] == [k for k in (s["file"],) if k != "none"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["what"])
def test_the_steps(case, tmp_path):
    w = World(tmp_path / "human-connect.json", case)
    for i, s in enumerate(case["steps"]):
        try:
            w.step(s)
        except AssertionError as e:
            raise AssertionError(f"step {i + 1} {s}: {e}") from e


# --- the file, and what is never shown -------------------------------------------------------------------------------------
def _connected(tmp_path):
    w = World(tmp_path / "human-connect.json", {})
    w.step({"do": "link"})
    return w


@pytest.mark.skipif(os.name != "posix", reason="file modes")
def test_the_file_is_private_and_alone(tmp_path):
    w = _connected(tmp_path)
    assert stat.S_IMODE(w.path.stat().st_mode) == 0o600
    assert os.listdir(tmp_path) == [w.path.name]


def test_the_file_is_the_one_the_go_proxy_writes(tmp_path):
    w = _connected(tmp_path)
    tail = '"boot": "b1", "t0": 1000000, "wall": 1800000000000}'
    head = f'{{"v": 1, "id": "{P["id"]}", '
    assert w.path.read_text() == head + f'"k": "{ipc.hc_b64u(w.keys[1])}", ' + tail
    w.step({"do": "take", "by": "other", "out": "different"})
    assert w.path.read_text() == head + f'"k": "{ipc.hc_b64u(w.keys[1])}", ' + tail[:-1] + ', "told": true}'
    w.step({"do": "take", "out": "equal"})
    root = "YkWKcHYIZmqxU1Is7ZM09H-7pMVZIZiuU1g-P55zo_8"
    assert w.path.read_text() == head + f'"mac": "{w.mac}", "root": "{root}", ' + tail
    w.step({"do": "forgotten"})
    assert w.path.read_text() == head + '"gone": true, ' + tail


def test_the_key_leaves_the_file_even_when_it_cant_be_written(tmp_path, monkeypatch):
    w = _connected(tmp_path)

    def full(*_):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(ipc, "pf_write_private", full)
    w.step({"do": "take", "out": "equal", "file": "none"})
    w.step({"do": "take", "set": {"rev": 1}, "out": "repeat"})


def test_a_link_that_cant_be_stored_isnt_shown_and_the_old_one_stays(tmp_path, monkeypatch):
    w = _connected(tmp_path)

    def full(*_):
        raise OSError(28, "No space left on device")
    with monkeypatch.context() as m:
        m.setattr(ipc, "pf_write_private", full)
        with pytest.raises(OSError):
            w.c.link(P["id"], P["key_origin"], 2)
    w.step({"do": "take", "by": 1, "out": "equal"})


@pytest.mark.parametrize("change", [
    {"v": 2}, {"id": "x"}, {"id": None}, {"k": "short"}, {"k": None}, {"mac": "A" * 43}, {"t0": "1"}, {"t0": True},
    {"wall": 1.5}, {"boot": 3}, {"gone": True}])
def test_a_damaged_file_is_no_link(tmp_path, change):
    w = _connected(tmp_path)
    w.path.write_text(json.dumps({**json.loads(w.path.read_text()), **change}))
    w.start()
    w.step({"do": "take", "out": "ignored"})


@pytest.mark.parametrize("change", [{"root": None}, {"root": "short"}, {"mac": None}, {"gone": True}, {"mac": ..., "gone": 1}])
def test_a_damaged_answer_is_none(tmp_path, change):
    w = _connected(tmp_path)
    w.step({"do": "take", "out": "equal"})
    d = {**json.loads(w.path.read_text()), **change}
    w.path.write_text(json.dumps({k: v for k, v in d.items() if v is not ...}))
    w.start()
    w.step({"do": "take", "out": "ignored"})


@pytest.mark.parametrize("raw", [b"", b"[]", b"\xff", b"[" * 5000])
def test_a_file_that_is_no_json_is_no_link(tmp_path, raw):
    w = _connected(tmp_path)
    w.path.write_bytes(raw)
    w.start()
    w.step({"do": "take", "out": "ignored"})


def test_told_stays_told_when_it_cant_be_written_and_the_link_stays(tmp_path, monkeypatch):
    w = _connected(tmp_path)

    def full(*_):
        raise OSError(28, "No space left on device")
    with monkeypatch.context() as m:
        m.setattr(ipc, "pf_write_private", full)
        w.step({"do": "take", "by": "other", "out": "different", "file": "k"})
        w.step({"do": "take", "by": "other", "out": "different", "tell": False, "file": "k"})
    w.step({"do": "take", "out": "equal", "file": "mac"})


def test_neither_repr_nor_an_error_shows_the_key(tmp_path, monkeypatch):
    w = _connected(tmp_path)
    k = ipc.hc_b64u(w.keys[1])
    assert k in w.path.read_text()
    said = [repr(w.c), str(w.c)]

    def bad(rule):
        raise OSError("disk full")
    for cell, confirm in ((C, bad), ({**C, "suites": {1, 2}}, lambda r: None)):
        with pytest.raises((OSError, TypeError)) as e:
            w.boot += w.c.offer(w.obj({}))
            w.c.handle(lambda: (P, [P["dev"]]), cell, confirm)
        said.append(repr(e.value))
    assert not [s for s in said if k in s or "/connect#" in s]


# --- its place in the client -----------------------------------------------------------------------------------------------
class _Mesh:
    mesh_id = P["mesh_id"]

    def __init__(self, d):
        self.ident = type("I", (), {"dir": str(d)})()

    def own_mbr(self):
        return P["member_id"]


class _Proxy:
    def __init__(self, d):
        self.mesh, self.events = _Mesh(d), []

    def event(self, kind, **kw):
        self.events.append((kind, kw))


def test_the_host_is_the_clients_setting_never_the_servers_or_the_pins(tmp_path):
    hs = ipc.HcSession(_Proxy(tmp_path), {})
    hs.key_origin_host = hs.fetched_ko = P["key_origin"]            # what the server or a pin named
    assert hs.connect().link(P["id"], P["key_origin"], 2) == (None, "no_setting")
    hs = ipc.HcSession(_Proxy(tmp_path), {"human_key_origin": P["key_origin"]})
    link, why = hs.connect().link(P["id"], P["key_origin"], 2)
    assert why is None and re.fullmatch(re.escape(f"https://{P['key_origin']}/connect#i={P['id']}&k=") + r"[\w-]{43}", link)
    assert hs.connect() is hs.connect() and hs.p.events == []


def test_after_forget_pin_a_link_that_connected_is_refused(tmp_path):
    hs = ipc.HcSession(_Proxy(tmp_path), {"human_key_origin": P["key_origin"]})
    c, path = hs.connect(), tmp_path / ipc.HC_CONNECT_FILE
    link, _why = c.link(P["id"], P["key_origin"], 2)
    assert hs.forget_pin() == {"ok": True}
    assert "k" in json.loads(path.read_text())                       # an open link stays open
    o = {k: P[k] for k in ipc.HC_CONNECT_OBJ_KEYS if k != "mac"}
    o["mac"] = _person_mac(ipc.hc_unb64u(link.split("&k=")[1]), P)
    c.wall = lambda: V["now"]
    assert c.offer(o) == 0
    assert c.handle(lambda: (P, [P["dev"]]), C, lambda rule: None)[0] == "equal"
    assert hs.forget_pin() == {"ok": True}
    c.handled = None                                                 # ten seconds later
    assert c.offer(o) == 0
    assert c.handle(None, C, None) == ("refused", {"id": P["id"], "ok": False, "re": o["mac"]}, False)


def test_the_clock_goes_on(tmp_path):
    a = ipc.hc_boot_ms()
    assert isinstance(a, int) and 0 <= ipc.hc_boot_ms() - a < 60_000
    if sys.platform.startswith("linux"):
        assert re.fullmatch(r"[0-9a-f-]{36}", ipc.hc_boot_id())
