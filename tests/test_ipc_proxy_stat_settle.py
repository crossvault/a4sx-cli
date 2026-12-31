"""CLI 1.0.3: what the proxy reads from a small file is cached under its stat only once the file has settled.

Two writes of the same size within one clock tick leave (ino, mtime, size) unchanged when the file is written in
place. So a stat stands for the content only when the mtime was at least 2 s old when it was looked at. The Go proxy
has the same rule (ipcproxy-go/internal/proxy/stat_settle_test.go).
"""
from __future__ import annotations

import json
import os
import time
import types
from pathlib import Path

import pytest

from tests._builders import load_python_module

ROOT = Path(__file__).resolve().parents[1]
P = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_stat_settle_t", cache=False)

S = 1_000_000_000
AID = "I" + "C" * 43
ME = "I" + "Z" * 43


def put(path, body, at_ns, replace=False):
    dst = Path(f"{path}.tmp") if replace else Path(path)
    dst.write_bytes(body if isinstance(body, bytes) else body.encode())
    dst.chmod(0o600)
    os.utime(dst, ns=(at_ns, at_ns))
    if replace:
        os.replace(dst, path)


def _host():
    return types.SimpleNamespace(id="p-test", island="isl", event=lambda *a, **k: None)


def _flows(tmp):
    path = tmp / "flows.json"
    fs = P.FlowSource(_host(), path=str(path))

    def read():
        fs.poll()
        return fs.entries[0]["from_aid"][1] if fs.entries else None
    return path, lambda v: json.dumps({"version": 1, "flows": [{"from_aid": "I" + v * 43, "to_aid": ME}]}), read


def _registry(tmp):
    r = P.Registry(_host(), str(tmp), str(tmp))
    pid = P.proxy_id_of(AID)
    start = P.proc_start(os.getpid())

    def body(v):
        return json.dumps({"v": 1, "proxy_id": pid, "aid": AID, "name": v, "island": "isl", "pid": os.getpid(),
                           "proc_start": start, "sock": os.path.join(r.path, f"{pid}.sock")})
    return tmp / f"{pid}.json", body, lambda: (r.read(pid) or {}).get("name")


def _record(tmp):
    p = object.__new__(P.Proxy)
    p._rec_cache = {}
    path = tmp / "1.json"
    return (path, lambda v: json.dumps({"pid": 1, "cwd": "/x", "name": v}),
            lambda: (p._record(str(path)) or {}).get("name"))


def _delivery(tmp):
    m = object.__new__(P.MeshMode)
    m.ident = types.SimpleNamespace(dir=str(tmp))
    m.event = lambda *a, **k: None
    ttl = {"a": 60, "b": 90}
    return (tmp / P.DELIVERY_LOCAL_FILE, lambda v: json.dumps({"v": 1, "ttl_s": ttl[v]}),
            lambda: {60: "a", 90: "b"}.get(m.delivery_local()))


def _book(tmp):
    """The cells of this computer, with one neighbour «bob» in the folders the proxy reads."""
    for d in ("agents/bob", "keys/bob/mesh/msh_1"):
        for i in range(1, d.count("/") + 2):
            Path(tmp, *d.split("/")[:i]).mkdir(mode=0o700, exist_ok=True)
    host = _host()
    host.local_mode = True
    host.conf = {"state_dir": str(tmp / "agents" / "alice" / "state"), "mesh": {"key_root": str(tmp / "keys")}}
    return host, tmp / "agents/bob/identity.json", tmp / "keys/bob/mesh/msh_1/cert.der"


def _cert(v):
    der = P.mesh_cert_der(v.encode() * 32, bytes(range(16)))
    return der, P.mesh_aid_from_spki(P.cert_spki(der))


def _identity(tmp):
    host, path, _ = _book(tmp)
    b = P.CellAddresses(host)

    def read():
        b.scan()
        return b.local["bob"][1] if "bob" in b.local else None
    return path, lambda v: json.dumps({"v": 1, "aid": "I" + v * 43}), read


def _cert_der(tmp):
    host, _, path = _book(tmp)
    b = P.CellAddresses(host)
    names = {_cert(v)[1]: v for v in "ab"}

    def read():
        b.mesh.clear()   # an address read once stays known: ask what this scan reads
        b.scan()
        return next((names[a] for a in b.mesh.get("bob", ())), None)
    return path, lambda v: _cert(v)[0], read


@pytest.fixture(params=[_flows, _registry, _record, _delivery, _identity, _cert_der],
                ids=["flows", "registry", "record", "delivery_local", "identity", "cert"])
def cached(request, tmp_path):
    path, body, read = request.param(tmp_path)
    assert len(body("a")) == len(body("b"))
    return path, body, read


@pytest.mark.parametrize("replace", [False, True], ids=["in_place", "by_replace"])
def test_two_writes_in_one_tick_are_both_seen(cached, replace):
    path, body, read = cached
    at = time.time_ns()
    put(path, body("a"), at, replace)
    assert read() == "a"
    if time.time_ns() - at >= 2 * S:
        pytest.skip("this machine took over 2 s for one write and read")
    put(path, body("b"), at, replace)
    assert read() == "b"


def test_a_settled_file_is_served_from_the_cache(cached):
    path, body, read = cached
    at = time.time_ns() - 10 * S
    put(path, body("a"), at)
    assert read() == "a"
    put(path, body("b"), at)            # the content changed behind an equal stat: not read again
    assert read() == "a"
    put(path, body("b"), time.time_ns())
    assert read() == "b"
    put(path, body("b"), at)            # the old stat again: the old value is gone for good
    assert read() == "b"


def test_an_mtime_in_the_future_is_not_cached(cached):
    path, body, read = cached
    at = time.time_ns() + 3600 * S
    put(path, body("a"), at)
    assert read() == "a"
    put(path, body("b"), at)
    assert read() == "b"


@pytest.mark.parametrize("between", ["damaged", "missing"])
def test_an_older_value_never_comes_back(cached, between):
    """A settled "a", then a file that can't be used, then "b" behind the stat "a" had: "a" is gone for good."""
    path, body, read = cached
    at = time.time_ns() - 10 * S
    put(path, body("a"), at)
    assert read() == "a"
    keep = path.with_name("kept")       # the same file comes back, with its inode
    if between == "damaged":
        put(path, "x", time.time_ns())
        read()
    else:
        path.rename(keep)
        read()
        keep.rename(path)
    put(path, body("b"), at)
    assert read() == "b"


@pytest.mark.parametrize("make", [_identity, _cert_der], ids=["identity", "cert"])
def test_an_older_value_never_comes_back_after_a_link(tmp_path, monkeypatch, make):
    """As above, with a link in between: a link is refused before the file is read."""
    path, body, read = make(tmp_path)
    at = time.time_ns() - 10 * S
    put(path, body("a"), at)
    assert read() == "a"
    with monkeypatch.context() as m:
        m.setattr(P, "_win_reparse", lambda st: P.stat.S_ISREG(st.st_mode))
        read()
    put(path, body("b"), at)
    assert read() == "b"


@pytest.mark.parametrize("replace", [False, True], ids=["in_place", "by_replace"])
@pytest.mark.parametrize("what", ["identity", "cert"])
def test_both_addresses_of_a_neighbour_written_in_one_tick_count(tmp_path, what, replace):
    """Asked as a message asks (FlowSource.denied), with the folders read in between."""
    host, ident, cert = _book(tmp_path)
    at = time.time_ns()
    new = {"identity": lambda v: (json.dumps({"v": 1, "aid": "I" + v * 43}), "I" + v * 43), "cert": _cert}[what]
    path = {"identity": ident, "cert": cert}[what]
    other, key = (cert, _cert("k")) if what == "identity" else (ident, (json.dumps({"v": 1, "aid": "I" + "K" * 43}),
                                                                        "I" + "K" * 43))
    put(other, key[0], at - 60 * S)
    (one, aid1), (two, aid2) = new("a"), new("b")
    assert len(one) == len(two)
    put(path, one, at, replace)
    flows = tmp_path / "flows.json"
    put(flows, json.dumps({"version": 1, "rev": 1, "flows": [],
                           "denies": [{"id": "d-1", "from_aid": ME, "to_aid": key[1]}]}), at - 60 * S)
    fs = P.FlowSource(host, path=str(flows))
    assert fs.denied((ME, "me"), (aid1, "bob"))
    put(path, two, at, replace)
    assert fs.denied((ME, "me"), (aid2, "bob"))
    assert not fs.denied((ME, "me"), (AID, "carol"))


def test_flows_deleted_right_after_a_write_are_missing_as_after_a_settled_one(tmp_path, monkeypatch):
    """"Not settled" must never look like "missing", nor the other way round: what applied stays for FLOW_GONE_S."""
    now = [1000.0]
    monkeypatch.setattr(P.time, "monotonic", lambda: now[0])
    path = tmp_path / "flows.json"
    for at in (time.time_ns(), time.time_ns() - 10 * S):
        put(path, json.dumps({"version": 1, "flows": [{"from_aid": "*", "to_aid": ME}]}), at)
        fs = P.FlowSource(_host(), path=str(path))
        assert fs.state == "ok" and len(fs.entries) == 1
        path.unlink()
        assert not fs.poll() and fs.gone_at == now[0] and len(fs.entries) == 1
        now[0] += P.FLOW_GONE_S
        assert fs.poll() and fs.state == "missing" and fs.entries == []


def test_stat_settled_bounds():
    st = types.SimpleNamespace(st_mtime_ns=100 * S)
    for age, want in ((0, False), (2 * S - 1, False), (2 * S, True), (3600 * S, True), (-1, False), (-3600 * S, False)):
        assert P.stat_settled(st, st.st_mtime_ns + age) is want, age
