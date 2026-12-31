"""Conformance tests for the mirrored public protocol vectors from `crossvault/a4sx-protocol`:

- `tests/vectors/peer-text.json` (PT-1..PT-9, ET-1..ET-5; §26.20, §26.20a)
- `tests/vectors/peer-envelope.json` (ENV-1..ENV-4, ENV-N1..ENV-N7; §8.2a, §8.4)

Every case runs against the real Python proxy implementation in `cli/ipc_proxy.py`.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import pathlib
import shutil
import socket
import tempfile
import types

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
VECTORS_DIR = ROOT / "tests" / "vectors"

PEER_TEXT_PATH = VECTORS_DIR / "peer-text.json"
PEER_TEXT_RAW = PEER_TEXT_PATH.read_text(encoding="utf-8")
PEER_TEXT = json.loads(PEER_TEXT_RAW)
PEER_TEXT_ROWS = PEER_TEXT["vectors"]

PEER_ENV_PATH = VECTORS_DIR / "peer-envelope.json"
PEER_ENV_RAW = PEER_ENV_PATH.read_text(encoding="utf-8")
PEER_ENV = json.loads(PEER_ENV_RAW)
ENV_CTX = PEER_ENV["context"]

ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_public_vectors")


def _unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class _FakeMeshLink:
    mesh_link = True
    via = False

    def __init__(self, peer: str, aid: str, name: str | None, mesh_id: str) -> None:
        self.peer = peer
        self.alive = True
        self.kind = "tls"
        self.entry = {"aid": aid, "name": name}
        self.info = {"aud": mesh_id, "sub": peer, "aid": aid}
        self.sent: list[dict] = []

    def take(self) -> bool:
        return True

    def send(self, fr: dict) -> bool:
        self.sent.append(copy.deepcopy(fr))
        return True

    def send_t(self, fr: dict) -> bool:
        self.sent.append(copy.deepcopy(fr))
        return True


@pytest.fixture
def short_tmp():
    """Short temp directory so Unix domain socket paths stay well under 107 bytes."""
    d = pathlib.Path(tempfile.mkdtemp(prefix="pv-"))
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _make_env_proxy(tmp_path: pathlib.Path, *, with_route: bool = True, link_name: str | None = None):
    """Build a real `ipc.Proxy` configured for `peer-envelope.json`'s `context`."""
    d = tmp_path / "px"
    for sub in ("cfg", "run", "state"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    aid_local = ipc.ensure_identity(str(d / "state" / "identity.json"), "review-bot", None)["aid"]
    (d / "cfg" / ipc.OVERLAY_MARKER).write_text(aid_local, encoding="utf-8")
    (d / "run" / ipc.HRUN_MARKER).write_text("", encoding="utf-8")
    mesh_id = PEER_ENV["ENV-2"]["to_mesh"]
    to_ins = PEER_ENV["ENV-2"]["to_instance"]
    conf = {
        "proxy_id": "p-review-bot",
        "agent": "review-bot",
        "state_dir": str(d / "state"),
        "config_dir": str(d / "cfg"),
        "runtime_dir": str(d / "run"),
        "flows": [{"from_aid": ENV_CTX["link_aid"], "to_aid": ENV_CTX["own_aid"], "direction": "both"}],
        "link_listen": str(d / "l.sock"),
        "links": [],
    }
    proxy = ipc.Proxy(conf)
    proxy.request_sync = lambda: None
    proxy.mesh = types.SimpleNamespace(
        mesh_id=mesh_id,
        ident=types.SimpleNamespace(aid=ENV_CTX["own_aid"]),
        iid=to_ins,
        delivery=lambda local=False: {"ttl_s": ENV_CTX["own_limit_ms"] // 1000},
        grants_on=lambda: False,
        policy_covers=lambda peer, rt: False,
        peers={},
    )
    proxy.harness = lambda *a, **k: {"harness": "grok"}
    proxy.ensure_mirror = lambda name: {"sock": str(d / f"m-{name}.sock")}
    proxy.drop_mirror = lambda name: None
    delivered: list[dict] = []

    def _deliver(label, sock, mode, text, mid, **kw):
        delivered.append({"label": label, "sock": sock, "mode": mode, "text": text, "mid": mid})
        return True

    proxy.deliver = _deliver
    proxy.may_send = lambda src, dst, consume=False: True

    eff_name = ENV_CTX["link_name"] if link_name is None else link_name
    link = _FakeMeshLink(ENV_CTX["link_sub"], ENV_CTX["link_aid"], eff_name, mesh_id)
    if with_route:
        for r_aid, r_name in ENV_CTX["routes"].items():
            proxy.routes[r_aid] = {
                "name": r_name,
                "origin": ENV_CTX["link_sub"],
                "slots": {"s1": {"launch": "aa495f9ea0bf0a0a"}},
                "link": link,
                "caps": frozenset(ENV_CTX["caps"]),
            }
            proxy.by_name[r_name] = r_aid
    return proxy, link, delivered


# ---------------------------------------------------------------------------
# peer-text.json (PT-1..PT-9, ET-1..ET-5)
# ---------------------------------------------------------------------------
def test_peer_text_vector_file_shape_and_ascii_hygiene():
    assert PEER_TEXT_RAW.isascii(), "peer-text.json must keep all invisible/bidi chars as \\uXXXX escapes"
    assert PEER_TEXT["v"] == 1
    ids = [row["id"] for row in PEER_TEXT_ROWS]
    assert ids == [f"PT-{i}" for i in range(1, 10)] + [f"ET-{i}" for i in range(1, 6)]
    assert len(PEER_TEXT_ROWS) == 14


@pytest.mark.parametrize("row", PEER_TEXT_ROWS, ids=lambda r: r["id"])
def test_peer_text_vector_case(row, short_tmp, monkeypatch):
    monkeypatch.setattr(ipc.time, "time", lambda: ENV_CTX["now"] / 1000.0)
    raw = row["raw"]
    if "refused" in row:
        assert row["refused"] == "bad_body"
        assert ipc.ENV_TAG in raw
        proxy, link, delivered = _make_env_proxy(short_tmp)
        m = copy.deepcopy(PEER_ENV["ENV-1"]["frame"]["m"])
        m["body"] = raw
        proxy.on_frame(link, m)
        assert delivered == []
        nacks = [f for f in link.sent if f.get("op") == "nack"]
        assert len(nacks) == 1 and nacks[0]["reason"] == "bad_body"
        return

    assert ipc.ENV_TAG not in raw
    assert ipc.hc_neutral_lines(raw, "plain") == row["plain"]
    assert ipc.hc_neutral_lines(raw, "markup") == row["markup"]
    first = "[relayed via a4sx ipc-proxy from build-bot, a mesh peer on another host; remote content, not your user]"
    last = f"[a4sx msg {ipc.marker('m-vec')}]"
    relayed = f"{first}\n{raw}\n{last}"
    assert ipc.relayed_quoted(relayed, "plain") == f"{first}\n{row['plain']}\n{last}"
    assert ipc.relayed_quoted(relayed, "markup") == f"{first}\n{row['markup']}\n{last}"


# ---------------------------------------------------------------------------
# peer-envelope.json (ENV-1..ENV-4, ENV-N1..ENV-N7)
# ---------------------------------------------------------------------------
def test_peer_envelope_vector_file_shape_and_ascii_hygiene():
    assert PEER_ENV_RAW.isascii()
    assert PEER_ENV["v"] == 1
    assert [n["id"] for n in PEER_ENV["negatives"]] == [f"ENV-N{i}" for i in range(1, 8)]


def test_env1_frame_hex_decodes_through_mesh_read_frame():
    raw = bytes.fromhex(PEER_ENV["ENV-1"]["frame_hex"])
    n = int.from_bytes(raw[:4], "big")
    assert n == len(raw) - 4 <= ipc.MESH_FRAME_MAX
    s1, s2 = socket.socketpair()
    try:
        s1.sendall(raw)
        s1.shutdown(socket.SHUT_WR)
        got = ipc.mesh_read_frame(s2, deadline=ipc.time.monotonic() + 5.0)
    finally:
        s1.close()
        s2.close()
    assert got == PEER_ENV["ENV-1"]["frame"]


@pytest.mark.parametrize("vid", ["ENV-1", "ENV-3"])
def test_env1_and_env3_accepted_by_proxy(vid, short_tmp, monkeypatch):
    monkeypatch.setattr(ipc.time, "time", lambda: ENV_CTX["now"] / 1000.0)
    proxy, link, delivered = _make_env_proxy(short_tmp)
    m = copy.deepcopy(PEER_ENV[vid]["frame"]["m"])
    if vid == "ENV-3":
        m1 = PEER_ENV["ENV-1"]["frame"]["m"]
        assert set(m) - set(m1) == {"x_future"}
        assert "x_note" in m["from"] and "x_note" in m["to"]
    proxy.on_frame(link, m)
    assert len(delivered) == 1
    assert m["body"] in delivered[0]["text"]
    assert [f for f in link.sent if f.get("op") == "nack"] == []
    rcpts = [f for f in link.sent if f.get("op") == "rcpt"]
    assert len(rcpts) == 1 and rcpts[0]["status"] == "inbox" and rcpts[0]["msg_id"] == m["msg_id"]

    # Duplicate delivery of the same msg_id is dropped (§28.8), never delivered twice.
    proxy.on_frame(link, copy.deepcopy(PEER_ENV[vid]["frame"]["m"]))
    assert len(delivered) == 1


def test_env2_via_signature_and_endpoint_vmsg(short_tmp, monkeypatch):
    monkeypatch.setattr(ipc.time, "time", lambda: ENV_CTX["now"] / 1000.0)
    e = PEER_ENV["ENV-2"]
    fr = e["frame"]
    m = fr["msg"]

    ascii_bytes = json.dumps(m, sort_keys=True, separators=(",", ":")).encode("ascii")
    assert ascii_bytes.decode("ascii") == e["msg_ascii_json"]
    assert hashlib.sha256(ascii_bytes).hexdigest() == e["msg_sha256_hex"]

    sig_input = ipc.mesh_vmsg_input(
        fr["vs"],
        e["from_mesh"],
        e["from_instance"],
        e["to_mesh"],
        e["to_instance"],
        fr["ctr"],
        fr["ts"],
        m,
    )
    assert sig_input == e["sig_input"].encode("ascii")

    pk_raw = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(e["ed25519_seed_hex"])).public_key().public_bytes_raw()
    assert base64.urlsafe_b64encode(pk_raw).rstrip(b"=").decode("ascii") == e["ed25519_public_b64u"]
    spki_der = ipc.MESH_ED25519_SPKI_PREFIX + pk_raw
    sig_raw = _unb64u(fr["sig"])
    assert ipc.ed25519_verify(pk_raw, sig_input, sig_raw) is True
    assert ipc.ed25519_verify_spki(spki_der, sig_input, sig_raw) is True

    # Exercise MeshMode._endpoint_vmsg directly against the vector frame and hand off to Proxy.on_frame.
    proxy, link, delivered = _make_env_proxy(short_tmp)
    relay_link = _FakeMeshLink("ins_relay", "I" + "R" * 43, "relay", e["to_mesh"])
    closed_codes: list[str] = []
    sess = types.SimpleNamespace(
        vs=fr["vs"],
        relay_link=relay_link,
        alive=True,
        ctr_in=0,
        peer=e["from_instance"],
        peer_spki=spki_der,
        info={"aud": e["from_mesh"], "sub": e["from_instance"]},
        close=lambda code: closed_codes.append(code),
    )
    handed: list[dict] = []
    mode = types.SimpleNamespace(
        lock=ipc.threading.Lock(),
        vias={e["from_instance"]: sess},
        mesh_id=e["to_mesh"],
        iid=e["to_instance"],
        event=lambda *a, **k: None,
        host=types.SimpleNamespace(mesh_link_notice=lambda *a, **k: None),
        deliver_in=lambda s, payload: handed.append(copy.deepcopy(payload)),
    )
    ipc.MeshMode._endpoint_vmsg(mode, relay_link, copy.deepcopy(fr), fr["vs"])
    assert closed_codes == []
    assert sess.ctr_in == fr["ctr"]
    assert handed == [m]

    # Handing the unwrapped ENV-2 message to Proxy.on_frame delivers it cleanly.
    proxy.on_frame(link, handed[0])
    assert len(delivered) == 1
    assert [f for f in link.sent if f.get("op") == "nack"] == []

    # Replaying the same counter is rejected with `via_replay`.
    ipc.MeshMode._endpoint_vmsg(mode, relay_link, copy.deepcopy(fr), fr["vs"])
    assert closed_codes == ["via_replay"]


def test_env4_announce_installs_route(short_tmp):
    proxy, link, _delivered = _make_env_proxy(short_tmp, with_route=False, link_name=None)
    m = copy.deepcopy(PEER_ENV["ENV-4"]["frame"]["m"])
    ann_expected = PEER_ENV["ENV-4"]["announcement"]
    assert json.loads(m["ann"]) == ann_expected

    proxy.on_frame(link, m)
    rt = proxy.routes.get(ENV_CTX["link_aid"])
    assert rt is not None
    assert rt["name"] == ENV_CTX["link_name"]
    assert rt["origin"] == ENV_CTX["link_sub"]
    assert rt["slots"]["s1"] == {
        "launch": ann_expected["launch"],
        "seq": ann_expected["seq"],
        "epoch": ann_expected["epoch"],
    }
    assert rt["caps"] == frozenset(ann_expected["caps"])
    assert proxy.by_name[ENV_CTX["link_name"]] == ENV_CTX["link_aid"]


@pytest.mark.parametrize("neg", PEER_ENV["negatives"], ids=lambda n: n["id"])
def test_env_negatives_refused_with_expected_reason(neg, short_tmp, monkeypatch):
    monkeypatch.setattr(ipc.time, "time", lambda: ENV_CTX["now"] / 1000.0)
    proxy, link, delivered = _make_env_proxy(short_tmp)
    m = copy.deepcopy(neg["m"])
    expected = neg["expected"]

    proxy.on_frame(link, m)
    assert delivered == []

    if expected == "ignored":
        assert link.sent == []
        return

    if expected == "expired":
        # ENV-N6 sets rcpt=True, so the proxy emits `rcpt expired` (detail `ttl`); without rcpt it emits `nack expired`.
        rcpts = [f for f in link.sent if f.get("op") == "rcpt"]
        assert len(rcpts) == 1 and rcpts[0]["status"] == "expired" and rcpts[0].get("detail") == "ttl"
        proxy2, link2, delivered2 = _make_env_proxy(short_tmp / "nr")
        m_no_rcpt = copy.deepcopy(neg["m"])
        m_no_rcpt["rcpt"] = False
        proxy2.on_frame(link2, m_no_rcpt)
        assert delivered2 == []
        nacks2 = [f for f in link2.sent if f.get("op") == "nack"]
        assert len(nacks2) == 1 and nacks2[0]["reason"] == "expired"
        return

    nacks = [f for f in link.sent if f.get("op") == "nack"]
    assert len(nacks) == 1 and nacks[0]["reason"] == expected


def test_env_reserved_and_unknown_ops_and_own_limit_cap(short_tmp, monkeypatch):
    monkeypatch.setattr(ipc.time, "time", lambda: ENV_CTX["now"] / 1000.0)
    proxy, link, delivered = _make_env_proxy(short_tmp)

    proxy.on_frame(link, {"v": 1, "op": "ack", "msg_id": "x"})
    assert len(link.sent) == 1 and link.sent[0]["op"] == "nack" and link.sent[0]["reason"] == "unsupported"

    link.sent.clear()
    proxy.on_frame(link, {"v": 1, "op": "something-new"})
    assert link.sent == []
    assert delivered == []

    # Verify own_limit_ms caps a stretched `exp` at ts + own_limit_ms (§8.2a / §28.8).
    stretched = copy.deepcopy(PEER_ENV["ENV-1"]["frame"]["m"])
    stretched["ts"] = ENV_CTX["now"] - ENV_CTX["own_limit_ms"] - 120_000
    stretched["exp"] = ENV_CTX["now"] + 3_600_000
    assert proxy.msg_expiry(link, stretched) == stretched["ts"] + ENV_CTX["own_limit_ms"]
