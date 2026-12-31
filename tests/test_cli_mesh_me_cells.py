"""Spec v0.12 §34.5 (v0.12.3/v0.12.4): `a4sx mesh me cells` shows the EIGHT cell-key words of each cell, the words of
`SHA-256("a4sx-cell-key/1" ‖ 0x00 ‖ lp(mesh_id) ‖ lp(instance_id) ‖ instance public key)` (lp: 2-byte big-endian
length + UTF-8, §34.6.1; words: 11 bits each from the most significant end into the BIP-39 English list, §34.3).

The spec's vectors had no cell-key words, so tests/vectors/human-cell-cell-key-words.json (written by
make_human_cell_cell_key_words.py, standard library only) holds them, shared with the You tab's test. Its first case
is the HC-6 vector cell: its mesh, its instance id and the raw instance key its `ksig` input carries. Here the known
answer is computed again by hand from the definition (hashlib and a bit string, not ipc_proxy's helpers)."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import pathlib
import sys
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name, rel):
    return load_python_module(ROOT / rel, name, cache=False)


amdx = _load("amdx_mesh_me_cells", "cli/amdx.py")
ipc = _load("ipc_mesh_me_cells", "cli/ipc_proxy.py")
VEC = json.loads((ROOT / "tests" / "vectors" / "human-cell-v1.json").read_text("utf-8"))
WORDS_VEC = json.loads((ROOT / "tests" / "vectors" / "human-cell-cell-key-words.json").read_text("utf-8"))
CASES = WORDS_VEC["cases"]

MESH = "msh_a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
IID = "ins_c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
#: the shared vector's first case (= the HC-6 cell), computed by hand from §34.5 / §34.6.1 / §34.3
KAT_FULL = "d017bda6dc64ed8f9f9fed2a4464148c7734acd519cc5f2708f0c472bec8cdf6"
KAT_IDX = [1664, 1519, 845, 1478, 630, 1598, 1011, 2029]
KAT_WORDS = ["source", "sadness", "have", "rhythm", "excite", "sick", "lazy", "world"]


def _lp(s: str) -> bytes:
    b = s.encode("utf-8")
    return len(b).to_bytes(2, "big") + b


def _inst_pk() -> bytes:
    """The raw instance public key of the vector cell, read from its HC-6 `ksig` input (after the label, lp(mesh_id),
    lp(instance_id) and u64(kseq))."""
    raw = bytes.fromhex(VEC["HC-6"]["cell_keys"]["input_hex"])
    o = len(b"a4sx-mesh-cell-keys/1\x00")
    for _ in range(2):
        o += 2 + int.from_bytes(raw[o:o + 2], "big")
    return raw[o + 8:o + 40]


def test_the_vector_inputs():
    assert VEC["HC-4"]["mesh_id"] == MESH and VEC["keys"]["cell"]["instance_id"] == IID
    assert VEC["HC-6"]["cell_keys"]["instance_id"] == IID
    assert _inst_pk() == base64.urlsafe_b64decode(VEC["keys"]["cell"]["sign_pk"] + "=")
    c = CASES[0]
    assert (c["mesh_id"], c["instance_id"], c["inst_pk_hex"]) == (MESH, IID, _inst_pk().hex())
    assert (c["hash_hex"], c["indices"], c["words"]) == (KAT_FULL, KAT_IDX, KAT_WORDS)
    assert WORDS_VEC["bip39_english_sha256"] == VEC["bip39_english_sha256"]
    assert WORDS_VEC["label"] == "a4sx-cell-key/1" and len(CASES) == 3


@pytest.mark.parametrize("c", CASES, ids=[str(i) for i in range(len(CASES))])
def test_every_shared_vector_by_hand_and_by_the_implementation(c):
    pk = bytes.fromhex(c["inst_pk_hex"])
    assert base64.urlsafe_b64decode(c["pop_spki"] + "=") == ipc.MESH_ED25519_SPKI_PREFIX + pk
    msg = b"a4sx-cell-key/1" + b"\x00" + _lp(c["mesh_id"]) + _lp(c["instance_id"]) + pk
    assert msg.hex() == c["input_hex"]
    full = hashlib.sha256(msg).digest()
    assert full.hex() == c["hash_hex"]
    bits = "".join(f"{b:08b}" for b in full)
    assert [int(bits[11 * i:11 * i + 11], 2) for i in range(8)] == c["indices"]
    assert [ipc.hc_bip39()[i] for i in c["indices"]] == c["words"]
    F = ipc.hc_cell_key_fingerprint(c["mesh_id"], c["instance_id"], ipc.spki_raw(base64.urlsafe_b64decode(
        c["pop_spki"] + "=")))
    assert F.hex() == c["hash_hex"] and ipc.hc_words(F, 8) == c["words"]
    assert len({tuple(x["words"]) for x in CASES}) == len(CASES)


def test_known_answer_by_hand():
    pk = _inst_pk()
    msg = (b"a4sx-cell-key/1" + b"\x00" + len(MESH.encode()).to_bytes(2, "big") + MESH.encode()
           + len(IID.encode()).to_bytes(2, "big") + IID.encode() + pk)
    full = hashlib.sha256(msg).digest()
    assert full.hex() == KAT_FULL
    bits = "".join(f"{b:08b}" for b in full)
    assert [int(bits[11 * i:11 * i + 11], 2) for i in range(8)] == KAT_IDX
    wl = ipc.hc_bip39()   # the pinned list: its SHA-256 is the vectors'
    assert hashlib.sha256(("\n".join(wl) + "\n").encode()).hexdigest() == VEC["bip39_english_sha256"]
    assert [wl[i] for i in KAT_IDX] == KAT_WORDS


def test_the_implementation_matches_the_known_answer():
    F = ipc.hc_cell_key_fingerprint(MESH, IID, _inst_pk())
    assert F.hex() == KAT_FULL and ipc.hc_words(F, 8) == KAT_WORDS
    # the label and both ids are bound: another mesh or another id gives other words
    assert ipc.hc_cell_key_fingerprint(MESH[:-1] + "2", IID, _inst_pk()) != F
    assert ipc.hc_cell_key_fingerprint(MESH, IID[:-1] + "4", _inst_pk()) != F


def _client(iid=IID, pk=None):
    ns = types.SimpleNamespace(c=None, mesh=types.SimpleNamespace(
        mesh_id=MESH, iid=iid, ident=types.SimpleNamespace(spki=ipc.MESH_ED25519_SPKI_PREFIX + (pk or _inst_pk()))))
    ns.cell_words = lambda: ipc.HumanCellClient.cell_words(ns)
    return ns


def test_the_proxy_answers_its_own_words_without_crypto_or_a_pin():
    got = ipc.HumanCellClient.request(_client(), {"op": "cell_words"})
    assert got == {"ok": True, "mesh_id": MESH, "instance_id": IID, "words8": KAT_WORDS, "full": KAT_FULL}
    assert "cell_words" in ipc.HC_HOLD_OPS
    assert ipc.HumanCellClient.request(_client(iid=None), {"op": "cell_words"}) == {"ok": False,
                                                                                    "err": "not_registered"}


# --- the CLI ---------------------------------------------------------------------------------------------------------
pytestmark_linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only for now")


@pytest.fixture
def host(tmp_path, monkeypatch):
    """Two running cells, shop (MESH) and lab (another mesh), each with its proxy's hold socket."""
    dirs = {}
    for n, mid, pid in (("shop", MESH, 4242), ("lab", "msh_b2b2", 4343)):
        kd = tmp_path / n / "mesh" / mid
        kd.mkdir(parents=True, mode=0o700)
        (kd / "hold.json").write_text(json.dumps({"v": 1, "pid": pid, "sock": str(tmp_path / f"{n}.sock")}))
        dirs[n] = {"label": n, "key_dir": str(kd), "proxy_pid": pid, "instance_id": IID if n == "shop" else "ins_lab",
                   "name": n}
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda config=None: [dict(v) for v in dirs.values()])

    def target(name):
        if name not in dirs:
            raise amdx._CliRefusal("not_running", amdx.CELL_TEXT_NOT_RUNNING.format(prog=amdx.PROG))
        return dirs[name]
    monkeypatch.setattr(amdx, "_cell_cmd_target", target)
    monkeypatch.setattr(amdx, "_cell_in_session", lambda: False)
    monkeypatch.setattr(amdx, "_hold_tty", lambda: True)
    answers = {"shop": {"ok": True, "mesh_id": MESH, "instance_id": IID, "words8": KAT_WORDS, "full": KAT_FULL},
               "lab": {"ok": False, "err": "not_human_cell"}}
    asked = []

    def ask(sock, req, pid=None):
        n = pathlib.Path(sock).stem
        asked.append((n, req, pid))
        return answers[n]
    monkeypatch.setattr(amdx, "_hold_ask", ask)
    return types.SimpleNamespace(answers=answers, asked=asked)


def _args(**kw):
    return types.SimpleNamespace(**{"action": "cells", "mesh": None, "cell": None, "json": False,
                                    "allow_legacy_suite": False, "full": False, **kw})


@pytestmark_linux
def test_every_running_cell_is_asked_and_its_words_shown(host, capsys):
    assert amdx.cmd_mesh_me(_args()) == 0
    out = capsys.readouterr().out.splitlines()
    assert sorted(host.asked) == [("lab", {"op": "cell_words"}, 4343), ("shop", {"op": "cell_words"}, 4242)]
    assert out == ["«lab» isn't set up for your You cell (it was started with neither --hold-for-approval nor "
                   "--human-chat), so it has no words to compare.",
                   f"«shop» ({IID}, {MESH}): " + " ".join(KAT_WORDS),
                   "Compare them with the words your You tab shows for each cell. If a cell's words differ, don't "
                   "confirm them in the tab: that cell's key was changed on the way.",
                   "This lists your cells on this computer. For a cell on another computer, run the command there."]


@pytestmark_linux
def test_one_cell_with_the_full_hash(host, capsys):
    assert amdx.cmd_mesh_me(_args(cell="shop", full=True)) == 0
    out = capsys.readouterr().out.splitlines()
    assert [n for n, _r, _p in host.asked] == ["shop"]
    assert out[1] == "Full check: " + " ".join(KAT_FULL[i:i + 4] for i in range(0, 64, 4))
    assert len(out) == 4 and out[-1] == amdx.ME_CELLS_TEXT_HERE_ONLY


@pytestmark_linux
def test_the_mesh_filters_and_another_mesh_is_refused(host, capsys):
    assert amdx.cmd_mesh_me(_args(mesh=MESH)) == 0
    assert capsys.readouterr().out.splitlines()[0].startswith("«shop» (")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me(_args(mesh="msh_other", cell="shop"))
    assert str(ei.value) == f"{amdx.PROG}: " + amdx.ME_CELLS_TEXT_OTHER_MESH.format(cell="shop", mesh="msh_other")
    assert "nothing was changed" not in str(ei.value)


@pytestmark_linux
@pytest.mark.parametrize("bad", [{"words8": KAT_WORDS[:4]}, {"instance_id": "ins_other"}, {"mesh_id": "msh_b2b2"},
                                 {"full": "00"}, {"words8": KAT_WORDS[:7] + ["Wörld"]}])
def test_an_answer_for_another_cell_or_out_of_shape_is_not_shown(host, capsys, bad):
    host.answers["shop"] = dict(host.answers["shop"], **bad)
    assert amdx.cmd_mesh_me(_args(cell="shop")) == 1
    out = capsys.readouterr().out
    assert "(its answer couldn't be read)" in out and "source" not in out


@pytestmark_linux
@pytest.mark.parametrize("err,why", [("not_registered", "its proxy isn't registered yet"),
                                     ("no_mesh", "its proxy isn't in its mesh yet"),
                                     ("wordlist", "its answer couldn't be read"), ("<esc>\x1b[2J", "its answer couldn't be read")])
def test_an_error_says_a_plain_phrase_never_the_code(host, capsys, err, why):
    host.answers["shop"] = {"ok": False, "err": err}
    assert amdx.cmd_mesh_me(_args(cell="shop")) == 1
    out = capsys.readouterr().out.splitlines()
    assert out == [amdx.ME_CELLS_TEXT_ERROR.format(cell="shop", why=why), amdx.ME_CELLS_TEXT_HERE_ONLY]


@pytestmark_linux
def test_a_proxy_that_does_not_answer(host, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_hold_ask", lambda *a, **k: (_ for _ in ()).throw(ConnectionRefusedError()))
    assert amdx.cmd_mesh_me(_args(cell="shop")) == 1
    assert "(its proxy didn't answer)" in capsys.readouterr().out


@pytestmark_linux
@pytest.mark.parametrize("kw,flag", [({"json": True}, "--json"),
                                     ({"allow_legacy_suite": True}, "--allow-legacy-suite")])
def test_flags_of_the_other_actions_are_refused(host, kw, flag):
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me(_args(**kw))
    assert str(ei.value) == f"{amdx.PROG}: {flag} doesn't go with `{amdx.PROG} mesh me cells`; nothing was asked."
    assert host.asked == []


@pytestmark_linux
def test_a_refused_caller_exits_and_nothing_running_says_so(host, monkeypatch):
    host.answers["shop"] = {"ok": False, "err": "from_cell"}
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me(_args(cell="shop"))
    assert "a cell's agent can't decide" in str(ei.value)
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda config=None: [])
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me(_args())
    assert "no running cell here" in str(ei.value)
    monkeypatch.setattr(amdx, "_hold_tty", lambda: False)
    with pytest.raises(SystemExit):
        amdx.cmd_mesh_me(_args())


def test_the_parser_takes_cells(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(amdx, "cmd_mesh_me_cells", lambda a: seen.append((a.action, a.mesh, a.cell, a.full)) or 0)
    monkeypatch.setattr(amdx, "_rename_notice", lambda: None)
    monkeypatch.setattr(amdx, "_migrate_config", lambda: str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    for k in ("A4SX_HARNESS", amdx.MESH_SESSION_ENV, "A4SX_SESSION", "AGENT_MDX_SESSION", "A4SX_BASE"):
        monkeypatch.delenv(k, raising=False)   # not inside a mesh session
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "mesh", "me", "cells", MESH, "--cell", "shop", "--full"])
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
        try:
            code = amdx.main()
        except SystemExit as e:
            code = e.code
    assert (code, seen) == (0, [("cells", MESH, "shop", True)]), err.getvalue()
