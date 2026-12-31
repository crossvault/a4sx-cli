"""The 12-06 walk: a Grok cell started without chat and the one "old proxy" note hid the cause (the VM's Python had no
`cryptography` 50+). The launch now names the cause, one note per cause, from ONE decision (_human_chat_off_reason);
the cell still starts (without chat), never a refusal. The launch records the reason in its own launch-<island>.json
and `a4sx mesh me pin`'s "isn't set up" refusal says it; without a recorded reason that refusal is as before."""
from __future__ import annotations

import json
import os
import pathlib
import sys
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

pytest.importorskip("cryptography.hazmat.primitives.hpke")

import test_ipc_proxy_human_chat_p2 as p2  # noqa: E402
from tests.test_cli_mesh_cell_first import amdx, host, reg  # noqa: E402,F401

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="chat and the launch fixtures are Linux only")

PY_CHATS = {"human_chat": True, "human_chat_kinds": ["claude", "grok"]}


# --- the texts: ---------------------------------

def test_the_approved_start_notes_verbatim():
    assert amdx.IPC_TEXT_HUMAN_CHAT_OFF_OLD == (
        "note: this ipc-proxy is too old to chat with your You tab; `a4sx update` first. The cell starts without chat.")
    assert amdx.IPC_TEXT_HUMAN_CHAT_OFF_CRYPTO == (
        "note: chat with your You tab needs the Python package `cryptography` 50 or later, which isn't installed for "
        "the Python that runs this ipc-proxy. Update a4sx (`a4sx update`); if this a4sx was installed from source, "
        "install `cryptography` 50 or later for that Python. The cell starts without chat.")
    assert amdx.IPC_TEXT_HUMAN_CHAT_OFF_GO == (
        "note: the Go ipc-proxy can't chat with your You tab yet; the Python ipc-proxy can (`a4sx config set ipc.impl "
        "py`, then start the cell again). The cell starts without chat.")
    assert amdx.IPC_TEXT_HUMAN_CHAT_OFF_KIND == (
        "note: this ipc-proxy can't chat with your You tab for a {harness} cell; `a4sx update` first. The cell starts "
        "without chat.")
    assert not hasattr(amdx, "IPC_TEXT_HUMAN_CHAT_OLD_PROXY")   # replaced, not kept beside


def test_the_go_texts_name_the_clis_real_command(tmp_path, capsys):
    """the review asked for the EXACT command: the one in both Go texts is the one `config set` takes and saves."""
    import re
    for text in (amdx.IPC_TEXT_HUMAN_CHAT_OFF_GO, amdx.ME_PIN_CHAT_OFF_WHY["go"]):
        prog, action, key, value = re.search(r"`(\S+) config (set) (\S+) (\S+)`", text).group(1, 2, 3, 4)
        assert prog == amdx.PROG
        cfg = tmp_path / "config.json"
        rc = amdx.cmd_config(types.SimpleNamespace(action=action, key=key, value=value, config=str(cfg)))
        assert rc == 0 and json.loads(cfg.read_text())["ipc"]["impl"] == "py"
    capsys.readouterr()


def test_the_pin_reason_texts_pending_cell01():
    """pinned byte for byte."""
    assert amdx.ME_PIN_TEXT_CHAT_OFF == " It was started without chat: {reason}."
    assert amdx.ME_PIN_CHAT_OFF_WHY == {
        "old": "its ipc-proxy is too old to chat with your You tab (run `a4sx update` first)",
        "crypto": "the Python that runs its ipc-proxy has no `cryptography` 50 or later (install it for that Python "
                  "first)",
        "go": "it runs the Go ipc-proxy, which can't chat yet (run `a4sx config set ipc.impl py` first)",
        "kind": "its ipc-proxy can't chat for a {harness} cell yet (run `a4sx update` first)",
        "linux": "chat runs on Linux only for now",
        "where": "chat isn't offered for this kind of cell",
    }
    assert set(amdx.ME_PIN_CHAT_OFF_WHY) == set(amdx.HUMAN_CHAT_OFF_REASONS)


# --- the one decision ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("caps,harness,want", [
    (PY_CHATS, "claude-code", None), (PY_CHATS, "grok", None), (PY_CHATS, None, None),
    ({"human_chat": True}, "claude-code", None),                                   # no kinds list: Claude at its word
    ({}, "claude-code", "old"), ({"person_hold": True}, "grok", "old"),            # (a) no `human_chat` key
    ({"human_chat": False, "human_chat_kinds": []}, "claude-code", "crypto"),      # (b) a Python proxy says false
    ({"human_chat": False}, "grok", "crypto"),
    ({"impl": "go", "host_hold": True}, "claude-code", "go"),                      # (d) the Go proxy: no chat key
    ({"impl": "go", "human_chat": False}, "grok", "go"),
    ({"human_chat": True, "human_chat_kinds": ["claude"]}, "grok", "kind"),        # (e) its kind isn't listed
    ({"human_chat": True}, "grok", "kind"),                                        # (e) no list, not Claude
    ({"human_chat": True, "human_chat_kinds": []}, "claude-code", "kind"),
    (PY_CHATS, "codex", "where"),                                                  # outside the table
])
def test_one_reason_per_caps_shape(caps, harness, want, monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    assert amdx._human_chat_off_reason(caps, harness) == want
    assert amdx._human_chat_proxy_ok(caps, harness) is (want is None)              # the same decision, not another


def test_off_linux_a_false_is_linuxs_case(monkeypatch):
    monkeypatch.setattr(amdx.sys, "platform", "darwin")
    assert amdx._human_chat_off_reason({"human_chat": False}, "claude-code") == "linux"
    assert amdx._human_chat_off_note("linux", "claude-code") == amdx.IPC_TEXT_HUMAN_CHAT_LINUX


def test_the_kind_note_uses_the_display_name():
    assert amdx._human_chat_off_note("kind", "grok") == amdx.IPC_TEXT_HUMAN_CHAT_OFF_KIND.format(harness="Grok Build")
    assert amdx._human_chat_off_note("kind", None) == amdx.IPC_TEXT_HUMAN_CHAT_OFF_KIND.format(harness="Claude Code")
    assert "grok cell" not in amdx._human_chat_off_note("kind", "grok")


# --- the launch: exactly its note, and the cell starts without chat ---------------------------------------------------

def _go_caps(path):
    return {"impl": "go", "mesh": [amdx.MESH_PROTO], "cell": True, "host_hold": True}


@linux
@pytest.mark.parametrize("caps,harness,note", [
    ({"human_chat": None}, "claude-code", "old"),          # replaced below by a caps dict with no human_chat key
    ({"human_chat": False}, "claude-code", "crypto"),
    ({"human_chat": False}, "grok", "crypto"),
    ("go", "claude-code", "go"),
    ({"human_chat": True, "human_chat_kinds": ["claude"]}, "grok", "kind"),
    ({"human_chat": True, "human_chat_kinds": None}, "grok", "kind"),
])
def test_each_cause_says_exactly_its_note_and_the_cell_starts(host, monkeypatch, capsys, caps, harness, note):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humanchat")
    path = str(pathlib.Path(p2.ipc.__file__))
    amdx._mesh_proxy_supports(path)
    real = dict(amdx._MESH_PROXY_CAPS[path])
    if caps == "go":
        new = {**{k: v for k, v in real.items() if not k.startswith("human_chat")}, "impl": "go"}
    else:
        new = {**real, **caps}
        for k in [k for k, v in caps.items() if v is None]:
            new.pop(k)
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, path, new)
    key = p2._store_cell()
    pre = {"mesh": {"tier": "reduced", "key": str(key), "mesh_id": p2.CF_MESH, "registry": "https://r.example",
                    "cell": amdx._mesh_find_cell("reviewer", None)}, "cfg": None, "name": "reviewer",
           "proxy_path": path, "harness": harness, "person_hold": False}
    pre["human_chat"], pre["human_chat_off"] = amdx._ipc_human_chat_state(
        types.SimpleNamespace(agent_host_fd=None), pre["mesh"], None, harness)
    assert pre["human_chat"] is True and pre["human_chat_off"] is None
    argv, fds, _t = amdx._mesh_launch_parts(pre, ["proxy"], None, {})      # no refusal: the cell starts
    for fd in fds:
        os.close(fd)
    err = capsys.readouterr().err
    assert "--human-chat" not in argv and "reduced isolation your agent runs as you, so it could write chat" not in err
    want = amdx._human_chat_off_note(note, harness)
    assert want in err and err.count("starts without chat") == 1 and pre["human_chat_off"] == note
    others = [amdx.IPC_TEXT_HUMAN_CHAT_OFF_OLD, amdx.IPC_TEXT_HUMAN_CHAT_OFF_CRYPTO, amdx.IPC_TEXT_HUMAN_CHAT_OFF_GO]
    assert all(t not in err for t in others if t != want)
    if note == "kind":
        assert "for a Grok Build cell" in err


@linux
@pytest.mark.parametrize("harness", ["claude-code", "grok"])
def test_where_chat_works_nothing_changes(host, monkeypatch, capsys, harness):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humanchat")
    path = str(pathlib.Path(p2.ipc.__file__))
    amdx._mesh_proxy_supports(path)
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, path, {**amdx._MESH_PROXY_CAPS[path], **PY_CHATS})
    key = p2._store_cell()
    pre = {"mesh": {"tier": "reduced", "key": str(key), "mesh_id": p2.CF_MESH, "registry": "https://r.example",
                    "cell": amdx._mesh_find_cell("reviewer", None)}, "cfg": None, "name": "reviewer",
           "proxy_path": path, "harness": harness, "person_hold": False, "human_chat": True, "human_chat_off": None}
    argv, fds, _t = amdx._mesh_launch_parts(pre, ["proxy"], None, {})
    for fd in fds:
        os.close(fd)
    assert "--human-chat" in argv and pre["human_chat_off"] is None
    assert "starts without chat" not in capsys.readouterr().err


@pytest.mark.parametrize("platform,harness,auto,want", [
    ("darwin", "claude-code", None, "linux"), ("linux", "codex", None, "where"),
    ("linux", "claude-code", "--auto-allow-ipc-messages", "where"), ("linux", "claude-code", None, None),
])
def test_the_launchers_own_reasons(monkeypatch, capsys, platform, harness, auto, want):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "humanchat")
    monkeypatch.setattr(amdx.sys, "platform", platform)
    got = amdx._ipc_human_chat_state(types.SimpleNamespace(agent_host_fd=None), {"cell": {}}, auto, harness)
    monkeypatch.undo()
    assert got == (want is None, want)
    err = capsys.readouterr().err
    assert (amdx._human_chat_off_note(want, harness) in err) if want else "starts without chat" not in err


def test_no_opt_in_records_nothing(monkeypatch):
    monkeypatch.delenv("A4SX_EXPERIMENTAL", raising=False)
    assert amdx._ipc_human_chat_state(types.SimpleNamespace(agent_host_fd=None), {"cell": {}}, None,
                                      "grok") == (False, None)


# --- the reason, recorded at launch and said by `mesh me pin` ---------------------------------------------------------

@pytest.fixture
def launch(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(amdx, "_LAUNCH_LOCKS", {})
    monkeypatch.setattr(amdx, "_LAUNCH_INFO", {})
    pre = {"name": "shop", "island": "isl1"}
    amdx._ipc_launch_lock(pre)
    yield pre
    amdx._ipc_launch_unlock("shop", "isl1")


def _info(pre):
    return json.loads(pathlib.Path(amdx._ipc_launch_lock_paths(pre["name"], pre["island"])[1]).read_text())


@linux
def test_the_launch_records_the_reason_next_to_its_pid(launch):
    amdx._ipc_launch_record_chat_off(dict(launch, human_chat_off="crypto", harness="grok"))
    d = _info(launch)
    assert d["pid"] == os.getpid() and d["human_chat_off"] == "crypto" and d["harness"] == "grok"
    assert isinstance(d["started"], int) and d["cwd"] == os.getcwd()               # what was there stays


@linux
@pytest.mark.parametrize("why", [None, "bogus"])
def test_no_reason_writes_nothing(launch, why):
    amdx._ipc_launch_record_chat_off(dict(launch, human_chat_off=why, harness="grok"))
    assert "human_chat_off" not in _info(launch)


def test_the_launch_records_after_the_proxy_check():
    """_ipc_launch records once _mesh_launch_parts decided (its proxy reasons), so both kinds of reason get there."""
    import inspect
    src = inspect.getsource(amdx._ipc_launch_locked)   # _ipc_launch, under its launch lock
    assert 0 < src.index("_mesh_launch_parts(pre,") < src.index("_ipc_launch_record_chat_off(pre)")


@pytest.fixture
def pin(tmp_path, monkeypatch, launch):
    kd = tmp_path / "k"
    kd.mkdir(mode=0o700)
    t = {"label": "shop", "key_dir": str(kd), "proxy_pid": 4242, "launcher_pid": os.getpid(), "agent": "shop",
         "island": "isl1"}
    monkeypatch.setattr(amdx, "_cell_cmd_target", lambda name: t)
    monkeypatch.setattr(amdx, "_cell_in_session", lambda: False)
    monkeypatch.setattr(amdx, "_hold_tty", lambda: True)
    return types.SimpleNamespace(t=t, kd=kd, launch=launch)


def _refusal(a=None):
    a = a or types.SimpleNamespace(action="pin", cell=None, json=False, allow_legacy_suite=False, full=False)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_mesh_me(a)
    return str(ei.value)


NOT_ON = f"{amdx.PROG}: " + amdx.ME_PIN_TEXT_NOT_ON.format(cell="shop")


@linux
@pytest.mark.parametrize("why,harness,tail", [
    ("crypto", "grok", "the Python that runs its ipc-proxy has no `cryptography` 50 or later (install it for that "
                       "Python first)"),
    ("old", "claude-code", "its ipc-proxy is too old to chat with your You tab (run `a4sx update` first)"),
    ("go", "claude-code", "it runs the Go ipc-proxy, which can't chat yet (run `a4sx config set ipc.impl py` first)"),
    ("kind", "grok", "its ipc-proxy can't chat for a Grok Build cell yet (run `a4sx update` first)"),
    ("kind", "claude-code", "its ipc-proxy can't chat for a Claude Code cell yet (run `a4sx update` first)"),
    ("linux", "claude-code", "chat runs on Linux only for now"),
    ("where", "codex", "chat isn't offered for this kind of cell"),
])
def test_mesh_me_pin_says_why_the_cell_has_no_chat(pin, why, harness, tail):
    amdx._ipc_launch_record_chat_off(dict(pin.launch, human_chat_off=why, harness=harness))
    assert _refusal() == NOT_ON + f" It was started without chat: {tail}."


@linux
def test_the_reason_also_follows_the_proxys_not_human_cell(pin, monkeypatch):
    (pin.kd / "hold.json").write_text(json.dumps({"v": 1, "pid": 4242, "sock": str(pin.kd / "h.sock")}))
    monkeypatch.setattr(amdx, "_hold_ask", lambda sock, req, pid=None: {"ok": False, "err": "not_human_cell"})
    amdx._ipc_launch_record_chat_off(dict(pin.launch, human_chat_off="crypto", harness="grok"))
    assert _refusal().startswith(NOT_ON + " It was started without chat: the Python")


@linux
def test_without_a_reason_the_refusal_is_as_before(pin):
    assert _refusal() == NOT_ON


@linux
def test_a_reason_of_another_launch_is_never_said(pin):
    amdx._ipc_launch_record_chat_off(dict(pin.launch, human_chat_off="crypto", harness="grok"))
    pin.t["launcher_pid"] = os.getpid() + 1          # the file names another launch than the cell's
    assert _refusal() == NOT_ON
    pin.t["launcher_pid"], pin.t["island"] = os.getpid(), None   # an island that wasn't read
    assert _refusal() == NOT_ON


@linux
def test_the_launch_end_takes_the_reason_with_it(pin):
    amdx._ipc_launch_record_chat_off(dict(pin.launch, human_chat_off="go", harness="claude-code"))
    amdx._ipc_launch_unlock("shop", "isl1")
    assert _refusal() == NOT_ON
