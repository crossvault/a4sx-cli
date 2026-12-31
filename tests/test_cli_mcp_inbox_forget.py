"""Unit tests for _mcp_inbox_forget in cli/amdx.py (§41.K.3.2)."""

import importlib.util
import json
import os
import pathlib
import sys

import pytest


def _load_amdx():
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    amdx_path = repo_root / "cli" / "amdx.py"
    spec = importlib.util.spec_from_file_location("amdx_mcp_inbox_test", amdx_path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["amdx_mcp_inbox_test"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_mcp_inbox_forget_deletes_regular_file(tmp_path, monkeypatch):
    amdx = _load_amdx()
    state_dir = tmp_path / "state"
    inbox_dir = state_dir / "a4sx" / "inbox"
    inbox_dir.mkdir(parents=True)
    target = inbox_dir / "ins_Test01.json"
    target_tmp = inbox_dir / "ins_Test01.json.deadbeef01234567.tmp"
    other = inbox_dir / "ins_Keep02.json"
    other_tmp = inbox_dir / "ins_Keep02.json.cafebabe89abcdef.tmp"
    target.write_text('{"v":1,"messages":[]}', encoding="utf-8")
    target_tmp.write_text("partial", encoding="utf-8")
    other.write_text('{"v":1,"messages":[]}', encoding="utf-8")
    other_tmp.write_text("partial2", encoding="utf-8")

    monkeypatch.setattr(amdx, "_cca_root", lambda: str(state_dir / "a4sx" / "attach"))

    amdx._mcp_inbox_forget("ins_Test01")
    assert not target.exists()
    assert not target_tmp.exists()
    assert other.exists()
    assert other_tmp.exists()

    # Idempotent when already deleted.
    amdx._mcp_inbox_forget("ins_Test01")
    assert other.exists()


def test_mcp_inbox_forget_refuses_symlink_file_and_dir(tmp_path, monkeypatch):
    amdx = _load_amdx()
    state_dir = tmp_path / "state"
    inbox_dir = state_dir / "a4sx" / "inbox"
    inbox_dir.mkdir(parents=True)

    outside = tmp_path / "outside.json"
    outside.write_text("do-not-delete", encoding="utf-8")
    link = inbox_dir / "ins_Sym01.json"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable on this platform")

    monkeypatch.setattr(amdx, "_cca_root", lambda: str(state_dir / "a4sx" / "attach"))

    amdx._mcp_inbox_forget("ins_Sym01")
    assert link.is_symlink()
    assert outside.exists()
    assert outside.read_text(encoding="utf-8") == "do-not-delete"

    # Symlinked inbox directory must also be refused without touching target files.
    state_dir2 = tmp_path / "state2"
    (state_dir2 / "a4sx").mkdir(parents=True)
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    victim = real_dir / "ins_DirSym01.json"
    victim.write_text("keep-me", encoding="utf-8")
    os.symlink(real_dir, state_dir2 / "a4sx" / "inbox")

    monkeypatch.setattr(amdx, "_cca_root", lambda: str(state_dir2 / "a4sx" / "attach"))
    amdx._mcp_inbox_forget("ins_DirSym01")
    assert victim.exists()


def test_mcp_inbox_forget_ignores_invalid_ids(tmp_path, monkeypatch):
    amdx = _load_amdx()
    state_dir = tmp_path / "state"
    inbox_dir = state_dir / "a4sx" / "inbox"
    inbox_dir.mkdir(parents=True)
    keep = inbox_dir / "ins_Valid01.json"
    keep.write_text("{}", encoding="utf-8")

    monkeypatch.setattr(amdx, "_cca_root", lambda: str(state_dir / "a4sx" / "attach"))
    for bad in (None, "", "../escape", "not_an_iid", "ins_bad/slash"):
        amdx._mcp_inbox_forget(bad)
    assert keep.exists()


IID = "ins_" + "0" * 32


@pytest.fixture(scope="module")
def loaded():
    return _load_amdx()


@pytest.fixture
def inbox(loaded, tmp_path, monkeypatch):
    amdx = loaded
    d = tmp_path / "a4sx" / "inbox"
    d.mkdir(parents=True)
    monkeypatch.setattr(amdx, "_cca_root", lambda: str(tmp_path / "a4sx" / "attach"))
    monkeypatch.setattr(amdx, "KEPT_LOCK_WAIT_S", 0.3)
    return amdx, d


def test_everything_next_to_a_kept_store_goes_and_the_messages_are_counted(inbox):
    amdx, d = inbox
    (d / (IID + ".json")).write_text('{"v":1,"messages":[{},{},{}],"ids":[]}')
    (d / "ins_Keep.json.lock").write_text("")
    (d / "ins_Keep.json.bad").write_text("")
    for x in (".lock", "." + "a" * 16 + ".tmp"):
        (d / (IID + ".json" + x)).write_text("")
    assert amdx._mcp_inbox_forget(IID) == {"messages": 3, "unread": 0, "more": False, "in_use": False, "left": "", "texts_left": ""}
    assert sorted(p.name for p in d.iterdir()) == ["ins_Keep.json.bad", "ins_Keep.json.lock"]
    assert amdx._mcp_inbox_forget(IID) == {"messages": 0, "unread": 0, "more": False, "in_use": False, "left": "", "texts_left": ""}


@pytest.mark.parametrize("name, text, more", [(".json.bad", "{", True), (".json", "{", True), (".json", "[]", True),
                                              (".json", '{"v":1,"messages":[{"read":true}]}', False)])
def test_what_cannot_be_counted_is_said_and_goes_too(inbox, name, text, more):
    """An attached session's inbox (no "ids") has no waiting messages: only the unread ones are counted, apart."""
    amdx, d = inbox
    (d / (IID + name)).write_text(text)
    (d / (IID + ".json.lock")).write_text("")
    assert amdx._mcp_inbox_forget(IID) == {"messages": 0, "unread": 0, "more": more, "in_use": False, "left": "", "texts_left": ""}
    assert not list(d.iterdir())


def test_a_store_that_a_proxy_still_has_stays_whole(inbox):
    amdx, d = inbox
    (d / (IID + ".json")).write_text('{"v":1,"messages":[{}],"ids":[]}')
    (d / (IID + ".json.lock")).write_text("")
    fd = os.open(d / (IID + ".json.lock"), os.O_RDWR)
    try:
        amdx.pf_lock(fd, blocking=False)
        assert amdx._mcp_inbox_forget(IID) == {"messages": 0, "unread": 0, "more": False, "in_use": True,
                                               "left": str(d / (IID + ".json.lock")),
                                               "texts_left": str(d / (IID + ".json.lock"))}
        assert len(list(d.iterdir())) == 2
    finally:
        os.close(fd)
    assert amdx._mcp_inbox_forget(IID)["messages"] == 1 and not list(d.iterdir())


def test_the_proxys_own_store_is_understood(inbox):
    """The file as cli/ipc_proxy.py writes it, not a copy of its shape."""
    amdx, d = inbox
    p = pathlib.Path(amdx.__file__).with_name("ipc_proxy.py")
    spec = importlib.util.spec_from_file_location("ipc_proxy_forget_test", p)
    ipc = importlib.util.module_from_spec(spec)
    sys.modules["ipc_proxy_forget_test"] = ipc
    spec.loader.exec_module(ipc)
    d.rmdir()
    s = ipc.KeptMessages(str(d), IID).open()
    s.add("ins_" + "a" * 32, "me", True, "m1", "name", "text")
    assert amdx._mcp_inbox_forget(IID)["in_use"] is True
    s.close()
    assert amdx._mcp_inbox_forget(IID) == {"messages": 1, "unread": 0, "more": False, "in_use": False, "left": "", "texts_left": ""} and not list(d.iterdir())


def test_a_broken_inbox_of_an_attached_session_says_nothing(inbox):
    """No lock file: it never was a deployed cell's store. Nobody hears of kept messages before they are switched on."""
    amdx, d = inbox
    (d / (IID + ".json")).write_text("{")
    got = amdx._mcp_inbox_forget(IID)
    assert got["more"] is False and amdx._kept_text(got, "alpha") == "" and not list(d.iterdir())


@pytest.mark.parametrize("n, text", [(0, ""), (1, "1 message that its chat hadn't read yet was deleted too."),
                                     (3, "3 messages that its chat hadn't read yet were deleted too.")])
def test_the_unread_messages_of_an_attached_session_are_said(inbox, n, text):
    amdx, d = inbox
    msgs = [{"msg_id": "r", "read": True}] + [{"msg_id": f"m{i}", "read": False} for i in range(n)]
    (d / (IID + ".json")).write_text(json.dumps({"v": 1, "messages": msgs}), encoding="utf-8")
    got = amdx._mcp_inbox_forget(IID)
    assert (got["messages"], got["unread"], got["more"]) == (0, n, False) and not list(d.iterdir())
    assert amdx._kept_text(got, "alpha") == text


@pytest.mark.parametrize("ext, lock", [(".json", True), (".json.bad", True), (".json.lock", True), (".json", False)])
def test_messages_that_could_not_be_deleted_are_not_said_to_be_gone(inbox, monkeypatch, ext, lock):
    """A lock file that stays has no messages in it. Without one it was an attached session's inbox: nothing is said."""
    amdx, d = inbox
    (d / (IID + ".json")).write_text('{"v":1,"messages":[{}],"ids":[]}')
    if lock:
        (d / (IID + ".json.lock")).write_text("")
    f = d / (IID + ext)
    f.exists() or f.write_text("")
    real = os.remove

    def remove(p):
        if str(p) == str(f):
            raise PermissionError("in use")
        real(p)
    monkeypatch.setattr(amdx.os, "remove", remove)
    got = amdx._mcp_inbox_forget(IID)
    assert got["left"] == str(f) and got["messages"] == (0 if ext == ".json" else 1)
    assert amdx._kept_text(got, "alpha") == (
        "" if not lock else "1 message that was still waiting for it was deleted too." if ext == ".json.lock" else
        f"Messages that were waiting for it are still on this computer: a4sx couldn't delete {amdx._tilde(str(f))}. To "
        "delete them, run `a4sx cell undeploy alpha`.")


@pytest.mark.parametrize("n, more, in_use, text", [
    (0, False, False, ""), (1, False, False, "1 message that was still waiting for it was deleted too."),
    (2, False, False, "2 messages that were still waiting for it were deleted too."),
    (2, True, False, "2 messages that were still waiting for it were deleted too."),
    (0, True, False, "Messages that were still waiting for it may have been deleted too."),
    (0, False, True, "Messages waiting for it are still on this computer, because a4sx is still running for this "
                     "cell. To delete them, close its chat or stop it, then run `a4sx cell undeploy alpha`.")])
def test_what_the_person_reads(loaded, n, more, in_use, text):
    assert loaded._kept_text({"messages": n, "unread": 0, "more": more, "in_use": in_use, "left": "x" if in_use else "",
                              "texts_left": "x" if in_use else ""}, "alpha") == text
