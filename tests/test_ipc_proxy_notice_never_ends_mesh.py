"""A notice of the proxy's own that can't be delivered never ends the mesh: a session record without an inbox counts as an inbox nobody
listens on, and an unexpected error in mesh_local_notice stays there. When mesh mode ends or pauses, the links close before the notice is written."""
from __future__ import annotations

import pathlib
import sys
import time
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import clean_store, ipc, link_between, nodes, reg, wait_for  # noqa: E402,F401

NO_INBOX = [{}, {"messagingSocketPath": None}, {"messagingSocketPath": 7}, {"messagingSocketPath": ["x"]}, {"messagingSocketPath": ""}]
SECRET = "words-of-the-error"


def proxy(monkeypatch, record=None):
    """Proxy's own deliver and mesh_local_notice on a proxy without processes; its session has this record."""
    p = ipc.Proxy.__new__(ipc.Proxy)
    p.conf, p.events, p.mesh_noticed, p.harness_present, p.note_sock, p.sender_dir = {}, [], {}, True, "/nowhere/note.sock", None
    monkeypatch.setattr(p, "event", lambda kind, **kw: p.events.append((kind, kw)), raising=False)
    monkeypatch.setattr(p, "harness", lambda pid=None: {"pid": 1, **(record or {})}, raising=False)
    monkeypatch.setattr(p, "_mirror_of_sock", lambda sock: None, raising=False)
    return p


def failing(p, monkeypatch, uncertain=False):
    def deliver(*a, info=None, **kw):
        if uncertain:
            info["uncertain"] = True
        raise RuntimeError(SECRET)
    monkeypatch.setattr(p, "deliver", deliver, raising=False)


@pytest.mark.parametrize("mirror", [False, True])
@pytest.mark.parametrize("record", NO_INBOX, ids=str)
def test_a_record_without_an_inbox_is_not_delivered(monkeypatch, record, mirror):
    p = proxy(monkeypatch, record)
    if mirror:                                                   # neither handed to a mirror
        monkeypatch.setattr(p, "_mirror_of_sock", lambda sock: {"sock": sock})
        monkeypatch.setattr(p, "_deliver_via_mirror", lambda *a, **kw: pytest.fail("handed over"), raising=False)
    info = {}
    assert p.deliver("x", "/nowhere/m.sock", "prompting", "hello", "m1", info=info) is False
    assert p.events == [("drop", {"reason": "harness_unreachable:no_inbox", "msg_id": "m1"})] and not info


def test_an_inbox_nobody_listens_on_gives_the_same_kind_of_event(monkeypatch, tmp_path):
    p = proxy(monkeypatch, {"messagingSocketPath": str(tmp_path / "gone.sock")})
    assert p.deliver("x", None, "prompting", "hello", "m1") is False
    (kind, kw), = p.events
    assert kind == "drop" and kw["reason"].startswith("harness_unreachable:") and set(kw) == {"reason", "msg_id"}


def test_a_notice_that_fails_unexpectedly_is_logged_by_its_kind_and_said_again_later(monkeypatch):
    p = proxy(monkeypatch)
    failing(p, monkeypatch)
    p.mesh_local_notice("k", "the text")
    assert p.events == [("mesh_notice_error", {"error": "RuntimeError"})] and SECRET not in str(p.events)
    got = []
    monkeypatch.setattr(p, "deliver", lambda *a, **kw: got.append(a[3]) or True)
    p.mesh_local_notice("k", "the text")
    assert len(got) == 1 and "the text" in got[0]


def test_one_that_may_have_arrived_is_not_said_again(monkeypatch):
    p = proxy(monkeypatch)
    failing(p, monkeypatch, uncertain=True)
    p.mesh_local_notice("k", "the text")
    monkeypatch.setattr(p, "deliver", lambda *a, **kw: pytest.fail("said twice"))
    p.mesh_local_notice("k", "the text")


def test_not_even_a_log_that_fails_reaches_the_caller(monkeypatch):
    p = proxy(monkeypatch)
    failing(p, monkeypatch)

    def event(*a, **kw):
        raise OSError(28, "no space")
    monkeypatch.setattr(p, "event", event)
    p.mesh_local_notice("k", "the text")


@pytest.mark.parametrize("why", ["no inbox", "unexpected"])
def test_the_mesh_goes_on_after_a_notice_that_failed(nodes, monkeypatch, why):  # noqa: F811
    """The clock's notice on the mesh's own thread, whose unexpected errors end mesh mode (_guarded, fail_mode)."""
    m = nodes("alice")
    p = proxy(monkeypatch)
    if why == "unexpected":
        failing(p, monkeypatch)
    m.host.mesh_local_notice = types.MethodType(ipc.Proxy.mesh_local_notice, p)
    after = []

    def loop():
        m._handle_pop_clock_skew(time.time() + 120)
        after.append(True)
    m._guarded(loop)()
    assert after and not m.stopped and m.started.is_set()
    want = "drop" if why == "no inbox" else "mesh_notice_error"
    assert want in [k for k, _kw in p.events]


@pytest.mark.parametrize("how", ["stop", "pause"])
def test_the_links_close_before_the_notice_is_written(nodes, monkeypatch, how):  # noqa: F811
    a, b = nodes("alice"), nodes("bob")
    link = link_between(a, b)
    assert link is not None and link.alive
    seen, event = [], a.event

    def noted(kind, **kw):
        if kind in ("mesh_stopped", "mesh_cell_paused"):
            seen.append(("log", link.alive))
        return event(kind, **kw)
    monkeypatch.setattr(a, "event", noted)
    monkeypatch.setattr(a.host, "mesh_local_notice", lambda *x, **k: seen.append(("notice", link.alive)), raising=False)
    if how == "stop":
        a.stop_mode("the text", code="credential_store")
    else:
        a._enter_paused("the text")
    assert sorted(seen) == [("log", False), ("notice", False)]
    assert a.own_ok() == "leaving" and wait_for(lambda: not b.direct, timeout=5)
