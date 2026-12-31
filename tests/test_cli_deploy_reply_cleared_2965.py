"""#2965: deploy redeem clears `reply` on both success and error paths so traceback frames do not retain the token."""
from __future__ import annotations

import gc
import types
import weakref

from tests._builders import load_python_module


class _TrackableReply(dict):
    """Weakref-able dict so we can prove no deploy frame retains `reply`."""


def _amdx():
    return load_python_module("cli/amdx.py", "amdx_reply_2965")


def _deploy_tb_holds(tb, obj) -> bool:
    while tb is not None:
        if tb.tb_frame.f_code.co_name.startswith("_deploy_"):
            if any(v is obj for v in tb.tb_frame.f_locals.values()):
                return True
        tb = tb.tb_next
    return False


def test_deploy_after_redeem_drops_reply_from_traceback_on_error(monkeypatch):
    m = _amdx()
    reply = _TrackableReply({"token": "secret-token-2965", "mesh_id": "m1", "instance_id": "i1", "name": "c1"})
    ref = weakref.ref(reply)

    monkeypatch.setattr(m, "_mesh_cell_reply", lambda r: ("m1", "i1", "c1"))
    monkeypatch.setattr(m, "_deploy_answers_check", lambda *a, **kw: ({}, {}, "def"))
    monkeypatch.setattr(m, "_mesh_cell_store_reply", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("boom")))

    a = types.SimpleNamespace(consent=[], profile=None)
    target = {"account": "acct", "profile": "/tmp/prof"}
    state = {"d": "/tmp/d", "done": False}

    caught = None
    try:
        m._deploy_after_redeem(a, target, "https://example", "example", {}, {}, reply, "c1", {}, {"sha256": "0"},
                               "claude", "bash", False, state)
    except RuntimeError as exc:
        caught = exc

    assert caught is not None
    assert not _deploy_tb_holds(caught.__traceback__, reply)
    # Drop test-local ref and check traceback frame of _deploy_after_redeem doesn't keep it alive
    del reply
    gc.collect()
    assert not _deploy_tb_holds(caught.__traceback__, ref()) if ref() is not None else True


def test_deploy_answers_check_drops_reply_from_traceback_on_exit():
    m = _amdx()
    reply = _TrackableReply({"token": "secret-token-2965", "mesh_id": "m_other"})

    caught = None
    try:
        m._deploy_answers_check({"mesh_id": "m_expected"}, {"mesh_id": "m_expected"}, reply,
                                ("m_other", "i1", "c1"), [], None, "c1", "example")
    except SystemExit as exc:
        caught = exc

    assert caught is not None
    assert not _deploy_tb_holds(caught.__traceback__, reply)


def test_deploy_from_signin_clears_reply_on_success_and_rollback(monkeypatch):
    m = _amdx()
    refs = []

    def fake_redeem(*_a, **_kw):
        r = _TrackableReply({"token": "secret-token-2965", "mesh_id": "m1", "instance_id": "i1", "name": "c1"})
        refs.append(weakref.ref(r))
        return r

    monkeypatch.setattr(m, "_deploy_win_local_setup", lambda *a, **kw: ({}, None, "c", "b", False))
    monkeypatch.setattr(m, "_mesh_cell_redeem", fake_redeem)
    monkeypatch.setattr(m, "_deploy_pending_delete", lambda *a, **kw: None)
    monkeypatch.setattr(m, "_deploy_undo", lambda *a, **kw: None)
    monkeypatch.setattr(m, "_deploy_remove_new_dirs", lambda *a, **kw: None)
    monkeypatch.setattr(m, "_mesh_cells_list", lambda: [])
    monkeypatch.setattr(m, "_mesh_revoke_quiet", lambda *a, **kw: None)

    a = types.SimpleNamespace(consent=[], profile=None)
    target = {"account": "acct", "profile": "/tmp/prof"}
    preview = {"mesh_id": "m1", "definer": "d"}
    pending = {"prov": {"mesh_id": "m1", "name": "c1"}, "cell_code": "code123"}

    # 1. Success path: reply is cleared in finally
    monkeypatch.setattr(m, "_deploy_after_redeem", lambda *args, **kw: (args[13].__setitem__("done", True) or 0))
    rc = m._deploy_from_signin(a, target, "https://example", "example", preview, bytearray(b"tok"), "c1",
                               pending=pending, tok_sha="sha")
    assert rc == 0
    gc.collect()
    assert refs[-1]() is None

    # 2. Error/rollback path through real _deploy_after_redeem: reply is cleared in both frames
    monkeypatch.undo()
    monkeypatch.setattr(m, "_deploy_win_local_setup", lambda *a, **kw: ({}, {"sha256": "0"}, "c", "b", False))
    monkeypatch.setattr(m, "_deploy_claude_release", lambda *a, **kw: None)
    monkeypatch.setattr(m, "_mesh_cell_redeem", fake_redeem)
    monkeypatch.setattr(m, "_deploy_pending_delete", lambda *a, **kw: None)
    monkeypatch.setattr(m, "_deploy_undo", lambda *a, **kw: None)
    monkeypatch.setattr(m, "_deploy_remove_new_dirs", lambda *a, **kw: None)
    monkeypatch.setattr(m, "_mesh_cells_list", lambda: [])
    monkeypatch.setattr(m, "_mesh_revoke_quiet", lambda *a, **kw: None)
    monkeypatch.setattr(m, "_mesh_cell_reply", lambda r: None)

    caught = None
    try:
        m._deploy_from_signin(a, target, "https://example", "example", preview, bytearray(b"tok"), "c1",
                              pending=pending, tok_sha="sha")
    except SystemExit as exc:
        caught = exc
    assert caught is not None
    gc.collect()
    assert refs[-1]() is None
