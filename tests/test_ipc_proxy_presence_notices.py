"""CLI 0.33.3 (2026-11-18): presence notices are off by default.

The notices that only say another cell left, dropped or is reconnecting (MESH_PRESENCE_CODES) grow with the number
of cells, so a session hears them only after `a4sx launch --mesh-presence-notices` or `a4sx config set
ipc.presence_notices true`. Everything tied to a message (receipts, refusals) and every policy, credential, pin or
protocol fault is still said while they are muted: a message to a cell that has left still gets its "offline" receipt.
"""
from __future__ import annotations

import json
import pathlib
import sys
import threading
import time
import types

import pytest
from tests._builders import load_python_module
from tests import _short_tmp as a4t_tmp  # a short socket dir, removed at the end of the test

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_delivery_2130 import (  # noqa: E402,F401  (fixtures and the two-real-proxies harness)
    NOTICE, clean_store, ipc, pair, reg, short_tmp, wait_for)

ROOT = pathlib.Path(__file__).resolve().parents[1]
PEER = "ins_" + "a" * 32
KEPT = sorted(set(ipc.MESH_NOTICES) - set(ipc.MESH_PRESENCE_CODES))


def _host(**kw):
    notes, events = [], []
    host = types.SimpleNamespace(mesh=None, mirrors={}, links={}, routes={}, lock=threading.RLock(),
                                 event=lambda kind, **k: events.append((kind, k)), **kw)
    host.mesh_local_notice = lambda key, text, *a, **k: notes.append(text)
    return host, notes, events, types.MethodType(ipc.Proxy.mesh_link_notice, host)


# ---- the proxy: which notices are muted ----------------------------------------------------------------------------
def test_exactly_the_presence_codes_are_muted():
    assert ipc.MESH_PRESENCE_CODES == ("leaving", "keepalive_timeout")
    # every code that is a refusal or a fault stays out of the muted set (token_expired too: see below)
    for code in ("pin_mismatch", "token_malformed", "token_signature", "token_expired", "federation_invalid",
                 "revocation_stale",
                 "mesh_inactive", "revoked", "gate_refused", "frame_too_large", "protocol_error", "via_refused",
                 "via_replay"):
        assert code in KEPT


@pytest.mark.parametrize("code", ipc.MESH_PRESENCE_CODES)
def test_presence_notices_are_muted_by_default(code):
    host, notes, events, notice = _host()                       # no presence_notices attribute: the default
    notice(types.SimpleNamespace(peer=PEER, entry={"name": "bob"}, alive=False), code)
    assert notes == []
    assert ("mesh_notice_presence_muted", {"peer": PEER, "code": code}) in events
    host, notes, events, notice = _host(presence_notices=False)
    notice(types.SimpleNamespace(peer=PEER, entry={"name": "bob"}, alive=False), code)
    assert notes == []


@pytest.mark.parametrize("code", ipc.MESH_PRESENCE_CODES)
def test_opted_in_they_are_said(code):
    host, notes, events, notice = _host(presence_notices=True)
    notice(types.SimpleNamespace(peer=PEER, entry={"name": "bob"}, alive=False), code)
    assert notes == [f"«bob» ({PEER[4:12]}): " + ipc.MESH_NOTICES[code]]


def test_token_expired_is_muted_only_where_the_peer_went_quiet():
    """link_tick (a peer's credential lapsed without a refresh) passes presence=True; our own lapsed credential
    (recheck_links), a refresh that fails its check (on_token) and the peer's close with the code are faults."""
    host, notes, events, notice = _host()
    notice(types.SimpleNamespace(peer=PEER, entry={"name": "bob"}, alive=False), "token_expired", presence=True)
    assert notes == [] and ("mesh_notice_presence_muted", {"peer": PEER, "code": "token_expired"}) in events
    notice(types.SimpleNamespace(peer=PEER, entry={"name": "bob"}, alive=False), "token_expired")
    assert notes == [f"«bob» ({PEER[4:12]}): " + ipc.MESH_NOTICES["token_expired"]]
    host, notes, events, notice = _host(presence_notices=True)
    notice(types.SimpleNamespace(peer=PEER, entry={"name": "bob"}, alive=False), "token_expired", presence=True)
    assert notes == [f"«bob» ({PEER[4:12]}): " + ipc.MESH_NOTICES["token_expired"]]


def test_what_is_marked_presence():
    """11-30: what only says the registry was away is presence. A peer's credential lapsed unrefreshed
    (link_tick, recheck_links), a peer that closed for want of the registry on its side, and every link of a cell
    paused on its own side (no fresh list, its own token ran out): that pause is said once, by control_tick."""
    src = (ROOT / "cli" / "ipc_proxy.py").read_text()
    calls = [ln.strip() for ln in src.splitlines() if "host.mesh_link_notice(" in ln]
    assert 'self.host.mesh_link_notice(link, "token_expired", presence=True)   # the peer went quiet: presence' in calls
    assert "self.host.mesh_link_notice(l, code, presence=quiet)" in calls
    assert 'presence=link.remote_code in ("token_expired", "revocation_stale"))' in src
    # a refresh that fails its check stays a fault
    assert "self.host.mesh_link_notice(link, e.code)" in calls


def _recheck(own, step8_code):
    closed, said = [], []
    link = types.SimpleNamespace(peer=PEER, alive=True, entry={"name": "bob"}, via=False, info={},
                                 close=lambda code: closed.append(code))
    host = types.SimpleNamespace(presence_notices=False,
                                 mesh_link_notice=lambda l, code, presence=False: said.append((code, presence)))
    mode = types.SimpleNamespace(direct={PEER: link}, vias={}, host=host, event=lambda *a, **k: None,
                                 own_ok=lambda: own, step8=lambda info: step8_code,
                                 grants_link_ok=lambda *a: True)
    mode.gate = types.MethodType(ipc.MeshMode.gate, mode)
    ipc.MeshMode.recheck_links(mode)
    return closed, said


@pytest.mark.parametrize("own,step8_code,presence", [
    ("token_expired", None, True),            # our own token ran out: the one pause notice says it
    ("revocation_stale", None, True),         # our own list ran out: the same
    (None, "token_expired", True),            # the peer's token ran out unrefreshed: it went quiet
    ("revoked", None, False),                 # removed from the mesh: said per link, as before
    ("mesh_inactive", None, False),
    (None, "revoked", False),                 # the peer was removed: said
    (None, "token_signature", False),         # a revoked signing key: a fault, said
])
def test_recheck_links_marks_only_the_registry_being_away(own, step8_code, presence):
    closed, said = _recheck(own, step8_code)
    code = own or step8_code
    assert closed == [code] and said == [(code, presence)]


def test_a_registry_restart_says_one_pause_and_one_back(tmp_path):
    """11-30: one restart put "credential expired. Reconnecting." into a session per peer (five), plus the
    pause pair. Now: our own token running out is the pause (one notice), and the fresh token ends it (one notice)."""
    said, reopened = [], []
    host = types.SimpleNamespace(mesh_local_notice=lambda key, text, *a, **k: said.append(key),
                                 mesh_reopened_notice=lambda key: reopened.append(key))
    m = types.SimpleNamespace(host=host, mesh_id="msh_x", stale_noticed=False, event=lambda *a, **k: None,
                              lock=threading.RLock(), clock_noticed=False,
                              lists={"msh_x": {"exp": time.time() + 600}},
                              token_claims={"exp": time.time() - 1})
    m._paused_reason = types.MethodType(ipc.MeshMode._paused_reason, m)
    m._reopen_if_paused = types.MethodType(ipc.MeshMode._reopen_if_paused, m)
    assert m._paused_reason() == "token_expired"
    m._reopen_if_paused()
    assert reopened == []                                   # nothing was paused yet
    m.stale_noticed = True                                  # what control_tick does with its one notice
    m._reopen_if_paused()
    assert reopened == []                                   # still out: the token hasn't come back
    m.token_claims = {"exp": time.time() + 600}             # the fresh token
    m._reopen_if_paused()
    assert reopened == ["revocation_stale"] and m.stale_noticed is False
    m.lists = {}                                            # a list that is gone keeps it paused too
    assert m._paused_reason() == "revocation_stale"


@pytest.mark.parametrize("code", KEPT)
def test_refusals_and_faults_are_said_while_muted(code):
    host, notes, events, notice = _host()
    notice(types.SimpleNamespace(peer=PEER, entry={"name": "bob"}, alive=False), code)
    assert notes == [f"«bob» ({PEER[4:12]}): " + ipc.MESH_NOTICES[code]]
    assert not [e for e in events if e[0] == "mesh_notice_presence_muted"]


def _proxy(tmp_path, mesh=None):
    """A proxy that isn't started, in a short folder of its own under /tmp (#2459, #2240: under a deep tmp_path the
    runtime folder's socket paths passed the 107-byte cap). The folder goes when the proxy does."""
    import shutil
    import weakref
    d = pathlib.Path(a4t_tmp.short_tmp())
    for sub in ("cfg", "run", "state"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    aid = ipc.ensure_identity(str(d / "state" / "identity.json"), "alice", None)["aid"]
    (d / "cfg" / ipc.OVERLAY_MARKER).write_text(aid)
    (d / "run" / ipc.HRUN_MARKER).write_text("")
    conf = {"proxy_id": "p-alice", "agent": "alice", "state_dir": str(d / "state"), "config_dir": str(d / "cfg"),
            "runtime_dir": str(d / "run"), "links": [], "flows": []}
    if mesh is not None:
        conf["mesh"] = mesh
    p = ipc.Proxy(conf)
    weakref.finalize(p, shutil.rmtree, str(d), True)
    return p


def test_the_proxy_reads_the_setting_from_its_mesh_conf(tmp_path):
    assert _proxy(tmp_path).presence_notices is False
    assert _proxy(tmp_path, {"mesh_id": "msh_" + "1" * 32}).presence_notices is False
    assert _proxy(tmp_path, {"mesh_id": "msh_" + "1" * 32, "presence_notices": True}).presence_notices is True


def test_receipts_are_said_while_muted(tmp_path):
    p = _proxy(tmp_path)
    assert p.presence_notices is False
    said = []
    p._say_from = lambda target, text, nid: said.append(text) or True
    p.notify_sender("bob", "offline", "M1")
    p.notify_sender("bob", "gate_refused", "M2")
    p.notify_sender("bob", "not_granted", "M3")
    assert len(said) == 3
    assert "was NOT delivered" in said[0] and "offline" in said[0]
    assert "isn't allowed to get it" in said[1]
    assert "access rules" in said[2]


def test_the_proxy_flag_and_capability(tmp_path, monkeypatch):
    assert ipc.mesh_capabilities()["presence_notices"] is True
    seen = []

    class Stop(Exception):
        pass

    def fake_proxy(c):
        seen.append(c)
        raise Stop
    monkeypatch.setattr(ipc, "Proxy", fake_proxy)
    monkeypatch.setattr(ipc, "mesh_set_nondumpable", lambda: True)
    monkeypatch.setattr(ipc, "mesh_read_key_fd", lambda fd: ("a4sx_lib_" + "t" * 32, None))
    cfg = tmp_path / "c.json"
    cfg.write_text(json.dumps({"agent": "alice"}))
    base = ["--config", str(cfg), "--mesh", "msh_" + "1" * 32, "--mesh-tier", "reduced", "--mesh-registry",
            "https://registry.invalid", "--mesh-key-root", str(tmp_path / "keys"), "--mesh-key-fd", "7"]
    for extra, want in (([], False), (["--mesh-presence-notices"], True)):
        with pytest.raises(Stop):
            ipc.main_run(base + extra)
        assert seen[-1]["mesh"]["presence_notices"] is want


# ---- end to end: two real proxies on a real mesh link -------------------------------------------------------------
def _send_from_harness(cell, target, body):
    """What alice's Claude Code does when it messages `target`: the frame arrives from its pid."""
    sock = f"/nonexistent/{cell.cc_pid}.sock"
    env = (f'<cross-session-message from="uds:{sock}" from-name="alice" from-mode="prompting">\n{body}\n'
           f"</cross-session-message>")
    fr = {"msgV": 1, "msg_id": "m-" + body.replace(" ", "-"), "type": "user",
          "message": {"role": "user", "content": env}, "priority": "next", "from": f"uds:{sock}"}
    cell.p.from_harness(target, cell.p.mirrors.get(target), cell.cc_pid, json.dumps(fr))


def _bob_leaves(a, b):
    bob_iid = b.p.mesh.iid
    b.p.mesh.stop()                                    # `close`/`leaving` on every link (§8.3)
    assert wait_for(lambda: a.p.by_name.get("bob") is None and bob_iid not in a.p.links, timeout=15), \
        a.events("link_down")
    return bob_iid


def test_a_departed_cell_is_not_announced_but_a_message_to_it_is_queued_and_said_so(pair):
    a, b = pair()
    assert a.p.presence_notices is False
    bob_iid = _bob_leaves(a, b)
    assert wait_for(lambda: [e for e in a.events("mesh_notice_presence_muted")
                             if e.get("peer") == bob_iid and e.get("code") == "leaving"])
    # #2171 (CLI 0.34.1): a cell that stopped keeps its address on a preset mesh too; the send is kept and said so
    _send_from_harness(a, "bob", "are you there")
    got = wait_for(lambda: [n for n in a.notices() if "«bob» isn't connected to this cell right now" in n])
    assert got and "your message waits until " in got[0], a.notices()
    time.sleep(0.3)
    assert not [n for n in a.notices() if ipc.MESH_NOTICES["leaving"] in n]   # the departure itself: muted


def test_a_message_to_a_dropped_cell_is_queued_and_said_so_while_muted(pair):
    a, b = pair()
    bob_iid = b.p.mesh.iid
    link = a.p.links[bob_iid]
    link.alive = False                                  # bob dropped; his route is still in alice's table
    a.p.mesh_link_notice(link, "keepalive_timeout")     # the drop itself: muted
    _send_from_harness(a, "bob", "are you there")
    # #2130 Phase 3 (CLI 0.34.0): a known cell that dropped gets the message kept for the time limit, and its
    # sender is told so (a notice about the send, never muted)
    got = wait_for(lambda: [n for n in a.notices() if "«bob» isn't connected to this cell right now" in n])
    assert got and "your message waits until " in got[0], a.notices()
    assert [e for e in a.events("queued") if e.get("name") == "bob"]
    assert not [n for n in a.notices() if "NOT delivered" in n or "not delivered" in n]
    assert [e for e in a.events("mesh_notice_presence_muted") if e.get("code") == "keepalive_timeout"]
    assert not [n for n in a.notices() if ipc.MESH_NOTICES["keepalive_timeout"] in n]


def test_opted_in_the_departure_is_said_and_the_receipt_too(pair):
    a, b = pair()
    a.p.presence_notices = True                        # what --mesh-presence-notices sets
    _bob_leaves(a, b)
    left = wait_for(lambda: [n for n in a.notices() if ipc.MESH_NOTICES["leaving"] in n])
    assert left and f"{NOTICE} «bob» (" in left[0] and ipc.MESH_NOTICES["leaving"] in left[0]
    _send_from_harness(a, "bob", "still there")
    assert wait_for(lambda: [n for n in a.notices() if "«bob» isn't connected to this cell right now" in n])


# ---- the launcher -------------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def amdx():
    return load_python_module(ROOT / "cli" / "amdx.py", "amdx_presence_0325", cache=False)


def test_version_and_restamped_sha(amdx):
    import hashlib
    assert amdx.__version__ == "1.1.2"
    assert amdx.IPC_PROXY_SHA == hashlib.sha256((ROOT / "cli" / "ipc_proxy.py").read_bytes()).hexdigest()


def test_the_source_of_the_opt_in(amdx):
    off = types.SimpleNamespace(mesh_presence_notices=False)
    on = types.SimpleNamespace(mesh_presence_notices=True)
    assert amdx._ipc_presence_source(off, None) is None
    assert amdx._ipc_presence_source(off, {"ipc": {"presence_notices": False}}) is None
    assert amdx._ipc_presence_source(on, None) == "--mesh-presence-notices"
    assert amdx._ipc_presence_source(off, {"ipc": {"presence_notices": True}}) == "config ipc.presence_notices"


def test_the_launch_flag_parses(amdx, monkeypatch):
    import argparse
    seen = {}
    real = argparse.ArgumentParser.parse_args

    def grab(self, args=None, namespace=None):
        seen["ns"] = real(self, args, namespace)
        raise SystemExit(0)
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", grab)
    for argv, want in ((["launch", "--mesh", "msh_x", "--mesh-presence-notices"], True), (["launch"], False)):
        monkeypatch.setattr("sys.argv", ["a4sx"] + argv)
        with pytest.raises(SystemExit):
            amdx.main()
        assert seen["ns"].mesh_presence_notices is want


def _parts(amdx, monkeypatch, tmp_path, pre_extra, caps):
    key = tmp_path / "key"
    key.write_text("k")
    monkeypatch.setitem(amdx._MESH_PROXY_CAPS, "/px", caps)
    monkeypatch.setattr(amdx, "_mesh_open_key_fd", lambda k: 99)
    monkeypatch.setattr(amdx, "_mesh_proxy_client_info", lambda p: False)
    monkeypatch.setattr(amdx, "_mesh_recheck", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_mesh_reduced_warning", lambda *a, **k: "w")
    pre = {"mesh": {"tier": "sandbox", "key": str(key), "mesh_id": "msh_" + "1" * 32, "registry": "https://r"},
           "cfg": {}, "name": "alice", "proxy_path": "/px", **pre_extra}
    argv, _fds, _tick = amdx._mesh_launch_parts(pre, ["proxy"], "/s", {})
    return argv


def test_the_launcher_passes_the_flag_only_when_opted_in(amdx, monkeypatch, tmp_path):
    caps = {"presence_notices": True}
    assert "--mesh-presence-notices" not in _parts(amdx, monkeypatch, tmp_path, {}, caps)
    assert "--mesh-presence-notices" not in _parts(amdx, monkeypatch, tmp_path, {"presence_notices": None}, caps)
    assert "--mesh-presence-notices" in _parts(amdx, monkeypatch, tmp_path,
                                               {"presence_notices": "--mesh-presence-notices"}, caps)
    assert "--mesh-presence-notices" in _parts(amdx, monkeypatch, tmp_path,
                                               {"presence_notices": "config ipc.presence_notices"}, caps)
    # an older proxy doesn't take the flag (and says them anyway): never passed to it
    assert "--mesh-presence-notices" not in _parts(amdx, monkeypatch, tmp_path,
                                                   {"presence_notices": "--mesh-presence-notices"}, {})


def _config(amdx, tmp_path, *args):
    cfg = tmp_path / "config.json"
    a = types.SimpleNamespace(action="set", key=args[0], value=args[1], config=str(cfg))
    return amdx.cmd_config(a), (json.loads(cfg.read_text()) if cfg.exists() else None)


def test_config_set_ipc_presence_notices(amdx, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("A4SX_CONFIG", str(tmp_path / "config.json"))
    rc, cfg = _config(amdx, tmp_path, "ipc.presence_notices", "true")
    assert rc == 0 and cfg["ipc"]["presence_notices"] is True
    err = capsys.readouterr().err
    assert amdx.IPC_TEXT_PRESENCE_ON.format(prog=amdx.PROG) in err
    rc, cfg = _config(amdx, tmp_path, "ipc.presence_notices", "false")
    assert rc == 0 and cfg["ipc"]["presence_notices"] is False
    assert amdx.IPC_TEXT_PRESENCE_OFF.format(prog=amdx.PROG) in capsys.readouterr().err
    rc, _cfg = _config(amdx, tmp_path, "ipc.presence_notices", "maybe")
    assert rc == 2 and "ipc.presence_notices: true or false" in capsys.readouterr().err
    with pytest.raises(amdx.ConfigError, match="ipc.presence_notices: true or false"):
        amdx._validate_config({"version": 1, "ipc": {"presence_notices": "yes"}})


def test_the_texts(amdx):
    assert amdx.IPC_TEXT_PRESENCE_ON == (
        "mesh sessions started from now on also tell Claude when another cell leaves, drops or is reconnecting "
        "(`{prog} config set ipc.presence_notices false` turns it off again).")
    assert amdx.IPC_TEXT_PRESENCE_OFF == (
        "mesh sessions started from now on no longer tell Claude when another cell leaves, drops or is reconnecting; "
        "receipts and refusals of messages are still said (`{prog} launch --mesh-presence-notices` turns them on for "
        "one start).")
    assert amdx.IPC_TEXT_PRESENCE_NO_MESH == (
        "note: --mesh-presence-notices changes nothing here: only mesh and cell sessions get presence notices. Add "
        "--mesh or --cell, or drop the flag.")
    doc = (ROOT / "docs" / "mesh-cli.md").read_text()
    assert "`a4sx launch --mesh-presence-notices`" in doc and "`a4sx config set ipc.presence_notices true`" in doc
