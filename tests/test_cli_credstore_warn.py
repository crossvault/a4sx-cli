"""credstore-warn (2026-12-03: keep the §8.8 tier (c) rule and make it visible).

A running reduced-tier cell without --mesh-keep-signins ends its mesh mode once any other key or sign-in is stored on
the host for this OS user (ipc_proxy.py MeshMode._credcheck). `login` asked first already (#2309 F3); now every path
that stores a key asks the same way BEFORE anything is sent or stored: a cell code redeemed (`launch --cell <code>`),
a provisioned cell, a cell claimed or started here, `mesh pair`; attach/rename move a key already stored here, so
nothing newly stops there. In a terminal the question; without one (or with --yes) a note, and the store goes on.
A Grok/Codex cell gets the stop notice at once as a turn (its harness never reads the quiet spool). A proxy whose own
key moved recognises it (no self-trip).
"""
from __future__ import annotations

import os
import pathlib
import shutil
import sys
import threading
import types

import pytest

from tests.test_cli_mesh_cell_first import (CARD, CODE, IID, MESH, REDEEM, _cell_path, _mode, _redeem_ok,  # noqa: F401
                                            _store_cell, amdx, freg, host, ipc, launcher, reg)

ONE = "1 cell runs here (b7-browser). Its mesh mode stops until you restart it and accept this key."
TWO = ("2 cells run here (b7-browser, writer). Their mesh mode stops until you restart them and accept this key.")
NOTE_ONE = ("1 cell runs here (b7-browser). Once this key is stored, its mesh mode stops until you restart it and "
            "accept the key.")
DECLINED_ONE = ("a4sx: cancelled: no key was stored (a code you gave wasn't used), so that cell stays on the mesh. To "
                "go on anyway, run the same command again and answer y; then restart it (`a4sx launch --cell "
                "b7-browser`) and accept the key its start lists.")
DECLINED_NO_CODE = DECLINED_ONE.replace(" (a code you gave wasn't used)", "")


@pytest.fixture
def ask(monkeypatch):
    """The running cells that would stop, the terminal, and the person's answer."""
    t = types.SimpleNamespace(names=["b7-browser"], tty=True, answer="n", asked=0, looked=0)

    def names():
        t.looked += 1
        return list(t.names)
    monkeypatch.setattr(amdx, "_login_cells_that_stop", names)
    monkeypatch.setattr(amdx, "_login_tty", lambda: t.tty)

    def inp(prompt=""):
        t.asked += 1
        if t.answer is EOFError:
            raise EOFError
        return t.answer
    monkeypatch.setattr("builtins.input", inp)
    return t


# ---- the shared step --------------------------------------------------------------------------------------------
def test_a_terminal_asks_and_no_exits_with_the_declined_text(ask, capsys):
    with pytest.raises(SystemExit) as e:
        amdx._mesh_key_store_ask(code=True)
    assert str(e.value) == DECLINED_ONE
    assert ONE + "\nGo on? [y/N] " in capsys.readouterr().err and ask.asked == 1


def test_two_cells_and_yes_go_on(ask, capsys):
    ask.names, ask.answer = ["b7-browser", "writer"], "y"
    amdx._mesh_key_store_ask()
    assert TWO + "\nGo on? [y/N] " in capsys.readouterr().err


@pytest.mark.parametrize("answer", ["", "no", EOFError])
def test_enter_no_and_end_of_input_are_no(ask, answer):
    ask.answer = answer
    with pytest.raises(SystemExit):
        amdx._mesh_key_store_ask()


@pytest.mark.parametrize("how", ["no_tty", "yes"])
def test_without_a_terminal_or_with_yes_a_note_and_no_question(ask, capsys, how):
    ask.tty = how != "no_tty"
    amdx._mesh_key_store_ask(yes=how == "yes")
    assert capsys.readouterr().err == "a4sx: note: " + NOTE_ONE + "\n" and ask.asked == 0


def test_without_a_code_the_declined_text_names_none(ask):
    with pytest.raises(SystemExit) as e:
        amdx._mesh_key_store_ask()
    assert str(e.value) == DECLINED_NO_CODE


def test_each_restart_command_names_its_own_harness(ask, monkeypatch):
    def names():
        amdx._CELLS_STOP_HARNESS.update({"b7-browser": "browser", "writer": None, "grok-1": "grok"})
        return ["b7-browser", "writer", "grok-1"]
    monkeypatch.setattr(amdx, "_login_cells_that_stop", names)
    monkeypatch.setattr(amdx, "_CELLS_STOP_HARNESS", {})
    with pytest.raises(SystemExit) as e:
        amdx._mesh_key_store_ask(code=True)
    assert str(e.value) == (
        "a4sx: cancelled: no key was stored (a code you gave wasn't used), so those cells stay on the mesh. To go on "
        "anyway, run the same command again and answer y; then restart them (`a4sx launch --cell b7-browser --harness "
        "browser`, `a4sx launch --cell writer`, `a4sx launch --cell grok-1 --harness grok`) and accept the key their start lists.")


def test_the_harness_comes_from_the_running_proxys_argv(monkeypatch):
    monkeypatch.setattr(amdx, "_CELLS_STOP_HARNESS", {})
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda: [{"name": "b7-browser", "proxy_pid": 7, "why": None,
                                                              "instance_id": "ins_" + "c" * 32}])
    monkeypatch.setattr(amdx, "_proc_facts", lambda pid: {"argv": ["ipc_proxy", "--mesh-tier", "reduced",
                                                                   "--harness-kind", "browser"]})
    monkeypatch.setattr(amdx, "_login_cell_off_mesh", lambda r: False)
    assert amdx._login_cells_that_stop() == ["b7-browser"]
    assert amdx._cells_restart_cmds(["b7-browser"]) == "`a4sx launch --cell b7-browser --harness browser`"


def test_no_such_cell_or_a_key_already_stored_here_says_nothing(ask, capsys, tmp_path):
    ask.names = []
    amdx._mesh_key_store_ask()
    ask.names = ["b7-browser"]
    there = tmp_path / "x.key"
    there.write_text("k\n")
    amdx._mesh_key_store_ask(replaces=str(there))   # replaced or moved: those cells left the mesh when it was stored
    assert capsys.readouterr().err == "" and ask.asked == 0 and ask.looked == 1


def test_login_keeps_its_own_texts():
    assert amdx._login_stops_line(["x"]) == ("1 cell runs here (x). Its mesh mode stops until you restart it and "
                                             "accept this sign-in.")
    assert amdx._login_stops_line(["x"], amdx.MESH_TEXT_KEY_STOPS_CELLS).endswith("accept this key.")


# ---- each path: asked before anything is sent or stored ----------------------------------------------------------
def test_redeem_no_spends_no_code_and_stores_nothing(reg, ask):
    reg.on("POST", REDEEM, _redeem_ok(name="b7-agent"))
    with pytest.raises(SystemExit) as e:
        amdx._mesh_cell_redeem_store(amdx._mesh_reg_base(), CODE)
    assert str(e.value) == DECLINED_ONE
    assert reg.calls == [] and not _cell_path("b7-agent").exists()


def test_redeem_yes_stores_the_key(reg, ask):
    ask.answer = "y"
    reg.on("POST", REDEEM, _redeem_ok(name="b7-agent"))
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    amdx._mesh_cell_redeem_store(amdx._mesh_reg_base(), CODE)
    assert _cell_path("b7-agent").exists() and ask.asked == 1


def test_redeem_without_a_terminal_notes_it_before_storing(reg, ask, capsys):
    ask.tty = False
    order = []
    reg.on("POST", REDEEM, lambda r: (order.append(capsys.readouterr().err), _redeem_ok(name="b7-agent"))[1])
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    amdx._mesh_cell_redeem_store(amdx._mesh_reg_base(), CODE)
    assert order == ["a4sx: note: " + NOTE_ONE + "\n"] and _cell_path("b7-agent").exists() and ask.asked == 0


def test_a_provisioned_cell_is_asked_once_before_it_is_created(reg, ask, monkeypatch):
    made = []
    monkeypatch.setattr(amdx, "_mesh_cell_provision", lambda *a: made.append(a) or {"code": CODE})
    with pytest.raises(SystemExit):
        amdx._mesh_cell_provision_store(amdx._mesh_reg_base(), "/tok", MESH, "b7-agent")
    assert made == [] and reg.calls == []
    ask.answer = "y"
    reg.on("POST", REDEEM, _redeem_ok(name="b7-agent"))
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    amdx._mesh_cell_provision_store(amdx._mesh_reg_base(), "/tok", MESH, "b7-agent")
    assert len(made) == 1 and ask.asked == 2 and _cell_path("b7-agent").exists()   # one question per run


def test_start_here_no_never_rekeys(reg, ask):
    from tests.test_cli_cell_start_elsewhere import HERE, LOCATE, _here_ok, _loc
    reg.on("POST", LOCATE, _loc())
    reg.on("POST", HERE, _here_ok())
    with pytest.raises(SystemExit) as e:
        amdx._cell_start_here("reviewer", None)
    assert str(e.value) == DECLINED_NO_CODE                          # the sign-in, no code
    assert reg.paths() == [LOCATE] and not _cell_path().exists()


def test_start_here_never_stores_a_key_for_another_name_than_asked(reg, ask):
    from tests.test_cli_cell_start_elsewhere import HERE, LOCATE, _here_ok, _loc
    ask.names = []
    reg.on("POST", LOCATE, _loc())
    reg.on("POST", HERE, _here_ok(name="other"))
    with pytest.raises(SystemExit) as e:
        amdx._cell_start_here("reviewer", None)
    assert "another cell than «reviewer»" in str(e.value)
    assert not _cell_path("other").exists() and not _cell_path().exists()


def test_taking_a_cell_back_replaces_its_own_key_here_and_asks_nothing(reg, ask):
    from tests.test_cli_cell_start_elsewhere import HERE, LOCATE, _here_ok, _loc
    _store_cell()
    reg.on("POST", LOCATE, _loc())
    reg.on("POST", HERE, _here_ok())
    reg.on("GET", f"/meshes/{MESH}", (401, {}))   # the old key here no longer works (it was replaced elsewhere)
    amdx._cell_start_here("reviewer", None, moved={})
    assert ask.asked == 0 and ask.looked == 0


def test_claim_no_starts_no_claim(reg, ask, monkeypatch):
    started = []
    monkeypatch.setattr(amdx, "_mesh_claim_start", lambda *a, **k: started.append(a))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    real, writes = amdx._mesh_cells_list, []
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: writes.append(write) or real(write=write))
    a = types.SimpleNamespace(yes=False, agent_as=None, no_browser=True)
    with pytest.raises(SystemExit) as e:
        amdx._mesh_cell_claim(a, amdx._mesh_reg_base(), "--new-cell")
    assert str(e.value) == DECLINED_NO_CODE and started == [] and reg.calls == []
    assert writes == [False]                                         # the cell list isn't rewritten before it


def test_mesh_pair_no_redeems_nothing(reg, ask, monkeypatch):
    redeemed = []
    monkeypatch.setattr(amdx, "_mesh_code_redeem", lambda *a: redeemed.append(a))
    monkeypatch.setattr(amdx, "_mesh_device_login", lambda *a, **k: redeemed.append(a))
    with pytest.raises(SystemExit) as e:
        amdx._mesh_pair(amdx._mesh_reg_base(), "reduced", MESH, False, True, code="a4sx_mpc_x")
    assert str(e.value) == DECLINED_ONE and redeemed == []
    assert not os.path.lexists(amdx._mesh_pairing_key_path("reduced", MESH))
    with pytest.raises(SystemExit) as e:
        amdx._mesh_pair(amdx._mesh_reg_base(), "sandbox", None, False, True)   # the pairing key: the same question
    assert str(e.value) == DECLINED_NO_CODE and redeemed == []


def test_launch_yes_reaches_the_sandbox_auto_pair_as_a_note(reg, ask, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_mesh_device_login", lambda *a, **k: (_ for _ in ()).throw(SystemExit("login")))
    with pytest.raises(SystemExit) as e:
        amdx._mesh_pair(amdx._mesh_reg_base(), "sandbox", None, False, True, yes=True)
    assert str(e.value) == "login" and ask.asked == 0 and "a4sx: note: " + NOTE_ONE in capsys.readouterr().err


def test_mesh_pair_code_dash_asks_before_the_code_is_read(reg, ask, monkeypatch):
    read = []
    monkeypatch.setattr(amdx, "_mesh_read_code", lambda v: read.append(v) or "a4sx_mpc_x")
    monkeypatch.setattr(amdx.sys, "platform", "linux")
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    monkeypatch.setattr(amdx, "pf_mac", lambda: False)
    a = types.SimpleNamespace(code="-", pinned=MESH, tier=None, rotate=False, no_browser=True, base=None)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_pair(a)
    assert str(e.value) == DECLINED_ONE and read == []


def test_launch_cell_dash_asks_before_the_code_is_read(launcher, ask, monkeypatch, tmp_path):
    from tests.test_cli_mesh_cell_first import _launch, _launch_ns
    reg = launcher
    read = []
    monkeypatch.setattr(amdx, "_mesh_read_cell_code", lambda v: read.append(v) or CODE)
    e = _launch(_launch_ns(tmp_path, cell="-"))
    assert str(e) == DECLINED_ONE and read == [] and reg.paths(method="POST") == []


def test_a_rotated_pairing_key_replaces_one_already_here_and_asks_nothing(reg, ask, monkeypatch):
    p = amdx._mesh_pairing_key_path("reduced", MESH)
    amdx._mesh_store_key(p, "a4sx_lib_" + "o" * 32, {"v": 1}, amdx._state_home())
    monkeypatch.setattr(amdx, "_mesh_code_redeem", lambda *a: (_ for _ in ()).throw(SystemExit("redeemed")))
    with pytest.raises(SystemExit) as e:
        amdx._mesh_pair(amdx._mesh_reg_base(), "reduced", MESH, True, True, code="a4sx_mpc_x")
    assert str(e.value) == "redeemed" and ask.looked == 0


def test_rename_and_attach_move_a_key_already_here_and_ask_nothing(reg, ask):
    old = _store_cell()
    c = {"path": str(old), "mesh_id": MESH, "instance_id": IID, "name": "reviewer"}
    assert amdx._mesh_cell_move_key(c, "critic") is None
    assert _cell_path("critic").exists() and not old.exists()
    sa = amdx._mesh_standalone_key_path("solo")
    amdx._mesh_store_key(sa, "ge_read_" + "s" * 52, {"v": 1, "scopes": ["mesh:join"], "meshes": [], "cells": [IID],
                                                          "name": "solo", "instance_id": IID, "standalone": True},
                         amdx._state_home())
    reg.on("GET", "/me/mesh/cells", (200, {"cells": [{"instance_id": IID, "name": "solo", "mesh_id": MESH}]}))
    amdx._mesh_standalone_attach(amdx._mesh_reg_base(), {"name": "solo", "path": sa,
                                                         "instance_id": IID})
    assert _cell_path("solo").exists() and not os.path.exists(sa)
    assert ask.looked == 0 and ask.asked == 0


# ---- the repro, as it runs now ---------------------------------------------------------------------------------
def test_redeeming_another_cells_code_asks_first_and_no_keeps_the_running_cell_on_the_mesh(reg, freg, tmp_path, ask):
    a_key = _store_cell(name="b7-browser")
    m = _mode(freg, tmp_path, key_root=amdx._mesh_key_root(), cell="ins_" + "c" * 32, key_file=str(a_key))
    assert m.tier == "reduced"
    reg.on("POST", REDEEM, _redeem_ok(name="b7-agent", instance_id="ins_" + "8" * 32, cells=["ins_" + "8" * 32]))
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    with pytest.raises(SystemExit):
        amdx._mesh_cell_redeem_store(amdx._mesh_reg_base(), CODE)
    m._credcheck()                                                  # nothing stored: A runs on
    assert not m.stopped
    ask.answer = "y"
    amdx._mesh_cell_redeem_store(amdx._mesh_reg_base(), CODE)
    m._credcheck()                                                  # another cell's key is stored: A still runs on
    assert not m.stopped and m.host.local == [] and m.host.ev("credential_store_found") == []


# ---- the stop notice reaches a prompt-less cell at once -----------------------------------------------------------
def _live_notices(m, tmp_path, harness):
    """MeshMode's host with the Proxy's own notice path (mesh_local_notice, the Grok/Codex turn worker, the spool)."""
    h = m.host
    d = tmp_path / "spool"
    d.mkdir(mode=0o700)
    got, threads = [], []
    h.conf = {"harness": harness} if harness else {}
    h.sender_dir, h.note_sock, h.mesh_noticed = str(d), "/run/note.sock", {}

    def deliver(label, sock, mode, text, nid, info=None, **kw):
        got.append(text)
        return True
    h.deliver = deliver
    h.quiet_notice = types.MethodType(ipc.Proxy.quiet_notice, h)
    h._grok_notice_worker = types.MethodType(ipc.Proxy._grok_notice_worker, h)
    h.grok_notice_turn = lambda *a: threads.append(ipc.Proxy.grok_notice_turn(h, *a))
    h.mesh_local_notice = types.MethodType(ipc.Proxy.mesh_local_notice, h)

    def settle():
        import time as _t
        end = _t.monotonic() + 10
        for q in threads:
            while q is not None and q.unfinished_tasks and _t.monotonic() < end:
                _t.sleep(0.01)
    return got, d, settle


@pytest.mark.parametrize("harness", ["grok", "codex"])
def test_a_grok_or_codex_cell_gets_the_stop_notice_at_once_as_a_turn(reg, freg, tmp_path, harness):
    a_key = _store_cell(name="b7-browser")
    m = _mode(freg, tmp_path, key_root=amdx._mesh_key_root(), cell="ins_" + "c" * 32, key_file=str(a_key))
    got, d, settle = _live_notices(m, tmp_path, harness)
    _store_cell(name="b7-agent", iid="ins_" + "8" * 32, key="ge_read_" + "8" * 52)
    m._credcheck()
    settle()
    assert got == [] and not m.stopped                                 # a key saved here: nothing to say, it goes on
    m.stop_mode("Mesh mode stopped: this cell was removed.", code="instance_revoked", source="registry")
    settle()
    assert len(got) == 1 and got[0].startswith("[a4sx ipc-proxy notice] Mesh mode stopped: this cell was removed.")
    assert [n for n in os.listdir(d) if n.startswith("info-")] == []   # a turn, not the spool


def test_a_claude_cell_still_reads_it_at_its_next_prompt(reg, freg, tmp_path):
    a_key = _store_cell(name="b7-browser")
    m = _mode(freg, tmp_path, key_root=amdx._mesh_key_root(), cell="ins_" + "c" * 32, key_file=str(a_key))
    got, d, settle = _live_notices(m, tmp_path, None)
    _store_cell(name="b7-agent", iid="ins_" + "8" * 32, key="ge_read_" + "8" * 52)
    m._credcheck()
    settle()
    assert got == [] and os.listdir(d) == [] and not m.stopped         # a key saved here: nothing to say, it goes on
    m.stop_mode("Mesh mode stopped: this cell was removed.", code="instance_revoked", source="registry")
    settle()
    assert got == [] and len([n for n in os.listdir(d) if n.startswith("info-")]) == 1


def test_the_prompt_less_harnesses_are_one_set():
    assert ipc.NOTICE_TURN_HARNESSES == {"grok", "codex", "agy", "claude-stream", "opencode", "claude-attach"}
    assert "mesh-stopped" in ipc.GROK_TURN_NOTICES
    assert all(ipc.grok_turn_notice({"harness": h}, "mesh-stopped") for h in ipc.NOTICE_TURN_HARNESSES)
    assert not ipc.grok_turn_notice({"harness": "claude-code"}, "mesh-stopped")


# ---- the self-trip: the proxy's own key moved (a session that isn't a cell; a cell goes on in every case) ----------
@pytest.mark.parametrize("what", ["session", "apikey", "pairing", "pinned", "cell", "fifo", "link"])
@pytest.mark.parametrize("keep", [False, True])
def test_a_cell_goes_on_whatever_is_saved_here(reg, freg, tmp_path, monkeypatch, what, keep):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    a_key = _store_cell(name="reviewer")
    root = amdx._mesh_key_root()
    p = {"session": tmp_path / "xdg" / "a4sx" / "session", "apikey": tmp_path / "xdg" / "a4sx" / "apikey",
         "pairing": pathlib.Path(root) / "mesh-join.key", "pinned": pathlib.Path(root) / "pinned" / "x.key",
         "cell": _cell_path("other"), "fifo": _cell_path("planted"), "link": _cell_path("linked")}[what]
    p.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(str(p)) if what == "fifo" else os.symlink("/nowhere", str(p)) if what == "link" else p.write_text("x")
    kw = {"key_root": root, "key_file": str(a_key), "keep_signins": keep}
    m = _mode(freg, tmp_path, cell=IID, **kw)
    m._credcheck()
    assert not m.stopped and m.host.local == [] and m.host.ev("credential_store_found") == []
    plain = _mode(freg, tmp_path, cell=None, **kw)                      # a session that isn't a cell: as before
    with pytest.raises(ipc.MeshError) as e:
        plain._credcheck()
    assert e.value.code == "credential_store" and plain.stopped


def test_a_proxy_recognises_its_own_moved_key_and_still_stops_for_another(reg, freg, tmp_path):
    own = "ge_read_" + "a" * 52
    a_key = _store_cell(name="reviewer", key=own)
    m = _mode(freg, tmp_path, key=own, key_root=amdx._mesh_key_root(), cell=None, key_file=str(a_key))
    m._credcheck()
    moved = _cell_path("critic")
    shutil.move(str(a_key), str(moved))                              # renamed (or attached) while it runs
    shutil.move(str(a_key.with_suffix(".json")), str(moved.with_suffix(".json")))
    m._credcheck()                                                   # its own key under another name: no stop
    assert not m.stopped
    _store_cell(name="other", iid="ins_" + "8" * 32, key="ge_read_" + "8" * 52)
    with pytest.raises(ipc.MeshError) as e:
        m._credcheck()
    assert e.value.code == "credential_store"


def test_a_fifo_among_the_keys_never_holds_the_check(reg, freg, tmp_path):
    """Review of #2618 BLOCK 1 (#2178): a FIFO planted in cells/<mid>/ is opened without blocking and counts as
    another credential; the check returns at once and stops the mode."""
    own = "ge_read_" + "a" * 52
    a_key = _store_cell(name="reviewer", key=own)
    m = _mode(freg, tmp_path, key=own, key_root=amdx._mesh_key_root(), cell=None, key_file=str(a_key))
    os.mkfifo(str(_cell_path("planted")))
    done = []
    t = threading.Thread(target=lambda: done.append(pytest.raises(ipc.MeshError, m._credcheck)), daemon=True)
    t.start()
    t.join(10)
    assert done and m.stopped, "the credential check hung on a FIFO"


def test_a_key_of_another_size_is_never_read(reg, freg, tmp_path, monkeypatch):
    own = "ge_read_" + "a" * 52
    a_key = _store_cell(name="reviewer", key=own)
    m = _mode(freg, tmp_path, key=own, key_root=amdx._mesh_key_root(), cell=None, key_file=str(a_key))
    _store_cell(name="other", iid="ins_" + "8" * 32, key="a4sx_lib_" + "8" * 32)
    reads = []
    real = os.read
    monkeypatch.setattr(ipc.os, "read", lambda fd, n: reads.append(n) or real(fd, n))
    with pytest.raises(ipc.MeshError):
        m._credcheck()
    assert reads == []


def test_a_link_holding_its_own_key_is_still_another_credential(reg, freg, tmp_path):
    own = "ge_read_" + "a" * 52
    a_key = _store_cell(name="reviewer", key=own)
    m = _mode(freg, tmp_path, key=own, key_root=amdx._mesh_key_root(), cell=None, key_file=str(a_key))
    os.symlink(str(tmp_path / "elsewhere.key"), str(_cell_path("linked")))
    (tmp_path / "elsewhere.key").write_text(own + "\n")
    with pytest.raises(ipc.MeshError):
        m._credcheck()
