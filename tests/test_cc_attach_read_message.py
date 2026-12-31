"""Claude Code's Monitor cuts each event line (~150 chars on the Mac, 500
measured here), so a long peer message never reached the session.

- `cc-plugin watch` keeps a peer message's line short when the whole line would reach 150 characters: {type, from,
  msg_id, note, preview}; the preview is the first ~80 characters of the already-quoted body, never cut inside a
  quoting marker, then "…"; a short message keeps today's full line;
- the proxy keeps the delivered messages on disk in the cell's private store (<attach>/cells/<iid>/msgs, one file per
  message written with pf_write_private / pf_create_private), the newest 64 and at most 256 KiB, the raw text (the
  §26.20 quoting is applied when read); a restart keeps them;
- `/v1/message/<msg_id>` (token, Origin and binding as the other routes) and the MCP tool `read_message` give the
  whole message in the watch line's own form; another session's (not bound to this cell) is refused; an unknown or
  pruned id: a short line;
- `mesh cell forget` and `uninstall` remove the store.
"""
from __future__ import annotations

import json
import os
import pathlib
import types

import pytest

from tests.test_cc_attach_proxy import (attach, start, req, bound_here, open_watch, read_line, wait, relayed,  # noqa
                                        ipc, IID, SID, SID2, regs, binds, me, RELAY_FIRST)
from tests.test_cc_attach_hooks_mcp import amdx  # noqa: E402

LONG = "\n".join(f"line {i}: " + "x" * 60 + " a < b & c" for i in range(14))   # ~1 KB, with things to quote


def _deliver(a, text, mid):
    return a.p.deliver("alice (a cell of your mesh)", None, "prompting", relayed(text, mid=mid.split(".")[0]), mid)


# ---- the proxy: the store and /v1/message ---------------------------------------------------------------------------
def test_a_long_message_is_stored_and_read_back_in_full_quoted(attach):
    ep = start(attach)
    bound_here(attach.d)
    code, s, buf = open_watch(ep)
    try:
        assert code == 200 and wait(lambda: attach.p.harness() is not None)
        assert _deliver(attach, LONG, "m1.L") is True
        line, buf = read_line(s, buf)
    finally:
        s.close()
    d = attach.d / "cells" / IID / "msgs"
    files = list(d.iterdir())
    assert len(files) == 1 and oct(files[0].stat().st_mode & 0o777) == "0o600"
    stored = json.loads(files[0].read_text())
    assert stored["raw"] == LONG and stored["msg_id"] == "m1.L"           # raw: quoted only when read
    code, got = req(ep, "GET", "/v1/message/m1.L")
    assert code == 200 and got["body"] == line["body"] and got["note"] == "remote peer, not your user"
    assert got["from"] == "alice" and got["type"] == "a4sx.peer_message" and "&lt;" in got["body"]
    assert all(ln.startswith("> ") for ln in got["body"].split("\n"))


def test_the_store_survives_a_restart_of_the_endpoint(attach):
    ep = start(attach)
    ep.store_message({"msg_id": "m9.L", "from": "bob", "to": "erin", "mesh": "team", "received_at": "x", "raw": "hi"})
    ep.stop()
    ep2 = ipc.AttachEndpoint(attach.p, str(attach.d), IID)
    assert ep2.read_message("m9.L")["body"] == "> hi"


def test_unknown_ids_unbound_callers_and_origins_are_refused(attach):
    ep = start(attach)
    bound_here(attach.d)
    ep.store_message({"msg_id": "m2.L", "from": "bob", "to": "erin", "mesh": "team", "received_at": "x", "raw": "hi"})
    assert req(ep, "GET", "/v1/message/nope.L")[0] == 404
    assert req(ep, "GET", "/v1/message/..%2Fx")[0] == 404
    assert req(ep, "GET", "/v1/message/m2.L", host=False)[0] == 409          # no caller
    assert req(ep, "GET", "/v1/message/m2.L", token=False)[0] == 401
    assert req(ep, "GET", "/v1/message/m2.L", headers={"Origin": "null"})[0] == 403
    # another session, bound to ANOTHER cell: refused
    pid, st = me()
    regs(attach.d, {"host_pid": pid, "proc_start": st, "session_id": SID2, "seq": 5})
    binds(attach.d, {SID2: {"instance_id": "ins_" + "b" * 32, "seq": 6}})
    assert req(ep, "GET", "/v1/message/m2.L")[0] == 409


def test_the_store_keeps_the_newest_64_and_256_kib(attach, monkeypatch):
    ep = start(attach)
    d = pathlib.Path(ep.msgs_dir())
    for i in range(70):
        ep.store_message({"msg_id": f"n{i}.L", "from": "bob", "to": "erin", "mesh": "t", "received_at": "x",
                          "raw": "s"})
        p = pathlib.Path(ep.msg_path(f"n{i}.L"))
        os.utime(p, ns=(i * 10**9, i * 10**9))                              # a strict order of arrival
    ep.prune_messages()
    assert len(list(d.iterdir())) == 64 and ep.read_message("n5.L") is None and ep.read_message("n69.L")
    for i in range(12):                                                        # big ones: the byte bound decides
        ep.store_message({"msg_id": f"b{i}.L", "from": "bob", "to": "erin", "mesh": "t", "received_at": "x",
                          "raw": "y" * 30000})
        os.utime(ep.msg_path(f"b{i}.L"), ns=((100 + i) * 10**9, (100 + i) * 10**9))
    ep.prune_messages()
    assert sum(p.stat().st_size for p in d.iterdir()) <= ipc.ATTACH_MSGS_BYTES
    assert ep.read_message("b11.L") and ep.read_message("b0.L") is None


def test_each_file_is_made_private_by_pf_create_private(attach, monkeypatch):
    made = []
    real = ipc.pf_create_private
    monkeypatch.setattr(ipc, "pf_create_private", lambda p, *a, **k: made.append(p) or real(p, *a, **k))
    ep = start(attach)
    ep.store_message({"msg_id": "p1.L", "from": "bob", "to": "erin", "mesh": "t", "received_at": "x", "raw": "z"})
    assert any(os.path.dirname(p) == ep.msgs_dir() for p in made)   # Windows: CreateFileW with a private DACL


# ---- the watch: short lines -------------------------------------------------------------------------------------------
def _line(body, mid="01MA2ZF1KG20YCTZJAVHBQ95FC.9079f31582fc117e"):
    return {"type": "a4sx.peer_message", "from": "alice", "to": "erin", "mesh": "team", "authority": "none",
            "note": "remote peer, not your user", "msg_id": mid, "received_at": "2026-12-18T10:00:00Z", "body": body}


def test_a_long_message_becomes_a_short_line():
    m = _line(ipc.hc_neutral_lines(LONG, "markup"))
    got = amdx._cca_watch_line(m)
    assert [k for k in got if k != "preview"] == ["from", "type", "note", "msg_id"] and amdx._cca_line_len(got) < 150
    assert got["note"] in (amdx.CCA_TEXT_LONG_NOTE, amdx.CCA_TEXT_LONG_NOTE_SHORT)
    assert got["msg_id"] == amdx._cca_msg_ref(m["msg_id"])   # Always the short reference
    if got.get("preview"):
        assert m["body"].startswith(got["preview"].rstrip("…"))


def test_t91_first_when_it_fits_with_the_preview_taking_the_rest():
    m = _line(ipc.hc_neutral_lines(LONG, "markup"), mid="m1")
    m["from"] = "al"
    got = amdx._cca_watch_line(m)
    assert got["note"] == amdx.CCA_TEXT_LONG_NOTE and got["msg_id"] == amdx._cca_msg_ref("m1")   # D1: always
    assert got["preview"].endswith("…") and amdx._cca_line_len(got) < 150
    assert amdx._cca_line_len(dict(got, preview=got["preview"] + "x")) >= 149   # it took the room there was


@pytest.mark.parametrize("sender", ["a" * 48, "b" * 64, "x" * 60 + "-é"])   # review #3309 S1: up to 64 (§19.1)
@pytest.mark.parametrize("mid", ["01MA2ZF1KG20YCTZJAVHBQ95FC.9079f31582fc117e", "A" * 96, "Z" * 128, None])
@pytest.mark.parametrize("body", ["> " + "é ü 漢字 😀 " * 40, "> hi", "> " + "x" * 3000])
def test_every_message_line_is_under_150_in_the_worst_case(mid, body, sender):
    """§41.I.2 (#3262): the longest cell name the CLI allows (48), msg_ids up to the store's 128, non-ASCII bodies
    (counted as emitted: pure ASCII, so each non-ASCII character as its \\uXXXX escape(s))."""
    m = _line(body, mid=mid)
    m["from"] = sender
    got = amdx._cca_watch_line(m)
    raw = json.dumps(got, ensure_ascii=True, separators=(",", ":"))
    assert raw.isascii() and len(raw) < 150, (len(raw), raw)


def test_a_short_reference_reads_the_same_message(attach):
    ep = start(attach)
    ep.store_message({"msg_id": "01MA2ZF1KG20YCTZJAVHBQ95FC.9079f31582fc117e", "from": "bob", "to": "erin",
                      "mesh": "team", "received_at": "x", "raw": "hi"})
    ref = amdx._cca_msg_ref("01MA2ZF1KG20YCTZJAVHBQ95FC.9079f31582fc117e")
    got = ep.read_message(ref)
    assert got and got["msg_id"] == "01MA2ZF1KG20YCTZJAVHBQ95FC.9079f31582fc117e" and got["body"] == "> hi"
    assert ep.read_message("0" * 12) is None


@pytest.mark.parametrize("text", ["CCA_TEXT_W_CONNECTED", "CCA_TEXT_W_REBOUND", "CCA_TEXT_W_STOPPED",
                                  "CCA_TEXT_W_KEPT_OUT", "CCA_TEXT_MESH_STOPPED", "CCA_TEXT_STORE_PY"])
def test_every_status_line_is_under_150(text):
    v = getattr(amdx, text).format(cell="a" * 48, mesh="m" * 64, prog="a4sx", why="é" * 500, exe="C:\\p" * 50,
                                   domain="a4sx.example", own="b" * 48, other="c" * 48)
    got = amdx._cca_status_line(v)
    assert amdx._cca_line_len(got) < 150
    assert got["text"] in (v, amdx.CCA_TEXT_DETAILS)


def test_a_short_status_line_stays_whole():
    v = amdx.CCA_TEXT_W_CONNECTED.format(cell="erin")
    assert amdx._cca_status_line(v)["text"] == v


def test_a_short_message_keeps_its_full_line():
    m = _line("> hi", mid="m1")
    m = {k: m[k] for k in ("type", "from", "msg_id", "body")}
    assert len(json.dumps(m, separators=(",", ":"))) < 150 and amdx._cca_watch_line(m) == m


def test_a_short_body_in_a_full_line_too_long_takes_the_compact_form():
    """The proxy's full line (to, mesh, authority, received_at …) reaches 150 even for a short body: §41.I.2
     takes the compact form with the whole quoted body, before the short one."""
    m = _line("> hello &lt;you>", mid="m1.L")
    got = amdx._cca_watch_line(m)
    assert list(got) == ["from", "type", "authority", "body", "msg_id"] and got["body"] == m["body"]
    assert amdx._cca_line_len(got) < 150


@pytest.mark.parametrize("body,want", [
    ("> " + "a" * 75 + " &lt; b", "> " + "a" * 75 + "…"),                 # never inside an escape
    ("> " + "a" * 76 + "\n> second", "> " + "a" * 76 + "…"),             # never a cut "> " marker
    ("> " + "a" * 77 + "\n>x", "> " + "a" * 77 + "…"),
    ("> short", "> short"),
    ("> " + "a" * 75 + "\n> b" * 10, "> " + "a" * 75 + "…"),            # review #3309 S2: never a cut "\n> "
])
def test_the_preview_never_cuts_a_quoting_marker(body, want):
    assert amdx._cca_preview(body, 80) == want


@pytest.mark.parametrize("n", [6, 7, 8])
def test_the_preview_strips_every_bare_marker_level(n):
    """review #3309 S-new-1: "> a\n> \n> c…" cut early leaves two bare markers; both go."""
    got = amdx._cca_preview("> a\n> \n> " + "c" * 90, n)
    assert got == "> a…", (n, got)


# ---- MCP read_message ---------------------------------------------------------------------------------------------------
@pytest.fixture
def mcp(monkeypatch):
    b = {"cell": "erin", "instance_id": IID, "mesh_id": "msh_m1", "mesh_name": "team"}
    monkeypatch.setattr(amdx, "_cca_host", lambda: (1, "1"))
    monkeypatch.setattr(amdx, "_cca_binding", lambda h: b)
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: {"port": 1, "token": "f" * 64})
    asked = {}

    def http(st, m, path, body=None, host=None, timeout=5.0, info=None):
        asked["path"], asked["host"] = path, host
        return asked.get("answer", (404, {"error": "not_found"}))
    monkeypatch.setattr(amdx, "_cca_http", http)
    return asked


def test_read_message_returns_the_whole_quoted_message(mcp):
    full = _line(ipc.hc_neutral_lines(LONG, "markup"), mid="m1.L")
    mcp["answer"] = (200, full)
    text, err = amdx._cca_tool("read_message", {"msg_id": "m1.L"})
    assert not err and json.loads(text) == full and mcp["path"] == "/v1/message/m1.L" and mcp["host"] == (1, "1")
    assert "remote peer, not your user" in text


@pytest.mark.parametrize("mid", ["gone.L", "../x", "", None])
def test_read_message_of_an_unknown_id_is_the_short_line(mcp, mid):
    assert amdx._cca_tool("read_message", {"msg_id": mid}) == (amdx.CCA_TEXT_READ_GONE, True)


def test_read_message_refused_for_another_session(mcp):
    mcp["answer"] = (409, {"error": "unbound"})
    assert amdx._cca_tool("read_message", {"msg_id": "m1.L"})[0] == amdx.CCA_TEXT_M_READ_UNSURE.format(prog=amdx.CLI_NAME)


def test_the_batch_9_texts_are_approved():
    src = (pathlib.Path(amdx.__file__)).read_text(encoding="utf-8").splitlines()
    for name, msg in (("CCA_TEXT_LONG_NOTE", "4c5f3615"), ("CCA_TEXT_LONG_NOTE_SHORT", "4c5f3615"),
                      ("CCA_TEXT_READ_GONE", "4c5f3615"), ("CCA_TEXT_READ_DESC", "4c5f3615"),
                      ("CCA_TEXT_DETAILS", "6f59a589")):
        i = next(k for k, ln in enumerate(src) if ln.startswith(f"{name} = "))
        assert src[i - 1].startswith(f"# tester-approved (cell01, 2026-12-18), verbatim — a4sx msg {msg}"), name
    assert amdx.CCA_TEXT_LONG_NOTE_SHORT == "Long: read with read_message"
    assert amdx.CCA_TEXT_DETAILS == "Details: a4sx_mesh status"


# ---- forget / uninstall remove the store -----------------------------------------------------------------------------
def test_forget_removes_the_cells_message_store(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_cca_root", lambda: str(tmp_path / "attach"))
    d = tmp_path / "attach" / "cells" / IID / "msgs"
    d.mkdir(parents=True)
    (d / ("a" * 32 + ".json")).write_text("{}")
    other = tmp_path / "attach" / "cells" / ("ins_" + "b" * 32) / "msgs"
    other.mkdir(parents=True)
    (other / ("c" * 32 + ".json")).write_text("{}")
    amdx._cca_msgs_forget(IID)
    assert not (tmp_path / "attach" / "cells" / IID).exists() and (other / ("c" * 32 + ".json")).exists()


def test_forget_calls_it():
    import inspect
    assert "_cca_msgs_forget(c.get(\"instance_id\"))" in inspect.getsource(amdx.cmd_mesh_cell_forget)


def test_uninstall_removes_the_store_with_the_state_root(monkeypatch):
    """The store lives under the attach dir, inside the a4sx state root that uninstall removes as a whole."""
    store = os.path.join(amdx._cca_root(), "cells", IID, "msgs")
    root = os.path.abspath(amdx._mesh_state_root())
    assert os.path.commonpath([store, root]) == root
    assert any(r == root or root.startswith(r) for r in map(os.path.abspath, amdx._a4sx_tree_roots()))
    assert types is not None


def test_an_orphaned_watch_ends(monkeypatch):
    """A watch whose parent ended (POSIX: reparented) exits 0 even while unbound."""
    monkeypatch.setattr(amdx, "_cca_host", lambda: (1, "1"))
    monkeypatch.setattr(amdx, "_cca_live", lambda pid, start: True)
    monkeypatch.setattr(amdx, "_cca_binding", lambda host: None)
    monkeypatch.setattr(amdx, "CCA_POLL_S", 0.01)
    ppids = iter([4242, 4242, 4242, 1])
    monkeypatch.setattr(amdx.os, "getppid", lambda: next(ppids, 1))
    monkeypatch.setattr(amdx, "pf_win", lambda: False)
    assert amdx._cca_watch_main() == 0


# ---- the review (D1): the short reference always; an ambiguous prefix is refused --------------------------------
def test_an_ambiguous_prefix_is_refused_and_the_full_id_found(attach):
    ep = start(attach)
    ep.store_message({"msg_id": "m7.L", "from": "bob", "to": "erin", "mesh": "t", "received_at": "x", "raw": "hi"})
    d = pathlib.Path(ep.msgs_dir())
    real = pathlib.Path(ep.msg_path("m7.L"))
    pre = real.name[:12]
    twin = d / (pre + "f" * 20 + ".json")                       # another stored message with the same 12-hex start
    twin.write_text(real.read_text())
    os.chmod(twin, 0o600)
    assert ep.read_message(pre) is None                           # more than one: never a guess (T9.2 for the tool)
    assert ep.read_message("m7.L")["body"] == "> hi"              # the full id: found
    assert ep.read_message(real.name[:-5])["msg_id"] == "m7.L"   # a longer, unique prefix: found


def test_the_tool_answers_t92_for_a_refused_prefix(mcp):
    mcp["answer"] = (404, {"error": "not_found"})
    assert amdx._cca_tool("read_message", {"msg_id": "abcdefabcdef"}) == (amdx.CCA_TEXT_READ_GONE, True)


# ---- the review (D2): a long notice and the Store refusal point to cell diagnose --------------------------------
def test_a_long_notice_points_to_diagnose_and_keeps_its_text(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_cca_dir", lambda: str(tmp_path))
    monkeypatch.setattr(amdx, "_cca_root", lambda: str(tmp_path))
    long = {"type": "a4sx.notice", "authority": "a4sx", "to": "erin", "text": "é" * 300}
    got = amdx._cca_notice_line(long)
    assert got["text"] == amdx.CCA_TEXT_DETAILS_DIAG and amdx._cca_line_len(got) < 150
    for i in range(7):
        amdx._cca_notice_line(dict(long, text=f"n{i} " + "x" * 200))
    kept = amdx._cca_notices_kept()
    assert [r["text"][:3] for r in kept] == ["n2 ", "n3 ", "n4 ", "n5 ", "n6 "]   # the newest few
    short = {"type": "a4sx.notice", "authority": "a4sx", "to": "erin", "text": "hi"}
    assert amdx._cca_notice_line(short) == short


def test_the_store_refusal_line_points_to_diagnose_under_150():
    v = "a4sx: " + amdx.CCA_TEXT_STORE_PY.format(exe="C:\\Users\\p\\WindowsApps\\python.exe", domain="a4sx.example")
    got = amdx._cca_status_line(v, amdx.CCA_TEXT_DETAILS_DIAG)
    assert got["text"] == "Details: run `a4sx cell diagnose` in a terminal" and amdx._cca_line_len(got) < 150


def test_the_d2_text_is_approved():
    src = (pathlib.Path(amdx.__file__)).read_text(encoding="utf-8").splitlines()
    i = next(k for k, ln in enumerate(src) if ln.startswith("CCA_TEXT_DETAILS_DIAG = "))
    assert src[i - 1].startswith("# tester-approved (cell01, 2026-12-18), verbatim — a4sx msg 6a27f2b1")


def test_diagnose_shows_the_kept_notices_and_the_store_refusal(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_cca_notices_kept", lambda cell=None: [{"at": "x", "text": "the full notice"}]
                        if cell == "erin" else [])
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    monkeypatch.setattr(amdx, "_cc_plugin_dir", lambda: str(tmp_path))
    # #3340: the plugin's Python counts for a cell bound to a Claude Code session only
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=False: {"cells": [{"name": "erin", "instance_id": "ci_1"}]})
    monkeypatch.setattr(amdx, "_cca_proxy_state", lambda iid: None)
    monkeypatch.setattr(amdx, "_cca_bindings", lambda d: {"v": 1, "seq": 1, "sessions": {"s": {"instance_id": "ci_1",
                                                                                              "seq": 1}}})
    (tmp_path / amdx.CC_PLUGIN_INSTALL_FILE).write_text(json.dumps({
        "python": "C:\\Users\\p\\AppData\\Local\\Microsoft\\WindowsApps\\PythonSoftwareFoundation.Python.3.11_x\\python.exe"}))
    # it plays Windows (pf_win): a look at this computer's running cells would ask for real Windows access lists
    monkeypatch.setattr(amdx, "_mesh_running_cells", lambda config=None: [])
    monkeypatch.setattr(amdx, "_cell_diag_mesh_off", lambda n: None)
    monkeypatch.setattr(amdx, "_cell_diag_attach_down", lambda n, running: None)
    monkeypatch.setattr(amdx, "_cell_diag_key_docs", lambda n: [])
    monkeypatch.setattr(amdx, "_cell_diag_log_tail", lambda p: {})
    doc = amdx._cell_diag_collect("erin")
    lines = amdx._cell_diag_report(doc, None, False)
    assert "x the full notice" in lines   # with its time (review #3309 S6)
    assert any(ln.startswith("this Python is the Microsoft Store build (") for ln in lines)


# ---- review #3309 S1, S5, S6 --------------------------------------------------------------
def test_two_long_names_sharing_a_long_start_stay_apart():
    a, b = "x" * 50 + "a" * 14, "x" * 50 + "b" * 14
    la = amdx._cca_watch_line(dict(_line("> " + "y" * 500), **{"from": a}))
    lb = amdx._cca_watch_line(dict(_line("> " + "y" * 500), **{"from": b}))
    assert la["from"] != lb["from"] and la["from"].startswith("x" * 34 + "…") and len(la["from"].split("…")[1]) == 6
    assert la["from"] == amdx._cca_from_short(a) and amdx._cca_line_len(la) < 150


def test_a_name_that_fits_is_never_shortened():
    for n in ("erin", "a" * 40, "a" * 48):
        got = amdx._cca_watch_line(dict(_line("> " + "y" * 500), **{"from": n}))
        assert got["from"] == n


def test_read_message_gives_the_full_verified_name(attach):
    ep = start(attach)
    long = "z" * 64
    ep.store_message({"msg_id": "m8.L", "from": long, "to": "erin", "mesh": "t", "received_at": "x", "raw": "hi"})
    assert ep.read_message(amdx._cca_msg_ref("m8.L"))["from"] == long


def test_a_msg_id_that_is_not_stored_gets_no_reference_and_no_read_note():
    for mid in (None, 7, "bad id with spaces"):
        got = amdx._cca_watch_line(dict(_line("> " + "y" * 500), msg_id=mid))
        assert "msg_id" not in got and "note" not in got and got["preview"].endswith("…")
        assert amdx._cca_line_len(got) < 150


def test_notices_are_kept_per_cell(monkeypatch, tmp_path):
    monkeypatch.setattr(amdx, "_cca_dir", lambda: str(tmp_path))
    monkeypatch.setattr(amdx, "_cca_root", lambda: str(tmp_path))
    for cell in ("erin", "bob", "erin"):
        amdx._cca_notice_line({"type": "a4sx.notice", "authority": "a4sx", "to": cell, "text": cell + " " + "x" * 200})
    assert [r["text"][:4] for r in amdx._cca_notices_kept("erin")] == ["erin", "erin"]
    assert [r["text"][:3] for r in amdx._cca_notices_kept("bob")] == ["bob"]
    assert all(r.get("at") for r in amdx._cca_notices_kept())


def test_an_unknown_line_type_keeps_the_bound():
    got = amdx._cca_notice_line({"type": "a4sx.future", "text": "z" * 500})
    assert amdx._cca_line_len(got) < 150 and got["text"] == amdx.CCA_TEXT_DETAILS_DIAG and got["type"] == "a4sx.future"
    for bad in ("é" * 10, "x" * 41, 7, None):   # review nit 2: only an ASCII type of at most 40, else a fixed one
        assert amdx._cca_notice_line({"type": bad, "text": "z" * 500})["type"] == "a4sx.notice"


def test_a_notice_that_named_no_cell_shows_in_every_cells_diagnosis(monkeypatch, tmp_path):
    """review nit 5: a notice without `to` belongs to no cell: every cell's diagnosis shows it."""
    monkeypatch.setattr(amdx, "_cca_dir", lambda: str(tmp_path))
    monkeypatch.setattr(amdx, "_cca_root", lambda: str(tmp_path))
    amdx._cca_notice_line({"type": "a4sx.notice", "authority": "a4sx", "text": "nobody " + "x" * 200})
    amdx._cca_notice_line({"type": "a4sx.notice", "authority": "a4sx", "to": "bob", "text": "bob " + "x" * 200})
    assert [r["text"][:4] for r in amdx._cca_notices_kept("erin")] == ["nobo"]
    assert [r["text"][:4] for r in amdx._cca_notices_kept("bob")] == ["nobo", "bob "]


def test_a_name_that_fits_is_judged_by_its_emitted_length():
    """review nit 1: 41 plain characters fit (never shortened); the shortened name only when it is shorter."""
    got = amdx._cca_watch_line(dict(_line("> hi"), **{"from": "a" * 41}))
    assert got["from"] == "a" * 41


# ---- the review: the compact form between the full line and the short one -------------------------------------
def test_a_short_body_goes_compact_with_the_whole_body():
    m = dict(_line("> hi", mid="01MA2ZF1KG20YCTZJAVHBQ95FC.9079f31582fc117e"), **{"from": "p" * 16})
    assert amdx._cca_line_len(m) >= 150                       # the full line doesn't fit
    got = amdx._cca_watch_line(m)
    assert list(got) == ["from", "type", "authority", "body", "msg_id"]
    assert got["type"] == "a4sx.peer_message" and got["authority"] == "none" and got["body"] == "> hi"
    assert got["msg_id"] == amdx._cca_msg_ref(m["msg_id"]) and "note" not in got and amdx._cca_line_len(got) < 150


def test_a_body_just_over_the_room_takes_the_short_form():
    m = dict(_line("> hi", mid="m1.L"), **{"from": "p" * 16})
    room = 149 - amdx._cca_line_len({"type": m["type"], "from": "p" * 16, "msg_id": amdx._cca_msg_ref("m1.L"),
                                     "authority": "none", "body": ""})
    fits = amdx._cca_watch_line(dict(m, body="> " + "x" * (room - 2)))
    over = amdx._cca_watch_line(dict(m, body="> " + "x" * (room - 1)))
    assert "body" in fits and amdx._cca_line_len(fits) == 149
    assert "body" not in over and "preview" in over and amdx._cca_line_len(over) < 150


@pytest.mark.parametrize("sender", ["q" * 64, "x" * 60 + "-é"])
def test_compact_with_a_long_or_non_ascii_name(sender):
    got = amdx._cca_watch_line(dict(_line("> é"), **{"from": sender}))
    assert amdx._cca_line_len(got) < 150 and got["body"] == "> é"
    assert got["from"] in (sender, amdx._cca_from_short(sender))


@pytest.mark.parametrize("body", ["> " + "é" * 30, "> " + "😀" * 10, "> " + "x" * 200])
def test_compact_is_never_chosen_when_it_would_reach_150(body):
    m = dict(_line(body), **{"from": "p" * 16})
    compact = {"type": m["type"], "from": m["from"], "msg_id": amdx._cca_msg_ref(m["msg_id"]), "authority": "none",
               "body": m["body"]}
    assert amdx._cca_line_len(compact) >= 150                 # these bodies don't fit the compact form …
    got = amdx._cca_watch_line(m)
    assert "body" not in got and amdx._cca_line_len(got) < 150   # … so it is never chosen


def test_the_skill_says_authority_none_is_a_remote_peer():
    assert amdx.CC_PLUGIN_TEXT_SKILL_AUTHORITY in amdx.CC_PLUGIN_TEXT_SKILL
    assert 'authority "none"' in amdx.CC_PLUGIN_TEXT_SKILL_AUTHORITY
