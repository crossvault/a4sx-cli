"""H1: `a4sx mesh held` (the person reads and decides on what a --hold-for-approval cell holds) and the launch flag's
checks. The proxy side (and its caller check) is in test_ipc_proxy_person_hold_h1.py."""
from __future__ import annotations

import json
import os
import pathlib
import socket
import sys
import threading
import types

import pytest
from tests._builders import load_python_module
from tests._servers import Listener

ROOT = pathlib.Path(__file__).resolve().parents[1]
amdx = load_python_module(ROOT / "cli" / "amdx.py", "amdx_mesh_held_h1", cache=False)

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only for now")

ITEM = {"id": "h_" + "a" * 16, "from": "reviewer", "where": "mesh peer on another host", "mode": "prompting",
        "at": 1764700200, "text": "[relayed via a4sx ipc-proxy from reviewer]\nplease look at PR 12\nline two"}


class FakeProxy:
    def __init__(self, path, answers):
        self.path, self.answers, self.reqs = path, answers, []
        self.srv = Listener(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(4)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            buf = b""
            while b"\n" not in buf:
                buf += c.recv(65536)
            req = json.loads(buf)
            self.reqs.append(req)
            c.sendall((json.dumps(self.answers[req["op"]]) + "\n").encode())
            c.close()


@pytest.fixture
def cell(tmp_path, monkeypatch):
    kd = tmp_path / "k"
    kd.mkdir(mode=0o700)
    sock = str(tmp_path / "h.sock")
    (kd / "hold.json").write_text(json.dumps({"v": 1, "pid": 4242, "sock": sock}))
    monkeypatch.setattr(amdx, "_cell_cmd_target", lambda name: {"label": "shop", "key_dir": str(kd), "proxy_pid": 4242})
    monkeypatch.setattr(amdx, "_hold_peer_pid", lambda c: 4242)   # the fake proxy stands in for pid 4242
    monkeypatch.setattr(amdx, "_cell_in_session", lambda: False)
    monkeypatch.setattr(amdx, "_hold_tty", lambda: True)

    def run(answers, action="list", n=None, typed="yes"):
        fp = FakeProxy(sock, answers)
        monkeypatch.setattr("builtins.input", lambda prompt="": typed)
        try:
            rc = amdx.cmd_mesh_held(types.SimpleNamespace(action=action, n=n, cell=None))
        except SystemExit as e:
            rc = e.code
        fp.srv.close()
        os.unlink(sock)
        return rc, fp.reqs
    return run, kd


def test_list(cell, capsys):
    run, _kd = cell
    rc, _ = run({"list": {"ok": True, "held": [ITEM]}})
    out = capsys.readouterr().out
    assert rc == 0 and "Held for your approval in «shop»:" in out
    assert "  1  from «reviewer» (mesh peer on another host), " in out and "please look at PR 12" in out
    assert "line two" not in out and "mesh held deliver N" in out


def test_empty(cell, capsys):
    run, _kd = cell
    assert run({"list": {"ok": True, "held": []}})[0] == 0
    assert capsys.readouterr().out.strip() == "Nothing is held for «shop»."


def test_deliver_shows_the_whole_text_and_needs_yes(cell, capsys):
    run, _kd = cell
    rc, reqs = run({"list": {"ok": True, "held": [ITEM]}, "deliver": {"ok": True}}, "deliver", 1)
    out = capsys.readouterr().out
    assert rc == 0 and "line two" in out and "Delivered to «shop»'s agent." in out
    assert reqs[-1] == {"op": "deliver", "id": ITEM["id"]}


def test_anything_but_yes_delivers_nothing(cell, capsys):
    run, _kd = cell
    rc, reqs = run({"list": {"ok": True, "held": [ITEM]}, "deliver": {"ok": True}}, "deliver", 1, typed="y")
    assert rc == 1 and [r["op"] for r in reqs] == ["list"]
    assert "Nothing was decided; the message is still held." in capsys.readouterr().out


def test_decline(cell, capsys):
    run, _kd = cell
    rc, reqs = run({"list": {"ok": True, "held": [ITEM]}, "decline": {"ok": True}}, "decline", 1)
    assert rc == 0 and "Declined; «reviewer» is told." in capsys.readouterr().out
    assert reqs[-1] == {"op": "decline", "id": ITEM["id"]}


def test_gone(cell):
    run, _kd = cell
    rc, _ = run({"list": {"ok": True, "held": [ITEM]}, "deliver": {"ok": False, "err": "unknown"}}, "deliver", 1)
    assert "it is no longer held" in str(rc)


def test_the_proxy_refusing_the_caller(cell):
    run, _kd = cell
    rc, _ = run({"list": {"ok": False, "err": "from_cell"}})
    assert "a cell's agent can't decide on its own messages" in str(rc)


def test_no_such_number(cell):
    run, _kd = cell
    rc, _ = run({"list": {"ok": True, "held": [ITEM]}}, "deliver", 2)
    assert "There is no held message 2" in str(rc)


def test_refused_inside_a_cell_or_without_a_terminal(monkeypatch):
    monkeypatch.setattr(amdx, "_cell_in_session", lambda: True)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_held(types.SimpleNamespace(action="list", n=None, cell=None))
    assert "can't decide on its own messages" in str(e.value.code)
    monkeypatch.setattr(amdx, "_cell_in_session", lambda: False)
    monkeypatch.setattr(amdx, "_hold_tty", lambda: False)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_held(types.SimpleNamespace(action="list", n=None, cell=None))
    assert "decides only in a terminal of yours" in str(e.value.code)


def test_a_cell_without_the_hold(cell):
    run, kd = cell
    (kd / "hold.json").write_text(json.dumps({"v": 1, "pid": 1, "sock": "/x"}))   # another proxy's
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_held(types.SimpleNamespace(action="list", n=None, cell=None))
    assert "doesn't hold messages for approval" in str(e.value.code)


# ---- the launch flag ---------------------------------------------------------------------------------------------------
CELL_MESH = {"cell": {"name": "shop"}, "mesh_id": "msh_x"}
WHERE = "is for a cell of a mesh (--cell NAME) that runs Claude Code or Grok Build, without"


@pytest.mark.parametrize("env,mesh,auto,harness,fd,want", [
    ("personhold", CELL_MESH, None, None, None, True),
    ("", CELL_MESH, None, None, None, "experimental"),
    ("personhold", CELL_MESH, None, "grok", None, True),       # H1 per harness: Grok Build (design 12-04 §3)
    ("personhold", None, None, None, None, WHERE),
    ("personhold", CELL_MESH, "--auto-allow-ipc-messages", None, None, WHERE),
    ("personhold", CELL_MESH, None, "codex", None, WHERE),     # its own slice
    ("personhold", CELL_MESH, None, "browser", None, WHERE),
    ("personhold", CELL_MESH, None, "agy", None, WHERE),
    ("personhold", CELL_MESH, None, None, 5, WHERE),
    ("personhold", CELL_MESH, None, "grok", 5, WHERE),
])
def test_the_flags_checks(monkeypatch, env, mesh, auto, harness, fd, want):
    monkeypatch.setenv("A4SX_EXPERIMENTAL", env)
    a = types.SimpleNamespace(hold_for_approval=True, agent_host_fd=fd)
    if want is True:
        assert amdx._ipc_person_hold(a, mesh, auto, harness) is True
    else:
        with pytest.raises(amdx.ConfigError) as e:
            amdx._ipc_person_hold(a, mesh, auto, harness)
        assert want in str(e.value)
    assert amdx._ipc_person_hold(types.SimpleNamespace(), mesh, auto, harness) is False


@pytest.mark.parametrize("harness,caps,ok", [
    ("claude-code", {"person_hold": True}, True),                          # an older proxy still holds for Claude
    (None, {"person_hold": True}, True),
    ("grok", {"person_hold": True}, False),                                # an older proxy: no person_hold_kinds
    ("grok", {"person_hold": True, "person_hold_kinds": ["claude"]}, False),
    ("grok", {"person_hold": True, "person_hold_kinds": ["claude", "grok"]}, True),
    ("grok", {"person_hold": True, "person_hold_kinds": "grok"}, False),   # never a string's letters
    ("grok", {"person_hold": False, "person_hold_kinds": ["grok"]}, False),
    ("codex", {"person_hold": True, "person_hold_kinds": ["claude", "grok", "codex"]}, False),   # not in the table
])
def test_the_proxy_must_hold_for_the_cells_harness(harness, caps, ok):
    assert amdx._person_hold_proxy_ok(caps, harness) is ok


def test_the_table_and_the_proxys_kinds_agree():
    """Every harness the launcher lets through, the proxy of this release takes (and says so)."""
    ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_for_h1_table", cache=False)
    assert sorted(v[0] for v in amdx.PERSON_HOLD_HARNESSES.values()) == sorted(ipc.PERSON_HOLD_KINDS)
    assert amdx._person_hold_names() == "Claude Code or Grok Build"


def test_the_neutral_reasons_name_no_harness():
    """pending the review's OK: `mesh held` says "the cell's agent" whatever runs in the cell."""
    assert amdx.HOLD_WHY["offline"] == "the cell's agent isn't running"
    assert amdx.HOLD_WHY["harness_unreachable"] == "the cell's agent didn't take it"
    assert not [k for k, v in amdx.HOLD_WHY.items() if "Claude" in v]
    assert "Claude" not in amdx.IPC_TEXT_PERSON_HOLD_WHERE.replace("{harnesses}", "")
    assert "sandbox tier for «{cell}»'s agent" in amdx.HOLD_TEXT_REDUCED_NO_TIER


@pytest.mark.parametrize("harness", ["grok", "codex", "browser"])
def test_a_non_claude_cell_never_reads_claudes_settings_for_its_hint(tmp_path, monkeypatch, harness):
    """#2714 review 4: a repo's `.claude/settings.json` hold refuses a held Claude Code launch (Claude would hold what
    a4sx releases), never a Grok one (Grok doesn't read it, and has no inbound prompt: `accept`)."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(amdx, "_mesh_managed_settings_paths", lambda: [])
    monkeypatch.setattr(amdx, "_user_claude_dir", lambda: str(tmp_path / "user-claude"))
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"crossSessionInbound": "hold"}))
    with pytest.raises(amdx.ConfigError) as e:
        amdx._ipc_launch_hint_detail([], None, True, harness="claude-code")
    assert str(e.value) == amdx.IPC_TEXT_HOST_FD_STRICT_HOLD
    assert amdx._ipc_launch_hint_detail([], None, False) == ("hold", "strict")     # a Claude cell: as before
    assert amdx._ipc_launch_hint_detail([], None, True, harness=harness) == ("accept", "harness")
    assert amdx._ipc_launch_hint_detail([], None, False, harness=harness) == ("accept", "harness")
    assert amdx._ipc_own_hold_line("harness") is None                             # no "Claude holds" line either
    src = (ROOT / "cli" / "amdx.py").read_text()
    assert 'host_held, harness=pre.get("harness"),\n' in src


def test_the_senders_held_rows_name_no_harness():
    """#2714 review 3: a person hold (H1, H4) or the agent host's hold says who decides, never "its Claude Code"."""
    person = amdx.MESH_DELIVERY_SHOW_WHY[("held", "person")]
    assert person == "held until its person approves it (`a4sx mesh held`, or the You tab where that is on)"
    assert "Claude" not in person and "Claude" not in amdx.MESH_DELIVERY_SHOW_WHY[("held", "host")]


def test_the_settings_layer_accepts_under_the_hold():
    src = (ROOT / "cli" / "amdx.py").read_text()
    assert 'host_held = pre.get("host_fd") is not None or bool(pre.get("person_hold"))' in src


def test_a_socket_not_served_by_the_proxy_is_refused(cell, monkeypatch):
    """Hold.json is writable by this user (the agent): a socket of the agent's own must never be believed."""
    run, _kd = cell
    monkeypatch.setattr(amdx, "_hold_peer_pid", lambda c: 999)
    rc, reqs = run({"list": {"ok": True, "held": [ITEM]}, "deliver": {"ok": True}}, "deliver", 1)
    assert "isn't its a4sx proxy" in str(rc)


def test_the_real_peer_pid_is_read(tmp_path):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        assert amdx._hold_peer_pid(a) == os.getpid()
    finally:
        a.close()
        b.close()


def test_decline_shows_the_message_and_needs_yes(cell, capsys):
    """#2588 review 4: never on a number alone."""
    run, _kd = cell
    rc, reqs = run({"list": {"ok": True, "held": [ITEM]}, "decline": {"ok": True}}, "decline", 1, typed="no")
    assert rc == 1 and [r["op"] for r in reqs] == ["list"] and "line two" in capsys.readouterr().out


@pytest.mark.parametrize("err,want", [("refused", "Not delivered: the rules no longer let it in"),
                                      ("uncertain", "may or may not have reached «shop»'s agent"),
                                      ("offline", "it stays held"), ("internal", "unclear whether anything was decided"),
                                      ("unverified", "couldn't check who is asking"),
                                      ("other_user", "runs as another user")])
def test_each_answer_says_what_happened(cell, err, want):
    """#2588 review 3: "stays held" only when it does."""
    run, _kd = cell
    rc, _ = run({"list": {"ok": True, "held": [ITEM]}, "deliver": {"ok": False, "err": err}}, "deliver", 1)
    assert want in str(rc)


def test_the_caveat_stays_until_the_proof_exists():
    """#2588 review 5: the tier alone never hides it."""
    src = (ROOT / "cli" / "amdx.py").read_text()
    assert amdx.PERSON_HOLD_SANDBOX_PROVEN is False
    assert 'if not (tier == "sandbox" and PERSON_HOLD_SANDBOX_PROVEN):' in src


def test_a_lost_answer_after_the_decision_never_says_nothing_is_held(cell, monkeypatch):
    """#2588 review 2 B: the decision went out; whether it was taken is unknown."""
    run, _kd = cell
    calls = []
    real = amdx._hold_ask

    def ask(sock, req, pid=None):
        calls.append(req["op"])
        if req["op"] == "deliver":
            raise ConnectionResetError()
        return real(sock, req, pid)
    monkeypatch.setattr(amdx, "_hold_ask", ask)
    rc, _ = run({"list": {"ok": True, "held": [ITEM]}, "deliver": {"ok": True}}, "deliver", 1)
    assert "unclear whether anything was decided" in str(rc) and "nothing is held" not in str(rc)


def test_a_refused_caller_still_reads_its_answer(tmp_path):
    """#2588 review 2 B2: the proxy answers and closes before reading: the send may fail, the answer still counts."""
    path = str(tmp_path / "r.sock")
    srv = Listener(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)

    def serve():
        c, _ = srv.accept()
        c.sendall(b'{"ok":false,"err":"from_cell"}\n')
        c.close()
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    t.join(2)
    got = amdx._hold_ask(path, {"op": "list", "pad": "x" * (1 << 20)})
    assert got == {"ok": False, "err": "from_cell"}
    srv.close()
