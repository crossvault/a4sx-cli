"""`a4sx cell diagnose` (CLI 0.38.0, 2026-11-18): a cell checks its own mesh delivery problems, read-only.

Inside a cell the key root and the agents' state are read-denied and the a4sx credentials are scrubbed, so the
launcher writes a redacted snapshot into the cell's overlay; the cell's CLI reads only that. Covered here: the
diagnostics run with the harness markers set and the credential variables scrubbed; nothing token- or key-shaped,
no address and no content reaches any output; writes stay refused; the launch line names the command.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import time
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLI = ROOT / "cli" / "amdx.py"
MESH = "msh_diag0001"
ME = "ins_" + "a" * 32
PARSER = "ins_" + "b" * 32
OTHER = "ins_" + "c" * 32
STRANGER = "ins_" + "d" * 32
# what must never show up anywhere: a JWT, an API key, a GitHub token, a private key, a long key-like run, an address,
# a message body
JWT = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLXZhbHVl"
SECRETS = (JWT, "sk-ant-api03-SECRETSECRETSECRET", "ghp_" + "Z" * 36, "-----BEGIN PRIVATE KEY-----",
           "Q" * 48, "203.0.113.9", "2001:db8::7", "secret body text")


def _load():
    return load_python_module(CLI, "amdx_cell_diagnose", cache=False)


@pytest.fixture(scope="module")
def amdx():
    return _load()


def _private(p: pathlib.Path, text: str):
    p.write_text(text)
    os.chmod(p, 0o600)


@pytest.fixture
def host(tmp_path, monkeypatch, amdx):
    """A host with one running cell «the review» of mesh MESH: its key dir (peers.json, deliveries.json), its proxy.log."""
    state = tmp_path / "state"
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    for k in ("A4SX_HARNESS", "A4SX_MESH_SESSION", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CONFIG_DIR"):
        monkeypatch.delenv(k, raising=False)
    keys = state / "a4sx" / "keys"
    d = keys / "cell01" / "mesh" / MESH
    d.mkdir(parents=True)
    for p in (state / "a4sx", keys, keys / "cell01", keys / "cell01" / "mesh", d):
        os.chmod(p, 0o700)
    now = int(time.time())
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    _private(d / "peers.json", json.dumps({
        "v": 1, "mesh_id": MESH, "instance_id": ME, "at": ts, "traffic": "open", "policy_mode": "grants",
        "rules": "ok", "publish": {"published": True, "error": None, "endpoints": 1, "token": JWT, "addr": "203.0.113.9"},
        "peers": [{"instance_id": PARSER, "aid": "A" * 44, "name": "peer-parser", "lan": False, "path": "relay"},
                  {"instance_id": OTHER, "aid": "B" * 44, "name": "coordinator", "lan": False},
                  {"instance_id": STRANGER, "aid": "C" * 44, "name": "someone-elses-cell", "lan": False}]}))
    rows = [{"at": now - 60, "dir": "out", "peer": "peer-parser", "peer_id": PARSER, "msg_id": "01JA0000.abcd",
             "status": "held", "reason": "mode_mismatch"},
            {"at": now - 50, "dir": "out", "peer": "coordinator", "peer_id": OTHER, "msg_id": "01JB0000.abcd",
             "status": "refused", "reason": "not_granted"},
            {"at": now - 40, "dir": "in", "peer": "peer-parser", "peer_id": PARSER, "msg_id": JWT,
             "status": "inbox", "body": "secret body text"}]
    _private(d / "deliveries.json", json.dumps({"v": 1, "mesh_id": MESH, "instance_id": ME, "agent": "cell01",
                                                "at": ts, "rows": rows}))
    st = state / "a4sx" / "agents" / "cell01" / "state"
    st.mkdir(parents=True)
    _private(st / "proxy.log", json.dumps({"t": now - 3600, "ev": "drop", "reason": "before_this_launch"}) + "\n")
    ov = state / "a4sx" / "harness" / "cell01" / "claude"
    ov.mkdir(parents=True)
    return types.SimpleNamespace(state=state, keys=keys, kd=d, log=st / "proxy.log", ov=ov, now=now)


def _log(h, *events):
    with open(h.log, "a") as f:
        for e in events:
            f.write(json.dumps({"t": h.now, "proxy": "p1", **e}) + "\n")


LAUNCH = {"cell": "cell01", "mesh_id": MESH, "mesh_name": "testmesh", "tier": "sandbox", "inbound_hint": "bypass",
          "launch_mode": {"permission_bypass": True, "auto_allow_ipc": False}}


def _snapshot(amdx, h, launch=LAUNCH):
    """The launcher's tick, as `a4sx launch` runs it beside the cell: started, then this launch's proxy events."""
    tick = amdx._cell_diag_tick(str(h.ov), "cell01", dict(launch), {})
    _log(h, {"ev": "access_rules", "mode": "grants", "ok": True, "policy_rev": 7, "peers": 3},
         {"ev": "nack_local", "reason": "offline", "name": "coordinator", "msg_id": "01JC0000.abcd"},
         {"ev": "dial_failed", "peer": PARSER, "code": "ConnectionRefusedError", "reach": "203.0.113.9"},
         {"ev": "relay_declined", "peer": "203.0.113.9"},
         {"ev": "mint_failed", "code": JWT},
         {"ev": "mesh_link_refused", "peer": "2001:db8::7", "code": "gate_refused", "reason": "not_granted"},
         {"ev": "link_tx", "peer": PARSER, "body": "secret body text"},
         {"ev": "drop", "reason": "sk-ant-api03-SECRETSECRETSECRET", "name": "x"})
    tick()
    return json.loads((h.ov / "a4sx-diagnose.json").read_text())


def _cell_env(h, tmp_path):
    """The environment a cell's Bash tool runs in: the harness markers, its overlay, no a4sx credential."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("A4SX_", "AMDX_"))}
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env.update({"HOME": str(home), "XDG_STATE_HOME": str(h.state), "XDG_CONFIG_HOME": str(home / ".config"),
                "A4SX_HARNESS": "1", "A4SX_MESH_SESSION": "1", "CLAUDECODE": "1", "CLAUDE_CODE_ENTRYPOINT": "cli",
                "CLAUDE_CONFIG_DIR": str(h.ov)})
    return env


def _deny_like_the_sandbox(h, tmp_path):
    """The cell can't read the key root or the agents' state: move them out of reach (the test runs as root, where a
    chmod wouldn't stop it). The snapshot in the overlay is all that is left."""
    away = tmp_path / "out-of-reach"
    away.mkdir()
    os.rename(h.keys, away / "keys")
    os.rename(h.state / "a4sx" / "agents", away / "agents")


def _run(env, *args):
    """The CLI as a cell runs it: the command `a4sx` (a link named so; the file is amdx.py)."""
    bindir = pathlib.Path(env["HOME"]) / "bin"
    bindir.mkdir(exist_ok=True)
    exe = bindir / "a4sx.py"
    if not exe.exists():
        os.symlink(CLI, exe)
    return subprocess.run([sys.executable, str(exe), *args], env=env, capture_output=True, text=True, timeout=60,
                          cwd=env["HOME"])


def _no_secret(*texts):
    for t in texts:
        for s in SECRETS:
            assert s not in t, s


# ---- the launcher's snapshot -------------------------------------------------------------------------------------------
def test_the_snapshot_holds_ids_names_and_codes_only(amdx, host):
    doc = _snapshot(amdx, host)
    raw = (host.ov / "a4sx-diagnose.json").read_text()
    _no_secret(raw)
    assert oct(os.stat(host.ov / "a4sx-diagnose.json").st_mode & 0o777) == "0o600"
    m = doc["meshes"][0]
    assert m["mesh_id"] == MESH and m["instance_id"] == ME and m["traffic_legacy"] == "open" and "traffic" not in m and m["rules"] == "ok"
    # only the sessions this cell has a link or messages with; the rest is a count
    assert {p["name"] for p in m["peers"]} == {"peer-parser", "coordinator"} and m["other_sessions"] == 1
    assert "someone-elses-cell" not in raw and STRANGER not in raw and "A" * 44 not in raw
    assert "body" not in raw and set(m["publish"]) == {"published", "endpoints"}
    assert doc["rules"]["policy_rev"] == 7
    evs = [e["ev"] for e in doc["errors"]]
    assert "before_this_launch" not in raw and "link_tx" not in evs           # this launch's errors only
    assert {"nack_local", "dial_failed", "relay_declined", "mint_failed", "mesh_link_refused", "drop"} <= set(evs)
    assert next(e for e in doc["errors"] if e["ev"] == "relay_declined").get("peer") is None
    assert next(e for e in doc["errors"] if e["ev"] == "mint_failed").get("code") is None
    assert doc["launch"]["inbound_hint"] == "bypass" and doc["launch"]["tier"] == "sandbox"


def test_the_tick_rewrites_only_on_change_and_never_raises(amdx, host, monkeypatch):
    tick = amdx._cell_diag_tick(str(host.ov), "cell01", dict(LAUNCH), {})
    tick()
    p = host.ov / "a4sx-diagnose.json"
    first = p.stat().st_mtime_ns
    tick()                                                                  # throttled
    assert p.stat().st_mtime_ns == first
    monkeypatch.setattr(amdx, "_cell_diag_collect", lambda *a, **k: 1 / 0)
    monkeypatch.setattr(amdx, "CELL_DIAG_EVERY_S", 0)
    tick()                                                                  # a failure never reaches the session


def test_the_snapshot_file_is_write_denied_to_the_cell(amdx):
    assert amdx.CELL_DIAG_FILE in amdx.IPC_OVERLAY_GUARDED


# ---- inside the cell: harness markers set, credentials scrubbed, key root and state out of reach -------------------
def test_cell_diagnose_runs_inside_the_cell_from_the_snapshot(amdx, host, tmp_path):
    _snapshot(amdx, host)
    _deny_like_the_sandbox(host, tmp_path)
    env = _cell_env(host, tmp_path)
    r = _run(env, "cell", "diagnose")
    assert r.returncode == 0, r.stderr
    out = r.stdout
    _no_secret(out, r.stderr)
    assert "read-only: nothing was sent or changed" in out
    assert "cell «cell01» in the mesh «testmesh»; a4sx 1.1.2, isolation sandbox" in out
    assert "access rules: grants, verified (rules revision 7)" in out
    assert f"«peer-parser» ({PARSER[4:12]}): relay" in out and f"«coordinator» ({OTHER[4:12]}): no link" in out \
        and "1 other sessions" in out   # #2226: with their short ids
    assert "HOLDS mesh messages for its person's approval" in out
    assert "what needs your person (a cell can't change these):" in out
    assert "`a4sx launch --cell cell01 --auto-allow-ipc-messages`" in out
    assert "`a4sx mesh policy testmesh --explain cell01 coordinator`" in out
    assert "nack_local name=coordinator msg_id=01JC0000.abcd reason=offline" in out
    r = _run(env, "cell", "diagnose", "coordinator")
    assert r.returncode == 0 and "peer-parser" not in r.stdout and "«coordinator» has no link" in r.stdout
    r = _run(env, "cell", "diagnose", "--json")
    assert r.returncode == 0 and json.loads(r.stdout)["diagnosis"]["agent"] == "cell01"
    _no_secret(r.stdout)


def test_mesh_deliveries_runs_inside_the_cell_from_the_snapshot(amdx, host, tmp_path):
    _snapshot(amdx, host)
    _deny_like_the_sandbox(host, tmp_path)
    env = _cell_env(host, tmp_path)
    r = _run(env, "mesh", "deliveries", "peer-parser")
    assert r.returncode == 0, r.stderr
    assert "cell cell01 ↔ peer-parser" in r.stdout and "held by the receiving cell" in r.stdout
    _no_secret(r.stdout, r.stderr)
    assert _run(env, "mesh", "deliveries", "peer-parser@testmesh").returncode == 0
    r = _run(env, "mesh", "deliveries", "nobody")
    assert r.returncode == 1 and "in this cell's diagnosis" in r.stderr and "`a4sx cell diagnose`" in r.stderr


def test_without_a_snapshot_the_cell_is_told_what_its_person_does(host, tmp_path):
    env = _cell_env(host, tmp_path)
    r = _run(env, "cell", "diagnose")
    assert r.returncode == 1
    assert "no diagnosis of this cell yet" in r.stderr and "`a4sx update` and restart this cell" in r.stderr


def test_a_stale_snapshot_says_so(amdx, host, tmp_path):
    _snapshot(amdx, host)
    p = host.ov / "a4sx-diagnose.json"
    doc = json.loads(p.read_text())
    doc["at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 900))
    p.write_text(json.dumps(doc))
    r = _run(_cell_env(host, tmp_path), "cell", "diagnose")
    assert r.returncode == 0 and "stopped writing it" in r.stdout


def test_a_session_that_isnt_a_cell_overlay_reads_nothing(host, tmp_path):
    env = _cell_env(host, tmp_path)
    env["CLAUDE_CONFIG_DIR"] = str(tmp_path)                                 # not a4sx's overlay of a cell
    r = _run(env, "cell", "diagnose")
    assert r.returncode == 1 and "this session isn't an a4sx cell" in r.stderr


@pytest.mark.parametrize("argv", [
    ("mesh", "allow", "a", "b"),
    ("mesh", "deny", "a", "b"),
    ("mesh", "policy", MESH, "open"),
    ("mesh", "permit", MESH, "a", "b", "--both"),
    ("mesh", "tag", ME, "+tag:x", "--mesh", MESH),
    ("mesh", "settings", MESH, "--delivery-ttl", "5m"),
    ("mesh", "group", MESH, "create", "g"),
    ("mesh", "island", "new"),
    ("mesh", "peers", MESH),
    ("launch", "--cell"),
    ("update",),
    ("doctor", "--fix-permissions"),
])
def test_writes_stay_refused_inside_the_cell(amdx, host, tmp_path, argv):
    _snapshot(amdx, host)
    r = _run(_cell_env(host, tmp_path), *argv)
    assert r.returncode != 0
    assert "Run this outside the mesh session" in r.stderr


def test_config_set_inside_the_cell_is_refused_once_self_guard_is_on(amdx, host, tmp_path):
    """The guard is each person's choice (off by default): without it a setting changes, with it nothing does."""
    _snapshot(amdx, host)
    env, argv = _cell_env(host, tmp_path), ("config", "set", "reasoning.kind", "openrouter")
    cfg = pathlib.Path(env["XDG_CONFIG_HOME"]) / "a4sx" / "config.json"
    assert _run(env, *argv).returncode == 0
    assert _run(env, "config", "set", "self_guard", "on").returncode == 0
    before = cfg.read_bytes()
    r = _run(env, "config", "set", "reasoning.kind", "anthropic")
    assert r.returncode != 0 and "Run this outside the mesh session" in r.stderr and cfg.read_bytes() == before


@pytest.mark.parametrize("on", [False, True])
def test_a_setting_is_refused_inside_the_cell_only_with_self_guard(amdx, host, tmp_path, on):
    """self_guard is off by default: a cell may then change a4sx's settings; with it on they stay the person's."""
    _snapshot(amdx, host)
    env = _cell_env(host, tmp_path)
    cfg = pathlib.Path(env["XDG_CONFIG_HOME"]) / "a4sx" / "config.json"
    if on:
        env[amdx.SELF_GUARD_ENV] = "1"
    r = _run(env, "config", "set", "reasoning.kind", "openrouter")
    assert ("Run this outside the mesh session" in r.stderr) is on, r.stderr
    assert (r.returncode != 0) is on, r.stderr
    assert (cfg.exists() and "openrouter" in cfg.read_text("utf-8")) is not on


def test_cell_has_no_write_subcommand(amdx):
    ap_src = CLI.read_text("utf-8")
    block = ap_src[ap_src.index('p = sub.add_parser("cell"'):ap_src.index('p = sub.add_parser("completion"')]
    # #2226: `diagnose` and `who`, read-only; 2026-11-30: `sleep` and `resume`, which change only whether this cell is on
    # the mesh (a signal to its own proxy, no sign-in, no setting): nothing else may join the group a cell's agent runs
    # CLI 0.59.119 (`cell deploy`, a deployed Windows cell): deploy, undeploy, status, signin, restart and run join the
    # group for the person's own terminal; inside a mesh session each is refused (_mesh_session_blocks), as before
    # cc-live-attach (§41.I): `attach` makes the Claude Code session it runs in a cell: the person's own session,
    # refused inside a mesh session like the deployed ones
    deployed = ("deploy", "undeploy", "status", "signin", "stop", "start", "restart", "run", "attach")
    # CLI 0.59.172 (§43.5, S1c): `update` reaches only the cell's own local update hook (the one path to an update
    # from a session, a target only) and `update-log` reads its audit log; both are allowed in a session
    selfupdate = ("update", "update-log")
    assert block.count("cs.add_parser(") == 4 + len(deployed) + len(selfupdate) and 'cs.add_parser("diagnose"' in block
    for sub in selfupdate:
        assert f'cs.add_parser("{sub}"' in block
        assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="cell", cell_cmd=sub)) is False
    assert 'cs.add_parser("who"' in block and 'cs.add_parser("sleep"' in block and 'cs.add_parser("resume"' in block
    for sub in deployed:
        assert f'cs.add_parser("{sub}"' in block
        assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="cell", cell_cmd=sub)) is True


# ---- in the person's terminal: the same report, read live -------------------------------------------------------------
def test_cell_diagnose_in_the_persons_terminal_reads_live(amdx, host, capsys):
    _snapshot(amdx, host)
    a = types.SimpleNamespace(peer=None, cell=None, json=False)
    assert amdx.cmd_cell_diagnose(a) == 0
    out = capsys.readouterr().out
    _no_secret(out)
    assert f"«peer-parser» ({PARSER[4:12]}): relay" in out and "what to do:" in out and "HOLDS mesh messages" in out
    assert "someone-elses-cell" not in out


def test_the_person_names_the_cell_when_there_are_several(amdx, host):
    d = host.keys / "cell02" / "mesh" / MESH
    d.mkdir(parents=True)
    for p in (host.keys / "cell02", host.keys / "cell02" / "mesh", d):
        os.chmod(p, 0o700)
    with pytest.raises(SystemExit) as e:
        amdx.cmd_cell_diagnose(types.SimpleNamespace(peer=None, cell=None, json=False))
    assert "name one with `--cell NAME`: cell01, cell02" in str(e.value)


@pytest.mark.parametrize("v,kind,ok", [
    ("peer-parser", "id", True), (PARSER, "id", True), ("203.0.113.9", "id", False), ("2001:db8::7", "id", False),
    (JWT, "code", False), ("sk-ant-x", "code", False), ("Q" * 48, "id", False), ("ghs_abc", "code", False),
    ("harness_unreachable:TimeoutError", "code", True), ("a b", "code", False), (7, "int", True), (True, "int", False),
])
def test_values_are_shown_only_in_their_safe_shape(amdx, v, kind, ok):
    assert (amdx._cell_diag_value(kind, v) is not None) is ok


# ---- the launch line ----------------------------------------------------------------------------------------------------
def test_every_cell_is_told_it_may_run_it(amdx):
    pre = {"name": "cell01", "mesh": {"mesh_id": MESH, "mesh_name": "testmesh", "cell": {"name": "cell01"}}}
    line = amdx._cell_launch_line(pre)
    assert line.split("\n")[1] == ("To check your own mesh delivery problems you may run `a4sx cell diagnose`; it is "
                                   "read-only.")


# ---- review nits (strict security review) -------------------------------------------------------------------------------
def test_errors_name_only_sessions_this_cell_deals_with(amdx, host):
    tick = amdx._cell_diag_tick(str(host.ov), "cell01", dict(LAUNCH), {})
    _log(host, {"ev": "dial_refused", "peer": STRANGER, "reason": "not_granted"},
         {"ev": "ann_refused", "name": "someone-elses-cell", "reason": "name_conflict"},
         {"ev": "dial_failed", "peer": PARSER, "code": "timeout"})
    with open(host.log, "a") as f:
        f.write('{"t": NaN, "ev": "drop", "reason": "x"}\n{"t": Infinity, "ev": "drop"}\n' + "[" * 100000 + "\n")
    tick()
    raw = (host.ov / "a4sx-diagnose.json").read_text()
    doc = json.loads(raw)
    assert STRANGER not in raw and "someone-elses-cell" not in raw
    assert {"ev": "dial_refused", "reason": "not_granted"}.items() <= doc["errors"][0].items()
    assert doc["errors"][-1].get("peer") == PARSER


def test_the_person_terminal_ignores_a_stale_or_planted_snapshot(amdx, host, capsys):
    _snapshot(amdx, host)
    p = host.ov / "a4sx-diagnose.json"
    doc = json.loads(p.read_text())
    doc["at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600))
    p.write_text(json.dumps(doc))
    assert amdx.cmd_cell_diagnose(types.SimpleNamespace(peer=None, cell="cell01", json=False)) == 0
    assert "HOLDS" not in capsys.readouterr().out                 # an earlier launch's inbound mode isn't used
    os.rename(p, host.ov / "old.json")
    os.mkfifo(p)                                                 # would hang a blocking open
    assert amdx.cmd_cell_diagnose(types.SimpleNamespace(peer=None, cell="cell01", json=False)) == 0


def test_only_cell_diagnose_runs_in_a_mesh_session(amdx):
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="cell", cell_cmd="diagnose")) is False
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="cell", cell_cmd="anything-later")) is True
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="mesh", mesh_cmd="deliveries")) is False
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="mesh", mesh_cmd="policy")) is True


@pytest.mark.parametrize("v", ["relay.example.com:443", "host:8443", "a.b.c"])
def test_codes_never_carry_a_host_or_port(amdx, v):
    assert amdx._cell_diag_value("code", v) is None


# ---- #2160 review -------------------------------------------------------------------------------------------------
def test_a_quiet_healthy_cell_gets_a_heartbeat_rewrite(amdx, host, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(amdx.time, "monotonic", lambda: clock[0])
    tick = amdx._cell_diag_tick(str(host.ov), "cell01", dict(LAUNCH), {})
    tick()
    p = host.ov / "a4sx-diagnose.json"
    first = json.loads(p.read_text())["at"]
    clock[0] += amdx.CELL_DIAG_EVERY_S + 1
    tick()                                                                  # nothing changed, not due yet
    assert json.loads(p.read_text())["at"] == first
    time.sleep(1.1)                                                         # a later wall-clock `at`
    clock[0] += amdx.CELL_DIAG_HEARTBEAT_S
    tick()                                                                  # the heartbeat: rewritten anyway
    assert json.loads(p.read_text())["at"] != first
    assert amdx.CELL_DIAG_HEARTBEAT_S < amdx.CELL_DIAG_STALE_S


def test_rows_without_a_peer_never_list_unrelated_peers(amdx, host):
    d = json.loads((host.kd / "deliveries.json").read_text())
    d["rows"].append({"at": host.now, "dir": "out", "msg_id": "01JD0000.abcd", "status": "refused"})   # no peer
    _private(host.kd / "deliveries.json", json.dumps(d))
    pv = json.loads((host.kd / "peers.json").read_text())
    pv["peers"].append({"instance_id": "ins_" + "e" * 32, "aid": "E" * 44, "name": "42", "lan": False})
    pv["peers"].append({"instance_id": "ins_" + "f" * 32, "aid": "F" * 44, "lan": False})   # no name
    _private(host.kd / "peers.json", json.dumps(pv))
    doc = _snapshot(amdx, host)
    listed = {p.get("instance_id") for m in doc["meshes"] for p in m.get("peers") or []}
    assert "ins_" + "e" * 32 not in listed and "ins_" + "f" * 32 not in listed and STRANGER not in listed


def test_mesh_deliveries_in_a_cell_without_or_with_a_stale_snapshot(amdx, host, tmp_path):
    env = _cell_env(host, tmp_path)
    r = _run(env, "mesh", "deliveries", "peer-parser")
    assert r.returncode == 1 and "no diagnosis of this cell yet" in r.stderr
    _snapshot(amdx, host)
    p = host.ov / "a4sx-diagnose.json"
    doc = json.loads(p.read_text())
    doc["at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 900))
    p.write_text(json.dumps(doc))
    r = _run(env, "mesh", "deliveries", "peer-parser")
    assert "stopped writing it" in r.stderr
    env["CLAUDE_CONFIG_DIR"] = str(tmp_path)                                 # not a cell's overlay
    r = _run(env, "mesh", "deliveries", "peer-parser")
    assert r.returncode != 0 and "isn't an a4sx cell" in r.stderr


def test_an_unknown_mesh_in_a_cell_suggests_only_what_a_cell_may_run(amdx, host, tmp_path):
    """#2178: `mesh cells` / `mesh unpair --list` are refused inside a cell, so the hint names only `mesh deliveries`
    without --mesh and `cell diagnose`, and each of them runs there."""
    _snapshot(amdx, host)
    _deny_like_the_sandbox(host, tmp_path)
    env = _cell_env(host, tmp_path)
    r = _run(env, "mesh", "deliveries", "peer-parser", "--mesh", "nosuchmesh")
    assert r.returncode == 1
    assert r.stderr.strip() == (
        "a4sx: no mesh named 'nosuchmesh' here: this cell is only in the mesh «testmesh» (" + MESH + "), so nothing "
        "was looked up. Leave out the mesh (`--mesh` or `@MESH`): `a4sx mesh deliveries peer-parser`, or run "
        "`a4sx cell diagnose` to see this cell's mesh and peers.")
    assert "mesh cells" not in r.stderr and "unpair" not in r.stderr
    for argv in (["mesh", "deliveries", "peer-parser"], ["cell", "diagnose"]):
        ok = _run(env, *argv)
        assert ok.returncode == 0 and "Run this outside the mesh session" not in ok.stderr, (argv, ok.stderr)


def test_a_refusal_by_this_machines_own_gate_gets_the_gates_fix_not_the_access_rules(amdx):
    """#2178 review: `gate_refused` from this machine's outbound gate (out=True) is a sign-in / revocation / membership
    problem; `mesh policy --explain` would be the wrong fix. A queue_full refusal gets no policy fix either."""
    now = int(time.time())
    doc = {"v": 1, "agent": "desk", "cli": amdx.__version__, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "launch": {"cell": "desk", "mesh_id": MESH, "mesh_name": "my-mesh", "tier": "sandbox"},
           "meshes": [{"mesh_id": MESH, "instance_id": ME, "peers": [{"name": "laptop", "link": "relay"}],
                       "other_sessions": 0,
                       "deliveries": [{"at": now, "dir": "out", "peer": "laptop", "msg_id": "01JA.a1",
                                       "status": "refused", "reason": "gate_refused"},
                                      {"at": now, "dir": "out", "peer": "laptop", "msg_id": "01JA.a2",
                                       "status": "refused", "reason": "queue_full"}]}],
           "errors": [{"t": now, "ev": "gate_refused", "peer": "laptop", "code": "revocation_stale",
                       "msg_id": "01JA.a1", "out": True}]}
    text = "\n".join(amdx._cell_diag_report(doc, None, True))
    assert "this machine didn't send a message (revocation_stale)" in text and "Restart the cell" in text
    assert "--explain" not in text
    doc["errors"] = []   # the receiver's refusal (no own-gate event): the access-rules fix, as before
    text = "\n".join(amdx._cell_diag_report(doc, None, True))
    assert "`a4sx mesh policy my-mesh --explain desk laptop`" in text


def test_one_line_per_message_its_latest_state(amdx):
    """#2309 I2: a message showed two lines ("sent, waiting…" and "in its Claude Code inbox"); only its
    latest state is shown now, in the order of the latest change."""
    now = int(time.time())
    d = lambda msg, st, t: {"at": now + t, "dir": "out", "peer": "laptop", "msg_id": msg, "status": st}   # noqa: E731
    doc = {"v": 1, "agent": "desk", "cli": amdx.__version__, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "launch": {"cell": "desk", "mesh_id": MESH, "mesh_name": "my-mesh", "tier": "sandbox"},
           "meshes": [{"mesh_id": MESH, "instance_id": ME, "peers": [{"name": "laptop", "link": "relay"}],
                       "other_sessions": 0,
                       "deliveries": [d("01JA.a1", "sent", 0), d("01JA.a2", "sent", 1), d("01JA.a1", "inbox", 2)]}],
           "errors": []}
    lines = [ln for ln in amdx._cell_diag_report(doc, None, True) if "msg 01JA." in ln]
    assert len(lines) == 2, lines
    assert "01JA.a2" in lines[0] and "sent, waiting for the other cell to confirm" in lines[0]
    assert "01JA.a1" in lines[1] and "in the receiving agent session's inbox" in lines[1]
    assert "sent, waiting" not in lines[1]


def test_a_preset_mesh_is_not_told_its_rules_failed(amdx, host, capsys):
    """#2189: on a preset mesh (open, own, closed) the proxy logs `access_rules mode=preset ok=False` by design. That
    is no error: no "NOT verified", no "sends nothing" fix, no access_rules row among the errors."""
    _log(host, {"ev": "access_rules", "mode": "preset", "ok": False})
    peers = json.loads((host.kd / "peers.json").read_text())
    peers.update({"policy_mode": "preset", "rules": None})
    _private(host.kd / "peers.json", json.dumps(peers))
    assert amdx.cmd_cell_diagnose(types.SimpleNamespace(peer=None, cell=None, json=False)) == 0
    out = capsys.readouterr().out
    assert "access rules: preset (the mesh's traffic setting applies; no rules to verify)" in out
    assert "NOT verified" not in out and "sends nothing" not in out and "access_rules" not in out
    st: dict = {}
    amdx._cell_diag_scan_lines([json.dumps({"t": 1, "ev": "access_rules", "mode": "grants", "ok": False})], st)
    assert st["errors"] and st["rules"]["ok"] is False   # a grants mesh whose rules failed is still an error


# ---- #2226: matching a notice's id to a peer from inside the cell -----------------------------------------------
_WHO_DOC = {"v": 1, "launch": {"mesh_id": "msh_" + "1" * 32, "mesh_name": "testmesh", "cell": "cell01"},
            "meshes": [{"mesh_id": "msh_" + "1" * 32, "instance_id": "ins_" + "f" * 32, "traffic": "open",
                        "peers": [{"name": "c63-box", "instance_id": "ins_c63f5944" + "0" * 24, "link": "relay",
                                   "lan": False, "aid": "I" + "a" * 43, "may_in": True, "may_out": False},
                                  {"name": None, "instance_id": "ins_" + "d" * 32, "link": None, "lan": False,
                                   "may_in": True, "may_out": True}],
                        "other_sessions": 2, "deliveries": []}], "errors": []}


def _who(amdx, monkeypatch, capsys, ident, json_out=False):
    monkeypatch.setattr(amdx, "_cell_diag_in_cell", lambda: True)
    monkeypatch.setattr(amdx, "_cell_diag_snapshot", lambda: (_WHO_DOC, "cell01", None))
    try:
        rc = amdx.cmd_cell_who(types.SimpleNamespace(id=ident, cell=None, json=json_out))
    except SystemExit as e:
        return e, capsys.readouterr()
    return rc, capsys.readouterr()


def test_2226_cell_who_names_the_cell_a_notice_showed(amdx, monkeypatch, capsys):
    for ident in ("c63f5944", "«c63f5944»", "(c63f5944)", "ins_c63f5944" + "0" * 24, "I" + "a" * 43):
        rc, out = _who(amdx, monkeypatch, capsys, ident)
        assert rc == 0, out
        assert out.out == ("«c63-box» (c63f5944) is a cell in the mesh «testmesh» (msh_" + "1" * 32 + "): the mesh's "
                           "traffic rules let it message this cell, not this cell message it, and it is reached via "
                           "the a4sx relay.\n")
    rc, out = _who(amdx, monkeypatch, capsys, "dddddddd")
    assert "«dddddddd» is a cell in the mesh" in out.out and "let it and this cell message each other" in out.out
    assert "has no link with it right now" in out.out


def test_2226_cell_who_unknown_bad_and_json(amdx, monkeypatch, capsys):
    rc, out = _who(amdx, monkeypatch, capsys, "0badbeef")
    assert rc == 1 and "no cell with the id 0badbeef is known to this cell's proxy right now" in out.err
    rc, out = _who(amdx, monkeypatch, capsys, "rm -rf /")
    assert rc == 2 and "isn't an id a4sx shows" in out.err   # apart from not found (1)
    rc, out = _who(amdx, monkeypatch, capsys, "rm -rf /", json_out=True)
    assert rc == 2 and json.loads(out.out) == {"v": 1, "found": False, "error": "bad_id"}
    rc, out = _who(amdx, monkeypatch, capsys, "c63f5944", json_out=True)
    j = json.loads(out.out)
    assert j["found"] and j["name"] == "c63-box" and j["may_in"] is True and j["link"] == "relay"


def test_2226_cell_diagnose_shows_peer_short_ids(amdx):
    lines = amdx._cell_diag_report(_WHO_DOC, None, True)
    assert any(l.strip().startswith("«c63-box» (c63f5944): relay") for l in lines), lines
    assert any(l.strip().startswith("«dddddddd»: no link") for l in lines), lines


def test_2226_cell_who_is_allowed_inside_a_cell(amdx):
    assert amdx._mesh_session_blocks(types.SimpleNamespace(cmd="cell", cell_cmd="who")) is False


def test_2226_the_aid_passes_only_in_its_own_field(amdx):
    """review: a mesh aid's shape is let through for the peer's `aid` only, never in another redacted field."""
    aid = "I" + "a" * 43
    assert amdx._cell_diag_value("id", aid) is None and amdx._cell_diag_value("code", aid) is None


def test_no_advice_about_the_rules_once_they_allow_the_pair_or_a_later_message_arrived(amdx):
    """L13: a refusal of the past isn't something to fix. The row stays; the advice goes when the rules allow the pair
    now, or when a later message to that cell arrived. A local deny stands beside rules that allow the pair, so for
    `denied_sender_side` only an arrival counts."""
    now = int(time.time())

    def advice(reason, *later, peer=None, **pair):
        row = {"at": now, "dir": "out", "peer": "laptop", "msg_id": "01JA.a1", "status": "refused", "reason": reason}
        doc = {"v": 1, "agent": "desk", "cli": amdx.__version__,
               "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "launch": {"cell": "desk", "mesh_id": MESH, "mesh_name": "my-mesh", "tier": "sandbox"},
               "meshes": [{"mesh_id": MESH, "instance_id": ME, "other_sessions": 0,
                           "peers": [{"name": "laptop", "instance_id": OTHER, "link": "relay", **pair}],
                           "deliveries": [row, *({**row, "msg_id": f"01JA.c{i}", "reason": None, **x}
                                                 for i, x in enumerate(later))]}], "errors": []}
        lines = amdx._cell_diag_report(doc, peer, True)
        assert any("msg 01JA.a1  refused" in ln for ln in lines), lines
        return any("--explain desk laptop" in ln for ln in lines)

    assert advice("not_granted") and advice("not_granted", may_in=True, may_out=False)
    assert not advice("not_granted", may_in=False, may_out=True)
    assert not advice("not_granted", may_in=False, may_out=True, peer="laptop")
    assert advice("denied_sender_side", may_in=True, may_out=True)
    assert advice("denied", may_in=True, may_out=True)
    assert not advice("denied_sender_side", {"status": "inbox"})
    assert advice("denied_sender_side", {"status": "sent"}) and advice("denied_sender_side", {"status": "expired"})
    assert advice("denied_sender_side", {"status": "inbox", "dir": "in"})
    assert advice("denied_sender_side", {"status": "inbox", "peer": "someone"})
