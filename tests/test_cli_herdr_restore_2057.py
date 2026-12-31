"""CLI 0.30.4 (#2057, owner answer `herdr-restore-fix` = A): inside a herdr pane, `a4sx launch --cell …` registers the
cell's own resume command with herdr (`herdr pane report-agent-session … -- a4sx launch …`), so that after a herdr
server restart the pane comes back as the cell and not as plain `claude --resume`.

- decided by herdr's exit status, never by its version: herdr 0.9.5 takes `-- <command>` (exit 0); herdr 0.9.1
  (stock Omarchy 4.5.0) rejects it with exit 2 `unknown option: --` -> exactly one line, and the launch carries on;
- the registered command is the #2036 resume line (the flags typed, masked the same way, `--cell NAME`, never a
  code) with `-- --resume <session id>`;
- outside herdr nothing is called.
A fake `herdr` on PATH plays both versions. Every test runs with a temp HOME and a temp CLAUDE_CONFIG_DIR.
"""
from __future__ import annotations

import json
import os
import pathlib
import stat
import sys

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, ns, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import CODE, _launch, _launch_ns, _redeem_ok, launcher  # noqa: F401
from tests.test_cli_cell_resume_2036 import (PID, SID, _drive, _hermetic, _registry,  # noqa: F401
                                             _fill_options_through_main)


@pytest.fixture(autouse=True)
def _no_host_is_sandbox(monkeypatch):
    """The restore command carries the caller's IS_SANDBOX (#2467): these tests must not read the host's (a
    reduced-isolation launch exports IS_SANDBOX=1). A test that needs it sets it itself."""
    monkeypatch.delenv("IS_SANDBOX", raising=False)


FAKE = """#!{py}
import json, os, sys
log = os.environ["HERDR_FAKE_LOG"]
with open(log, "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
mode = open(os.environ["HERDR_FAKE_MODE"]).read().strip()
if sys.argv[1:] == ["--version"]:
    print("herdr " + ("0.9.1" if mode == "0.9.1" else "0.9.5"))
    sys.exit(0)
if sys.argv[1:3] == ["pane", "get"]:
    claim = os.environ.get("HERDR_FAKE_CLAIM") or ""
    pane = {{"pane_id": sys.argv[3], "agent": "claude"}}
    if claim:
        pane["agent_session"] = {{"agent": "claude", "kind": "id", "source": claim, "value": "ec235f4d"}}
    print(json.dumps({{"id": "cli:pane:get", "result": {{"pane": pane, "type": "pane_info"}}}}))
    sys.exit(0)
if sys.argv[1:3] == ["pane", "current"]:   # #2463: where the pane is now (a moved pane has a new id)
    cur = os.environ.get("HERDR_FAKE_CURRENT") or os.environ.get("HERDR_PANE_ID") or ""
    if cur == "fail":
        sys.exit(1)
    print(json.dumps({{"id": "cli:pane:current", "result": {{"pane": {{"pane_id": cur}}, "type": "pane_info"}}}}))
    sys.exit(0)
if mode == "0.9.1" and "--" in sys.argv[1:]:
    sys.stderr.write("unknown option: --\\n")
    sys.exit(2)
if mode == "refuse":
    sys.stderr.write('{{"error": {{"code": "resume_not_accepted"}}}}\\n')
    sys.exit(1)
sys.exit(0)
"""


@pytest.fixture
def herdr(tmp_path, monkeypatch):
    """A fake herdr on PATH; returns (set_mode, calls)."""
    b = tmp_path / "fakebin"
    b.mkdir()
    exe = b / "herdr"
    exe.write_text(FAKE.format(py=sys.executable))
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    log, mode = tmp_path / "herdr.log", tmp_path / "herdr.mode"
    mode.write_text("0.9.5")
    monkeypatch.setenv("PATH", f"{b}{os.pathsep}{os.environ.get('PATH', '')}")
    # HERDR_FAKE_*: herdr gets a helper's env plus HERDR_* only (#2950), so the fake's own settings are HERDR_*
    monkeypatch.setenv("HERDR_FAKE_LOG", str(log))
    monkeypatch.setenv("HERDR_FAKE_MODE", str(mode))
    monkeypatch.setenv("HERDR_ENV", "1")
    monkeypatch.setenv("HERDR_PANE_ID", "w1:p2")
    monkeypatch.delenv("HERDR_BIN_PATH", raising=False)
    monkeypatch.setattr(amdx, "HERDR_RETRY_S", 0.0)

    def every():
        return [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []

    def calls():
        """the calls that change something in herdr (the reads `--version` and `pane get` are reads())"""
        return [c for c in every() if c != ["--version"] and c[:2] not in (["pane", "get"], ["pane", "current"])
                and not _rename(c)]
    calls.renames = lambda: [c for c in every() if _rename(c)]   # noqa: E731  (#2289 item 5, display only)
    calls.reads = lambda: [c for c in every() if c == ["--version"] or c[:2] in (["pane", "get"],   # noqa: E731
                                                                                  ["pane", "current"])]
    return mode.write_text, calls


def _rename(c) -> bool:
    return c[:2] in (["pane", "rename"], ["pane", "report-metadata"])


def _settle(tick, budget=6.0):
    """Tick like the supervisor does until the herdr part is settled (its calls run in a thread)."""
    import time
    end = time.monotonic() + budget
    while time.monotonic() < end:
        tick()
        st = getattr(tick, "state", None)
        if st is None or ((st["done"] or st["said"]) and st["job"] is None):
            return
        time.sleep(0.02)


def _session(ov, cwd, tick, rc=0):
    proj = pathlib.Path(ov, "projects", amdx._project_dir_name(cwd))
    proj.mkdir(parents=True, exist_ok=True)
    (proj / f"{SID}.jsonl").write_text(json.dumps({"sessionId": SID}) + "\n")
    _registry(ov, SID, cwd)
    tick()   # reads the session id
    _settle(tick)
    return rc


ARGV = ["launch", "--cell", "-", "--mesh-reduced-isolation", "--model", "opus", "--", "--verbose"]
WANT = ["a4sx", "launch", "--cell", "reviewer", "--mesh-reduced-isolation", "--model", "opus", "--",
        "--resume", SID, "--verbose"]
MASKED = ["launch", "--cell", "-", "--mesh-reduced-isolation", "--env", "API_TOKEN=s3cr3t", "--", "--verbose"]


def _herdr_lines(err: str) -> list:
    return [x for x in err.splitlines() if "herdr" in x]


def _notices_log() -> str:
    """#2080: what the launcher said once Claude Code ran goes to this log (and the session), not the terminal."""
    p = pathlib.Path(amdx._ipc_state_dir("reviewer"), amdx.LAUNCH_NOTICES_LOG)
    return p.read_text() if p.exists() else ""


def test_version():
    assert amdx.__version__ == "1.1.2"


def test_herdr_095_takes_the_cells_resume_command(launcher, tmp_path, monkeypatch, capsys, herdr):
    _mode, calls = herdr
    rc = _drive(launcher, tmp_path, monkeypatch, ARGV, lambda ov, cwd, tick: _session(ov, cwd, tick, rc=5))
    assert rc == 5
    (c,) = calls()
    assert c[:8] == ["pane", "report-agent-session", "w1:p2", "--source", "a4sx", "--agent", "claude", "--seq"]
    assert c[8].isdigit() and c[9:12] == ["--agent-session-id", SID, "--"]
    assert c[12:] == WANT
    assert CODE not in json.dumps(c)   # never the cell code
    assert _herdr_lines(capsys.readouterr().err) == []


def test_a_masked_value_is_never_registered_one_line_instead(launcher, tmp_path, monkeypatch, capsys, herdr):
    _mode, calls = herdr
    rc = _drive(launcher, tmp_path, monkeypatch, MASKED, lambda ov, cwd, tick: _session(ov, cwd, tick, rc=6))
    assert rc == 6 and calls() == []   # herdr would store <…> and restore the cell with a wrong value
    err = capsys.readouterr().err
    # #2080: known before Claude Code starts, so said then, in lines that fit a pane, the command on its own line
    want = ["a4sx: a4sx won't store this cell's start in herdr; after a herdr restart, run:",
            "  a4sx launch --cell reviewer --mesh-reduced-isolation --env 'API_TOKEN=<…>' -- --verbose --resume",
            "  with your own values where it shows <…>"]
    lines = err.splitlines()
    i = lines.index(want[0])
    assert lines[i:i + 3] == want and _herdr_lines(err) == [want[0]] and "s3cr3t" not in err and "\r" not in err
    assert all(len(x) <= 80 for x in want[::2])
    log = _notices_log()   # the exact command, with the session id, in the launch log (said already: not the session)
    assert (f"a4sx launch --cell reviewer --mesh-reduced-isolation --env 'API_TOKEN=<…>' -- --resume {SID} --verbose"
            in log) and "s3cr3t" not in log


def test_herdr_091_rejects_it_one_line_and_the_launch_carries_on(launcher, tmp_path, monkeypatch, capsys, herdr):
    mode, calls = herdr
    mode("0.9.1")
    rc = _drive(launcher, tmp_path, monkeypatch, ARGV, lambda ov, cwd, tick: _session(ov, cwd, tick, rc=0))
    assert rc == 0
    assert len(calls()) == 1   # exit 2 is final: not retried (the exit status decides, the version only words it)
    err = capsys.readouterr().err
    # the version says it on the FIRST launch already, before Claude Code starts, with what is needed
    first = ["a4sx: herdr 0.9.1 can't restore cells: that needs herdr 0.9.5 or later.",
             "  Update it with `herdr update --handoff` (the running server moves over); if",
             "  your package manager installed herdr, update there, then `herdr server stop`",
             "  (that ends every pane's program, this cell's too).",
             "a4sx: herdr can't restore this cell; after a herdr restart, start it with:",
             "  a4sx launch --cell reviewer --mesh-reduced-isolation --model opus -- --verbose --resume"]
    lines = err.splitlines()
    i = lines.index(first[0])
    assert lines[i:i + 6] == first and all(len(x) <= 80 for x in first[:5])
    # said before Claude Code started, so the session isn't told again (#2080: `told`); the launch log has the line
    log = _notices_log()
    assert ("a4sx: this herdr can't restore cells (that needs a herdr server of 0.9.5 or later); after a herdr "
            "restart, start the cell again with:\n") in log
    assert (f"   a4sx launch --cell reviewer --mesh-reduced-isolation --model opus -- --resume {SID} --verbose\n"
            in log)   # the command on a line of its own
    # remembered for this herdr binary: the next launch says it before Claude Code starts, too
    assert amdx._herdr_before_start("reviewer", ARGV) == amdx.HERDR_TEXT_NO_RESTORE
    assert capsys.readouterr().err.splitlines() == first


def test_a_refusal_is_retried_then_said_once(launcher, tmp_path, monkeypatch, capsys, herdr):
    mode, calls = herdr
    mode("refuse")
    rc = _drive(launcher, tmp_path, monkeypatch, ARGV, lambda ov, cwd, tick: _session(ov, cwd, tick, rc=4))
    assert rc == 4 and len(calls()) == amdx.HERDR_TRIES
    assert _herdr_lines(capsys.readouterr().err) == []
    lines = _herdr_lines(_notices_log())
    assert len(lines) == 1 and lines[0].endswith("a4sx: herdr didn't take this cell's restore command; after a "
                                                 "herdr restart, start the cell again with:")
    assert amdx._herdr_before_start("reviewer", ARGV) == ""   # a refusal (not exit 2) isn't remembered


@pytest.mark.parametrize("unset", ["pane", "env"])
def test_not_in_herdr_nothing_is_called(launcher, tmp_path, monkeypatch, capsys, herdr, unset):
    _mode, calls = herdr
    if unset == "pane":
        monkeypatch.delenv("HERDR_PANE_ID")
    else:
        monkeypatch.setenv("HERDR_ENV", "0")
    _drive(launcher, tmp_path, monkeypatch, ARGV, lambda ov, cwd, tick: _session(ov, cwd, tick))
    assert calls() == [] and _herdr_lines(capsys.readouterr().err) == []


def test_no_session_id_no_call(launcher, tmp_path, monkeypatch, herdr):
    _mode, calls = herdr

    def no_sid(ov, cwd, tick):
        _settle(tick, budget=0.5)
        return 0
    _drive(launcher, tmp_path, monkeypatch, ARGV, no_sid)
    assert calls() == []


def test_a_broken_herdr_never_stops_the_launch(launcher, tmp_path, monkeypatch, capsys, herdr):
    monkeypatch.setenv("HERDR_FAKE_MODE", str(tmp_path / "missing"))   # the fake crashes: exit 1, a traceback
    rc = _drive(launcher, tmp_path, monkeypatch, ARGV, lambda ov, cwd, tick: _session(ov, cwd, tick, rc=9))
    assert rc == 9
    assert _herdr_lines(capsys.readouterr().err) == [] and len(_herdr_lines(_notices_log())) == 1


def test_herdr_bin_path_is_used_when_set(tmp_path, monkeypatch, herdr):
    _mode, calls = herdr
    exe = pathlib.Path(os.environ["PATH"].split(os.pathsep)[0]) / "herdr"
    monkeypatch.setenv("PATH", "/nonexistent")
    monkeypatch.setenv("HERDR_BIN_PATH", str(exe))
    assert amdx._herdr_pane() == (str(exe), "w1:p2")


def test_a_new_session_id_is_registered_again(tmp_path, herdr):
    _mode, calls = herdr
    watch = {"sid": SID}
    tick = amdx._herdr_restore_tick(watch, "reviewer", ["launch", "--cell", "reviewer"])
    _settle(tick)
    watch["sid"] = "11111111-2222-4333-8444-555566667777"
    _settle(tick)
    seen = calls()
    assert [c[-1] for c in seen] == [SID, "11111111-2222-4333-8444-555566667777"]
    assert int(seen[1][8]) > int(seen[0][8])   # --seq grows


def test_herdrs_argv_rules_are_checked_first(tmp_path, capsys, herdr):
    _mode, calls = herdr
    notices = amdx._LaunchNotices(None)
    tick = amdx._herdr_restore_tick({"sid": SID}, "reviewer", ["launch", "--cell", "reviewer", "--", "it's"],
                                    notices=notices)
    _settle(tick)
    assert calls() == []   # herdr would refuse an apostrophe: not sent, said once
    assert capsys.readouterr().err == ""   # #2080: never over Claude Code's screen
    ((head, more),) = notices.blocks
    assert head.startswith("herdr didn't take this cell's restore command") and more[0].startswith("a4sx launch")
    assert amdx._herdr_argv_ok(["a4sx", "launch"]) and not amdx._herdr_argv_ok(["/usr/bin/a4sx"])
    assert not amdx._herdr_argv_ok(["a4sx", "x\ny"]) and not amdx._herdr_argv_ok(["a4sx"] * 65)


def test_a_hung_herdr_never_blocks_the_supervisors_loop(tmp_path, monkeypatch, capsys, herdr):
    import time
    mode, calls = herdr
    mode("hang")
    fake = pathlib.Path(os.environ["PATH"].split(os.pathsep)[0]) / "herdr"
    fake.write_text(fake.read_text().replace("sys.exit(0)\n", "import time\nif mode == 'hang':\n    time.sleep(30)\nsys.exit(0)\n"))
    monkeypatch.setattr(amdx, "HERDR_CALL_S", 1)
    notices = amdx._LaunchNotices(None)
    tick = amdx._herdr_restore_tick({"sid": SID}, "reviewer", ["launch", "--cell", "reviewer"], notices=notices)
    worst = 0.0
    end = time.monotonic() + 3 * (1 + 0.5) + 3
    monkeypatch.setattr(amdx, "HERDR_RETRY_S", 0.0)
    while time.monotonic() < end and not tick.state["said"]:
        t0 = time.monotonic()
        tick()
        worst = max(worst, time.monotonic() - t0)
        time.sleep(0.02)
    assert worst < 0.5                                   # each tick returns at once
    assert tick.state["said"] and len(calls()) == amdx.HERDR_TRIES   # each call cut at its 1 s budget, then the line
    assert capsys.readouterr().err == ""
    assert notices.blocks[0][0].startswith("herdr didn't take this cell's restore command")


def test_herdrs_own_claude_integration_holding_the_pane_is_said_with_the_fix(tmp_path, capsys, monkeypatch, herdr):
    """The w1:p1 case (11-21 parity matrix): a plain Claude Code ran in this pane with herdr's own Claude hook, so
    herdr holds the pane as `herdr:claude` and would restart plain `claude --resume` there, outside the mesh. a4sx
    says so before the cell starts, with the exact commands; it reads only (`pane get`) and changes nothing."""
    mode, calls = herdr
    monkeypatch.setenv("HERDR_FAKE_CLAIM", "herdr:claude")
    amdx._herdr_before_start("reviewer", ARGV)
    lines = capsys.readouterr().err.splitlines()
    assert lines[:3] == [
        "a4sx: herdr's own Claude hook still holds this pane (a plain Claude Code ran",
        "  here): after a herdr restart, herdr may start plain Claude Code here,",
        "  outside the mesh. To release the pane, run this outside the cell:"]
    assert all(len(x) <= 80 for x in lines[:3])
    # herdr's order (the pane id first) and a literal nanosecond seq taken now (newer than the hook's last report)
    import re as _re
    import time as _t
    m = _re.fullmatch(r"  herdr pane release-agent w1:p2 --source herdr:claude --agent claude --seq (\d{19})", lines[3])
    assert m and abs(int(m.group(1)) - _t.time_ns()) < 60 * 10**9, lines[3]
    # the hook needs no change (a4sx keeps it out of the cell, #2072): no uninstall advice
    assert calls() == [] and ["pane", "get", "w1:p2"] in calls.reads() and "uninstall" not in "".join(lines)
    # a4sx's own claim (an earlier launch of this cell), another integration's, no claim, or an odd source: nothing
    for claim in ("a4sx", "herdr:codex", "", "herdr:claude\x1b[2J"):
        monkeypatch.setenv("HERDR_FAKE_CLAIM", claim)
        amdx._herdr_before_start("reviewer", ARGV)
        assert "still holds this pane" not in capsys.readouterr().err


def test_herdrs_version_is_read_only_from_its_own_answer(monkeypatch):
    import subprocess as sp
    for out, rc, want in ((b"herdr 0.9.1\n", 0, (0, 9, 1)), (b"herdr 0.10.2 (abc)\n", 0, (0, 10, 2)),
                          (b"0.9.1\n", 0, None), (b"herdr x.y\n", 0, None), (b"herdr 0.9.1\n", 1, None)):
        monkeypatch.setattr(sp, "run", lambda *a, _o=out, _r=rc, **k: sp.CompletedProcess(a, _r, _o, b""))
        assert amdx._herdr_version("herdr") == want, out


def test_a_herdr_without_a_version_says_nothing_early(tmp_path, capsys, monkeypatch, herdr):
    monkeypatch.setattr(amdx, "_herdr_version", lambda b: None)
    assert amdx._herdr_before_start("reviewer", ARGV) == ""            # decided by the exit status, later


@pytest.mark.parametrize("mode,state", [("0.9.5", "registered"), ("0.9.1", "not_supported"), ("refuse", "not_taken")])
def test_cell_diagnose_says_what_a_herdr_restart_does(tmp_path, monkeypatch, capsys, herdr, mode, state):
    """Parity matrix row 10: `a4sx cell diagnose` names the pane, herdr's version and what a herdr restart does with
    the cell, from what the launch learnt (_herdr_before_start / _herdr_restore_tick fill one dict)."""
    set_mode, _calls = herdr
    set_mode(mode)
    monkeypatch.setenv("HERDR_FAKE_CLAIM", "herdr:claude" if mode == "0.9.1" else "a4sx")
    info: dict = {}
    amdx._herdr_before_start("reviewer", ARGV, info)
    # known before any session on 0.9.1 (the version): said as that, never "pending"
    assert info["pane"] == "w1:p2" and info["restore"] == ("not_supported" if mode == "0.9.1" else "pending")
    assert info["version"] == ([0, 9, 1] if mode == "0.9.1" else [0, 9, 5])
    tick = amdx._herdr_restore_tick({"sid": SID}, "reviewer", ["launch", "--cell", "reviewer"], info=info)
    _settle(tick)
    assert info["restore"] == state
    capsys.readouterr()
    doc = amdx._cell_diag_collect("reviewer", {"cell": "reviewer", "herdr": dict(info, junk="eyJsecret")})
    assert set(doc["launch"]["herdr"]) <= {"pane", "version", "claim", "restore"}
    lines = amdx._cell_diag_report(doc, None, True)
    ver = "0.9.1" if mode == "0.9.1" else "0.9.5"
    assert f"herdr: pane w1:p2, herdr {ver}; after a herdr restart: {amdx.CELL_TEXT_DIAG_HERDR_RESTORE[state]}" in lines
    text = "\n".join(lines)
    if mode == "0.9.1":
        assert "herdr: this pane is held by herdr:claude, not by a4sx" in lines
        assert "`herdr update --handoff` (the running server moves over)" in text
        assert "`a4sx launch --cell reviewer`" in text and "uninstall" not in text
        assert "herdr pane release-agent w1:p2 --source herdr:claude --agent claude --seq " in text
    else:
        assert "held by" not in text and "herdr update" not in text
    assert ("after a herdr restart, start this cell with" in text) == (mode == "refuse")


def test_cell_diagnose_has_no_herdr_line_outside_herdr(monkeypatch):
    monkeypatch.delenv("HERDR_ENV", raising=False)
    info: dict = {}
    assert amdx._herdr_before_start("reviewer", ARGV, info) == "" and info == {}
    doc = amdx._cell_diag_collect("reviewer", {"cell": "reviewer", "herdr": info})
    assert "herdr" not in doc["launch"]
    assert not [x for x in amdx._cell_diag_report(doc, None, True) if x.startswith("herdr")]


@pytest.mark.parametrize("answer", ["garbage", "huge", "timeout", "fail"])
def test_a_broken_herdr_read_says_nothing_and_never_blocks_long(monkeypatch, capsys, herdr, answer):
    import subprocess as sp
    import time as _t

    def run(argv, *a, **k):
        assert k.get("timeout") == amdx.HERDR_READ_S                 # each read at most 1 s before Claude Code
        if answer == "timeout":
            raise sp.TimeoutExpired(argv, k["timeout"])
        out = {"garbage": b"{not json", "huge": b"x" * (1 << 17), "fail": b""}[answer]
        return sp.CompletedProcess(argv, 1 if answer == "fail" else 0, out, b"")
    monkeypatch.setattr(sp, "run", run)
    t0 = _t.monotonic()
    assert amdx._herdr_pane_claim("herdr", "w1:p2") is None and amdx._herdr_version("herdr") is None
    assert amdx._herdr_before_start("reviewer", ARGV) == "" and _t.monotonic() - t0 < 1.0
    assert capsys.readouterr().err == ""


def test_a_new_herdr_with_an_old_claim_still_says_the_claim(monkeypatch, capsys, herdr):
    set_mode, calls = herdr
    set_mode("0.9.5")
    monkeypatch.setenv("HERDR_FAKE_CLAIM", "herdr:claude")
    assert amdx._herdr_before_start("reviewer", ARGV) == ""            # 0.9.5: nothing about restore
    err = capsys.readouterr().err
    assert "still holds this pane" in err and "can't restore" not in err


def test_cell_diagnose_states_known_before_a_session_and_a_registered_command_wins(monkeypatch, herdr):
    set_mode, _calls = herdr
    info: dict = {}
    amdx._herdr_before_start("reviewer", ["launch", "--cell", "reviewer", "--env", "API_TOKEN=s3cr3t"], info)
    assert info["restore"] == "masked"                                   # a masked start: never "pending"
    doc = amdx._cell_diag_collect("reviewer", {"cell": "reviewer", "herdr": info})
    again = amdx._cell_diag_collect("reviewer", doc["launch"])          # the snapshot read back outside the cell
    assert again["launch"]["herdr"] == doc["launch"]["herdr"]
    assert "nothing registered: the cell's start has values" in "\n".join(amdx._cell_diag_report(again, None, False))
    reg = {"pane": "w1:p2", "version": [0, 9, 1], "restore": "registered"}   # herdr took it: the version doesn't win
    text = "\n".join(amdx._cell_diag_report(amdx._cell_diag_collect("reviewer", {"cell": "reviewer", "herdr": reg}),
                                             None, True))
    assert "herdr starts this cell again" in text and "can't restore cells" not in text
    other = {"pane": "w1:p2", "restore": "pending", "claim": "herdr:codex"}
    text = "\n".join(amdx._cell_diag_report(amdx._cell_diag_collect("reviewer", {"cell": "reviewer", "herdr": other}),
                                             None, True))
    assert "held by herdr:codex" in text and "release-agent" not in text   # only herdr:claude gets the fix


def test_the_release_command_names_herdr_by_its_path_when_it_isnt_on_path(monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "which", lambda name: None)
    cmd = amdx._herdr_release_cmd("w1:p2", "/opt/herdr bin/herdr")
    assert cmd.startswith("'/opt/herdr bin/herdr' pane release-agent w1:p2 --source herdr:claude --agent claude --seq ")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/herdr")
    assert amdx._herdr_release_cmd("w1:p2", "/usr/bin/herdr").startswith("herdr pane release-agent w1:p2 ")
    # another herdr on PATH than the one a4sx found: named by its path
    assert amdx._herdr_release_cmd("w1:p2", "/opt/herdr/herdr").startswith("/opt/herdr/herdr pane release-agent ")


# ---- #2289 item 5: the pane's title and herdr's agent name are the cell's ------------------------------------------
def _settle_title(tick, budget=6.0):
    import time
    end = time.monotonic() + budget
    while time.monotonic() < end:
        tick()
        st = tick.title_state
        if st["pane"] is not None and st["agent"] is not None and st["job"] is None:
            return st
        time.sleep(0.02)
    return tick.title_state


def test_the_pane_and_its_agent_are_named_after_the_cell(herdr):
    _mode, calls = herdr
    st = _settle_title(amdx._herdr_title_tick("reviewer"))
    assert st["pane"] is True and st["agent"] is True
    assert calls.renames() == [["pane", "rename", "w1:p2", "reviewer"],
                               ["pane", "report-metadata", "w1:p2", "--source", "a4sx-launch", "--display-agent",
                                "reviewer"]]
    assert "." not in amdx.HERDR_META_SOURCE   # herdr refuses a source id with a dot
    assert calls() == []   # nothing else changed in herdr


def test_an_agent_herdr_hasnt_detected_yet_is_retried_then_left_alone(herdr, monkeypatch, capsys):
    mode, calls = herdr
    mode("refuse")   # this fake refuses every change: as a herdr that hasn't seen Claude Code (or has no such command)
    st = _settle_title(amdx._herdr_title_tick("reviewer"))
    assert st["pane"] is False and st["agent"] is False
    agent = [c for c in calls.renames() if c[1] == "report-metadata"]
    assert len(agent) == amdx.HERDR_TITLE_TRIES and len(calls.renames()) == amdx.HERDR_TITLE_TRIES + 1
    assert capsys.readouterr().err == ""   # display only: never a line about it


def test_outside_herdr_nothing_is_named(monkeypatch):
    monkeypatch.delenv("HERDR_ENV", raising=False)
    then = object()
    assert amdx._herdr_title_tick("reviewer", then) is then


def test_the_launch_names_the_pane(launcher, tmp_path, monkeypatch, capsys, herdr):
    _mode, calls = herdr
    _drive(launcher, tmp_path, monkeypatch, ARGV, lambda ov, cwd, tick: _session(ov, cwd, tick, rc=5))
    assert ["pane", "rename", "w1:p2", "reviewer"] in calls.renames()


# --- #2463 (herdr restore): the restore command carries the IS_SANDBOX its launch's caller exported ---------------

@pytest.mark.parametrize("val,want", [(None, []), ("1", ["env", "IS_SANDBOX=1"]), ("yes", []), ("0", []),
                                      ("1; rm", []), ("", []), (" 1", []), ("a b", [])])
def test_only_a_plain_is_sandbox_the_caller_exported_is_carried(val, want):
    env = {} if val is None else {"IS_SANDBOX": val}
    assert amdx._herdr_env_prefix(env) == want


def test_the_registered_restore_command_carries_is_sandbox(tmp_path, monkeypatch, herdr):
    _mode, calls = herdr
    monkeypatch.setenv("IS_SANDBOX", "1")
    tick = amdx._herdr_restore_tick({"sid": SID}, "reviewer", ["launch", "--cell", "reviewer"])
    _settle(tick)
    seen = calls()
    assert seen, "the restore command was not registered"
    cmd = seen[0][seen[0].index("--") + 1:]
    assert cmd[:3] == ["env", "IS_SANDBOX=1", amdx.PROG] and cmd[-1] == SID
    assert amdx._herdr_argv_ok(cmd)


def test_without_is_sandbox_the_restore_command_is_unchanged(tmp_path, monkeypatch, herdr):
    _mode, calls = herdr
    monkeypatch.delenv("IS_SANDBOX", raising=False)
    tick = amdx._herdr_restore_tick({"sid": SID}, "reviewer", ["launch", "--cell", "reviewer"])
    _settle(tick)
    cmd = calls()[0][calls()[0].index("--") + 1:]
    assert cmd[0] == amdx.PROG and "env" not in cmd[:1] and cmd[-1] == SID


# --- #2463 (herdr restore): a moved pane is registered where it is NOW, never at its stale launch-time id ----------

def test_a_moved_pane_is_registered_at_its_current_id(tmp_path, monkeypatch, herdr):
    _mode, calls = herdr
    monkeypatch.setenv("HERDR_FAKE_CURRENT", "w1:p4")   # HERDR_PANE_ID still says w1:p2 (herdr keeps the start id)
    info = {}
    tick = amdx._herdr_restore_tick({"sid": SID}, "reviewer", ["launch", "--cell", "reviewer"], info=info)
    _settle(tick)
    seen = calls()
    assert seen and seen[0][:3] == ["pane", "report-agent-session", "w1:p4"]
    assert info.get("pane") == "w1:p4"   # `cell diagnose` shows where it is now


def test_when_herdr_cant_say_the_launch_pane_is_used(tmp_path, monkeypatch, herdr):
    _mode, calls = herdr
    monkeypatch.setenv("HERDR_FAKE_CURRENT", "fail")
    tick = amdx._herdr_restore_tick({"sid": SID}, "reviewer", ["launch", "--cell", "reviewer"])
    _settle(tick)
    assert calls()[0][:3] == ["pane", "report-agent-session", "w1:p2"]


@pytest.mark.parametrize("out", ['{"result": {"pane": {"pane_id": "../x"}}}', "not json", '{"result": []}', ""])
def test_an_odd_pane_current_answer_falls_back(tmp_path, out):
    exe = tmp_path / "h"
    exe.write_text(f"#!{sys.executable}\nimport sys\nprint({out!r})\n")
    exe.chmod(0o700)
    assert amdx._herdr_current_pane(str(exe), "w9:p9") == "w9:p9"
