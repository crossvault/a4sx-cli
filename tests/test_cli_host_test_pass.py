"""`a4sx host test-pass`: on a throwaway test host, a pass the person makes
in their own terminal answers new cells' reduced-isolation question (#2118) for a limited time, so unattended test runs
don't stop at it.

- made only in a terminal, outside any agent session, by typing this computer's name; at most 72 h (default 24);
- bound to this host, this OS user and the a4sx sign-in here; it stops counting when the person signs in or out, or
  when a sign-in or key other than a cell's key is saved here; never when cell keys are saved or removed, nor when a
  sign-in or key is removed;
- never survives its end (checked at every use; a clock set back before the making doesn't count);
- it answers a new cell's question, and the question a cell with a stored yes asks again because the sign-ins or keys
  saved here changed; it never stores a yes; every such start prints one line with the end;
- `--off` ends it; `--status` shows it; a store that isn't a private file of yours counts as none.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import socket
import stat
import time

import pytest
import sys

from tests.test_cli_mesh_registry import MESH, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _launch, _store_cell, launcher  # noqa: F401
from tests.test_cli_0192_cell_messages import _signed_in
from tests.test_cli_cell_launch_profile import (MINT, PROFILE, _cell_ns, _mint_route, _mints, _reply,  # noqa: F401
                                                run)
from tests.test_cli_cell_launch_profile import CELL_KEY

_REAL_ANCESTOR = amdx._host_test_pass_agent_ancestor

HOST = "testbox-07"
MID = "0123456789abcdef0123456789abcdef"

# ---- the texts, verbatim ------------------------------------------------------
ASK = ("A test pass lets every new cell you start on this computer until {until} ({hours} h) run with reduced isolation "
       "without asking you: a4sx answers each new cell's reduced-isolation question for you, also for cells you said no "
       "to before (a4sx doesn't keep a no), for starts without a terminal and starts by your agents. Use it only on a "
       "throwaway test host. The agent in each such cell can read and use: that cell's key, and with it the cell's "
       "model access, and the provider sign-ins and keys of its router workspace, if it has one, in plain text; these "
       "a4sx sign-ins and keys saved here: {list}, and the key of every cell started here; your Claude Code login, "
       "including its refresh token; your Grok or Codex sign-in, if you have one here; every file your user can read. "
       "A message from another cell could steer an agent into sending these out. Under reduced isolation an agent of "
       "yours on this computer could forge this pass or extend it; this pass protects against mistakes, not against a "
       "determined agent. It counts only on this computer, for your user {user} and the a4sx account signed in here, "
       "ends at {until}, and stops counting when you sign in or out of a4sx here, or when a sign-in or key other than "
       "a cell's key is saved here. When a cell that already has your answer here asks again because the sign-ins or "
       "keys saved here changed, the pass answers that too; no answer is stored for the cells it starts. Type this "
       "computer's name ({host}) to make the test pass: ")
# N4: the pass's sentence, then what that harness's normal start line says the agent can read
PASS = ("«{cell}» starts with reduced isolation without asking: this computer's test pass answered for it (valid until "
        "{until})")
READS_CLAUDE = ("The agent runs as you on this computer and can read this cell's key, the a4sx sign-ins and keys saved "
                "here, your Claude Code login and your files. Connect it only with cells you trust.")
READS_GROK = ("Grok runs as you on this computer and can read this cell's key (and with it the cell's model access), the "
              "a4sx sign-ins and keys saved here, your Grok sign-in, your Claude Code login and your files. Connect it "
              "only with cells you trust.")
READS_CODEX = ("Codex runs as you on this computer and can read this cell's key (and with it the cell's model access "
               "through your a4sx router), the a4sx sign-ins and keys saved here, your Claude Code login and your "
               "files. Connect it only with cells you trust.")
START = PASS + ". " + READS_CLAUDE
START_REASK = PASS + ", also for the keys saved here since your last answer. " + READS_CLAUDE
AGENT_OTHER = ("The test pass wasn't made: this command runs inside an agent's session (Claude Code, Codex or Grok: "
               "{why}), and only you can make it, in your own terminal outside any agent session. Nothing was stored.")
WHY_ENV = ("your environment has {var} set; a tmux server or editor started from an agent passes it on to the "
           "terminals it opens")
WHY_PROC = "{name} (process {pid}) started this command"
ENV_MORE = " Open a new terminal that wasn't started from an agent, and run it there."
NO_TTY = ("The test pass wasn't made: it needs your answer in a terminal, and this command has none. Run `a4sx host "
          "test-pass` yourself in a terminal. Nothing was stored.")
AGENT = ("The test pass wasn't made: this command runs inside an a4sx agent session, and only you can make it, in your "
         "own terminal outside any agent session. Nothing was stored.")
TOO_LONG = ("The test pass wasn't made: --hours takes 1 to 72 (a test pass lasts at most 72 hours), not {hours}. Nothing "
            "was stored.")
NO_SIGNIN = ("The test pass wasn't made: no a4sx account is signed in on this computer, and a test pass holds only for "
             "the account signed in here. Sign in with `a4sx login`, then make it. Nothing was stored.")
MADE = ("Test pass made: until {until}, new cells on this computer start with reduced isolation without asking. "
        "`a4sx host test-pass --off` ends it now.")
OFF = "Test pass ended: new cells on this computer ask the reduced-isolation question again."
OFF_NONE = "There is no test pass on this computer. Nothing was changed."
STATUS = ("Test pass valid until {until} ({left} left), on this computer, for your user {user} and the a4sx account "
          "signed in here. `a4sx host test-pass --off` ends it.")
STATUS_NONE = "No test pass on this computer: new cells ask the reduced-isolation question."
STATUS_VOID = ("A test pass is stored on this computer, but it doesn't count: {why}. New cells ask the reduced-isolation "
               "question. `a4sx host test-pass --off` removes it.")
NO_TTY_CELL = ("«{cell}» didn't start: it would run with reduced isolation, and nobody has accepted that for this cell "
               "on this computer yet. Run `a4sx launch --cell {cell}` once in a terminal and answer the question, or "
               "add --mesh-reduced-isolation to accept it for this start only. No key was sent and nothing was stored.")


def test_the_texts_are_the_approved_ones():
    assert amdx.HOST_TEXT_TEST_PASS_ASK == ASK and amdx.HOST_TEXT_TEST_PASS_AGENT_OTHER == AGENT_OTHER
    assert amdx.HOST_TEXT_TEST_PASS_START.format(cell="c", until="U", reads=READS_CLAUDE) == START.format(cell="c",
                                                                                                         until="U")
    assert amdx.HOST_TEXT_TEST_PASS_START_REASK.format(cell="c", until="U", reads=READS_CLAUDE) == START_REASK.format(
        cell="c", until="U")
    assert amdx.HOST_TEXT_TEST_PASS_NO_TTY.format(prog="a4sx") == NO_TTY and amdx.HOST_TEXT_TEST_PASS_AGENT == AGENT
    assert amdx.HOST_TEXT_TEST_PASS_TOO_LONG == TOO_LONG and amdx.HOST_TEXT_TEST_PASS_NO_SIGNIN.format(prog="a4sx") \
        == NO_SIGNIN
    assert amdx.HOST_TEXT_TEST_PASS_MADE.replace("{prog}", "a4sx") == MADE and amdx.HOST_TEXT_TEST_PASS_OFF == OFF
    assert amdx.HOST_TEXT_TEST_PASS_OFF_NONE == OFF_NONE and amdx.HOST_TEXT_TEST_PASS_STATUS_NONE == STATUS_NONE
    assert amdx.HOST_TEXT_TEST_PASS_STATUS.replace("{prog}", "a4sx") == STATUS
    assert amdx.HOST_TEXT_TEST_PASS_STATUS_VOID.replace("{prog}", "a4sx") == STATUS_VOID
    assert amdx.HOST_TEXT_TEST_PASS_WHY_NEW_CRED == "a provider sign-in or key was saved here since it was made"
    assert "Under reduced isolation an agent of yours on this computer could " in ASK
    assert "protects against mistakes, not against a determined agent." in ASK


# ---- helpers -------------------------------------------------------------------------------------------------------
@pytest.fixture(autouse=True)
def _me(monkeypatch):
    """The person's own terminal on a test host (these tests may themselves run inside an a4sx harness)."""
    for e in ("A4SX_HARNESS", amdx.MESH_SESSION_ENV, "GROK_HOME", "CODEX_HOME", *amdx.HOST_TEST_PASS_AGENT_ENV):
        monkeypatch.delenv(e, raising=False)
    monkeypatch.setattr(amdx, "_under_a4sx_harness_process", lambda: False)
    monkeypatch.setattr(amdx, "_host_test_pass_agent_ancestor", lambda: None)   # these tests may run under an agent
    monkeypatch.setattr(amdx, "_host_test_pass_machine_id", lambda: MID)
    monkeypatch.setattr(socket, "gethostname", lambda: HOST)


def _ns(**kw):
    base = dict(cmd="host", host_cmd="test-pass", hours=None, off=False, status=False, config=None)
    base.update(kw)
    return argparse.Namespace(**base)


def _tty(monkeypatch, answers=None):
    monkeypatch.setattr(amdx, "_cell_consent_tty", lambda: True)
    asked: list = []

    def answer(prompt=""):
        if answers is None:
            pytest.fail("no question here")
        asked.append(prompt)
        return answers.pop(0)
    monkeypatch.setattr("builtins.input", answer)
    return asked


def _no_tty(monkeypatch):
    monkeypatch.setattr(amdx, "_cell_consent_tty", lambda: False)
    monkeypatch.setattr("builtins.input", lambda prompt="": pytest.fail("no question without a terminal"))


def _store() -> pathlib.Path:
    return pathlib.Path(amdx._host_test_pass_path())


def _make(monkeypatch, capsys, hours=None) -> int:
    _tty(monkeypatch, [HOST])
    rc = amdx.cmd_host_test_pass(_ns(hours=hours))
    out_of(capsys)
    return rc


def _when(ts):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts))


@pytest.fixture
def cell(run, monkeypatch):
    """A stored cell «reviewer» on a host where only reduced isolation runs, the person signed in here."""
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _signed_in(run.base, monkeypatch)
    _store_cell()
    _mint_route(run, (201, _reply()))
    return run


def _cns(tmp_path, reg, **kw):
    kw.setdefault("mesh_reduced_isolation", False)
    return _cell_ns(tmp_path, reg, **kw)


# ---- making it ------------------------------------------------------------------------------------------------------
def test_made_in_a_terminal_by_typing_the_host_name(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    asked = _tty(monkeypatch, [HOST])
    t0 = int(time.time())
    assert amdx.cmd_host_test_pass(_ns()) == 0
    out = out_of(capsys)
    rec = json.loads(_store().read_text())
    assert rec["until"] - rec["made"] == 24 * 3600 and abs(rec["made"] - t0) <= 2
    until = _when(rec["until"])
    session = f"your a4sx account session ({amdx._tilde(amdx.SESSION_FILE)})"
    assert "a4sx: " + ASK.format(until=until, hours=24, list=session, user=amdx._host_test_pass_user_name(),
                                 host=HOST) in out and len(asked) == 1
    assert "a4sx: " + MADE.format(until=until) in out
    st = os.lstat(_store())
    assert stat.S_IMODE(st.st_mode) == 0o600 and stat.S_IMODE(os.stat(_store().parent).st_mode) == 0o700
    body = _store().read_text()
    assert HOST not in body and MID not in body and "ge_" not in body   # hashes only, never the token
    # --hours: 1 to 72
    assert _make(monkeypatch, capsys, hours=72) == 0
    rec = json.loads(_store().read_text())
    assert rec["until"] - rec["made"] == 72 * 3600


@pytest.mark.parametrize("answer", ["y", "yes", HOST.upper(), HOST + "x", "", " testbox-0"])
def test_anything_but_the_exact_host_name_is_a_no(reg, monkeypatch, capsys, answer):
    _signed_in(reg.base, monkeypatch)
    _tty(monkeypatch, [answer])
    assert amdx.cmd_host_test_pass(_ns()) == 1
    assert "a4sx: No test pass was made. Nothing was stored." in out_of(capsys) and not _store().exists()


def test_end_of_input_is_a_no(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    _tty(monkeypatch)

    def eof(prompt=""):
        raise EOFError
    monkeypatch.setattr("builtins.input", eof)
    assert amdx.cmd_host_test_pass(_ns()) == 1 and not _store().exists()


def test_refused_without_a_terminal(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    _no_tty(monkeypatch)
    assert amdx.cmd_host_test_pass(_ns()) == 1
    assert out_of(capsys).strip() == "a4sx: " + NO_TTY and not _store().exists()


@pytest.mark.parametrize("marker", ["harness", "mesh", "grok", "codex", "ancestry"])
def test_refused_inside_an_agent_session(reg, monkeypatch, capsys, marker):
    _signed_in(reg.base, monkeypatch)
    _tty(monkeypatch)   # a terminal, too: still no question
    if marker == "harness":
        monkeypatch.setenv("A4SX_HARNESS", "1")
    elif marker == "mesh":
        monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    elif marker == "grok":
        monkeypatch.setenv("GROK_HOME", os.path.join(amdx._state_home(), "a4sx", "grok", "c1"))
    elif marker == "codex":
        monkeypatch.setenv("CODEX_HOME", os.path.join(amdx._state_home(), "a4sx", "codex", "c1"))
    else:
        monkeypatch.setattr(amdx, "_under_a4sx_harness_process", lambda: True)
    assert amdx.cmd_host_test_pass(_ns()) == 1
    assert out_of(capsys).strip() == "a4sx: " + AGENT and not _store().exists()
    # the writer refuses too (the backstop)
    with pytest.raises(amdx.ConfigError):
        amdx._host_test_pass_write({"v": 1})
    assert not _store().exists()


def test_the_mesh_session_gate_lets_the_command_say_it_itself():
    assert amdx._mesh_session_blocks(argparse.Namespace(cmd="host", host_cmd="test-pass")) is False


@pytest.mark.parametrize("hours", [0, 73, 1000, -5])
def test_refused_when_too_long(reg, monkeypatch, capsys, hours):
    _signed_in(reg.base, monkeypatch)
    _tty(monkeypatch)
    assert amdx.cmd_host_test_pass(_ns(hours=hours)) == 2
    assert out_of(capsys).strip() == "a4sx: " + TOO_LONG.format(hours=hours) and not _store().exists()


def test_refused_without_a_sign_in_or_a_host_id(reg, monkeypatch, capsys):
    for p in amdx.ENV_PREFIXES:
        monkeypatch.delenv(p + "SESSION", raising=False)
    _tty(monkeypatch)
    assert amdx.cmd_host_test_pass(_ns()) == 1
    assert out_of(capsys).strip() == "a4sx: " + NO_SIGNIN and not _store().exists()
    _signed_in(reg.base, monkeypatch)
    monkeypatch.setattr(amdx, "_host_test_pass_machine_id", lambda: None)
    assert amdx.cmd_host_test_pass(_ns()) == 1
    assert out_of(capsys).strip() == "a4sx: " + amdx.HOST_TEXT_TEST_PASS_NO_HOST_ID and not _store().exists()


# ---- status, --off, binding, expiry ---------------------------------------------------------------------------------
def test_status_and_off(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    assert amdx.cmd_host_test_pass(_ns(status=True)) == 0
    assert out_of(capsys).strip() == "a4sx: " + STATUS_NONE
    assert amdx.cmd_host_test_pass(_ns(off=True)) == 0
    assert out_of(capsys).strip() == "a4sx: " + OFF_NONE
    _make(monkeypatch, capsys, hours=5)
    rec = json.loads(_store().read_text())
    assert amdx.cmd_host_test_pass(_ns(status=True)) == 0
    out = out_of(capsys).strip()
    assert out.startswith("a4sx: Test pass valid until " + _when(rec["until"]) + " (4 h 5")
    assert out.endswith(f"left), on this computer, for your user {amdx._host_test_pass_user_name()} and the a4sx "
                        "account signed in here. `a4sx host test-pass --off` ends it.")
    monkeypatch.setenv("A4SX_HARNESS", "1")   # taking it away works inside an agent session too
    assert amdx.cmd_host_test_pass(_ns(off=True)) == 0
    assert out_of(capsys).strip() == "a4sx: " + OFF and not _store().exists()
    assert amdx._host_test_pass_check() == (None, None)


def _tomb(reason):
    """The store is a tombstone for `reason`: rewritten as ended, made/until kept, never a live pass again."""
    rec = json.loads(_store().read_text())
    assert rec["ended"] == reason and isinstance(rec["ended_at"], int) and "host" not in rec and "account" not in rec
    assert stat.S_IMODE(os.lstat(_store()).st_mode) == 0o600 and not _store().is_symlink()
    return rec


@pytest.mark.parametrize("cause", ["hostname", "machine", "user"])
def test_bound_to_this_host_and_user_and_another_one_ends_it_for_good(reg, monkeypatch, capsys, cause):
    _signed_in(reg.base, monkeypatch)
    _make(monkeypatch, capsys)
    made = json.loads(_store().read_text())
    assert amdx._host_test_pass_check()[0] is not None
    real_uid = amdx.pf_uid
    if cause == "hostname":
        monkeypatch.setattr(socket, "gethostname", lambda: "other-box")                   # a clone with another name
    elif cause == "machine":
        monkeypatch.setattr(amdx, "_host_test_pass_machine_id", lambda: "f" * 32)        # another machine
    else:
        monkeypatch.setattr(amdx, "pf_uid", lambda: 4242)                                # another user
    why = amdx.HOST_TEXT_TEST_PASS_WHY_USER if cause == "user" else amdx.HOST_TEXT_TEST_PASS_WHY_HOST
    assert amdx._host_test_pass_check() == (None, why)
    tomb = _tomb("user" if cause == "user" else "host")
    assert (tomb["made"], tomb["until"]) == (made["made"], made["until"])
    monkeypatch.setattr(socket, "gethostname", lambda: HOST)                             # back as it was
    monkeypatch.setattr(amdx, "_host_test_pass_machine_id", lambda: MID)
    monkeypatch.setattr(amdx, "pf_uid", real_uid)
    assert amdx._host_test_pass_check() == (None, why)                                   # still ended
    assert amdx.cmd_host_test_pass(_ns(status=True)) == 0
    assert out_of(capsys).strip() == "a4sx: " + STATUS_VOID.format(why=why)


def test_a_sign_out_or_another_sign_in_ends_it_for_good(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    token = pathlib.Path(amdx.SESSION_FILE).read_text()
    _make(monkeypatch, capsys)
    pathlib.Path(amdx.SESSION_FILE).unlink()                                              # signed out
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_ACCOUNT)
    _tomb("account")
    pathlib.Path(amdx.SESSION_FILE).write_text(token)                                     # and back in
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_ACCOUNT)
    assert amdx.cmd_host_test_pass(_ns(status=True)) == 0
    assert out_of(capsys).strip() == "a4sx: " + STATUS_VOID.format(why=amdx.HOST_TEXT_TEST_PASS_WHY_ACCOUNT)
    _make(monkeypatch, capsys)                                                            # another sign-in
    pathlib.Path(amdx.SESSION_FILE).write_text("ge_sess_" + "z" * 40)
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_ACCOUNT)
    pathlib.Path(amdx.SESSION_FILE).write_text(token)
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_ACCOUNT)
    _make(monkeypatch, capsys)                                                            # only a new pass counts
    assert amdx._host_test_pass_check()[0] is not None


def test_the_tombstone_write_is_private_and_atomic(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    _make(monkeypatch, capsys)
    before = os.lstat(_store()).st_ino
    renames = []
    real = os.replace
    monkeypatch.setattr(amdx.os, "replace", lambda a, b: (renames.append((a, b)), real(a, b))[1])
    pathlib.Path(amdx.SESSION_FILE).unlink()
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_ACCOUNT)
    assert len(renames) == 1 and renames[0][1] == str(_store()) and renames[0][0].endswith(".tmp")   # temp + rename
    assert os.lstat(_store()).st_ino != before                           # a new file renamed into place
    _tomb("account")
    assert [x for x in _store().parent.iterdir() if x.name.endswith(".tmp")] == []
    # a tombstone edited back (its reason dropped, or its fp not matching) is "edited": still ended
    rec = json.loads(_store().read_text())
    rec["ended"] = "nonsense"
    amdx._ipc_write_private(str(_store()), json.dumps(rec))
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_EDITED)
    _tomb("edited")
    # read-only looks tombstone too (the agent host's consent check, status): a narrowing write is allowed there
    monkeypatch.setenv("A4SX_HARNESS", "1")
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_EDITED)


def test_it_never_survives_its_end_and_a_clock_set_back_doesnt_count(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    _make(monkeypatch, capsys, hours=1)
    rec = json.loads(_store().read_text())
    assert amdx._host_test_pass_check(now=rec["until"] - 1)[0] is not None
    assert amdx._host_test_pass_check(now=rec["made"] - 299)[0] is not None              # a little skew: still counts
    assert amdx._host_test_pass_check(now=rec["made"] - 301) == (None, amdx.HOST_TEXT_TEST_PASS_WHY_CLOCK)
    assert _store().exists()
    ended = (None, amdx.HOST_TEXT_TEST_PASS_WHY_EXPIRED.format(until=_when(rec["until"])))
    assert amdx._host_test_pass_check(now=rec["until"]) == ended
    assert _store().exists()                                                # N7: a read-only look never removes it
    assert amdx._host_test_pass_check(now=rec["until"], remove=True) == ended
    assert not _store().exists()                                                          # the launch removes it
    assert amdx._host_test_pass_check() == (None, None)


def test_an_edited_or_too_long_pass_counts_as_none(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    _make(monkeypatch, capsys, hours=24)
    rec = json.loads(_store().read_text())
    for edit in ({"until": rec["until"] + 3600},                                          # extended by hand
                 {"until": rec["made"] + 100 * 3600, "fp": None},
                 {"account_var": "A4SX_SESSION", "fp": None},                             # a file pass with a var
                 {"account_src": "keyring", "fp": None}):
        bad = {**rec, **edit}
        if "fp" in edit:
            bad["fp"] = amdx._host_test_pass_fp(bad)                                      # even with a matching fp
        amdx._ipc_write_private(str(_store()), json.dumps(bad))
        assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_EDITED)
    amdx._ipc_write_private(str(_store()), "not json")
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_EDITED)
    amdx._ipc_write_private(str(_store()), json.dumps({**rec, "text": "0" * 16}))     # another question: its own reason
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_TEXT)


def test_a_store_that_isnt_private_is_ignored(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    _make(monkeypatch, capsys)
    good = _store().read_text()
    os.chmod(_store(), 0o666)
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_PRIVATE)
    os.chmod(_store(), 0o600)
    assert amdx._host_test_pass_check()[0] is not None
    _store().unlink()                                                                     # a link to a good copy
    target = _store().parent / "elsewhere.json"
    target.write_text(good)
    os.chmod(target, 0o600)
    _store().symlink_to(target)
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_PRIVATE)
    _tty(monkeypatch, [HOST])                                                             # making refuses to write over it
    assert amdx.cmd_host_test_pass(_ns()) == 1 and _store().is_symlink()
    assert "it couldn't be stored" in out_of(capsys)


# ---- the launch: new cells answered, the per-start line, nothing stored ------------------------------------------------
def test_new_cells_start_without_a_terminal_on_the_pass(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _no_tty(monkeypatch)                                                                 # without it: refused
    assert str(_launch(_cns(tmp_path, reg))) == "a4sx: " + NO_TTY_CELL.format(cell="reviewer")
    _make(monkeypatch, capsys)
    until = _when(json.loads(_store().read_text())["until"])
    _no_tty(monkeypatch)
    monkeypatch.setenv("A4SX_HARNESS", "1")                                              # an agent's unattended run
    reg.seen.clear()
    assert amdx.cmd_launch(_cns(tmp_path, reg)) == 0
    err = out_of(capsys)
    line = "a4sx: " + START.format(cell="reviewer", until=until)
    assert err.count(line) == 1 and reg.seen["proxy"] and len(_mints(reg)) >= 1
    assert "will run with reduced isolation" not in err and "Reduced isolation for «reviewer»" not in err
    assert not pathlib.Path(amdx._cell_consent_path()).exists()                         # no yes is stored
    assert amdx._cell_consent_state(str(amdx._mesh_cell_key_path(MESH, "reviewer"))) == "accepted"
    # a terminal start is answered too (one line, no question)
    monkeypatch.delenv("A4SX_HARNESS")
    _tty(monkeypatch, None)
    assert amdx.cmd_launch(_cns(tmp_path, reg)) == 0
    assert out_of(capsys).count(line) == 1
    # ended: the cell asks again (it was never answered by the person)
    amdx.cmd_host_test_pass(_ns(off=True))
    out_of(capsys)
    _no_tty(monkeypatch)
    assert str(_launch(_cns(tmp_path, reg))) == "a4sx: " + NO_TTY_CELL.format(cell="reviewer")


def test_three_new_cells_in_a_row_under_one_pass(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _make(monkeypatch, capsys)
    until = _when(json.loads(_store().read_text())["until"])
    _no_tty(monkeypatch)
    for i, name in enumerate(("t1", "t2", "t3")):                                      # each one saves a cell key here
        _store_cell(name=name, iid="ins_" + str(i + 1) * 32, key=CELL_KEY)
        reg.seen.clear()
        assert amdx.cmd_launch(_cns(tmp_path, reg, cell=name)) == 0, name
        assert out_of(capsys).count("a4sx: " + START.format(cell=name, until=until)) == 1
    assert amdx._host_test_pass_check()[0] is not None


def test_a_cell_with_a_stored_yes_keeps_it_and_its_re_ask_is_answered(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _tty(monkeypatch, ["y"])                                                              # the person's own yes
    assert amdx.cmd_launch(_cns(tmp_path, reg)) == 0
    out_of(capsys)
    stored = pathlib.Path(amdx._cell_consent_path()).read_text()
    _make(monkeypatch, capsys)
    until = _when(json.loads(_store().read_text())["until"])
    _no_tty(monkeypatch)
    assert amdx.cmd_launch(_cns(tmp_path, reg)) == 0                                     # covered: the usual line
    err = out_of(capsys)
    assert "a4sx: " + amdx.MESH_TEXT_CELL_CONSENT_EVERY.format(cell="reviewer") in err and "test pass" not in err
    # a key saved here since the yes (#2618: the cell would ask again): the pass answers, the reason in its line
    _store_cell(name="other", iid="ins_" + "9" * 32, key="ge_read_" + "e" * 52)
    assert amdx.cmd_launch(_cns(tmp_path, reg)) == 0
    err = out_of(capsys)
    assert err.count("a4sx: " + START_REASK.format(cell="reviewer", until=until)) == 1
    assert "asks again" not in err and "will run with reduced isolation" not in err
    assert pathlib.Path(amdx._cell_consent_path()).read_text() == stored                 # nothing stored
    # a yes to an earlier question text is not the pass's to answer: the person's answer decides
    monkeypatch.setattr(amdx, "MESH_TEXT_CELL_CONSENT_ASK", amdx.MESH_TEXT_CELL_CONSENT_ASK + " ")
    refusal = str(_launch(_cns(tmp_path, reg)))
    assert refusal.startswith("a4sx: " + NO_TTY_CELL.format(cell="reviewer")) and "test pass" not in refusal


def test_a_pass_that_doesnt_count_says_why_at_the_refused_start(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _make(monkeypatch, capsys)
    pathlib.Path(amdx.SESSION_FILE).write_text("ge_sess_" + "y" * 40)                     # signed in again
    _no_tty(monkeypatch)
    assert str(_launch(_cns(tmp_path, reg))) == ("a4sx: " + NO_TTY_CELL.format(cell="reviewer") + " The test pass on "
                                                 "this computer doesn't count: "
                                                 + amdx.HOST_TEXT_TEST_PASS_WHY_ACCOUNT + ".")
    assert amdx._cell_consent_state(str(amdx._mesh_cell_key_path(MESH, "reviewer"))) == "needed"


def test_an_expired_pass_answers_nothing(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _make(monkeypatch, capsys, hours=1)
    real = time.time
    monkeypatch.setattr(amdx.time, "time", lambda: real() + 3601)
    _no_tty(monkeypatch)
    refusal = str(_launch(_cns(tmp_path, reg)))
    assert refusal.startswith("a4sx: " + NO_TTY_CELL.format(cell="reviewer") + " The test pass on this computer "
                              "doesn't count: it ended at ")
    assert not _store().exists()


def test_a_new_non_cell_key_ends_it_for_good_cell_keys_and_later_removals_dont(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _make(monkeypatch, capsys)
    assert json.loads(_store().read_text())["items"]                                     # the session, hashed
    _store_cell(name="t1", iid="ins_" + "1" * 32, key=CELL_KEY)                          # a cell key: still counts
    creds = lambda: amdx._mesh_stored_credentials(amdx._load_config())   # noqa: E731
    assert amdx._host_test_pass_check(creds())[0] is not None
    apikey = pathlib.Path(amdx.APIKEY_FILE)                                              # a key a4sx saves: ends it
    apikey.write_text("ge_tok_" + "a" * 40)
    assert amdx._host_test_pass_check(creds()) == (None, amdx.HOST_TEXT_TEST_PASS_WHY_NEW_CRED)
    assert amdx.cmd_host_test_pass(_ns(status=True)) == 0
    assert out_of(capsys).strip() == "a4sx: " + STATUS_VOID.format(why=amdx.HOST_TEXT_TEST_PASS_WHY_NEW_CRED)
    _no_tty(monkeypatch)
    assert str(_launch(_cns(tmp_path, reg, cell="t1"))) == (
        "a4sx: " + NO_TTY_CELL.format(cell="t1") + " The test pass on this computer doesn't count: "
        + amdx.HOST_TEXT_TEST_PASS_WHY_NEW_CRED + ".")
    apikey.unlink()                                                    # gone again: still ended (terminal)
    assert amdx._host_test_pass_check(creds()) == (None, amdx.HOST_TEXT_TEST_PASS_WHY_NEW_CRED)
    assert json.loads(_store().read_text())["ended"] == "new_cred"
    # made with the key saved, then the key removed: a removal never ends it ("saved")
    apikey.write_text("ge_tok_" + "a" * 40)
    _make(monkeypatch, capsys)
    apikey.unlink()
    assert amdx._host_test_pass_check(creds())[0] is not None
    _no_tty(monkeypatch)
    assert amdx.cmd_launch(_cns(tmp_path, reg, cell="t1")) == 0
    assert "test pass answered for it" in out_of(capsys)


# ---- review round (#2677): N2, N4, N6, N7 ----------------------------------------------------------------------------
@pytest.mark.parametrize("marker,value", [("CLAUDECODE", "1"), ("CLAUDE_CODE_ENTRYPOINT", "cli"),
                                          ("CODEX_SANDBOX", "seatbelt"), ("CODEX_SANDBOX_NETWORK_DISABLED", "1"),
                                          ("CODEX_THREAD_ID", "t1"), ("GROK_SESSION_ID", "s1"),
                                          ("GROK_LEADER_SOCKET", "/g/leader.sock")])
def test_refused_in_a_claude_codex_or_grok_session_a4sx_didnt_start(reg, monkeypatch, capsys, marker, value):
    _signed_in(reg.base, monkeypatch)
    _tty(monkeypatch)
    monkeypatch.setenv(marker, value)
    assert amdx.cmd_host_test_pass(_ns()) == 1
    assert out_of(capsys).strip() == ("a4sx: " + AGENT_OTHER.format(why=WHY_ENV.format(var=marker)) + ENV_MORE)
    assert not _store().exists()
    with pytest.raises(amdx.ConfigError):
        amdx._host_test_pass_write({"v": 1})


@pytest.mark.parametrize("harness,reads", [("claude", READS_CLAUDE), ("grok", READS_GROK), ("codex", READS_CODEX)])
def test_the_start_line_says_what_that_harness_s_start_line_says(monkeypatch, harness, reads):
    monkeypatch.setattr(amdx, "_GROK_LAUNCH", [harness == "grok"])
    monkeypatch.setattr(amdx, "_CODEX_CELL", [harness == "codex"])
    assert amdx._host_test_pass_reads("rev") == reads
    every = {"claude": amdx.MESH_TEXT_CELL_CONSENT_EVERY, "grok": amdx.MESH_TEXT_CELL_CONSENT_EVERY_GROK,
             "codex": amdx.MESH_TEXT_CELL_CONSENT_EVERY_CODEX}[harness].format(cell="rev")
    assert every.endswith(reads[1:])                       # never less than the normal start line


def test_off_on_a_folder_is_refused_cleanly(reg, monkeypatch, capsys):
    _store().parent.mkdir(parents=True, exist_ok=True)
    _store().mkdir()
    assert amdx.cmd_host_test_pass(_ns(off=True)) == 1
    assert out_of(capsys).strip() == "a4sx: " + amdx.HOST_TEXT_TEST_PASS_OFF_NOT_FILE.format(
        path=amdx._tilde(str(_store())))
    assert _store().is_dir()
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_PRIVATE)


def test_read_only_looks_never_remove_an_expired_pass(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _make(monkeypatch, capsys, hours=1)
    real = time.time
    monkeypatch.setattr(amdx.time, "time", lambda: real() + 3601)
    assert amdx.cmd_host_test_pass(_ns(status=True)) == 0
    assert "it ended at" in out_of(capsys) and _store().exists()
    assert amdx._cell_consent_state(str(amdx._mesh_cell_key_path(MESH, "reviewer"))) == "needed"
    assert _store().exists()                                                   # the agent host's check: read-only
    _no_tty(monkeypatch)
    _launch(_cns(tmp_path, reg))
    assert not _store().exists()                                               # the launch removes it


def test_a_cell_known_only_after_the_pre_check_is_checked_again(cell, tmp_path, monkeypatch, capsys):
    """Review N2: `launch --cell X` re-keys a cell that moved away and starts it here: the pre check had no ref (a new
    cell, kind "new"). Its old record here is for an earlier question text, which the pass never answers."""
    reg = cell
    _make(monkeypatch, capsys)
    key = str(amdx._mesh_cell_key_path(MESH, "reviewer"))
    ref = {**amdx._cell_consent_ref(key), "name": "reviewer"}
    real_ask = amdx.MESH_TEXT_CELL_CONSENT_ASK
    monkeypatch.setattr(amdx, "MESH_TEXT_CELL_CONSENT_ASK", "an earlier question {cell} {router} {list}")
    amdx._cell_consent_save(ref, [], amdx._cell_consent_router(None))           # the old record here
    monkeypatch.setattr(amdx, "MESH_TEXT_CELL_CONSENT_ASK", real_ask)
    assert amdx._cell_consent_any(ref) is not None and amdx._cell_consent_record(ref) is None
    a = argparse.Namespace(mesh_consent=None, mesh_reduced_isolation=False, yes=False)
    assert amdx._cell_consent_pre(a, None, [], "reviewer") and a.mesh_consent == "pass"   # decided without the cell
    a.mesh_cell = {"name": "reviewer", "key": key, "instance_id": IID, "mesh_id": MESH}
    a.mesh_sel = {"tier": "reduced", "consent": "pass"}
    _no_tty(monkeypatch)
    with pytest.raises(SystemExit) as e:
        amdx._cell_consent_post(a, None, None)
    assert str(e.value).startswith("a4sx: " + NO_TTY_CELL.format(cell="reviewer"))
    assert "test pass answered" not in out_of(capsys)
    # with a terminal: the question, as without a pass
    asked = _tty(monkeypatch, ["n"])
    a.mesh_consent = "pass"
    with pytest.raises(SystemExit):
        amdx._cell_consent_post(a, None, None)
    assert len(asked) == 1


# ---- the review: the structural check (the process tree), with a fake /proc ------------------------------------------------
def _fake_proc(root: pathlib.Path, chain):
    """chain: [(pid, ppid, comm, argv)], the first one this process's parent."""
    for pid, ppid, comm, argv in chain:
        d = root / str(pid)
        d.mkdir(parents=True)
        (d / "stat").write_bytes(f"{pid} ({comm}) S {ppid} 1 1 0".encode())
        (d / "comm").write_text(comm + "\n")
        (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")


SHELLS = [(900, 800, "bash", ["bash"]), (800, 700, "tmux: server", ["tmux"])]


@pytest.mark.parametrize("agent,hit", [
    ((700, 1, "claude", ["claude", "--resume"]), True),
    ((700, 1, "codex", ["/usr/local/bin/codex"]), True),
    ((700, 1, "grok", ["grok", "agent"]), True),
    ((700, 1, "node", ["node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"]), True),
    ((700, 1, "node", ["node", "/opt/n/lib/node_modules/@openai/codex/bin/codex.js"]), True),
    ((700, 1, "bun", ["bun", "/home/me/.grok/bin/grok/index.js"]), True),
    ((700, 1, "MainThread", ["/home/me/.local/bin/claude"]), True),                       # argv[0]'s name
    ((700, 1, "node", ["node", "server.js", "--name", "claude-codex-docs"]), False),     # a name in a word only
    ((700, 1, "sshd", ["sshd: me@pts/0"]), False),
    ((700, 1, "python3", ["python3", "/x/claude-code/run.py"]), False),                  # not a node/bun runtime
])
def test_an_agent_up_the_process_tree_is_found(tmp_path, monkeypatch, agent, hit):
    monkeypatch.setattr(sys, "platform", "linux")
    _fake_proc(tmp_path, SHELLS + [agent])
    monkeypatch.setattr(amdx, "HOST_TEST_PASS_PROC", str(tmp_path))
    monkeypatch.setattr(amdx.os, "getppid", lambda: 900)
    got = _REAL_ANCESTOR()
    assert (got is not None) is hit
    if hit:
        assert got[1] == 700


def test_the_tree_check_is_bounded_and_never_refuses_on_an_unreadable_tree(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(amdx, "HOST_TEST_PASS_PROC", str(tmp_path))
    monkeypatch.setattr(amdx.os, "getppid", lambda: 900)
    assert _REAL_ANCESTOR() is None                                                       # nothing readable
    _fake_proc(tmp_path, [(900, 901, "bash", ["bash"]), (901, 900, "bash", ["bash"])])   # a loop
    assert _REAL_ANCESTOR() is None
    deep = tmp_path / "deep"
    _fake_proc(deep, [(1000 + i, 1001 + i, "sh", ["sh"]) for i in range(70)] + [(1070, 1, "claude", ["claude"])])
    monkeypatch.setattr(amdx, "HOST_TEST_PASS_PROC", str(deep))
    monkeypatch.setattr(amdx.os, "getppid", lambda: 1000)
    assert _REAL_ANCESTOR() is None                                                       # past 64 levels: not looked at
    monkeypatch.setattr(amdx.os, "getppid", lambda: 1030)
    assert _REAL_ANCESTOR() == ("claude", 1070)


def test_making_is_refused_under_an_agent_process_without_its_env(reg, monkeypatch, capsys, tmp_path):
    _signed_in(reg.base, monkeypatch)
    _tty(monkeypatch)
    monkeypatch.setattr(sys, "platform", "linux")
    _fake_proc(tmp_path / "p", SHELLS + [(700, 1, "claude", ["claude"])])
    monkeypatch.setattr(amdx, "HOST_TEST_PASS_PROC", str(tmp_path / "p"))
    monkeypatch.setattr(amdx.os, "getppid", lambda: 900)
    monkeypatch.setattr(amdx, "_host_test_pass_agent_ancestor", _REAL_ANCESTOR)          # env markers all unset
    assert amdx.cmd_host_test_pass(_ns()) == 1
    assert out_of(capsys).strip() == "a4sx: " + AGENT_OTHER.format(why=WHY_PROC.format(name="claude", pid=700))
    assert not _store().exists()
    with pytest.raises(amdx.ConfigError):
        amdx._host_test_pass_write({"v": 1})


def test_the_process_name_in_the_refusal_is_cleaned(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    _tty(monkeypatch)
    monkeypatch.setattr(amdx, "_host_test_pass_agent_ancestor", lambda: ("claude\x1b[31m\nx" + "y" * 200, 42))
    assert amdx.cmd_host_test_pass(_ns()) == 1
    out = out_of(capsys).strip()
    assert "\x1b" not in out and "\n" not in out and "(process 42)" in out and "y" * 70 not in out


class _Ps:
    def __init__(self, out=None, raise_=None):
        self.out, self.raise_, self.calls = out, raise_, []

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        if self.raise_ is not None:
            raise self.raise_
        return type("R", (), {"stdout": self.out, "returncode": 0})()


def test_macos_one_bounded_ps_snapshot(monkeypatch):
    import subprocess
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(amdx, "pf_mac", lambda: True)
    monkeypatch.setattr(amdx.os, "getppid", lambda: 900)
    ps = _Ps("  900   800 -zsh\n  800   700 /usr/bin/login -pf me\n  700     1 /opt/homebrew/bin/node "
             "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js\n")
    monkeypatch.setattr(subprocess, "run", ps)
    assert _REAL_ANCESTOR() == ("node", 700)
    assert len(ps.calls) == 1 and ps.calls[0][0][:4] == ["/bin/ps", "-A", "-ww", "-o"]  # one snapshot, -ww
    assert ps.calls[0][1]["timeout"] <= 3
    ps2 = _Ps("  900   800 -zsh\n  800     1 /usr/bin/login -pf me\n")
    monkeypatch.setattr(subprocess, "run", ps2)
    assert _REAL_ANCESTOR() is None
    for err in (subprocess.TimeoutExpired(["ps"], 3), OSError("no ps")):             # never refuses on a timeout
        monkeypatch.setattr(subprocess, "run", _Ps(raise_=err))
        assert _REAL_ANCESTOR() is None


# ---- delta review (#2677 BLOCK): the start-here flow checks the pass BEFORE the re-key (#2309 j) ---------------------
from tests.test_cli_cell_start_elsewhere import HERE, LOCATE, _here_ok, _loc  # noqa: E402
from tests.test_cli_mesh_cell_first import CARD, _cell_path, _launch_ns  # noqa: E402


def _here_flow(launcher, monkeypatch, capsys):
    """A host where only reduced isolation runs, a cell «reviewer» not stored here, a test pass, no terminal."""
    reg = launcher
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    reg.on("POST", LOCATE, _loc())
    reg.on("POST", HERE, _here_ok())
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    _make(monkeypatch, capsys)
    assert _store().exists()
    _no_tty(monkeypatch)
    return reg


def _record(text_changed: bool):
    """A yes stored here for the cell's instance id (it ran here before), for the list saved here now."""
    ref = {"name": "reviewer", "instance_id": IID, "base": amdx._mesh_reg_base(), "mesh_id": MESH}
    real = amdx.MESH_TEXT_CELL_CONSENT_ASK
    if text_changed:
        amdx.MESH_TEXT_CELL_CONSENT_ASK = "an earlier question {cell} {router} {list}"
    try:
        amdx._cell_consent_save(ref, amdx._mesh_stored_credentials(None), amdx.CELL_CONSENT_ROUTER_ANY)
    finally:
        amdx.MESH_TEXT_CELL_CONSENT_ASK = real
    return ref


def test_here_flow_a_covering_yes_starts_on_that_yes(launcher, tmp_path, monkeypatch, capsys):
    reg = _here_flow(launcher, monkeypatch, capsys)
    ref = _record(text_changed=False)
    assert amdx._cell_consent_covers(ref, amdx._mesh_stored_credentials(None))
    a = _launch_ns(tmp_path, cell="reviewer", mesh_reduced_isolation=False)
    assert str(_launch(a)) == "stop-at-ipc-preflight"                        # it starts (up to the preflight)
    assert a.mesh_consent == "stored" and len([c for c in reg.calls if c.path == HERE]) == 1
    err = capsys.readouterr().err
    assert "didn't start" not in err and "another list" not in err and "test pass answered" not in err


def test_here_flow_a_record_for_another_question_is_refused_before_the_re_key(launcher, tmp_path, monkeypatch,
                                                                               capsys):
    reg = _here_flow(launcher, monkeypatch, capsys)
    _record(text_changed=True)
    e = _launch(_launch_ns(tmp_path, cell="reviewer", mesh_reduced_isolation=False))
    assert str(e).startswith("a4sx: " + NO_TTY_CELL.format(cell="reviewer"))
    assert "earlier version of the question" in str(e)
    assert [c for c in reg.calls if c.path == LOCATE] and not [c for c in reg.calls if c.path == HERE]   # no re-key
    assert not _cell_path().exists()                                                       # nothing changed here


def test_here_flow_a_new_cell_starts_on_the_pass(launcher, tmp_path, monkeypatch, capsys):
    reg = _here_flow(launcher, monkeypatch, capsys)
    a = _launch_ns(tmp_path, cell="reviewer", mesh_reduced_isolation=False)
    assert str(_launch(a)) == "stop-at-ipc-preflight"
    assert a.mesh_consent == "pass" and len([c for c in reg.calls if c.path == HERE]) == 1


# ---- delta review: where the sign-in comes from; transient read errors; no overwrite of a newer pass --------
ENV_SESSION = amdx.ENV_PREFIXES[0] + "SESSION"
SRC_FILE_ENV = ("it was made with your saved a4sx sign-in, and this shell uses the sign-in from the {var} environment "
                "variable")
SRC_ENV_FILE = ("it was made with the sign-in from the {var} environment variable, and this shell uses your saved a4sx "
                "sign-in")
SRC_ENV_NONE = "it was made with the sign-in from the {var} environment variable, which isn't set in this shell"
WHY_TEXT = "a4sx's question changed since it was made; make it again"


def test_the_sign_in_source_and_question_texts_are_the_approved_ones():
    assert amdx.HOST_TEXT_TEST_PASS_WHY_SRC_FILE_ENV == SRC_FILE_ENV
    assert amdx.HOST_TEXT_TEST_PASS_WHY_SRC_ENV_FILE == SRC_ENV_FILE
    assert amdx.HOST_TEXT_TEST_PASS_WHY_SRC_ENV_NONE == SRC_ENV_NONE
    assert amdx.HOST_TEXT_TEST_PASS_WHY_TEXT == WHY_TEXT


def test_a_pass_made_with_the_saved_sign_in_and_a_shell_with_the_variable(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    _make(monkeypatch, capsys)
    assert json.loads(_store().read_text())["account_src"] == "file"
    monkeypatch.setenv(ENV_SESSION, "ge_sess_" + "e" * 40)                 # a shell with another sign-in in the env
    assert amdx._host_test_pass_check() == (None, SRC_FILE_ENV.format(var="A4SX_SESSION"))
    assert "ended" not in json.loads(_store().read_text())                # not ended: only not here
    monkeypatch.delenv(ENV_SESSION)
    assert amdx._host_test_pass_check()[0] is not None                     # counts again without the variable
    pathlib.Path(amdx.SESSION_FILE).write_text("ge_sess_" + "f" * 40)     # the same place, another sign-in: ended
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_ACCOUNT)
    _tomb("account")


def test_a_pass_made_with_the_variable_and_a_shell_without_it(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)                                       # a saved sign-in too
    monkeypatch.setenv(ENV_SESSION, "ge_sess_" + "e" * 40)
    _make(monkeypatch, capsys)
    assert json.loads(_store().read_text())["account_src"] == "env"
    monkeypatch.delenv(ENV_SESSION)                                         # another shell, without the variable
    assert amdx._host_test_pass_check() == (None, SRC_ENV_FILE.format(var="A4SX_SESSION"))
    pathlib.Path(amdx.SESSION_FILE).unlink()                                # nor a saved one: still not ended
    assert amdx._host_test_pass_check()[1] == SRC_ENV_NONE.format(var="A4SX_SESSION")   # no sign-in at all
    assert "ended" not in json.loads(_store().read_text())
    monkeypatch.setenv(ENV_SESSION, "ge_sess_" + "e" * 40)
    assert amdx._host_test_pass_check()[0] is not None
    monkeypatch.setenv(ENV_SESSION, "ge_sess_" + "g" * 40)                 # the variable with another sign-in: ended
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_ACCOUNT)
    _tomb("account")


@pytest.mark.parametrize("err", [FileNotFoundError(2, "gone"), OSError(24, "Too many open files"), OSError(5, "EIO")])
def test_a_read_that_fails_is_no_pass_this_time_never_a_tombstone(reg, monkeypatch, capsys, err):
    _signed_in(reg.base, monkeypatch)
    _make(monkeypatch, capsys)
    body = _store().read_text()

    def fail(p, offer=True):
        raise err
    monkeypatch.setattr(amdx, "_mesh_read_small", fail)
    assert amdx._host_test_pass_check() == (None, None)
    assert _store().read_text() == body                                    # untouched


def test_a_tombstone_never_overwrites_a_pass_made_after_the_read(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    _make(monkeypatch, capsys)
    old = json.loads(_store().read_text())
    seen = amdx._host_test_pass_seen(str(_store()))
    _make(monkeypatch, capsys, hours=5)                                    # a new pass, made a moment later
    newer = _store().read_text()
    assert amdx._host_test_pass_end(str(_store()), old, "account", seen)[1] == amdx.HOST_TEXT_TEST_PASS_WHY_ACCOUNT
    assert _store().read_text() == newer                                   # not overwritten
    assert [x for x in _store().parent.iterdir() if x.name.endswith(".tmp")] == []


def test_an_older_prefix_variable_is_named_as_it_is(reg, monkeypatch, capsys):
    old = amdx.ENV_PREFIXES[-1] + "SESSION"
    assert old != "A4SX_SESSION"
    _signed_in(reg.base, monkeypatch)
    monkeypatch.setenv(old, "ge_sess_" + "o" * 40)
    _make(monkeypatch, capsys)
    assert json.loads(_store().read_text())["account_var"] == old
    monkeypatch.delenv(old)
    assert amdx._host_test_pass_check() == (None, SRC_ENV_FILE.format(var=old))
    pathlib.Path(amdx.SESSION_FILE).unlink()
    assert amdx._host_test_pass_check() == (None, SRC_ENV_NONE.format(var=old))
    _signed_in(reg.base, monkeypatch)
    _make(monkeypatch, capsys)                                                    # made with the saved sign-in
    monkeypatch.setenv(old, "ge_sess_" + "o" * 40)
    assert amdx._host_test_pass_check() == (None, SRC_FILE_ENV.format(var=old))


@pytest.mark.parametrize("err", [OSError(24, "Too many open files"), OSError(5, "EIO"), PermissionError(13, "denied")])
def test_an_unreadable_session_file_is_no_pass_this_time_never_ended(reg, monkeypatch, capsys, err):
    _signed_in(reg.base, monkeypatch)
    _make(monkeypatch, capsys)
    body = _store().read_text()
    real = amdx.pf_open_regular
    calls = []

    def once(path, *a, **k):
        if path == amdx.SESSION_FILE and not calls:
            calls.append(path)
            raise err
        return real(path, *a, **k)
    monkeypatch.setattr(amdx, "pf_open_regular", once)
    rec, why = amdx._host_test_pass_check()
    assert rec is None and why.startswith("your a4sx sign-in couldn't be read just now (")
    assert _store().read_text() == body                                           # unchanged, not ended
    assert amdx._host_test_pass_check()[0] is not None                            # the next check counts again


def test_an_empty_session_file_is_signed_out_and_ends_it(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    _make(monkeypatch, capsys)
    pathlib.Path(amdx.SESSION_FILE).write_text("")
    assert amdx._host_test_pass_check() == (None, amdx.HOST_TEXT_TEST_PASS_WHY_ACCOUNT)
    _tomb("account")


def test_a_pass_for_an_earlier_question_ends_with_its_own_reason(reg, monkeypatch, capsys):
    _signed_in(reg.base, monkeypatch)
    _make(monkeypatch, capsys)
    monkeypatch.setattr(amdx, "HOST_TEXT_TEST_PASS_ASK", amdx.HOST_TEXT_TEST_PASS_ASK + " ")   # an upgrade
    assert amdx._host_test_pass_check() == (None, WHY_TEXT)
    _tomb("text")
    assert amdx.cmd_host_test_pass(_ns(status=True)) == 0
    assert out_of(capsys).strip() == "a4sx: " + STATUS_VOID.format(why=WHY_TEXT)
