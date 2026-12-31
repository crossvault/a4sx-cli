"""CLI 0.32.0: reduced isolation by default after a one-time yes (#2118 box `cell-isolation-default` = consent_once).

- a cell no longer needs --mesh-reduced-isolation on every start: its first start on a computer, in a terminal, asks
  the box's question once (what the agent can read, the router part only for a router cell) and stores the yes per
  cell per computer; it asks again when that list changes (an item more or fewer, another router workspace or none);
- every later start prints the box's one warning line;
- a start without a terminal (or with --yes, or inside an a4sx harness) needs the stored yes or the old flag, else the
  box's "didn't start" text, before any key is sent or anything is stored;
- the old flag keeps working: consent for that start only, never stored;
- --mesh-isolated refuses every start that would run with reduced isolation, with the box's text and the reason;
- the store lives in a4sx's state dir (0600), and the cell's settings layer denies writing it.
"""
from __future__ import annotations

import ast
import inspect
import json
import os
import pathlib
import stat

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import IID, _launch, _store_cell, launcher  # noqa: F401
from tests.test_cli_0192_cell_messages import _signed_in
from tests.test_cli_cell_launch_profile import (MINT, PROFILE, _cell_ns, _mint_route, _mints, _reply,  # noqa: F401
                                                run)

# ---- the box's texts, verbatim (issue #2118, box b; its line breaks are only wrapping) ------------------------------
EVERY = ("Reduced isolation for «{cell}»: the agent runs as you on this computer and can read this cell's key, the a4sx "
         "sign-ins and keys saved here, your Claude Code login and your files. Connect it only with cells you trust.")
ASK = ("«{cell}» will run with reduced isolation: on this computer a4sx can't keep the agent away from your keys. The "
       "agent in it can read and use: this cell's key, and with it the cell's model access{router}; these a4sx "
       "sign-ins and keys saved here: {list}; your Claude Code login, including its refresh token; every file your "
       "user can read. A message from another cell could steer the agent into sending these out. Removing the cell "
       "later doesn't undo what was read: you would have to replace those sign-ins and keys. Start «{cell}» with "
       "reduced isolation on this computer from now on? [y/N]")
ROUTER_PART = ", and the provider sign-ins and keys of «{workspace}» in plain text"
NO_TTY = ("«{cell}» didn't start: it would run with reduced isolation, and nobody has accepted that for this cell on "
          "this computer yet. Run `a4sx launch --cell {cell}` once in a terminal and answer the question, or add "
          "--mesh-reduced-isolation to accept it for this start only. No key was sent and nothing was stored.")
ISOLATED = ("«{cell}» didn't start: you asked for --mesh-isolated, and on this computer a4sx can't keep the agent away "
            "from the cell's key ({why}). Today no a4sx release offers that for cells on any computer. Start it "
            "without --mesh-isolated to accept reduced isolation, or keep it stopped. No key was sent and nothing was "
            "stored.")


LIST_CHANGED = (" A yes is stored for «reviewer» on this computer, but it was given for another list of the a4sx "
                "sign-ins and keys saved here (one was added or removed since), so it doesn't cover this start.")
EDITED = " The yes stored for «reviewer» on this computer was changed after it was stored, so it counts as none."


def test_the_cli_texts_are_the_box_verbatim():
    assert amdx.MESH_TEXT_CELL_CONSENT_EVERY == EVERY
    assert amdx.MESH_TEXT_CELL_CONSENT_ASK == ASK
    assert amdx.MESH_TEXT_CELL_CONSENT_ASK_ROUTER == ROUTER_PART
    assert amdx.MESH_TEXT_CELL_CONSENT_NO_TTY == NO_TTY
    assert amdx.MESH_TEXT_CELL_ISOLATED_REFUSED == ISOLATED
    assert amdx.PROG == "a4sx" and amdx.__version__ == "1.1.1"


# ---- helpers -------------------------------------------------------------------------------------------------------
_REAL_UNDER_HARNESS = amdx._under_a4sx_harness_process


@pytest.fixture(autouse=True)
def _not_under_a_harness(monkeypatch):
    """These tests may themselves run inside an a4sx harness session (an agent's lane): the parent-chain check would
    then see it, as it should. Here it answers for the simulated process (each test sets the environment)."""
    monkeypatch.setattr(amdx, "_under_a4sx_harness_process", lambda: False)


def _tty(monkeypatch, answers=None):
    """A terminal; `answers` the lines typed at the question (None: the question must not come)."""
    monkeypatch.setattr(amdx, "_cell_consent_tty", lambda: True)
    asked: list = []

    def answer(prompt=""):
        if answers is None:
            pytest.fail("the question must not be asked here")
        asked.append(prompt)
        return answers.pop(0)
    monkeypatch.setattr("builtins.input", answer)
    return asked


def _no_tty(monkeypatch):
    monkeypatch.setattr(amdx, "_cell_consent_tty", lambda: False)
    monkeypatch.setattr("builtins.input", lambda prompt="": pytest.fail("no question without a terminal"))


def _store() -> pathlib.Path:
    return pathlib.Path(amdx._cell_consent_path())


def _ns(tmp_path, reg, **kw):
    kw.setdefault("mesh_reduced_isolation", False)
    return _cell_ns(tmp_path, reg, **kw)


def _question(cell="reviewer", workspace=None, items=()):
    return "a4sx: " + ASK.format(cell=cell, router=ROUTER_PART.format(workspace=workspace) if workspace else "",
                                 list=", ".join(items) or "none")


@pytest.fixture
def cell(run, monkeypatch):
    """A stored cell «reviewer» on a host where only reduced isolation runs (as shipped), whose server mints its
    model access with the router workspace «Acme»."""
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _store_cell()
    _mint_route(run, (201, _reply()))
    return run


# ---- 1. asked once, then remembered ---------------------------------------------------------------------------------
def test_the_first_start_asks_once_and_the_next_start_only_warns(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    asked = _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    err = out_of(capsys)
    assert _question(workspace="Acme") in err and len(asked) == 1
    # #2289 item 4: after the yes given just now, one line (the question said it all), not the warning again
    assert "a4sx: " + amdx.MESH_TEXT_CELL_CONSENT_JUST_GIVEN.format(cell="reviewer") in err
    assert EVERY.format(cell="reviewer") not in err and "no sandbox for the agent's shell" not in err
    assert "this host can't sandbox your agent" not in err                    # the long warnings: only with the flag
    assert reg.seen["proxy"]["upstream"] and len(_mints(reg)) == 1
    st = os.stat(_store())
    assert stat.S_IMODE(st.st_mode) == 0o600 and stat.S_IMODE(os.stat(_store().parent).st_mode) == 0o700
    body = json.loads(_store().read_text())
    rec = body["cells"][f"{amdx._mesh_reg_base().lower()}|{IID}"]
    assert rec["name"] == "reviewer" and rec["cli"] == amdx.__version__ and rec["items"] == []        # nothing saved here
    assert rec["router"] == amdx._cell_consent_router("Acme")                                   # the workspace, hashed
    assert "Acme" not in _store().read_text() and "ge_" not in _store().read_text()          # hashes, never a key
    # the next start: no question, the one line
    _tty(monkeypatch, None)
    reg.seen.clear()
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    err = out_of(capsys)
    assert "will run with reduced isolation" not in err
    assert err.count("a4sx: " + EVERY.format(cell="reviewer")) == 1 and reg.seen["proxy"]
    # also without a terminal (a script, the VS Code wrapper): the stored yes is enough
    _no_tty(monkeypatch)
    reg.seen.clear()
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    assert "a4sx: " + EVERY.format(cell="reviewer") in out_of(capsys) and reg.seen["proxy"]


def test_a_no_starts_nothing_and_stores_nothing(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    for answer in ("n", "", "no thanks"):
        _tty(monkeypatch, [answer])
        e = _launch(_ns(tmp_path, reg))
        assert str(e) == ("a4sx: Nothing was started; the cell «reviewer» stays stored; start it later with: "
                          "a4sx launch --cell reviewer")
        assert "proxy" not in reg.seen and "argv" not in reg.seen and not _store().exists()

    def eof(prompt=""):
        raise EOFError
    monkeypatch.setattr("builtins.input", eof)
    assert "Nothing was started" in str(_launch(_ns(tmp_path, reg))) and not _store().exists()


# ---- 2. asked again when the list changes -------------------------------------------------------------------------------
def test_a_new_sign_in_saved_here_asks_again_and_lists_it(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    out_of(capsys)
    _signed_in(reg.base, monkeypatch)                                       # `a4sx login` on this host since then
    asked = _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    err = out_of(capsys)
    assert len(asked) == 1
    assert _question(workspace="Acme", items=[f"your a4sx account session ({amdx._tilde(amdx.SESSION_FILE)})"]) in err
    assert ("a4sx: «reviewer» asks again, because the a4sx sign-ins and keys saved on this computer changed since your "
            f"yes for it (new since your yes: your a4sx account session ({amdx._tilde(amdx.SESSION_FILE)})") in err
    # without a terminal, a list that grew is no yes: the box's refusal, before anything is sent
    pathlib.Path(amdx.SESSION_FILE).unlink()
    other = _store_cell(name="old-staging", iid="ins_" + "8" * 32, key="ge_read_" + "d" * 52)
    _no_tty(monkeypatch)
    n = len(_mints(reg))
    reg.seen.clear()
    refusal = str(_launch(_ns(tmp_path, reg)))
    assert refusal.startswith("a4sx: " + NO_TTY.format(cell="reviewer") + (
        " A yes is stored for «reviewer» on this computer, but it was given for another list of the a4sx sign-ins and "
        "keys saved here (one was added or removed since): new since your yes: the key of the cell «old-staging»"))
    # #2309 (d): it names what is new and counts what is gone (the record keeps hashes only)
    assert refusal.endswith("; 1 of those saved at your yes is gone, so it doesn't cover this start.")
    assert len(_mints(reg)) == n and reg.seen == {} and other.exists()
    # one item fewer than was accepted is a change too ("It asks again when that list changes")
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0                              # accepted with the other cell's key
    out_of(capsys)
    other.unlink()
    pathlib.Path(str(other)[:-4] + ".json").unlink()
    asked = _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0 and len(asked) == 1
    assert _question(workspace="Acme") in out_of(capsys)                         # the list as it is now: none
    _no_tty(monkeypatch)                                                         # and that yes covers it from now on
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    # a removed sign-in without a terminal: no yes for this list, refused before anything is sent
    _signed_in(reg.base, monkeypatch)
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    pathlib.Path(amdx.SESSION_FILE).unlink()
    _no_tty(monkeypatch)
    n = len(_mints(reg))
    reg.seen.clear()
    assert str(_launch(_ns(tmp_path, reg))) == "a4sx: " + NO_TTY.format(cell="reviewer") + LIST_CHANGED.replace(
        "since), so", "since): 1 of those saved at your yes is gone, so")   # 0.45.1; #2309 (d): what changed
    assert len(_mints(reg)) == n and reg.seen == {}


def test_another_router_workspace_asks_again(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    out_of(capsys)
    _mint_route(reg, (201, _reply(profile={**PROFILE, "router_workspace": "Globex"}, tenant_name="Globex")))
    asked = _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    assert _question(workspace="Globex") in out_of(capsys) and len(asked) == 1
    # without a terminal: found only once the server named it, so nothing starts, and it says why
    _mint_route(reg, (201, _reply(profile={**PROFILE, "router_workspace": "Initech"}, tenant_name="Initech")))
    _no_tty(monkeypatch)
    reg.seen.clear()
    e = str(_launch(_ns(tmp_path, reg)))
    assert e == "a4sx: " + amdx.MESH_TEXT_CELL_CONSENT_CHANGED_NO_TTY.format(cell="reviewer", workspace="Initech")
    assert "proxy" not in reg.seen and "argv" not in reg.seen


def test_a_router_workspace_that_goes_away_asks_again(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0                              # accepted with «Acme»
    out_of(capsys)
    reg.on("POST", MINT, (402, {"error": {"code": "router_needs_paid_workspace", "message": "x"}}))
    asked = _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0 and len(asked) == 1
    err = out_of(capsys)
    assert _question() in err and "provider sign-ins and keys of" not in err
    # without a terminal: its own line (the key was used for the mint), nothing started
    _mint_route(reg, (201, _reply()))
    _tty(monkeypatch, ["y"])                                                     # back to «Acme»: asked again too
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    reg.on("POST", MINT, (402, {"error": {"code": "router_needs_paid_workspace", "message": "x"}}))
    _no_tty(monkeypatch)
    reg.seen.clear()
    assert str(_launch(_ns(tmp_path, reg))) == "a4sx: " + amdx.MESH_TEXT_CELL_CONSENT_CHANGED_NO_TTY_NONE.format(
        cell="reviewer")
    assert "proxy" not in reg.seen and "argv" not in reg.seen


def test_a_start_on_the_claude_code_login_mints_nothing_and_keeps_the_yes(cell, tmp_path, monkeypatch, capsys):
    """A cell on the Claude Code login doesn't ask the server, so its start can't tell the router part: it compares
    the saved items only and leaves the router part as accepted."""
    reg = cell
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    _no_tty(monkeypatch)
    assert amdx.cmd_launch(_ns(tmp_path, reg, local_login=True)) == 0
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0                              # «Acme» still the accepted one


def test_a_new_question_text_asks_again(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    monkeypatch.setattr(amdx, "MESH_TEXT_CELL_CONSENT_ASK", ASK + " ")       # a later CLI with another question
    asked = _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0 and len(asked) == 1


def test_a_record_edited_by_hand_or_a_store_that_isnt_private_is_no_yes(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    body = json.loads(_store().read_text())
    rec = next(iter(body["cells"].values()))
    rec["items"] = rec["items"] + ["0" * 32]                                  # widened without the fingerprint
    _store().write_text(json.dumps(body))
    _no_tty(monkeypatch)
    assert str(_launch(_ns(tmp_path, reg))) == "a4sx: " + NO_TTY.format(cell="reviewer") + EDITED   # 0.45.1: says so
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    os.chmod(_store(), 0o664)                                                 # others could write it: not ours alone
    _no_tty(monkeypatch)
    assert str(_launch(_ns(tmp_path, reg))).startswith(
        "a4sx: «reviewer» didn't start: a4sx can't use the reduced-isolation answers stored on this computer")
    os.chmod(_store(), 0o600)
    _store().write_text("{not json")                                          # invalid: removing it is the fix
    p = str(_store())
    assert (f"it isn't valid any more, so no yes in it counts. Fix: rm -- {p} (that drops the yes stored for every "
            "cell here) — then run") in str(_launch(_ns(tmp_path, reg)))


def test_the_yes_is_per_cell(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    _store_cell(name="builder", iid="ins_" + "6" * 32, key="ge_read_" + "e" * 52)
    _no_tty(monkeypatch)
    assert str(_launch(_ns(tmp_path, reg, cell="builder"))) == "a4sx: " + NO_TTY.format(cell="builder")
    # `mesh cell forget` takes the yes with the key
    amdx._cell_consent_forget({"name": "reviewer", "instance_id": IID})
    assert str(_launch(_ns(tmp_path, reg))) == "a4sx: " + NO_TTY.format(cell="reviewer")


# ---- 3. no terminal and no yes: refused, nothing sent ---------------------------------------------------------------
@pytest.mark.parametrize("how", ["no-tty", "yes-flag", "in-harness", "in-mesh-session"])
def test_without_a_terminal_and_without_a_yes_nothing_is_sent_or_stored(cell, tmp_path, monkeypatch, how):
    reg = cell
    if how == "no-tty":
        _no_tty(monkeypatch)
    else:
        _tty(monkeypatch, None)        # a terminal, but --yes or an agent session never answers the question
        if how == "in-harness":
            monkeypatch.setenv("A4SX_HARNESS", "1")
        if how == "in-mesh-session":
            monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    e = _launch(_ns(tmp_path, reg, yes=(how == "yes-flag")))
    assert str(e) == "a4sx: " + NO_TTY.format(cell="reviewer")
    assert _mints(reg) == [] and [c for c in reg.calls if c.auth] == [] and reg.seen == {}
    assert not _store().exists()


def test_inside_an_agent_session_the_yes_is_never_written(host, monkeypatch):
    monkeypatch.setenv("A4SX_HARNESS", "1")
    with pytest.raises(amdx.ConfigError):
        amdx._cell_consent_save({"name": "reviewer", "instance_id": IID}, [], amdx.CELL_CONSENT_ROUTER_ANY)
    monkeypatch.delenv("A4SX_HARNESS")
    monkeypatch.setenv(amdx.MESH_SESSION_ENV, "1")
    with pytest.raises(amdx.ConfigError):
        amdx._cell_consent_save({"name": "reviewer", "instance_id": IID}, [], amdx.CELL_CONSENT_ROUTER_ANY)
    assert not _store().exists()


# ---- 4. the old flag ------------------------------------------------------------------------------------------------
def test_the_old_flag_starts_without_a_terminal_and_never_stores(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _no_tty(monkeypatch)
    assert amdx.cmd_launch(_ns(tmp_path, reg, mesh_reduced_isolation=True)) == 0
    err = out_of(capsys)
    assert reg.seen["proxy"] and not _store().exists()
    assert "will run with reduced isolation" not in err
    # in a terminal too: no question, nothing stored; the next start without it asks
    _tty(monkeypatch, None)
    assert amdx.cmd_launch(_ns(tmp_path, reg, mesh_reduced_isolation=True)) == 0 and not _store().exists()
    asked = _tty(monkeypatch, ["n"])
    _launch(_ns(tmp_path, reg))
    assert len(asked) == 1


def test_the_old_flag_keeps_its_full_warnings(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _signed_in(reg.base, monkeypatch)
    _no_tty(monkeypatch)
    assert amdx.cmd_launch(_ns(tmp_path, reg, mesh_reduced_isolation=True)) == 0
    err = out_of(capsys)
    assert "The cell starts anyway because you added --mesh-reduced-isolation." in err
    assert "  - your a4sx account session (" in err


def test_a_yes_never_widens_the_flags_own_waivers(cell, tmp_path, monkeypatch):
    """What only the typed flag waives (#1820: a4sx folders other accounts can read) stays strict on a stored yes."""
    reg = cell
    _tty(monkeypatch, ["y"])
    seen = {}
    real = amdx._ipc_risk_scope
    monkeypatch.setattr(amdx, "_ipc_risk_scope", lambda a: seen.setdefault("scope", real(a)))
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    assert seen["scope"] is False and amdx._IPC_RISK_ACCEPTED[0] is False


def test_printed_commands_repeat_the_flag_only_when_it_was_typed(cell, tmp_path, monkeypatch):
    reg = cell
    _tty(monkeypatch, ["y"])
    a = _ns(tmp_path, reg)
    assert amdx.cmd_launch(a) == 0
    assert a.mesh_reduced_isolation is True and a.mesh_reduced_typed is False
    assert amdx._cell_local_cmd(a) == "a4sx launch --cell reviewer --local-login"
    assert "--mesh-reduced-isolation" not in json.dumps(amdx._cell_renew_cmds(a.mesh_cell, amdx._reduced_typed(a)))
    b = _ns(tmp_path, reg, mesh_reduced_isolation=True)
    assert amdx.cmd_launch(b) == 0
    assert amdx._cell_local_cmd(b) == "a4sx launch --cell reviewer --local-login --mesh-reduced-isolation"


# ---- 5. --mesh-isolated -----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("platform,why", [
    ("linux", "this a4sx has no sandbox for your agent yet, and separate-user isolation isn't available for cells"),
    ("win", "there is no sandbox for your agent on Windows, and separate-user isolation isn't available for cells"),
    ("mac", "a4sx can't sandbox your agent on macOS yet, and separate-user isolation isn't available for cells"),
])
@pytest.mark.parametrize("flag", [False, True])
def test_mesh_isolated_is_refused_on_every_computer_with_the_reason(cell, tmp_path, monkeypatch, platform, why, flag):
    reg = cell
    with monkeypatch.context() as m:   # the reason per platform (the launch itself is tested here on Linux)
        m.setattr(amdx, "pf_win", lambda: platform == "win")
        m.setattr(amdx, "pf_mac", lambda: platform == "mac")
        assert amdx._cell_isolated_why() == why
        assert amdx._cell_isolated_refusal("reviewer") == "a4sx: " + ISOLATED.format(cell="reviewer", why=why)
        m.setattr(amdx, "_cell_reduced_why", lambda: None)          # the day a sandbox runs there: nothing refused
    if platform != "linux":
        return
    _tty(monkeypatch, None)
    e = _launch(_ns(tmp_path, reg, mesh_isolated=True, mesh_reduced_isolation=flag))
    assert str(e) == "a4sx: " + ISOLATED.format(cell="reviewer", why=why)
    assert _mints(reg) == [] and reg.seen == {} and not _store().exists()


def test_mesh_isolated_where_bubblewrap_is_missing_names_that(cell, tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", (2, 1, 302))           # a canary passed, bubblewrap missing
    why = ("the sandbox for your agent doesn't run on this host (bubblewrap is missing or blocked), and separate-user "
           "isolation isn't available for cells")
    assert str(_launch(_ns(tmp_path, cell, mesh_isolated=True))) == "a4sx: " + ISOLATED.format(cell="reviewer", why=why)


def test_mesh_isolated_also_refuses_a_stored_yes_and_a_new_cell(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    assert "didn't start: you asked for --mesh-isolated" in str(_launch(_ns(tmp_path, reg, mesh_isolated=True)))
    monkeypatch.setattr(amdx, "_mesh_read_cell_code", lambda v: pytest.fail("no code is read"))
    n = len(reg.calls)
    e = str(_launch(_ns(tmp_path, reg, cell="-", mesh_isolated=True)))
    assert e.startswith("a4sx: «new cell» didn't start: you asked for --mesh-isolated") and len(reg.calls) == n


def test_mesh_isolated_where_the_sandbox_runs_starts_in_the_sandbox(cell, tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", (2, 1, 302))
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)
    a = _ns(tmp_path, cell, mesh_isolated=True)
    sel = amdx._mesh_select_tier(type("A", (), {**vars(a), "mesh": MESH, "mesh_cell": amdx._mesh_find_cell(
        "reviewer", MESH)})(), None)
    assert sel["tier"] == "sandbox" and sel["ready"] and not sel.get("isolated")


def test_the_preflight_json_says_consent_and_refuses_mesh_isolated(cell, tmp_path, monkeypatch, capsys):
    reg = cell

    def pre(**kw):
        a = _ns(tmp_path, reg, preflight=True, json=True, **kw)
        try:
            amdx.cmd_launch(a)
        except SystemExit:
            pass
        return json.loads(capsys.readouterr().out)
    got = pre()
    assert got["consent"] == "needed" and got["needs_flag"] is True and got["ready"] is True
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    capsys.readouterr()
    assert pre()["consent"] == "unknown_until_launch"   # the router part is compared only at launch
    got = pre(mesh_isolated=True)
    assert got["ready"] is False and got["reason"].startswith("«reviewer» didn't start: you asked for --mesh-isolated")


# ---- 6. the cell can't write the store -------------------------------------------------------------------------------
def test_the_cells_settings_layer_denies_writing_the_store(host, tmp_path):
    overlay = tmp_path / "overlay"
    overlay.mkdir()
    path = amdx._ipc_settings(str(overlay), "reviewer", "default", 5555, "s", False, cwd=str(tmp_path),
                              mesh={"tier": "reduced"})
    deny = json.loads(pathlib.Path(path).read_text())["permissions"]["deny"]
    store = amdx._cell_consent_path()
    assert f"Edit(/{store})" in deny and not any(r.startswith("Bash(") for r in deny)
    # with the sandbox (tier a) also its denyWrite
    path = amdx._ipc_settings(str(overlay), "reviewer", "default", 5555, "s", True, cwd=str(tmp_path),
                              mesh={"tier": "sandbox"})
    assert store in json.loads(pathlib.Path(path).read_text())["sandbox"]["filesystem"]["denyWrite"]
    # once the file exists it is protected as an entry of the state tree too
    _store().parent.mkdir(parents=True, exist_ok=True)
    _store().write_text("{}")
    dirs, files = amdx._ipc_protected_paths(str(overlay), "reviewer", "default", None, str(tmp_path))
    assert amdx._cell_consent_path() in dirs + files


# ---- 7. router and non-router cells ----------------------------------------------------------------------------------
def test_a_cell_without_router_access_gets_the_question_without_the_router_part(run, tmp_path, monkeypatch, capsys):
    reg = run
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _store_cell()
    reg.on("POST", MINT, (402, {"error": {"code": "router_needs_paid_workspace", "message": "x"}}))
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    err = out_of(capsys)
    assert _question() in err and "provider sign-ins and keys of" not in err
    # a cell on the Claude Code login mints nothing: the same question, asked once
    _store_cell(name="builder", iid="ins_" + "6" * 32, key="ge_read_" + "e" * 52)
    asked = _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg, cell="builder", local_login=True)) == 0
    err = out_of(capsys)
    assert len(asked) == 1 and "provider sign-ins and keys of" not in err
    assert ("a4sx: «builder» will run with reduced isolation:" in err and "these a4sx sign-ins and keys saved here: the "
            f"key of the cell «reviewer» in {MESH} (" in err)            # the other cell's key is one of them


def test_a_router_cell_names_its_workspace_and_the_saved_items(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _signed_in(reg.base, monkeypatch)
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    assert _question(workspace="Acme", items=[f"your a4sx account session ({amdx._tilde(amdx.SESSION_FILE)})"]) \
        in out_of(capsys)


# ---- 8. a new cell -------------------------------------------------------------------------------------------------
def test_a_new_cell_without_a_terminal_still_gets_the_old_block(run, tmp_path, monkeypatch):
    """No yes can be stored for a cell that isn't on this computer yet: without a terminal only the old flag starts
    it, and the block before the code is read says so."""
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _mint_route(run, (201, _reply()))
    monkeypatch.setattr(amdx, "_mesh_read_cell_code", lambda v: pytest.fail("the code is read only after the block"))
    _no_tty(monkeypatch)
    msg = str(_launch(_ns(tmp_path, run, cell="-")))
    assert "\n  a4sx launch --cell - --mesh-reduced-isolation\n" in msg and msg.endswith(
        "No key was sent and nothing was stored.")
    assert not _store().exists()


# ---- 9. #2128 item 1: a headless launch holds peer messages ------------------------------------------------------------
def test_a_launch_without_a_terminal_or_in_print_mode_holds_peer_messages(host, tmp_path, monkeypatch):
    overlay = tmp_path / "overlay"
    overlay.mkdir()

    def layer(**kw):
        p = amdx._ipc_settings(str(overlay), "reviewer", "default", 5555, "s", False, cwd=str(tmp_path), **kw)
        return json.loads(pathlib.Path(p).read_text())
    assert layer(headless=True)["crossSessionInbound"] == "hold"
    assert "crossSessionInbound" not in layer(headless=False)                  # the interactive default: unchanged
    assert layer(headless=True, auto_allow_messages=True)["crossSessionInbound"] == "accept"   # the opt-in wins
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: True, raising=False)
    assert amdx._ipc_headless(["--verbose"]) is False
    for argv in (["-p", "hi"], ["--print"], ["--verbose", "--print=json"], ["--permission-mode plan -p"]):
        assert amdx._ipc_headless(argv) is True, argv
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: False, raising=False)
    assert amdx._ipc_headless([]) is True


# ---- 10. a new cell in a terminal: claimed or redeemed, then the question --------------------------------------------
@pytest.mark.parametrize("answer", ["y", "n"])
def test_a_claimed_cell_in_a_terminal_is_asked_after_its_landing(launcher, tmp_path, monkeypatch, capsys, answer):
    from tests.test_cli_mesh_cell_claim import AUTO, _approved, _claim_server, _launch_ns as _claim_ns
    reg = launcher
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _claim_server(reg, (200, _approved()))
    monkeypatch.setattr(amdx.sys.stdin, "isatty", lambda: True, raising=False)
    asked = _tty(monkeypatch, ["y", answer])                      # "Start this cell?", then the one-time question
    e = str(_launch(_claim_ns(tmp_path, cell=AUTO, yes=False, mesh_reduced_isolation=False)))
    err = out_of(capsys)
    assert len(asked) == 2 and _question(cell="work-station") in err
    assert pathlib.Path(amdx._mesh_cell_key_path(MESH, "work-station")).exists()     # the claim stored its key
    if answer == "y":
        assert e == "stop-at-ipc-preflight" and _store().exists()
        assert "a4sx: " + amdx.MESH_TEXT_CELL_CONSENT_JUST_GIVEN.format(cell="work-station") in err   # #2289
    else:
        assert e == ("a4sx: Nothing was started; the cell «work-station» stays stored; start it later with: "
                     "a4sx launch --cell work-station") and not _store().exists()


def test_a_claim_with_yes_but_without_the_flag_is_refused_before_the_claim(launcher, tmp_path, monkeypatch):
    """--yes answers "Start this cell?", never the reduced-isolation question: without a stored yes (a new cell has
    none) only the old flag starts it, and the block comes before the claim starts."""
    from tests.test_cli_mesh_cell_claim import AUTO, _approved, _claim_server, _launch_ns as _claim_ns
    reg = launcher
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    _claim_server(reg, (200, _approved()))
    _tty(monkeypatch, None)
    e = str(_launch(_claim_ns(tmp_path, cell=AUTO, yes=True, mesh_reduced_isolation=False)))
    assert "--mesh-reduced-isolation" in e and e.endswith("No key was sent and nothing was stored.")
    assert not [c for c in reg.calls if "claim" in c.path] and not _store().exists()


# ---- 11. inside a harness: also found up the parent chain, and a mesh session's layer denies `launch` ----------------
@pytest.mark.skipif(not amdx.sys.platform.startswith("linux"), reason="procfs")
def test_a_process_under_a_harness_is_seen_through_its_parents(tmp_path):
    import subprocess
    import sys as _sys
    cli = pathlib.Path(amdx.__file__).resolve().parent
    code = ("import sys; sys.path.insert(0, sys.argv[1]); import amdx; "
            "print(amdx._under_a4sx_harness_process(), amdx._in_a4sx_harness())")
    env = {k: v for k, v in os.environ.items() if k not in ("A4SX_HARNESS", amdx.MESH_SESSION_ENV)}
    fake = str(tmp_path / "elsewhere" / "a4sx" / "harness" / "rev" / "claude" / amdx.IPC_SETTINGS_FILE)
    out = subprocess.run(["sh", "-c", f'"{_sys.executable}" -c "$0" "$1"; :', code, str(cli), "--settings", fake],
                         capture_output=True, text=True, env=env, timeout=60)
    assert out.stdout.split() == ["True", "True"], out.stderr
    if _REAL_UNDER_HARNESS():   # this test itself runs inside a harness: no parent chain here is free of one
        return
    out = subprocess.run(["sh", "-c", f'"{_sys.executable}" -c "$0" "$1"; :', code, str(cli), "--settings", "/x.json"],
                         capture_output=True, text=True, env=env, timeout=60)
    assert out.stdout.split() == ["False", "False"], out.stderr


def test_a_mesh_sessions_layer_denies_launch(host, tmp_path):
    """Part A: no Bash(...) deny rules are emitted; A4SX_MESH_SESSION=1 still marks a mesh session for main()."""
    overlay = tmp_path / "overlay"
    overlay.mkdir()
    mesh_s = json.loads(pathlib.Path(amdx._ipc_settings(str(overlay), "reviewer", "default", 5555, "s", False,
                                                        cwd=str(tmp_path), mesh={"tier": "reduced"})).read_text())
    assert mesh_s["env"][amdx.MESH_SESSION_ENV] == "1"
    assert not any(r.startswith("Bash(") for r in mesh_s["permissions"]["deny"])
    plain = json.loads(pathlib.Path(amdx._ipc_settings(str(overlay), "reviewer", "default", 5555, "s", False,
                                                       cwd=str(tmp_path))).read_text())
    assert amdx.MESH_SESSION_ENV not in plain["env"]
    assert not any(r.startswith("Bash(") for r in plain["permissions"]["deny"])


def test_mesh_isolated_without_a_cell_or_mesh_is_refused_not_ignored(host, tmp_path, monkeypatch):
    from tests.test_cli_mesh_cell_first import _launch_ns
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    e = _launch(_launch_ns(tmp_path, cell=None, mesh_isolated=True, mesh_reduced_isolation=False))
    assert str(e) == "a4sx: " + amdx.MESH_TEXT_ISOLATED_NO_MESH and not _store().exists()


@pytest.mark.parametrize("over", [{"seed_only": True}, {"set_api_key": "sk-test-not-real"}])
def test_mesh_isolated_with_seed_only_or_set_api_key_is_refused(host, tmp_path, over):
    from tests.test_cli_mesh_cell_first import _launch_ns
    e = _launch(_launch_ns(tmp_path, cell=None, mesh_isolated=True, mesh_reduced_isolation=False, **over))
    assert str(e) == "a4sx: " + amdx.MESH_TEXT_ISOLATED_NO_MESH
    assert not pathlib.Path(amdx.APIKEY_FILE).exists()



# ---- 12. never under-disclose: a start without a mint still names what the key reaches ---------------------------------
def test_a_router_cells_first_start_on_the_claude_code_login_names_its_workspace(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg, local_login=True)) == 0       # mints nothing for the session
    err = out_of(capsys)
    assert _question(workspace="Acme") in err                               # the key still reaches «Acme»
    rec = next(iter(json.loads(_store().read_text())["cells"].values()))
    assert rec["router"] == amdx._cell_consent_router("Acme")
    _no_tty(monkeypatch)
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0                          # the router start: covered


def test_when_it_cant_be_told_the_question_names_the_router_generically(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    reg.on("POST", MINT, (500, {"error": {"code": "internal", "message": "x"}}))
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg, local_login=True)) == 0
    err = out_of(capsys)
    generic = ", and the provider sign-ins and keys of its router workspace, if it has one, in plain text"
    assert amdx.MESH_TEXT_CELL_CONSENT_ASK_ROUTER_ANY == generic
    assert "a4sx: " + ASK.format(cell="reviewer", router=generic, list="none") in err
    rec = next(iter(json.loads(_store().read_text())["cells"].values()))
    assert rec["router"] == amdx.CELL_CONSENT_ROUTER_ANY
    reg.on("POST", MINT, (402, {"error": {"code": "router_needs_paid_workspace", "message": "x"}}))
    _no_tty(monkeypatch)
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0                          # none: covered by "if it has one"
    # the first workspace that becomes known asks again (review: a "*" yes never covers a named workspace)
    _mint_route(reg, (201, _reply()))
    assert str(_launch(_ns(tmp_path, reg))) == "a4sx: " + amdx.MESH_TEXT_CELL_CONSENT_CHANGED_NO_TTY.format(
        cell="reviewer", workspace="Acme")
    asked = _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0 and len(asked) == 1
    assert _question(workspace="Acme") in out_of(capsys)
    rec = next(iter(json.loads(_store().read_text())["cells"].values()))
    assert rec["router"] == amdx._cell_consent_router("Acme")


def test_a_yes_given_without_a_workspace_and_then_one_without_a_terminal(cell, tmp_path, monkeypatch):
    """N2: the "no longer" text only when the yes named a workspace; a workspace that appears gets the "now billed"
    text."""
    reg = cell
    reg.on("POST", MINT, (402, {"error": {"code": "router_needs_paid_workspace", "message": "x"}}))
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0                          # accepted with no workspace
    _mint_route(reg, (201, _reply()))
    _no_tty(monkeypatch)
    assert str(_launch(_ns(tmp_path, reg))) == "a4sx: " + amdx.MESH_TEXT_CELL_CONSENT_CHANGED_NO_TTY.format(
        cell="reviewer", workspace="Acme")


def test_mesh_isolated_on_a_plain_mesh_session_has_its_own_accurate_refusal(host, monkeypatch):
    from tests.test_cli_mesh_registry import la
    monkeypatch.setattr(amdx, "MESH_SANDBOX_CANARY", None)
    sel = amdx._mesh_select_tier(la(mesh_isolated=True, mesh_reduced_isolation=True), None)
    assert sel["ready"] is False and sel["isolated"]
    assert amdx._mesh_launch_refusal(sel) == amdx.MESH_TEXT_MESH_ISOLATED_REFUSED.format(a=sel["mesh_name"])
    assert "drop --mesh-isolated and add --mesh-reduced-isolation" in amdx.MESH_TEXT_MESH_ISOLATED_REFUSED


def test_a_router_key_without_a_workspace_name_gets_the_generic_clause(cell, tmp_path, monkeypatch, capsys):
    """Review (N2): a mint that hands out a router key but names no workspace is never "no router"."""
    reg = cell
    _mint_route(reg, (201, _reply(profile={**PROFILE, "router_workspace": None}, tenant_name=None, tenant=None)))
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    assert "a4sx: " + ASK.format(cell="reviewer", router=amdx.MESH_TEXT_CELL_CONSENT_ASK_ROUTER_ANY, list="none") \
        in out_of(capsys)


@pytest.mark.parametrize("local_login", [False, True])
def test_a_yes_for_no_router_doesnt_cover_a_later_unnamed_router_key(cell, tmp_path, monkeypatch, capsys, local_login):
    """Review (B1): a router key the server names no workspace for is a change for a "none" (or named)
    yes: asked again with the generic clause, refused without a terminal; only the generic yes covers it."""
    reg = cell
    reg.on("POST", MINT, (402, {"error": {"code": "router_needs_paid_workspace", "message": "x"}}))
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0                          # accepted for no router
    out_of(capsys)
    _mint_route(reg, (201, _reply(profile={**PROFILE, "router_workspace": None}, tenant_name=None, tenant=None)))
    _no_tty(monkeypatch)
    reg.seen.clear()
    assert str(_launch(_ns(tmp_path, reg, local_login=local_login))) == (
        "a4sx: " + amdx.MESH_TEXT_CELL_CONSENT_CHANGED_NO_TTY_UNNAMED.format(cell="reviewer"))
    assert "proxy" not in reg.seen and "argv" not in reg.seen
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg, local_login=local_login)) == 0
    assert "a4sx: " + ASK.format(cell="reviewer", router=amdx.MESH_TEXT_CELL_CONSENT_ASK_ROUTER_ANY, list="none") \
        in out_of(capsys)
    _no_tty(monkeypatch)                                                     # the generic yes covers it now
    assert amdx.cmd_launch(_ns(tmp_path, reg, local_login=local_login)) == 0


def test_a_named_yes_doesnt_cover_an_unnamed_router_key(cell, tmp_path, monkeypatch):
    reg = cell
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0                          # «Acme»
    _mint_route(reg, (201, _reply(profile={**PROFILE, "router_workspace": None}, tenant_name=None, tenant=None)))
    _no_tty(monkeypatch)
    assert str(_launch(_ns(tmp_path, reg))) == (
        "a4sx: " + amdx.MESH_TEXT_CELL_CONSENT_CHANGED_NO_TTY_UNNAMED.format(cell="reviewer"))


def test_the_inbound_hint_and_the_layer_come_from_one_decision():
    """#2128 item 1 with #2130: _ipc_launch decides once (pre["layer_hold"]); the layer and the hint the receiving
    proxy gives senders both use it."""
    src = pathlib.Path(amdx.__file__).read_text("utf-8")
    assert src.count("_ipc_headless(argv[1:])") == 1
    calls = [c for c in ast.walk(ast.parse(inspect.getsource(amdx._ipc_launch_locked))) if isinstance(c, ast.Call)]
    used = {(ast.unparse(c.func), k.arg, ast.unparse(k.value)) for c in calls for k in c.keywords if k.arg in ("headless", "layer_hold")}
    assert used == {("_ipc_settings", "headless", "pre['layer_hold']"), ("_ipc_launch_hint_detail", "layer_hold", "pre['layer_hold']")}
    assert src.count('pre["layer_hold"] = ') == 1
    assert amdx._mesh_inbound_hint([], False, None, layer_hold=True) == "hold"


@pytest.mark.parametrize("t,want", [("-p", True), ("--print", True), ("--print=json", True), ("-cp", True),
                                    ("-pc", True), ("-dp", True), ("-c", False), ("--permission-mode", False),
                                    ("-", False), ("--verbose", False), ("plan", False)])
def test_print_mode_is_found_in_short_option_clusters(t, want):
    assert amdx._ipc_print_flag(t) is want


# ---- 0.45.1 (Windows): "answer y in a terminal, then start it under the agent host" ---------------------------
def _as_the_host_starts_it(monkeypatch, tmp_path):
    """The agent host's hidden start: no terminal, its own folder, A4SX_UTF8_STDIO, and (Windows) paths compared as
    Windows compares them."""
    _no_tty(monkeypatch)
    monkeypatch.setenv("A4SX_UTF8_STDIO", "1")
    d = tmp_path / "host-folder"
    d.mkdir(exist_ok=True)
    monkeypatch.chdir(d)


def test_0451_a_yes_in_a_terminal_starts_the_hosts_start(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    out_of(capsys)
    _as_the_host_starts_it(monkeypatch, tmp_path)
    reg.seen.clear()
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    assert "a4sx: " + EVERY.format(cell="reviewer") in out_of(capsys) and reg.seen["proxy"]


def test_0451_both_checks_and_the_store_use_one_ref(monkeypatch):
    """Hypothesis 4: the pre check built its ref from the key's sidecar, the save added the live cell's instance id:
    one canonical ref now (_cell_consent_ref), whatever the sidecar lacks."""
    monkeypatch.setattr(amdx, "_cell_stored_ref", lambda key: {"name": "reviewer", "instance_id": None,
                                                               "base": None, "mesh_id": MESH})
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": [
        {"path": "/k/reviewer.key", "instance_id": IID, "base": "Collector.Test/"}]})
    pre = amdx._cell_consent_ref("/k/reviewer.key")
    post = amdx._cell_consent_ref("/k/reviewer.key", {"instance_id": IID, "base": "Collector.Test/"})
    assert pre == post and amdx._cell_consent_key(pre) == f"collector.test|{IID}"


def test_0451_a_yes_stored_before_0451_still_counts(cell, tmp_path, monkeypatch, capsys):
    """A record whose items are the shown text (as before) and whose key has the base with a trailing /."""
    reg = cell
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    out_of(capsys)
    body = json.loads(_store().read_text())
    (k, rec), = body["cells"].items()
    creds = amdx._mesh_stored_credentials(None, allow_key=next(
        p for _m, n, p in amdx._mesh_cell_keys_on_disk() if n == "reviewer"))
    rec["items"] = amdx._cell_consent_items_legacy(creds)
    rec["fp"] = amdx._cell_consent_fp(rec["items"], rec["router"])
    base, _, iid = k.rpartition("|")
    body["cells"] = {f"{base}/|{iid}": rec}
    amdx._ipc_write_private(str(_store()), json.dumps(body))
    _as_the_host_starts_it(monkeypatch, tmp_path)
    reg.seen.clear()
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0 and reg.seen["proxy"]


def test_0451_a_store_another_account_can_change_is_said_with_the_fix(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    out_of(capsys)
    os.chmod(_store(), 0o620)                           # group-writable: no yes in it counts
    _as_the_host_starts_it(monkeypatch, tmp_path)
    d = os.path.dirname(amdx._cell_consent_path())
    assert str(_launch(_ns(tmp_path, reg))) == (
        f"a4sx: «reviewer» didn't start: a4sx can't use the reduced-isolation answers stored on this computer "
        f"({amdx._tilde(str(_store()))}): another account can change it, or it is not a file of yours, so no yes in it "
        f"counts. Fix: chmod 600 -- {_store()} — then run `a4sx launch --cell reviewer` once in a "
        "terminal and answer the question. No key was sent and nothing was stored.")
    assert d
    import subprocess
    subprocess.run(["sh", "-c", f"chmod 600 -- {_store()}"], check=True, timeout=10)   # the fix it names: works
    reg.seen.clear()
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0 and reg.seen["proxy"]
    os.chmod(_store(), 0o644)                           # readable by others: harmless (hashes), still a yes
    reg.seen.clear()
    assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0 and reg.seen["proxy"]


def test_0451_a_yes_that_couldnt_be_stored_is_said_loudly_with_the_fix(cell, tmp_path, monkeypatch, capsys):
    reg = cell
    _tty(monkeypatch, ["y"])

    d = os.path.dirname(amdx._cell_consent_path())

    def fail(*a, **k):   # the a4sx folder you can't write: what makes the save fail
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o500)
        raise OSError(13, "Access is denied")
    monkeypatch.setattr(amdx, "_cell_consent_save", fail)
    try:
        assert amdx.cmd_launch(_ns(tmp_path, reg)) == 0
    finally:
        os.chmod(d, 0o700)
    assert ("a4sx: warning: your yes for «reviewer» couldn't be stored ([Errno 13] Access is denied), so starts of "
            "it without a terminal (VS Code's agent host) are refused until it is; this start goes on. Fix: "
            f"chmod 700 -- {d} — then start «reviewer» once more in a terminal and answer the question "
            "again.") in out_of(capsys)   # 0.47.2: a folder of yours: chmod (the doctor fixes only what you can't open)


# ---- #2289 item 4 (herdr walkthrough): after a fresh yes, one line instead of three repeats --------------------------
def test_a_fresh_yes_on_the_claude_code_login_says_one_line_then_later_starts_warn(cell, tmp_path, monkeypatch,
                                                                                  capsys):
    reg = cell
    asked = _tty(monkeypatch, ["y"])
    assert amdx.cmd_launch(_ns(tmp_path, reg, local_login=True)) == 0
    err = out_of(capsys)
    assert len(asked) == 1 and "will run with reduced isolation" in err          # the question names the login
    assert err.count("a4sx: " + amdx.MESH_TEXT_CELL_CONSENT_JUST_GIVEN.format(cell="reviewer")) == 1
    assert EVERY.format(cell="reviewer") not in err
    _no_tty(monkeypatch)
    assert amdx.cmd_launch(_ns(tmp_path, reg, local_login=True)) == 0
    err = out_of(capsys)
    assert err.count("a4sx: " + EVERY.format(cell="reviewer")) == 1                # a later start: the warnings again
    assert amdx.MESH_TEXT_CELL_CONSENT_JUST_GIVEN.format(cell="reviewer") not in err


def test_the_just_given_text_says_what_and_what_next():
    t = amdx.MESH_TEXT_CELL_CONSENT_JUST_GIVEN
    assert "reduced isolation" in t and "just accepted" in t and "the question above lists" in t
    assert "don't ask again" not in t   # review: a yes that couldn't be stored, or a changed router part, asks again
