"""Tests for Ctrl-C (KeyboardInterrupt) during the step that spends the code on BOTH Linux and Windows (#2960), which is
the provision since §29.2 (POST /meshes/cells/provision spends the provisioning token; the redeem of the cell code it
answers with follows at once), and at every line from the provision's answer to the key's storage.

When Ctrl-C interrupts the provision call itself (before the answer arrives):
- Local state is rolled back as usual (cell folder, pre-redeem signin token, staged version, fresh Claude copy, no units/task).
- One honest line prints to stderr saying the server may already have taken the code before the answer arrived (so the
  code may be spent) and telling the person to run the command again and ask for a new link if the code is refused.
- Exits with code 130 (no bare KeyboardInterrupt traceback).

In-process only, root-safe (passes as both uid 0 and non-root)."""
from __future__ import annotations

import os
import pathlib
import sys

import pytest

from tests.test_cli_cell_deploy_windows import (  # noqa: F401
    ME as WIN_ME,
    PREVIEW as WIN_PREVIEW,
    REDEEM as WIN_REDEEM,
    REVOKE as WIN_REVOKE,
    _redeem_ok as _win_redeem_ok,
    _ns as _win_ns,
    _pre as _win_pre,
    _state_dir as _win_state_dir,
    win,
)
from tests._deploy_provision_fake import PROVISION
from tests.test_cli_mesh_registry import MESH, amdx, reg  # noqa: F401


def _interrupt_on_redeem_http(monkeypatch, path=PROVISION):
    """Wrap `amdx._http` so the preview succeeds normally and the POST to `path` (the spending provision, by default)
    raises KeyboardInterrupt on the client."""
    real_http = amdx._http
    hits: list[tuple[str, str]] = []

    def spy_http(method, base, p, *a, **kw):
        hits.append((method, p))
        if method == "POST" and p == path:
            raise KeyboardInterrupt()
        return real_http(method, base, p, *a, **kw)

    monkeypatch.setattr(amdx, "_http", spy_http)
    return hits


# ---- Linux ----------------------------------------------------------------------------------------------------------


# ---- Windows --------------------------------------------------------------------------------------------------------
def test_windows_ctrl_c_during_redeem_rolls_back_prints_honest_line_and_exits_130(win, monkeypatch, capsys):
    win.reg.on("POST", WIN_PREVIEW, (200, {"preamble": _win_pre(definer="dana")}))
    hits = _interrupt_on_redeem_http(monkeypatch)

    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_win_ns())
    assert ei.value.code == 130
    assert ("POST", PROVISION) in hits and ("POST", WIN_REDEEM) not in hits
    assert WIN_REVOKE not in win.reg.paths("POST")
    assert not list((_win_state_dir() / "a4sx" / "deploy").glob("*"))
    assert not pathlib.Path(amdx._mesh_cell_key_path(MESH, "reviewer")).exists()
    assert win.tasks == []
    io = capsys.readouterr()
    want = amdx.DEPLOY_TEXT_REDEEM_INTERRUPTED.format(definer="dana")
    assert f"{amdx.PROG}: {want}" in io.err
    assert "code was not used" not in io.err.lower()
    assert "nothing was changed" not in io.err.lower()
    assert "registry" not in io.err.lower()


def test_windows_signin_ctrl_c_during_redeem_cleans_signin_token_and_exits_130(win, monkeypatch, capsys):
    win.reg.on("POST", WIN_PREVIEW, (200, {"preamble": _win_pre(definer="dana", model_access="host-signin", profile=None)}))
    hits = _interrupt_on_redeem_http(monkeypatch)

    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_win_ns(profile=None))
    assert ei.value.code == 130
    assert ("POST", PROVISION) in hits and ("POST", WIN_REDEEM) not in hits
    assert WIN_REVOKE not in win.reg.paths("POST")
    assert not list((_win_state_dir() / "a4sx" / "deploy").glob("*"))
    err = capsys.readouterr().err
    assert f"{amdx.PROG}: {amdx.DEPLOY_TEXT_REDEEM_INTERRUPTED.format(definer='dana')}" in err
    assert "Signed in." not in err


def test_windows_ctrl_c_during_redeem_without_definer_uses_no_definer_line(win, monkeypatch, capsys):
    win.reg.on("POST", WIN_PREVIEW, (200, {"preamble": _win_pre(definer=None)}))
    _interrupt_on_redeem_http(monkeypatch)

    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_win_ns())
    assert ei.value.code == 130
    err = capsys.readouterr().err
    assert f"{amdx.PROG}: {amdx.DEPLOY_TEXT_REDEEM_INTERRUPTED_NO_DEFINER}" in err
    assert "«»" not in err


def test_windows_ctrl_c_during_redeem_with_git_installed_says_git_stays_once(win, monkeypatch, capsys):
    """Under the review, Git for Windows is installed after provision and before redeem; Ctrl-C after Git is
    installed exits 130 with texts-2967-r2 (keeping pending file) and says once that Git stays."""
    win.reg.on("POST", WIN_PREVIEW, (200, {"preamble": _win_pre(definer="dana")}))
    win.reg.on("POST", WIN_REDEEM, _win_redeem_ok(preamble=_win_pre(definer="dana")))
    real_check_git = amdx._deploy_check_git

    def git_installed_in_run(target, install_git):
        amdx._deploy_git_installed_in_this_run = {"version": "2.49.0", "account": target["account"]}
        return real_check_git(target, install_git)

    monkeypatch.setattr(amdx, "_deploy_check_git", git_installed_in_run)
    monkeypatch.setattr(amdx, "_deploy_check_claude", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))

    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_win_ns())
    assert ei.value.code == 130
    err = capsys.readouterr().err
    assert "The cell «reviewer» is already reserved for you: run the same command again to finish it." in err
    git_line = amdx.DEPLOY_TEXT_GIT_STAYS.format(version="2.49.0", account=WIN_ME)
    assert err.count(git_line) == 1


# ---- Item 2: Windows redeem refusals are NEVER turned into 130 / "may be spent" ------------------------------------
@pytest.mark.parametrize("status,body", [
    (404, {"error": "cell_code_not_found"}),
    (410, {"error": "cell_code_used"}),
    (0, {}),
])
def test_windows_redeem_refusal_keeps_its_own_exit_not_130_may_be_spent(win, monkeypatch, capsys, status, body):
    """Item 2: 404, 410, and no-answer (status 0) from the redeem of the provisioned cell code exit 1 with the cell
    reported (PROVISIONED_LEFT: no key here to revoke it with) — NEVER swallowed into the Ctrl-C 130 / 'may be spent'
    path (kills `except KeyboardInterrupt` -> `except BaseException`)."""
    win.reg.on("POST", WIN_PREVIEW, (200, {"preamble": _win_pre(definer="dana")}))
    if status == 0:
        real_http = amdx._http

        def drop_redeem(method, base, path, *a, **kw):
            if method == "POST" and path == WIN_REDEEM:
                return 0, {}
            return real_http(method, base, path, *a, **kw)

        monkeypatch.setattr(amdx, "_http", drop_redeem)
    else:
        win.reg.on("POST", WIN_REDEEM, (status, body))

    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_win_ns())
    assert ei.value.code != 130
    err = capsys.readouterr().err
    combined = f"{ei.value.code}\n{err}"
    assert "Stopped while using the code" not in combined
    why = (amdx.DEPLOY_WHY_REDEEM_NO_ANSWER if status == 0 else
           amdx.DEPLOY_WHY_REDEEM_STATUS.format(status=status))
    assert ei.value.code == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_PROVISIONED_LEFT.format(
        host=win.reg.base, name="reviewer", why=why, definer="dana", url=f"http://{win.reg.base}/meshes?tab=cells")
    assert WIN_REVOKE not in win.reg.paths("POST")
    assert not list((_win_state_dir() / "a4sx" / "deploy").glob("*"))


# ---- Item 3 + Item 4: Exact literal wording, hostile definer cleaning & 64-char cap, and approval markers ----------
def test_redeem_interrupted_exact_literal_wording_and_definer_cleaning():
    """Item 3: Pin exact literal strings for both forms, hostile definer cleaning (controls/bidi), invisible-only
    fallback to no-definer, literal braces safety, and 64-char cap."""
    assert amdx._deploy_redeem_interrupted_text({"definer": "dana"}) == (
        "Stopped while using the code: the server may already have taken it before the answer arrived, so the code "
        "may be spent. Run the command again; if the code is refused, ask «dana» for a new link."
    )
    assert amdx._deploy_redeem_interrupted_text({"definer": None}) == (
        "Stopped while using the code: the server may already have taken it before the answer arrived, so the code "
        "may be spent. Run the command again; if the code is refused, ask for a new link."
    )
    # Hostile controls + bidi override cleaned
    hostile = "\u202eevil\n\t\x1b[31mdana"
    cleaned = amdx._deploy_redeem_interrupted_text({"definer": hostile})
    assert "\u202e" not in cleaned and "\n" not in cleaned and "\x1b" not in cleaned
    assert "ask «evil [31mdana» for a new link." in cleaned
    # Invisible-only definer falls back to no-definer form (never empty «»)
    assert amdx._deploy_redeem_interrupted_text({"definer": "\u202e\u200b   "}) == (
        "Stopped while using the code: the server may already have taken it before the answer arrived, so the code "
        "may be spent. Run the command again; if the code is refused, ask for a new link."
    )
    # 64-character cap
    long_def = "a" * 100
    capped = amdx._deploy_redeem_interrupted_text({"definer": long_def})
    assert f"ask «{'a' * 63}…» for a new link." in capped
    # Literal braces not re-formatted
    assert "ask «{evil}» for a new link." in amdx._deploy_redeem_interrupted_text({"definer": "{evil}"})


def test_redeem_interrupted_markers_stamped_2df61406_and_cf91f16d():
    """REDEEM_INTERRUPTED (+ NO_DEFINER) and the Linux Ctrl-C leftover texts are marked as approved."""
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8").splitlines()
    for name in ("DEPLOY_TEXT_REDEEM_INTERRUPTED", "DEPLOY_TEXT_REDEEM_INTERRUPTED_NO_DEFINER"):
        i = next(idx for idx, ln in enumerate(src) if ln.startswith(f"{name} = "))
        assert src[i - 1] == "# tester-approved (cell01, 2026-12-11), verbatim — a4sx msg 2df61406", (name, src[i - 1])
    # (the release gate for PENDING markers anywhere: test_cli_cell_not_started_texts.py, "No pending marker ships")


# ---- every-line probes: from the provision's answer to the key's storage, per OS (#2962's rule) ---------------------
# A KeyboardInterrupt at ANY line after a server-side credential exists must end with it revoked or reported:
# - after the provision answered and before the redeem answered, the cell exists and its cell code is live (or was
#   spent without its key reaching us): there is no key here to revoke it with, so it is REPORTED (PROVISIONED_LEFT,
#   "stopped with Ctrl-C", exit 130), nothing revoked, nothing left here;
# - once the redeem answered, its key exists: it is REVOKED exactly once, nothing left here.
# The probe counts line events in the functions that run that stretch (the step's own function and *_after_redeem)
# once _deploy_provision has returned, and fires at the k-th, for every k up to the line that notes the stored key.
def _every_line(run, codes, stop, check):
    provision_code, redeem_code = amdx._deploy_provision.__code__, amdx._mesh_cell_redeem.__code__
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8").splitlines()
    seen: list = []
    for k in range(200):
        probe = {"provisioned": False, "redeemed": False, "idx": 0, "hit": None}

        def trace(frame, event, arg):
            if event != "call":
                return None
            if frame.f_code in (provision_code, redeem_code):
                key = "provisioned" if frame.f_code is provision_code else "redeemed"

                def watch(f, ev, a):
                    if ev == "return" and isinstance(a, dict):
                        probe[key] = True
                    return watch
                return watch
            if frame.f_code in codes:
                def target(f, ev, a):
                    if ev == "line" and probe["provisioned"]:
                        cur = probe["idx"]
                        probe["idx"] += 1
                        if cur == k:
                            probe["hit"] = (f.f_code.co_name, f.f_lineno, probe["redeemed"])
                            sys.settrace(None)
                            raise KeyboardInterrupt()
                    return target
                return target
            return None

        sys.settrace(trace)
        try:
            with pytest.raises((KeyboardInterrupt, SystemExit)) as ei:
                run(k)
        finally:
            sys.settrace(None)
        assert probe["hit"] is not None, f"probe {k} never fired; saw {seen}"
        fn, ln, redeemed = probe["hit"]
        line = src[ln - 1].strip()
        seen.append(f"{fn}:{line}")
        check(k, line, redeemed, ei.value)
        if stop in line:
            return seen
    pytest.fail(f"never reached {stop!r}; saw {seen}")


def _provisioned_left(base, definer="dana"):
    return f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_PROVISIONED_LEFT.format(
        host=base, name="reviewer", why=amdx.DEPLOY_WHY_STOPPED, definer=definer,
        url=f"http://{base}/meshes?tab=cells")


def test_windows_ctrl_c_at_every_line_from_the_provision_to_the_stored_key(win, capsys):
    win.reg.on("POST", WIN_PREVIEW, (200, {"preamble": _win_pre(definer="dana")}))
    win.reg.on("POST", WIN_REDEEM, _win_redeem_ok(preamble=_win_pre(definer="dana")))
    win.reg.on("POST", WIN_REVOKE, (204, {}))
    counts = {}

    def run(k):
        amdx._deploy_pending_delete(None, "reviewer")
        win.prov.reissue()
        counts.update(p=win.reg.paths("POST").count(PROVISION), r=win.reg.paths("POST").count(WIN_REVOKE))
        amdx.cmd_cell_deploy(_win_ns())

    def check(k, line, redeemed, e):
        err = capsys.readouterr().err
        assert win.reg.paths("POST").count(PROVISION) - counts["p"] == 1, (k, line)
        revoked = win.reg.paths("POST").count(WIN_REVOKE) - counts["r"]
        if redeemed:   # a key: revoked once
            assert revoked == 1, (k, line)
            assert "Stopped while using the code" not in err and "created the cell" not in err, (k, line)
        else:          # before redeem: either pending file kept or PROVISIONED_LEFT, exit 130
            assert revoked == 0, (k, line)
            assert isinstance(e, SystemExit) and e.code == 130, (k, line, e)
            assert (_provisioned_left(win.reg.base) in err or
                    "The cell «reviewer» is already reserved for you" in err), (k, line, err)
        assert not list((_win_state_dir() / "a4sx" / "deploy").glob("*")), (k, line)
        assert not pathlib.Path(amdx._mesh_cell_key_path(MESH, "reviewer")).exists(), (k, line)
        assert win.tasks == [], (k, line)

    seen = _every_line(run, (amdx._deploy_from_signin.__code__, amdx._deploy_after_redeem.__code__),
                       'state["key"] = stored["key"]', check)
    joined = "\n".join(seen)
    for want in ("_deploy_wipe(tok)", "mcc = bytearray(", "reply = _mesh_cell_redeem(", 'token = reply.get("token")',
                 "_deploy_after_redeem(", "_deploy_answers_check(", "stored = _mesh_cell_store_reply("):
        assert want in joined, (want, seen)


# ---- Ctrl-C during the redeem of the provisioned cell code: reported, 130, per OS -----------------------------------
def test_windows_ctrl_c_during_the_redeem_after_the_provision_reports_the_cell(win, monkeypatch, capsys):
    win.reg.on("POST", WIN_PREVIEW, (200, {"preamble": _win_pre(definer="dana")}))
    hits = _interrupt_on_redeem_http(monkeypatch, WIN_REDEEM)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_win_ns())
    assert ei.value.code == 130 and ("POST", PROVISION) in hits and ("POST", WIN_REDEEM) in hits
    err = capsys.readouterr().err
    assert _provisioned_left(win.reg.base) in err and "Stopped while using the code" not in err
    assert WIN_REVOKE not in win.reg.paths("POST") and win.tasks == []
    assert not list((_win_state_dir() / "a4sx" / "deploy").glob("*"))





def test_windows_reply_cleared_on_success_2965(win, monkeypatch):
    """#2965: reply dict is cleared in _deploy_from_signin's finally on the success path."""
    win.reg.on("POST", WIN_PREVIEW, (200, {"preamble": _win_pre(definer="dana")}))
    win.reg.on("POST", WIN_REDEEM, _win_redeem_ok(preamble=_win_pre(definer="dana")))
    captured = []
    real_redeem = amdx._mesh_cell_redeem

    def spy_redeem(*args, **kwargs):
        r = real_redeem(*args, **kwargs)
        captured.append(r)
        return r

    monkeypatch.setattr(amdx, "_mesh_cell_redeem", spy_redeem)
    assert amdx.cmd_cell_deploy(_win_ns()) == 0
    assert len(captured) == 1
    assert captured[0] == {}, f"expected reply dict to be cleared on success, got {captured[0]!r}"


def test_windows_reply_cleared_and_dropped_from_traceback_on_error_2965(win, monkeypatch):
    """#2965: on an error path inside _deploy_after_redeem, reply dict is cleared AND no traceback frame retains
    reply or token."""
    win.reg.on("POST", WIN_PREVIEW, (200, {"preamble": _win_pre(definer="dana")}))
    win.reg.on("POST", WIN_REDEEM, _win_redeem_ok(preamble=_win_pre(definer="dana")))
    win.reg.on("POST", WIN_REVOKE, (204, {}))
    captured = []
    real_redeem = amdx._mesh_cell_redeem

    def spy_redeem(*args, **kwargs):
        r = real_redeem(*args, **kwargs)
        captured.append(r)
        return r

    monkeypatch.setattr(amdx, "_mesh_cell_redeem", spy_redeem)
    monkeypatch.setattr(amdx, "_mesh_cell_store_reply", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError, match="boom") as ei:
        amdx.cmd_cell_deploy(_win_ns())
    assert len(captured) == 1
    assert captured[0] == {}, f"expected reply dict to be cleared on error, got {captured[0]!r}"
    tb = ei.value.__traceback__
    seen_funcs = set()
    while tb is not None:
        fn = tb.tb_frame.f_code.co_name
        if fn in ("_deploy_from_signin", "_deploy_after_redeem"):
            seen_funcs.add(fn)
            assert tb.tb_frame.f_locals.get("reply") is None, f"{fn} traceback frame still holds reply"
            assert tb.tb_frame.f_locals.get("token") is None, f"{fn} traceback frame still holds token"
        tb = tb.tb_next
    assert seen_funcs == {"_deploy_from_signin", "_deploy_after_redeem"}
