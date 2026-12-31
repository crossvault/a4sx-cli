"""`a4sx cell deploy` speaks §29.2 (spec mesh-registry v0.12.12): the provisioning token (a4sx_mpt_…) from
stdin or a file only its owner can read → POST /meshes/cells/provision/preview (spends nothing; its preamble must name
the mesh by `mesh_id`) → every local check and consent → POST /meshes/cells/provision {mesh: <that mesh id>, name}
(spends the token; answers with a single-use cell code and `pending`) → POST /meshes/cells/redeem of that cell code
at once. Windows (`cmd_cell_deploy`) and Linux (`_deploy_linux_redeem`, through `_systemd_cell_install`).

The registry is tests/_deploy_provision_fake.py's three routes (#2870's shapes; v0.12.12 where they differ). In-process
only; no subprocess, no network."""
from __future__ import annotations

import json
import os
import pathlib
import types

import pytest

from tests._deploy_provision_fake import MCC, PREVIEW, PROVISION, REDEEM, TOKEN, TokenStdin
from tests.test_cli_cell_deploy_windows import (  # noqa: F401
    CODE as CELL_CODE,
    ME,
    OTHER_MESH,
    REVOKE,
    _clean_codes,   # autouse: no code taken out of an argv stays for the next test
    _deploy_dir,
    _ns,
    _out,
    _pre,
    _redeem_ok,
    _state_dir,
    _unspent,
    win,
)
from tests.test_cli_mesh_registry import MESH, amdx, reg  # noqa: F401


def _posts(r):
    return [c for c in r.calls if c.method == "POST"]


def _nothing(nothing=None):
    return nothing or amdx.DEPLOY_TEXT_NOTHING


def _spy_wipes(monkeypatch):
    """Every buffer _deploy_wipe zeroes, with what it held just before (to tell the token's from the cell code's)."""
    got: list = []
    real = amdx._deploy_wipe

    def spy(buf):
        if isinstance(buf, bytearray):
            got.append((buf, bytes(buf)))
        real(buf)
    monkeypatch.setattr(amdx, "_deploy_wipe", spy)
    return got


def _wiped(got, secret: str) -> bool:
    return any(before == secret.encode() and all(b == 0 for b in buf) for buf, before in got)


# ---- the happy path ---------------------------------------------------------------------------------------------------
def test_windows_happy_path_previews_provisions_then_redeems_the_cell_code(win, capsys, monkeypatch):
    wipes = _spy_wipes(monkeypatch)
    win.prov.mesh_name = "review-ring"
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    posts = _posts(win.reg)
    assert [c.path for c in posts][:3] == [PREVIEW, PROVISION, REDEEM]
    prev, prov, red = posts[:3]
    assert prev.auth == f"Bearer {TOKEN}" and not prev.body                      # nothing but the token
    assert prov.auth == f"Bearer {TOKEN}" and prov.body == {"mesh": MESH, "name": "reviewer"}   # the id, never a name
    assert red.auth is None and red.body == {"code": MCC, "label": red.body["label"]}
    assert win.prov.state == "used_up" and win.prov.codes == {MCC: "used"}
    assert win.steps.index("provision") < win.steps.index("runtime") < win.steps.index("signin") < win.steps.index(
        "redeem") < win.steps.index("files")
    out = _out(capsys)
    assert TOKEN not in out and MCC not in out
    assert _wiped(wipes, TOKEN) and _wiped(wipes, MCC)   # both held in a bytearray and zeroed
    cell = json.loads((_deploy_dir(_state_dir()) / "cell.json").read_text())
    assert cell["mesh_id"] == MESH and TOKEN not in json.dumps(cell) and MCC not in json.dumps(cell)


# ---- the preview must name the mesh by its id (v0.12.12) -------------------------------------------------------------
def test_windows_a_preview_without_mesh_id_is_refused_and_nothing_is_spent(win):
    win.prov.preamble_mesh_id["preview"] = False   # #2870 as it is today
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert ei.value.code == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_PREVIEW_NO_MESH_ID.format(
        host=win.reg.base, nothing=_nothing())
    assert _unspent(win.reg) and win.steps == [] and win.prov.state == "active"


@pytest.mark.parametrize("where, knob", [
    ("the provision's preamble", lambda p: p.preamble_mesh_id.__setitem__("provision", False)),
    ("the provision's preamble names another mesh", lambda p: p.mesh_id_on.__setitem__("provision", OTHER_MESH)),
    ("the provision answer names another mesh", lambda p: p.mesh_id_on.__setitem__("provision_top", OTHER_MESH)),
    ("the redeem's preamble", lambda p: p.preamble_mesh_id.__setitem__("redeem", False)),
    ("the redeem's preamble names another mesh", lambda p: p.mesh_id_on.__setitem__("redeem", OTHER_MESH)),
])
def test_every_answer_names_the_same_mesh_by_id_or_the_key_is_revoked(win, where, knob):
    """§29.2 v0.12.12: every preamble's mesh_id, and the provision's, is the mesh of the redeemed key; a difference or
    a preamble without one is refused after the redeem, its key revoked (that removes the cell), nothing stored."""
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    win.reg.on("POST", REVOKE, (204, {}))
    knob(win.prov)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "differs from what it showed before (the mesh" in str(ei.value), where
    assert REVOKE in win.reg.paths("POST") and "register" not in win.steps
    assert not list((_state_dir() / "a4sx" / "deploy").glob("*"))
    assert not pathlib.Path(amdx._mesh_cell_key_path(MESH, "reviewer")).exists()


@pytest.mark.parametrize("field, value, words", [
    ("definer", "Mallory", "who defined it"), ("preset", "folder", "the preset"),
    ("instructors", [{"instance_id": "ins_" + "9" * 32, "name": "x"}], "the cells that may instruct it"),
])
def test_a_provision_answer_that_differs_from_the_preview_is_refused_even_if_the_redeem_agrees(win, field, value,
                                                                                              words):
    """§29.2: the provision answer's preamble is authoritative and a client MUST refuse when it differs from the
    preview, whatever the redeem's preamble says; its key is revoked (that removes the cell)."""
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    win.reg.on("POST", REVOKE, (204, {}))
    win.prov.provision_preamble = {field: value}
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "differs from what it showed before" in str(ei.value) and words in str(ei.value)
    assert REVOKE in win.reg.paths("POST") and "register" not in win.steps
    assert not pathlib.Path(amdx._mesh_cell_key_path(MESH, "reviewer")).exists()


def test_a_renamed_mesh_is_not_a_difference(win):
    """§29.2 v0.12.12: a client MUST NOT compare mesh_name (meshes of different owners can share a name)."""
    win.reg.on("POST", PREVIEW, (200, {"preamble": _pre(mesh_name="old-name")}))
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre(mesh_name="new-name")))
    win.reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "new-name"}))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert REVOKE not in win.reg.paths("POST")


# ---- the provision's refusals: nothing spent, nothing left ------------------------------------------------------------
REFUSALS = {
    "404 route missing": ((404, {"error": {"code": "not_found", "message": "x"}}),
                          lambda h: amdx.DEPLOY_TEXT_PREVIEW_MISSING.format(host=h, nothing=_nothing())),
    "404 other": ((404, {"error": {"code": "cell_not_found", "message": "x"}}),
                  lambda h: amdx.DEPLOY_TEXT_PROVISION_REFUSED.format(host=h, why="it answered HTTP 404",
                                                                      nothing=_nothing())),
    "410": ((410, {"error": {"code": "gone", "message": "x"}}),
            lambda h: amdx.DEPLOY_TEXT_PROVISION_REFUSED.format(host=h, why="it answered HTTP 410", nothing=_nothing())),
    "429 with Retry-After": ((429, {"error": {"code": "rate_limited", "message": "x",
                                              "details": {"retry_after_s": 42}}}, {"Retry-After": "42"}),
                             lambda h: amdx.DEPLOY_TEXT_PREVIEW_BUSY.format(host=h, seconds=42, nothing=_nothing())),
    "429": ((429, {"error": {"code": "rate_limited", "message": "x"}}),
            lambda h: amdx.DEPLOY_TEXT_PREVIEW_BUSY_NO_TIME.format(host=h, nothing=_nothing())),
    "400 bad_field (the generic HTTP form)": ((400, {"error": {"code": "bad_field", "message": "x",
                                                                "details": {"field": "name"}}}),
                                              lambda h: amdx.DEPLOY_TEXT_PROVISION_REFUSED.format(
                                                  host=h, why="it answered HTTP 400", nothing=_nothing())),
    "409 mesh_ambiguous (ask for a new link)": (
        (409, {"error": {"code": "provisioning_token_mesh_ambiguous", "message": "x", "details": {"meshes": []}}}),
        lambda h: amdx.DEPLOY_TEXT_PROVISION_REFUSED_ASK_NO_DEFINER.format(
            host=h, why=amdx.DEPLOY_PROVISION_WHY["provisioning_token_mesh_ambiguous"], nothing=_nothing())),
    "409 other (no preset 409 on this route: the generic form)": (
        (409, {"error": {"code": "launch_unattended", "message": "x", "details": {"reason": "preset"}}}),
        lambda h: amdx.DEPLOY_TEXT_PROVISION_REFUSED.format(host=h, why="it answered HTTP 409", nothing=_nothing())),
}


#: the 4xx codes deploy has a reason for (review of #2967, finding 1): #2870's provision route answers the token's own
#: refusals, the body (bad_field: the generic form), mce.cell_name, _create_checks (cell_name_taken and used_up have texts
#: of their own; the live-codes 429 is rate_limited), the erasure hold, and the auth layer when no token arrived.
#: member_inactive, mesh_not_found and mesh_inactive can't come from #2870 today: the issuer check before
#: _create_checks answers 403 provisioning_token_issuer_inactive for an inactive member, and the token's own mesh check
#: answers 403 provisioning_token_wrong_mesh for a mesh that is gone. They are kept as a defence against a server
#: that changes that order (delta review of #2967); they are tested through a server that answers them anyway
ROUTE_4XX = {
    "provisioning_token_invalid", "provisioning_token_expired", "provisioning_token_revoked",
    "provisioning_token_wrong_mesh", "provisioning_token_issuer_inactive",
    "provisioning_token_mesh_ambiguous", "cell_name_prefix_required", "launch_profile_not_found",
    "merge_pending", "mesh_archived", "mesh_inactive", "member_inactive", "mesh_not_found", "bad_mesh_name",
    "cell_limit_reached", "account_suspended", "auth_missing", "auth_invalid"}


def test_the_provision_reasons_are_the_routes_codes():
    assert set(amdx.DEPLOY_PROVISION_WHY) == ROUTE_4XX


@pytest.mark.parametrize("code", sorted(ROUTE_4XX - {"provisioning_token_mesh_ambiguous"}))
def test_every_route_refusal_has_its_reason_and_spends_nothing(win, code):
    win.prov.provision_answer = (403, {"error": {"code": code, "message": "x", "details": {"prefix": "lab-"}}})
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    why = amdx.DEPLOY_PROVISION_WHY[code].format(prefix="lab-", name="reviewer")
    assert f"didn't create the cell: {why}." in str(ei.value) and "the code was not used" in str(ei.value), code
    assert REDEEM not in win.reg.paths("POST")


@pytest.mark.parametrize("definer", ["Dana", None])
def test_a_name_taken_by_an_earlier_try_says_so_and_where_to_remove_it(win, definer):
    """Non-preset path preserves the old DEPLOY_TEXT_PROVISION_NAME_TAKEN texts."""
    pre = {k: v for k, v in _pre(definer=definer).items() if k != "preset"}
    win.reg.on("POST", PREVIEW, (200, {"preamble": pre}))
    win.prov.name_taken = True
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    f = dict(host=win.reg.base, name="reviewer", nothing=_nothing(), url=f"http://{win.reg.base}/meshes?tab=cells")
    want = (amdx.DEPLOY_TEXT_PROVISION_NAME_TAKEN.format(definer="Dana", **f) if definer else
            amdx.DEPLOY_TEXT_PROVISION_NAME_TAKEN_NO_DEFINER.format(**f))
    assert ei.value.code == f"{amdx.PROG}: " + want
    assert REDEEM not in win.reg.paths("POST") and win.prov.state == "active"


@pytest.mark.parametrize("st", [400, 401, 403, 404, 409, 410, 418, 429, 499])
def test_every_4xx_is_refused_and_only_5xx_or_no_answer_may_be_spent(win, st):
    win.prov.provision_answer = (st, {"error": {"code": "whatever", "message": "x"}})
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "the code was not used" in str(ei.value) and "may be spent" not in str(ei.value), st


def test_mesh_ambiguous_names_the_definer(win):
    """Non-preset path preserves DEPLOY_TEXT_PROVISION_REFUSED_ASK with definer."""
    pre = {k: v for k, v in _pre().items() if k != "preset"}
    win.reg.on("POST", PREVIEW, (200, {"preamble": pre}))
    win.prov.provision_answer = (409, {"error": {"code": "provisioning_token_mesh_ambiguous", "message": "x"}})
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei.value).endswith("Nothing was changed, and the code was not used. Ask «Dana» for a new link.")


@pytest.mark.parametrize("case", sorted(REFUSALS))
def test_windows_a_provision_refusal_spends_nothing_and_leaves_nothing(win, case):
    answer, text = REFUSALS[case]
    win.prov.provision_answer = answer
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert ei.value.code == f"{amdx.PROG}: " + text(win.reg.base), case
    assert REDEEM not in win.reg.paths("POST") and REVOKE not in win.reg.paths("POST")
    assert not list((_state_dir() / "a4sx" / "deploy").glob("*")) and win.tasks == []


@pytest.mark.parametrize("state, why", [
    ("revoked", "the code was revoked"), ("expired", "the code has expired"),
])
def test_the_fake_server_s_token_states_are_refused_with_their_reason(win, monkeypatch, state, why):
    """The token turned revoked/expired/spent between the preview and the provision (the fake's real checks)."""
    real = amdx._deploy_provision

    def later(*a):
        win.prov.state = state
        return real(*a)
    monkeypatch.setattr(amdx, "_deploy_provision", later)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert ei.value.code == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_PROVISION_REFUSED.format(
        host=win.reg.base, why=why, nothing=_nothing())
    assert REDEEM not in win.reg.paths("POST")


@pytest.mark.parametrize("definer", ["Dana", None])
def test_a_used_setup_code_says_so_in_its_own_words(win, monkeypatch, definer):
    """Non-preset 403 provisioning_token_used_up keeps the review text; preset uses texts-2967-r2."""
    pre = {k: v for k, v in _pre(definer=definer).items() if k != "preset"}
    win.reg.on("POST", PREVIEW, (200, {"preamble": pre}))
    real = amdx._deploy_provision

    def later(*a, **kw):
        win.prov.state = "used_up"   # spent between the preview and the provision (the fake's real check)
        return real(*a, **kw)
    monkeypatch.setattr(amdx, "_deploy_provision", later)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    f = dict(host=win.reg.base, name="reviewer", url=f"http://{win.reg.base}/meshes?tab=cells")
    want = (amdx.DEPLOY_TEXT_PROVISION_USED_UP.format(definer="Dana", **f) if definer else
            amdx.DEPLOY_TEXT_PROVISION_USED_UP_NO_DEFINER.format(**f))
    assert ei.value.code == f"{amdx.PROG}: " + want and "was not used" not in want
    assert REDEEM not in win.reg.paths("POST")


def test_the_a7c03c11_texts_are_verbatim():
    """as sent (host 127.0.0.1:1, «reviewer», «Dana», the console URL)."""
    h, u = "127.0.0.1:1", "http://127.0.0.1:1/meshes?tab=cells"
    assert amdx.DEPLOY_TEXT_PROVISION_REFUSED.format(host=h, why=amdx.DEPLOY_PROVISION_WHY["auth_invalid"],
                                                     nothing=_nothing()) == (
        "127.0.0.1:1 didn't create the cell: it didn't accept the code with the request. Nothing was changed, and the "
        "code was not used.")
    assert amdx.DEPLOY_TEXT_PROVISION_INTERRUPTED_ANSWERED.format(host=h, name="reviewer", definer="Dana", url=u) == (
        "Stopped after 127.0.0.1:1 answered the request to create the cell «reviewer», so the setup code may be used "
        "up and the cell may exist. Run the command again; if the code is refused, ask «Dana» for a new setup code, "
        f"and to remove the cell in the mesh console ({u}) if it shows there.")
    assert amdx.DEPLOY_TEXT_PROVISION_INTERRUPTED_ANSWERED_NO_DEFINER.format(host=h, name="reviewer", url=u).endswith(
        f"ask whoever sent you the link for a new setup code, and to remove the cell in the mesh console ({u}) if it "
        "shows there.")
    assert amdx.DEPLOY_TEXT_PROVISION_USED_UP.format(host=h, name="reviewer", definer="Dana", url=u) == (
        "127.0.0.1:1 didn't create the cell: this setup code was already used. Nothing was changed. Ask «Dana» for a "
        f"new setup code; if an earlier try left a cell «reviewer» in the mesh console ({u}), «Dana» can remove it "
        "there.")
    assert amdx.DEPLOY_TEXT_PROVISION_USED_UP_NO_DEFINER.format(host=h, name="reviewer", url=u).endswith(
        f"Ask whoever sent you the link for a new setup code; if an earlier try left a cell «reviewer» in the mesh "
        f"console ({u}), they can remove it there.")
    assert amdx.DEPLOY_PROVISION_WHY["auth_invalid"] != amdx.DEPLOY_PROVISION_WHY["auth_missing"]


def test_bad_mesh_name_is_cell01s_22a5f40a_verbatim():
    assert amdx.DEPLOY_TEXT_PROVISION_REFUSED.format(
        host="127.0.0.1:1", nothing=_nothing(), why=amdx.DEPLOY_PROVISION_WHY["bad_mesh_name"].format(name="reviewer")) == (
        "127.0.0.1:1 didn't create the cell: it doesn't take «reviewer» as a cell name. Use another --name: 1 to 48 "
        "lowercase letters, digits and dashes, starting and ending with a letter or digit. Nothing was changed, and "
        "the code was not used.")


def test_a_name_prefix_and_a_wrong_mesh_are_refused_with_their_reason(win, monkeypatch):
    win.prov.prefix = "lab-"
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "the code only creates cells whose names start with «lab-»" in str(ei.value)
    win.prov.prefix = None
    win.prov.mesh_id_on["preview"] = OTHER_MESH   # the preview names a mesh the token isn't for: 403 wrong_mesh
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "the code can't create cells in that mesh. Nothing was changed, and the code was not used." in str(ei.value)


@pytest.mark.parametrize("answer, what", [
    ((500, {"error": {"code": "internal", "message": "boom"}}), "answered HTTP 500"),
    ((201, {"instance_id": "ins_" + "7" * 32, "name": "reviewer"}), "answered without a cell code a4sx can use"),
    ("drop", "gave no answer"),
])
def test_a_provision_that_may_have_spent_the_token_says_so(win, monkeypatch, answer, what):
    if answer == "drop":
        real = amdx._http
        monkeypatch.setattr(amdx, "_http", lambda m, b, p, *a, **k: (0, None) if p == PROVISION else real(m, b, p, *a,
                                                                                                              **k))
    else:
        win.prov.provision_answer = answer
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert ei.value.code == f"{amdx.PROG}: " + amdx.DEPLOY_TEXT_PROVISION_UNSURE_NO_DEFINER.format(
        host=win.reg.base, what=what, name="reviewer", url=f"http://{win.reg.base}/meshes?tab=cells")
    assert "the code may be spent and the cell may exist" in str(ei.value)
    assert "the code was not used" not in str(ei.value)
    assert REDEEM not in win.reg.paths("POST") and not list((_state_dir() / "a4sx" / "deploy").glob("*"))


# ---- a redeem failure after the provision: the cell is reported -----------------------------------------------------


# ---- pending: the cell waits for an admin ------------------------------------------------------------------------------
def test_windows_pending_says_the_cell_waits_for_an_admin(win, capsys):
    win.prov.pending = True
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    out = _out(capsys)
    assert amdx.DEPLOY_TEXT_WAITING_ADMIN.format(name="reviewer", mesh="review-ring") in out
    st = json.loads((_deploy_dir(_state_dir()) / "status.json").read_text())
    assert (st["state"], st["detail"]) == ("waiting", "admin")
    assert json.loads((_deploy_dir(_state_dir()) / "cell.json").read_text())["wait"] == "admin"


def test_without_pending_nothing_waits(win, capsys):
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert amdx.DEPLOY_TEXT_WAITING_ADMIN.format(name="reviewer", mesh="review-ring") not in _out(capsys)


# ---- where the token may come from ------------------------------------------------------------------------------------
def test_a_provisioning_token_on_the_command_line_is_refused_before_anything(win, monkeypatch, capsys):
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "cell", "deploy", "--code", TOKEN, "--name", "reviewer",
                                           "--consent", "reduced-isolation", "--consent", "any-command"])
    with pytest.raises(SystemExit) as ei:
        amdx.main()
    assert ei.value.code == amdx.DEPLOY_TEXT_SETUP_CODE_ON_ARGV.format(prog=amdx.PROG)
    assert TOKEN not in str(ei.value.code) + _out(capsys) and win.reg.calls == [] and win.steps == []


def _token_file(tmp_path, mode=0o600, text=TOKEN + "\n"):
    p = tmp_path / "deploy-token"
    p.write_text(text)
    os.chmod(p, mode)
    if mode == 0o600 and amdx.pf_win():
        amdx.pf_make_private(str(p))
    return p


def test_a_token_file_only_its_owner_can_read_is_taken(win, tmp_path):
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    p = _token_file(tmp_path)
    assert amdx.cmd_cell_deploy(_ns(code=None, provision_token_file=str(p))) == 0
    assert win.stdin.reads == 0 and _posts(win.reg)[1].auth == f"Bearer {TOKEN}"


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660])
def test_a_token_file_others_can_read_is_refused_and_nothing_is_sent(win, tmp_path, mode):
    p = _token_file(tmp_path, mode)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(code=None, provision_token_file=str(p)))
    assert "can be read by other users of this computer" in str(ei.value) and "chmod 600" in str(ei.value)
    assert win.reg.calls == [] and win.steps == []


def test_a_token_file_behind_a_symlink_or_holding_a_cell_code_is_refused(win, tmp_path):
    real = _token_file(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(SystemExit, match="can't read the setup code file"):
        amdx.cmd_cell_deploy(_ns(code=None, provision_token_file=str(link)))
    cell = _token_file(tmp_path, text=CELL_CODE + "\n")
    with pytest.raises(SystemExit, match="doesn't hold a setup code"):
        amdx.cmd_cell_deploy(_ns(code=None, provision_token_file=str(cell)))
    assert win.reg.calls == []


def test_the_parser_takes_the_token_file_flag_and_no_longer_requires_code(monkeypatch, capsys):
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "cell", "deploy", "--help"])
    with pytest.raises(SystemExit):
        amdx.main()
    out = capsys.readouterr().out
    assert "--provision-token-file" in out and "--code" in out


# ---- --profile: by id only (contract item 7) ---------------------------------------------------------------------------


def test_the_profile_name_equal_to_the_id_is_not_enough(win):
    """A display name that happens to read like the id is still a name: without the answer's id, not checked."""
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre(model_access="profile", profile="team-router")))
    with pytest.raises(SystemExit, match="only by its name"):
        amdx.cmd_cell_deploy(_ns(profile="team-router"))
    assert _unspent(win.reg)


# ---- DECISION #3453-T = (A) + the review: provision after preview, local failures resumable --------------------
def test_nothing_is_spent_before_the_signin_and_the_local_checks(win):
    """Pre-preview checks spend nothing; local failures during precheck/sign-in keep the pending cell code without
    redeeming and print texts-2967-r2."""
    with pytest.raises(SystemExit):
        amdx.cmd_cell_deploy(_ns(consent=["reduced-isolation"]))   # missing consent: before preview/provision
    assert PROVISION not in win.reg.paths("POST") and win.prov.state == "active"
    win.setup = (1, "")   # sign-in fails after provision: pending file kept, not redeemed
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "The cell «reviewer» is already reserved for you: run the same command again to finish it." in str(ei.value)
    assert PROVISION in win.reg.paths("POST") and REDEEM not in win.reg.paths("POST")
    assert pathlib.Path(amdx._deploy_pending_path(None, "reviewer")).is_file()
    amdx._deploy_pending_delete(None, "reviewer")
    win.prov.reissue()
    win.setup = (0, "sk-ant-oat01-" + "a" * 32)
    win.precheck = {"ok": False, "reason": "policy"}
    with pytest.raises(SystemExit) as ei2:
        amdx.cmd_cell_deploy(_ns())
    assert "The cell «reviewer» is already reserved for you: run the same command again to finish it." in str(ei2.value)
    assert REDEEM not in win.reg.paths("POST")


def test_the_preview_is_never_given_a_body_and_the_redeem_never_a_token(win):
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    p = {c.path: c for c in _posts(win.reg)}
    assert p[PREVIEW].body in (None, {}) and p[REDEEM].auth is None and set(p[REDEEM].body) == {"code", "label"}
    assert TOKEN not in json.dumps(p[REDEEM].body) and MCC not in (p[PROVISION].auth or "")


def test_types_namespace_without_the_new_flag_still_works(win):
    """Callers that build the namespace by hand (tests, scripts) without provision_token_file: stdin is used."""
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    a = types.SimpleNamespace(**{k: v for k, v in vars(_ns()).items() if k != "provision_token_file"})
    assert amdx.cmd_cell_deploy(a) == 0
    assert isinstance(win.stdin, TokenStdin) and win.stdin.reads == 1 and ME


# ---- cell deploy's own words for the setup code's file and argv refusals; launch's stay ----------
def test_the_token_file_refusals_say_setup_code_in_deploy_and_launch_keeps_its_words(win, tmp_path):
    p = _token_file(tmp_path, 0o644)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(code=None, provision_token_file=str(p)))
    assert ei.value.code == amdx.DEPLOY_TEXT_SETUP_CODE_MODE.format(prog=amdx.PROG, path=amdx._mesh_clean(
        amdx._tilde(str(p)), 200))
    with pytest.raises(SystemExit) as ei:   # launch's reader, unchanged
        amdx._read_provision_token(str(p), cwd_check=False)
    assert ei.value.code == amdx.MESH_TEXT_PROVISION_MODE.format(prog=amdx.PROG, path=amdx._mesh_clean(
        amdx._tilde(str(p)), 200))
    assert "provisioning token" in amdx.MESH_TEXT_PROVISION_MODE and "setup code" in amdx.DEPLOY_TEXT_SETUP_CODE_MODE
    for n in ("ON_ARGV", "MODE", "UNREADABLE", "NOT_TOKEN"):
        assert "provisioning token" not in getattr(amdx, "DEPLOY_TEXT_SETUP_CODE_" + n), n


def test_launch_keeps_its_argv_refusal(monkeypatch):
    monkeypatch.setattr(amdx.sys, "argv", ["a4sx", "launch", "--cell", TOKEN])
    with pytest.raises(SystemExit) as ei:
        amdx.main()
    assert ei.value.code == amdx.MESH_TEXT_PROVISION_ON_ARGV.format(prog=amdx.PROG)


def test_the_setup_code_file_and_argv_texts_are_cell01s_021e7a42():
    """verbatim (the paths as printed for ~/setup-code, ~/missing, ~/cell-code)."""
    p = amdx.PROG
    assert amdx.DEPLOY_TEXT_SETUP_CODE_ON_ARGV.format(prog=p) == (
        "a4sx: that is a setup code. It never goes on a command line, where your shell history and `ps` keep it: pass "
        "`--code -` and paste it, or save it in a file only you can read and pass --provision-token-file <file>. "
        "Nothing was changed, and the code was not used. If it was typed into a shared shell, ask whoever sent you "
        "the link to revoke it.")
    assert amdx.DEPLOY_TEXT_SETUP_CODE_MODE.format(prog=p, path="~/setup-code") == (
        "a4sx: ~/setup-code can be read by other users of this computer; a setup code file must be readable only by "
        "you. Run `chmod 600 ~/setup-code`. Nothing was changed, and the code was not used.")
    assert amdx.DEPLOY_TEXT_SETUP_CODE_UNREADABLE.format(prog=p, path="~/missing", why="No such file or directory") == (
        "a4sx: can't read the setup code file ~/missing (No such file or directory). Nothing was changed, and the code "
        "was not used.")
    assert amdx.DEPLOY_TEXT_SETUP_CODE_NOT_TOKEN.format(prog=p, path="~/cell-code") == (
        "a4sx: ~/cell-code doesn't hold a setup code (one line starting with a4sx_mpt_). Nothing was changed, and the "
        "code was not used.")
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8").splitlines()
    for n in ("ON_ARGV", "MODE", "UNREADABLE", "NOT_TOKEN"):
        i = next(i for i, ln in enumerate(src) if ln.startswith(f"DEPLOY_TEXT_SETUP_CODE_{n} = "))
        assert src[i - 1] == "# tester-approved (cell01, 2026-12-11), verbatim — a4sx msg 021e7a42", n


# ---- Ctrl-C during the provision after its answer arrived (review of #2967, finding 2) ------------------------------
def _interrupt_after_the_provision_answer(monkeypatch):
    """KeyboardInterrupt in _deploy_provision once _http returned the 201 (headers in hand)."""
    real = amdx._http

    def http(m, b, p, *a, **k):
        got = real(m, b, p, *a, **k)
        if p == PROVISION:
            raise KeyboardInterrupt
        return got
    monkeypatch.setattr(amdx, "_http", http)


@pytest.mark.parametrize("definer", ["Dana", None])
def test_windows_ctrl_c_after_the_provision_answered_says_the_cell_may_exist(win, monkeypatch, capsys, definer):
    win.reg.on("POST", PREVIEW, (200, {"preamble": _pre(definer=definer)}))
    _interrupt_after_the_provision_answer(monkeypatch)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert ei.value.code == 130
    f = dict(host=win.reg.base, name="reviewer", url=f"http://{win.reg.base}/meshes?tab=cells")
    want = (amdx.DEPLOY_TEXT_PROVISION_INTERRUPTED_ANSWERED.format(definer="Dana", **f) if definer else
            amdx.DEPLOY_TEXT_PROVISION_INTERRUPTED_ANSWERED_NO_DEFINER.format(**f))
    err = capsys.readouterr().err
    assert f"{amdx.PROG}: {want}" in err and "Stopped while using the code" not in err
    assert REDEEM not in win.reg.paths("POST") and not list((_state_dir() / "a4sx" / "deploy").glob("*"))


# ---- the review's surviving mutants (#2967: R2, R3, R4, R7, R8, R9, R11, R14, R15) -----------------------
def test_a_200_with_a_cell_code_is_not_a_provision(win):
    """R2: only a 201 creates the cell; a 200 carrying a code is not redeemed (it may have spent the code: said so)."""
    win.prov.provision_answer = (200, {"code": MCC, "name": "reviewer", "mesh_id": MESH})
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert amdx.DEPLOY_WHAT_NO_CODE in str(ei.value) and REDEEM not in win.reg.paths("POST")


@pytest.mark.parametrize("bad", ["a4sx_mcc_short", "a4sx_mpt_" + "0" * 22, MCC + "x", "", None])
def test_a_malformed_cell_code_in_the_201_is_never_redeemed(win, bad):
    """R3: the 201's code must be a whole a4sx_mcc_ cell code; anything else is never sent to the redeem."""
    win.prov.provision_over = {"code": bad}
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert amdx.DEPLOY_WHAT_NO_CODE in str(ei.value) and REDEEM not in win.reg.paths("POST")


@pytest.mark.parametrize("mid", ["review-ring", "msh_" + "0" * 31, "msh_" + "G" * 32,
                                 "msh_" + ("ab" * 16).upper(),   # an id with hex letters: upper-cased hex is refused
                                 "MSH_" + MESH[4:]])   # the type prefix upper-cased (MESH has no hex letters)
def test_a_preview_mesh_id_that_is_not_a_mesh_id_is_refused(win, mid):
    """R4: §29.2's mesh_id is a mesh id (msh_ and 32 lower-case hex digits); a name there would provision by name."""
    win.prov.mesh_id_on["preview"] = mid
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "didn't say which mesh the code is for" in str(ei.value) and _unspent(win.reg)


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="chown needs root")
def test_a_token_file_of_another_account_is_refused(win, tmp_path):
    """R7: a 0600 file owned by another account is refused (it could swap the code under us)."""
    p = _token_file(tmp_path)
    os.chown(p, 65534, 65534)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns(code=None, provision_token_file=str(p)))
    assert "can be read by other users of this computer" in str(ei.value) and win.reg.calls == []


def test_stdin_reads_are_bounded(win):
    """R8: every read of a piped stdin is bounded (never an unbounded readline)."""
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert win.stdin.sizes and all(isinstance(n, int) and 0 < n <= 4096 for n in win.stdin.sizes)


@pytest.mark.parametrize("stop", ["preview 404", "instructors missing", "precheck", "signin"])
def test_the_setup_code_is_wiped_on_every_early_exit(win, monkeypatch, stop):
    """R9: the setup code's bytearray is zeroed however the run ends (before or after provision)."""
    wipes = _spy_wipes(monkeypatch)
    win.reg.on("POST", REVOKE, (204, {}))
    if stop == "preview 404":
        win.reg.on("POST", PREVIEW, (404, {"error": {"code": "provisioning_token_not_found", "message": "x"}}))
    elif stop == "instructors missing":
        win.reg.on("POST", PREVIEW, (200, {"preamble": {k: v for k, v in _pre().items() if k != "instructors"}}))
    elif stop == "precheck":
        win.precheck = {"ok": False, "reason": "policy"}
    else:
        win.setup = (1, "")
    with pytest.raises(SystemExit):
        amdx.cmd_cell_deploy(_ns())
    assert _wiped(wipes, TOKEN), stop
    if stop in ("preview 404", "instructors missing"):
        assert PROVISION not in win.reg.paths("POST")
    else:
        assert REDEEM not in win.reg.paths("POST")
        assert pathlib.Path(amdx._deploy_pending_path(None, "reviewer")).is_file()


def test_a_provision_answer_for_another_name_is_refused_and_revoked(win):
    """R11: the provision answer's name is authoritative too; another name than --name is refused after the redeem,
    the key revoked."""
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    win.reg.on("POST", REVOKE, (204, {}))
    win.prov.provision_over = {"name": "someone"}
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "The code is for the cell «someone», not «reviewer»" in str(ei.value)
    assert REVOKE in win.reg.paths("POST") and not pathlib.Path(amdx._mesh_cell_key_path(MESH, "reviewer")).exists()


@pytest.mark.parametrize("how", ["redeem 404", "redeem no answer", "Ctrl-C in the redeem"])
def test_windows_the_cell_code_is_wiped_on_failure(win, monkeypatch, how):
    """R15: the cell code's bytearray is zeroed on the reporting paths too."""
    wipes = _spy_wipes(monkeypatch)
    real = amdx._http
    if how == "redeem 404":
        win.reg.on("POST", REDEEM, (404, {"error": {"code": "cell_code_not_found", "message": "x"}}))
    else:
        def http(m, b, p, *a, **k):
            if p == REDEEM:
                if how == "redeem no answer":
                    return 0, None
                raise KeyboardInterrupt
            return real(m, b, p, *a, **k)
        monkeypatch.setattr(amdx, "_http", http)
    with pytest.raises(SystemExit):
        amdx.cmd_cell_deploy(_ns())
    assert _wiped(wipes, MCC) and _wiped(wipes, TOKEN), how


# ---- review nits 7, 8, 10 -----------------------------------------------------------------------------------------------
def test_a_redeem_error_never_prints_the_cell_code_line(win, capsys):
    """Nit 7: no "redeeming the cell code failed: …" (a code the person never saw, and server text) before
    PROVISIONED_LEFT."""
    win.reg.on("POST", REDEEM, (500, {"error": {"code": "internal", "message": "boom from the server"}}))
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    err = capsys.readouterr().err
    assert "cell code" not in err and "boom from the server" not in err + str(ei.value)
    assert "created the cell «reviewer»" in str(ei.value)


def test_every_token_file_refusal_uses_the_setup_code_words(win, tmp_path):
    """Nit 8: deploy's token-file errors are its own copies, never launch's "provisioning token" words."""
    big = tmp_path / "big"
    big.write_text(TOKEN + "x" * 2000)
    os.chmod(big, 0o600)
    good = _token_file(tmp_path)
    twin = tmp_path / "twin"
    os.link(good, twin)
    wanted = {str(big): "doesn't hold a setup code", str(twin): "can't read the setup code file",
              str(tmp_path / "none"): "can't read the setup code file", str(tmp_path): "can't read the setup code file"}
    for path, said in wanted.items():
        with pytest.raises(SystemExit) as ei:
            amdx.cmd_cell_deploy(_ns(code=None, provision_token_file=path))
        assert said in str(ei.value) and "provisioning token" not in str(ei.value), (path, ei.value)
    assert win.reg.calls == []


def test_a_cell_code_on_the_command_line_gets_the_shell_history_note(win, capsys):
    """Nit 10: refused, and the note that it sits in the shell history (it was never sent)."""
    amdx._scrub_argv_codes(["cell", "deploy", "--code", CELL_CODE])
    with pytest.raises(SystemExit, match="that is a cell code"):
        amdx.cmd_cell_deploy(_ns(code="<cell code>"))
    assert f"{amdx.PROG}: {amdx.DEPLOY_TEXT_CELL_CODE_ARGV_NOTE}" in capsys.readouterr().err
    win.stdin.text = CELL_CODE + "\n"   # from stdin: no such note
    with pytest.raises(SystemExit):
        amdx.cmd_cell_deploy(_ns())
    assert "shell history" not in capsys.readouterr().err


# ---- the fake's _create_checks answers, through the client (review of #2967, finding 5) -----------------------------
@pytest.mark.parametrize("refusal, said", [
    ((409, "merge_pending"), "the mesh is being merged with another one"),
    ((409, "mesh_archived"), "the mesh is archived"),
    ((403, "member_inactive"), "no longer an active member of the mesh"),
    ((403, "cell_limit_reached", {"max": 3, "used": 3}), "has no room for another cell"),
    ((429, "rate_limited", {"retry_after_s": 300}, {"Retry-After": "300"}), "Try again in 300 seconds"),
])
def test_the_routes_cell_checks_are_refused_before_anything_is_spent(win, refusal, said):
    win.prov.create_refusal = refusal
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert said in str(ei.value) and "the code was not used" in str(ei.value)
    assert win.prov.state == "active" and REDEEM not in win.reg.paths("POST")


#: a literal list, not amdx.DEPLOY_PROVISION_ASK itself: a reason dropped from the tuple must fail here (S7, delta
#: review)
@pytest.mark.parametrize("code", ["mesh_inactive", "mesh_not_found", "provisioning_token_mesh_ambiguous"])
@pytest.mark.parametrize("definer", ["Dana", None])
def test_the_ask_for_a_new_link_ending_of_every_reason_that_has_it(win, code, definer):
    """S7 (delta review of #2967): on non-preset paths, each reason in DEPLOY_PROVISION_ASK ends with
    "Ask … for a new link.", with and without the definer; the others don't."""
    pre = {k: v for k, v in _pre(definer=definer).items() if k != "preset"}
    win.reg.on("POST", PREVIEW, (200, {"preamble": pre}))
    win.prov.provision_answer = (409, {"error": {"code": code, "message": "x"}})
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    f = dict(host=win.reg.base, why=amdx.DEPLOY_PROVISION_WHY[code], nothing=_nothing())
    want = (amdx.DEPLOY_TEXT_PROVISION_REFUSED_ASK.format(definer="Dana", **f) if definer else
            amdx.DEPLOY_TEXT_PROVISION_REFUSED_ASK_NO_DEFINER.format(**f))
    assert ei.value.code == f"{amdx.PROG}: " + want
    assert want.endswith("Ask «Dana» for a new link." if definer else "Ask for a new link.")


def test_a_reason_without_the_ask_ending_has_none(win):
    win.reg.on("POST", PREVIEW, (200, {"preamble": _pre()}))
    win.prov.provision_answer = (409, {"error": {"code": "merge_pending", "message": "x"}})
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei.value).endswith("Nothing was changed, and the code was not used.")


def test_the_fake_answers_mesh_archived_before_cell_name_taken(win):
    """#2870's _create_checks: _not_archived comes before name_taken."""
    win.prov.name_taken = True
    win.prov.create_refusal = (409, "mesh_archived")
    with pytest.raises(SystemExit, match="the mesh is archived"):
        amdx.cmd_cell_deploy(_ns())


@pytest.mark.parametrize("definer", ["Dana", None])
def test_mesh_archived_is_cell01s_12865d31_verbatim(win, definer):
    win.reg.on("POST", PREVIEW, (200, {"preamble": _pre(definer=definer)}))
    win.prov.create_refusal = (409, "mesh_archived")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    end = ("ask «Dana» for a new link." if definer else "ask for a new link.")
    assert ei.value.code == (
        f"{amdx.PROG}: {win.reg.base} didn't create the cell: the mesh is archived. Nothing was changed, and the code "
        "was not used. Once an owner restores the mesh, run the command again; if the code has expired by then, "
        + end)


# ---- the review: DECISION #3453-T = (A) & texts-2967-r1 ----------------------------------------------------------
def test_provision_runs_right_after_preview_before_downloads_and_signin_windows(win, monkeypatch):
    """DECISION #3453-T = (A): on Windows, provision is called right after preview, BEFORE runtime/Git/Claude
    downloads and sign-in, so a bad name fails fast with zero downloads and zero sign-in."""
    win.pinned.unlink()   # would trigger a Claude download if downloads ran first
    win.reg.on("POST", PREVIEW, (200, {"preamble": _pre()}))
    win.prov.name_taken = True
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert ei.value.code == f"{amdx.PROG}: {amdx.DEPLOY_TEXT_PRESET_PROVISION_NAME_TAKEN}"
    assert [c.path for c in _posts(win.reg)] == [PREVIEW, PROVISION]
    assert win.steps == ["provision"]
    assert win.download_urls == []


def test_preset_texts_2967_r1_are_verbatim_and_stamped():
    """Exact verbatim strings and approved markers."""
    assert amdx.DEPLOY_TEXT_PRESET_PROVISION_REFUSED == (
        "Nothing was set up, and this setup code can't be used again. Get a fresh command from the setup page and run "
        "that."
    )
    assert amdx.DEPLOY_TEXT_PRESET_PROVISION_NAME_TAKEN == (
        "That cell name is already taken in this mesh, and this setup code can't be used again. Pick another name on "
        "the setup page and run the fresh command."
    )
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8").splitlines()
    for name in ("DEPLOY_TEXT_PRESET_PROVISION_REFUSED", "DEPLOY_TEXT_PRESET_PROVISION_NAME_TAKEN"):
        i = next(i for i, ln in enumerate(src) if ln.startswith(f"{name} = "))
        assert src[i - 1] == "# tester-approved (cell01, 2026-12-20), verbatim — texts-2967-r1", name


@pytest.mark.parametrize("code", sorted(amdx.DEPLOY_PRESET_INVALIDATING_CODES - {"cell_name_taken"}))
def test_preset_request_caused_4xx_uses_texts_2967_r1(win, code):
    """Preset path + request-caused 4xx -> texts-2967-r1 refusal tail (never 'the code was not used')."""
    win.reg.on("POST", PREVIEW, (200, {"preamble": _pre()}))
    win.prov.provision_answer = (400, {"error": {"code": code, "message": "x", "details": {"prefix": "lab-"}}})
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert amdx.DEPLOY_TEXT_PRESET_PROVISION_REFUSED in str(ei.value), code
    assert "the code was not used" not in str(ei.value), code


@pytest.mark.parametrize("code", sorted(amdx.DEPLOY_PRESET_INVALIDATING_CODES - {"cell_name_taken"}))
def test_non_preset_request_caused_4xx_keeps_old_texts(win, code):
    """Non-preset path preserves the old DEPLOY_TEXT_PROVISION_REFUSED / _ASK texts."""
    pre = {k: v for k, v in _pre().items() if k != "preset"}
    win.reg.on("POST", PREVIEW, (200, {"preamble": pre}))
    win.prov.provision_answer = (400, {"error": {"code": code, "message": "x", "details": {"prefix": "lab-"}}})
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "Nothing was changed, and the code was not used." in str(ei.value), code
    assert amdx.DEPLOY_TEXT_PRESET_PROVISION_REFUSED not in str(ei.value), code


def test_preset_name_taken_uses_texts_2967_r1_and_non_preset_keeps_old_text(win):
    """Preset name_taken uses texts-2967-r1 verbatim; non-preset keeps DEPLOY_TEXT_PROVISION_NAME_TAKEN."""
    win.reg.on("POST", PREVIEW, (200, {"preamble": _pre()}))
    win.prov.name_taken = True
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert ei.value.code == (
        f"{amdx.PROG}: That cell name is already taken in this mesh, and this setup code can't be used again. "
        "Pick another name on the setup page and run the fresh command."
    )
    pre_non = {k: v for k, v in _pre().items() if k != "preset"}
    win.reg.on("POST", PREVIEW, (200, {"preamble": pre_non}))
    with pytest.raises(SystemExit) as ei2:
        amdx.cmd_cell_deploy(_ns())
    assert "the mesh already has a cell «reviewer»" in str(ei2.value)
    assert "Nothing was changed, and the code was not used." in str(ei2.value)


@pytest.mark.parametrize("status, code", [
    (429, "rate_limited"), (409, "merge_pending"), (409, "mesh_archived"), (403, "provisioning_token_issuer_inactive"),
    (409, "provisioning_token_mesh_ambiguous"), (400, "launch_profile_not_found"),
])
def test_preset_non_invalidating_4xx_keeps_unspent_text(win, status, code):
    """429 and server-state refusals (including mesh_ambiguous and launch_profile_not_found, 1:1 with #3453
    do not invalidate a preset token: keep unspent wording."""
    win.reg.on("POST", PREVIEW, (200, {"preamble": _pre()}))
    win.prov.provision_answer = (status, {"error": {"code": code, "message": "x"}})
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert "the code was not used" in str(ei.value), (status, code)
    assert amdx.DEPLOY_TEXT_PRESET_PROVISION_REFUSED not in str(ei.value), (status, code)


# ---- the review: resumable private pending cell code & texts-2967-r2 --------------------------------------------
def test_texts_2967_r2_are_verbatim_and_stamped():
    """Exact verbatim strings and approved markers."""
    assert amdx.DEPLOY_TEXT_RESUME_STOPPED == (
        "a4sx: setup stopped before it finished ({reason}). The cell «{name}» is already reserved for you: "
        "run the same command again to finish it."
    )
    assert amdx.DEPLOY_TEXT_RESUME_UNFINISHED_MISSING == (
        "This setup code can't be used again, and no unfinished setup was found on this computer. "
        "Get a fresh command from the setup page."
    )
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8").splitlines()
    for name in ("DEPLOY_TEXT_RESUME_STOPPED", "DEPLOY_TEXT_RESUME_UNFINISHED_MISSING"):
        i = next(i for i, ln in enumerate(src) if ln.startswith(f"{name} = "))
        assert src[i - 1] == "# tester-approved (cell01, 2026-12-20), verbatim — texts-2967-r2", name


def test_windows_resumable_pending_cell_code_save_resume_and_delete(win, capsys):
    """Run 1 provisions, saves private pending cell code (0600/0700), fails during Claude download -> prints verbatim
    texts-2967-r2 (not _deploy_nothing), keeps pending file. Run 2 with same spent setup code skips preview+provision,
    finishes download/stage/sign-in/redeem, and deletes the pending file."""
    import stat as _stat
    win.prov.provision_over = {"expires_at": "2099-01-01T00:00:00Z"}
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    win.pinned.unlink()
    win.download_err = OSError("network down")
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    msg = str(ei.value)
    assert msg.startswith("a4sx: setup stopped before it finished (")
    assert msg.endswith("). The cell «reviewer» is already reserved for you: run the same command again to finish it.")
    assert "Nothing was changed" not in msg and "the code was not used" not in msg
    assert TOKEN not in msg and MCC not in msg
    assert [c.path for c in _posts(win.reg)] == [PREVIEW, PROVISION]
    pfile = pathlib.Path(amdx._deploy_pending_path(None, "reviewer"))
    assert pfile.is_file()
    if os.name != "nt":
        assert _stat.S_IMODE(pfile.stat().st_mode) == 0o600
        assert _stat.S_IMODE(pfile.parent.stat().st_mode) == 0o700
    # Run 2: token is already spent on server; re-running same command resumes from pending file without provision
    win.download_err = None
    win.serve(b"MZ-downloaded")
    import hashlib as _hl
    win.pinned_sha = _hl.sha256(b"MZ-downloaded").hexdigest()
    win.stdin = TokenStdin()
    win.mp.setattr(amdx.sys, "stdin", win.stdin)
    win.reg.calls.clear()
    win.steps.clear()
    assert amdx.cmd_cell_deploy(_ns()) == 0
    assert [c.path for c in _posts(win.reg)] == [REDEEM]
    assert "provision" not in win.steps and "redeem" in win.steps
    assert not pfile.exists()
    out = _out(capsys)
    assert TOKEN not in out and MCC not in out


def test_expired_pending_file_is_deleted_and_rerun_prints_texts_2967_r2(win):
    """An expired pending file is deleted on re-run, and a spent setup code with no usable stored code prints verbatim
    DEPLOY_TEXT_RESUME_UNFINISHED_MISSING."""
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre()))
    win.pinned.unlink()
    win.download_err = OSError("network down")
    with pytest.raises(SystemExit):
        amdx.cmd_cell_deploy(_ns())
    pfile = pathlib.Path(amdx._deploy_pending_path(None, "reviewer"))
    assert pfile.is_file()
    # Expire the pending file
    doc = json.loads(pfile.read_text(encoding="utf-8"))
    doc["expires_at"] = 1.0
    pfile.write_text(json.dumps(doc) + "\n", encoding="utf-8")
    win.stdin = TokenStdin()
    win.mp.setattr(amdx.sys, "stdin", win.stdin)
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert not pfile.exists()
    assert ei.value.code == f"{amdx.PROG}: {amdx.DEPLOY_TEXT_RESUME_UNFINISHED_MISSING}"


def test_failures_before_provision_still_print_deploy_nothing(win):
    """Failures BEFORE provision keep _deploy_nothing() and never create a pending file."""
    win.prov.preamble_mesh_id["preview"] = False
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert amdx.DEPLOY_TEXT_NOTHING in str(ei.value)
    assert not pathlib.Path(amdx._deploy_pending_path(None, "reviewer")).exists()


# ---- the review: pending-file security blockers + defense-in-depth nits ---------------------------------------
@pytest.mark.skipif(os.name == "nt", reason="POSIX chmod 0o755 test")
def test_pending_save_and_load_reject_non_private_parent_dir_posix(win):
    """BLOCKER-1 (POSIX): pre-existing 0o755 deploy-pending/ dir is refused by both save and load."""
    d = pathlib.Path(amdx._deploy_pending_dir(None))
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o755)
    with pytest.raises(amdx.ConfigError, match="another account"):
        amdx._deploy_pending_save(None, win.reg.base, "reviewer", {"mesh_id": MESH}, {}, MCC, "a" * 64)
    p = d / "reviewer.json"
    p.write_text(json.dumps({
        "v": 1, "cell_code": MCC, "mesh": MESH, "name": "reviewer", "base": win.reg.base,
        "expires_at": 4000000000.0, "preview": {"mesh_id": MESH}, "prov": {}, "token_sha256": "a" * 64,
    }) + "\n", encoding="utf-8")
    os.chmod(p, 0o600)
    assert amdx._deploy_pending_load(None, win.reg.base, "reviewer", "a" * 64) == (None, False)


def test_pending_save_and_load_reject_non_private_parent_dir_monkeypatch(win, monkeypatch):
    """BLOCKER-1 (Windows/cross-platform): pf_owned_private returning False on deploy-pending/ blocks save and load."""
    amdx._deploy_pending_save(None, win.reg.base, "reviewer", {"mesh_id": MESH}, {}, MCC, "a" * 64)
    d = amdx._deploy_pending_dir(None)
    real = amdx.pf_owned_private
    monkeypatch.setattr(amdx, "pf_owned_private", lambda p, st=None, mask=0o077: False if p == d else real(p, st, mask))
    with pytest.raises(amdx.ConfigError, match="another account"):
        amdx._deploy_pending_save(None, win.reg.base, "reviewer", {"mesh_id": MESH}, {}, MCC, "a" * 64)
    assert amdx._deploy_pending_load(None, win.reg.base, "reviewer", "a" * 64) == (None, False)


@pytest.mark.parametrize("bad_name", ["", "../escape", "BAD", "a/b", None])
def test_pending_path_validates_cell_name(bad_name):
    """Nit 1: _deploy_pending_path rejects invalid cell names directly."""
    with pytest.raises(amdx.ConfigError, match="invalid cell name"):
        amdx._deploy_pending_path(None, bad_name)


@pytest.mark.parametrize("mut", [
    lambda r: r.__setitem__("expires_at", True),
    lambda r: r.__setitem__("expires_at", float("nan")),
    lambda r: r.__setitem__("preview", {"mesh_id": OTHER_MESH}),
    lambda r: r.__setitem__("token_sha256", 12345),
])
def test_pending_load_rejects_bool_nan_mesh_mismatch_and_non_str_sha(win, mut):
    """BLOCKER-2 + Nit 2: bool/NaN expires_at, preview.mesh_id mismatch, and non-str token_sha256 are rejected."""
    p = pathlib.Path(amdx._deploy_pending_save(None, win.reg.base, "reviewer", {"mesh_id": MESH}, {}, MCC, "a" * 64))
    rec = json.loads(p.read_text(encoding="utf-8"))
    mut(rec)
    p.write_text(json.dumps(rec, allow_nan=True) + "\n", encoding="utf-8")
    os.chmod(p, 0o600)
    got, _exp = amdx._deploy_pending_load(None, win.reg.base, "reviewer", "a" * 64)
    assert got is None


def test_resume_runs_preview_check_before_local_setup_without_burning_pending_code(win):
    """Nit 3: resuming with a wrong --profile fails fast via _deploy_preview_check without touching local setup or
    deleting the pending cell code."""
    win.prov.provision_over = {"expires_at": "2099-01-01T00:00:00Z"}
    win.reg.on("POST", REDEEM, _redeem_ok(preamble=_pre(model_access="profile", profile="team-router",
                                                        profile_id="team-router")))
    win.pinned.unlink()
    win.download_err = OSError("network down")
    with pytest.raises(SystemExit):
        amdx.cmd_cell_deploy(_ns(profile="team-router"))
    pfile = pathlib.Path(amdx._deploy_pending_path(None, "reviewer"))
    assert pfile.is_file()
    win.stdin = TokenStdin()
    win.mp.setattr(amdx.sys, "stdin", win.stdin)
    win.steps.clear()
    win.reg.calls.clear()
    with pytest.raises(SystemExit, match="launch profile"):
        amdx.cmd_cell_deploy(_ns(profile="other-router"))
    assert win.steps == [] and win.reg.calls == []
    assert pfile.is_file()


# ---- the review: texts-2967-r3 fixed reasons, 60-min TTL, symlink + base mismatch ----
def test_texts_2967_r3_fixed_reasons_are_verbatim_and_stamped():
    """Exact verbatim fixed reason set and approved markers."""
    expected = {
        "DEPLOY_TEXT_RESUME_REASON_RUNTIME": "the runtime download failed",
        "DEPLOY_TEXT_RESUME_REASON_GIT": "Git for Windows couldn't be installed",
        "DEPLOY_TEXT_RESUME_REASON_CLAUDE": "the Claude Code download failed",
        "DEPLOY_TEXT_RESUME_REASON_STAGE": "copying the files into place failed",
        "DEPLOY_TEXT_RESUME_REASON_SIGNIN": "the sign-in didn't finish",
        "DEPLOY_TEXT_RESUME_REASON_UNEXPECTED": "an unexpected error ({code})",
    }
    src = pathlib.Path(amdx.__file__).read_text(encoding="utf-8").splitlines()
    for name, want in expected.items():
        assert getattr(amdx, name) == want, name
        i = next(i for i, ln in enumerate(src) if ln.startswith(f"{name} = "))
        assert src[i - 1] == "# tester-approved (cell01, 2026-12-20), verbatim — texts-2967-r3", name
    assert amdx.DEPLOY_TEXT_RESUME_REASON_TASK == "the background task couldn't be set up"
    i_task = next(i for i, ln in enumerate(src) if ln.startswith("DEPLOY_TEXT_RESUME_REASON_TASK = "))
    assert src[i_task - 1] == "# tester-approved (cell01, 2026-12-20), verbatim — texts-2967-r3 addendum"


def test_texts_2967_r3_emitted_verbatim_per_failed_step(win, monkeypatch):
    """Each post-provision local failure emits its exact stamped texts-2967-r3 fixed reason."""
    orig_manifest = win.manifest
    win.manifest = "not installed"
    with pytest.raises(SystemExit) as ei:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_RUNTIME, name="reviewer")
    amdx._deploy_pending_delete(None, "reviewer")
    win.prov.reissue()
    win.stdin = TokenStdin()
    win.mp.setattr(amdx.sys, "stdin", win.stdin)
    win.manifest = orig_manifest
    win.precheck = {"ok": False, "reason": "Access is denied."}
    with pytest.raises(SystemExit) as ei_task:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei_task.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_TASK, name="reviewer")
    win.precheck = {"ok": True}
    amdx._deploy_pending_delete(None, "reviewer")
    win.prov.reissue()
    win.stdin = TokenStdin()
    win.mp.setattr(amdx.sys, "stdin", win.stdin)
    win.pinned.unlink()
    win.download_err = OSError("boom")
    with pytest.raises(SystemExit) as ei2:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei2.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_CLAUDE, name="reviewer")
    amdx._deploy_pending_delete(None, "reviewer")
    win.prov.reissue()
    win.stdin = TokenStdin()
    win.mp.setattr(amdx.sys, "stdin", win.stdin)
    monkeypatch.setattr(amdx, "_deploy_check_claude", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(SystemExit) as ei3:
        amdx.cmd_cell_deploy(_ns())
    assert str(ei3.value) == amdx.DEPLOY_TEXT_RESUME_STOPPED.format(
        reason=amdx.DEPLOY_TEXT_RESUME_REASON_UNEXPECTED.format(code="RuntimeError"), name="reviewer")


def test_pending_expires_at_fallback_is_60_minutes():
    """DECISION #2967-T = (A): fallback TTL for pending cell code is 60 min (3600s), not 24h."""
    import time as _time
    now = _time.time()
    exp = amdx._deploy_pending_expires_at({})
    assert now + 3590 <= exp <= now + 3610


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink creation test")
def test_symlinked_pending_file_is_refused_fail_closed(win, tmp_path):
    """Symlinked pending file is refused fail-closed on both load and save."""
    d = pathlib.Path(amdx._deploy_pending_dir(None))
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    target_file = tmp_path / "decoy.json"
    target_file.write_text(json.dumps({
        "v": 1, "cell_code": MCC, "mesh": MESH, "name": "reviewer", "base": win.reg.base,
        "expires_at": 4000000000.0, "preview": {"mesh_id": MESH}, "prov": {}, "token_sha256": "a" * 64,
    }) + "\n", encoding="utf-8")
    os.chmod(target_file, 0o600)
    link = d / "reviewer.json"
    link.symlink_to(target_file)
    assert amdx._deploy_pending_load(None, win.reg.base, "reviewer", "a" * 64) == (None, False)
    with pytest.raises(amdx.ConfigError, match="symlink"):
        amdx._deploy_pending_save(None, win.reg.base, "reviewer", {"mesh_id": MESH}, {}, MCC, "a" * 64)


def test_pending_file_with_mismatched_base_is_ignored_fail_closed(win):
    """Pending file whose base does not match the current base is ignored."""
    amdx._deploy_pending_save(None, win.reg.base, "reviewer", {"mesh_id": MESH}, {}, MCC, "a" * 64)
    assert amdx._deploy_pending_load(None, "other.example.com", "reviewer", "a" * 64) == (None, False)


def test_read_provision_token_nofollow_refuses_reparse_point_and_nonprivate_win(tmp_path, monkeypatch):
    """Follow=False refuses Windows reparse points and non-private ACLs."""
    import types as _types
    f = tmp_path / "code.txt"
    f.write_text(TOKEN + "\n", encoding="utf-8")
    os.chmod(f, 0o600)
    real_lstat = os.lstat

    def fake_lstat(p, *a, **kw):
        st = real_lstat(p, *a, **kw)
        if os.path.abspath(p) == str(f):
            return _types.SimpleNamespace(st_mode=st.st_mode, st_uid=st.st_uid, st_file_attributes=0x400)
        return st

    monkeypatch.setattr(os, "lstat", fake_lstat)
    with pytest.raises(SystemExit, match="reparse point"):
        amdx._read_provision_token(str(f), cwd_check=False, follow=False, deploy=True)
    monkeypatch.setattr(os, "lstat", real_lstat)
    monkeypatch.setattr(amdx, "pf_win", lambda: True)
    seen_masks = []
    monkeypatch.setattr(amdx, "pf_owned_private", lambda p, mask=0o077: (seen_masks.append(mask), False)[1])
    with pytest.raises(SystemExit):
        amdx._read_provision_token(str(f), cwd_check=False, follow=False, deploy=True)
    assert seen_masks == [0o077]
