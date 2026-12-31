"""pnp G11: `a4sx launch --join <invite link>`: join a mesh and start a new cell in it, in one go.

- The claim carries the invite (`join`), signed in here or not: its page signs in if needed, joins and adds the cell
  in one approval, which the server does atomically (one browser trip).
- A server without that (400 bad_field `join`): signed in here, the join is an API call (no browser), then the claim
  without the invite; else two steps (the person opens the invite link, presses Enter, then the claim). Without a
  terminal that is refused with the way that works.
- `--join -` is read only after the local checks (§8.8: after the process is hardened).
- The invite secret is taken out of argv, sent only in request bodies, never printed, stored or put in the
  environment; the join codes show the server's text, else a fallback that names the fix; the mesh card's
  `hub_only_text` is shown as the server wrote it, before "Start this cell?".
"""
from __future__ import annotations

import os
import sys

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import _launch, launcher  # noqa: F401
from tests.test_cli_mesh_cell_claim import (CLM, SECRET, USER_CODE, _approved, _claim_server, _launch_ns,  # noqa: F401
                                            _nothing_stored, _host_name, seen_http)

INVITE = "a4sx_minv_" + "Inv1te_s3cret_xyz-ABCD"
assert amdx.MESH_INVITE_SECRET_RE.fullmatch(INVITE)
LINK = f"https://session-exchange.com/meshes/invite#{INVITE}"
LINK_HERE = [None]


@pytest.fixture(autouse=True)
def _fresh_join_state():
    amdx._LAUNCH_JOIN.clear()
    amdx._ARGV_JOINS.clear()
    yield
    amdx._LAUNCH_JOIN.clear()
    amdx._ARGV_JOINS.clear()


def _ns(tmp_path, **kw):
    kw.setdefault("cell", None)
    kw.setdefault("new_cell", False)
    kw.setdefault("join", INVITE)
    return _launch_ns(tmp_path, **kw)


def _join_state_clean():
    assert amdx._LAUNCH_JOIN == {} and amdx._ARGV_JOINS == []


def _signed_out(monkeypatch):
    monkeypatch.setattr(amdx, "_have_token", lambda: False)


def _claims(seen):
    return [c for c in seen if c["method"] == "POST" and c["path"] == "/meshes/cells/claim"]


def _invite_nowhere(reg, text):
    assert INVITE not in text
    for p in reg.home.rglob("*"):
        if p.is_file():
            assert INVITE not in p.read_text(errors="replace"), p
    assert not any(INVITE in v for v in os.environ.values())
    assert not any(INVITE in a for a in sys.argv)


# ---- one trip: not signed in, the claim carries the invite ------------------------------------------------------
def test_signed_out_the_claim_carries_the_invite_and_the_cell_starts(launcher, tmp_path, capsys, seen_http,
                                                                     monkeypatch):
    reg = launcher
    _signed_out(monkeypatch)
    _claim_server(reg, (200, _approved()))
    assert str(_launch(_ns(tmp_path))) == "stop-at-ipc-preflight"
    claims = _claims(seen_http)
    assert len(claims) == 1 and claims[0]["body"]["join"] == INVITE and claims[0]["token"] is None
    assert not [c for c in seen_http if c["path"] == "/meshes/join"]          # no API join without a sign-in
    assert reg.opened == [f"http://{reg.base}/meshes/claim#{CLM}"]             # the one browser trip
    assert reg.seen["sel"]["mesh_id"] == MESH
    _invite_nowhere(reg, out_of(capsys))
    _join_state_clean()


def test_signed_in_the_claim_carries_the_invite_too_and_no_api_join(launcher, tmp_path, seen_http):
    reg = launcher                               # the server joins and adds the cell in one transaction (review S2)
    _claim_server(reg, (200, _approved()))
    assert str(_launch(_ns(tmp_path))) == "stop-at-ipc-preflight"
    assert _claims(seen_http)[0]["body"]["join"] == INVITE
    assert not [c for c in seen_http if c["path"] == "/meshes/join"]
    _join_state_clean()


@pytest.mark.parametrize("code,msg,want", [
    ("invite_expired", "", "the invite link has expired; ask the mesh's admins for a new one."),
    ("invite_used_up", "", "used as often as it may be"),
    ("member_removed", "", "only a new invite the mesh's admins make for you can"),
    ("member_limit_reached", "", "the mesh is full"),
    ("cell_limit_reached", "", "a4sx mesh cells"),
    ("join_link_paused", "This join link is paused because «pnp» has no hub right now. Nothing was changed. Try "
                         "again later.", "This join link is paused because «pnp» has no hub right now."),
    ("invite_not_found", "", "that invite link doesn't work"),
    ("rate_limited", "", "too many joins from your account or your network"),
    ("invite_expired", "The link a4sx_minv_" + "x" * 22 + " has expired", "The link <redacted> has expired."),
])
def test_a_join_refused_at_the_claim_says_why_and_stores_nothing(launcher, tmp_path, capsys, seen_http, monkeypatch,
                                                                code, msg, want):
    reg = launcher
    _signed_out(monkeypatch)
    err = {"error": {"code": code, "message": msg}} if msg else {"error": {"code": code}}
    status = {"invite_expired": 410, "invite_not_found": 404, "rate_limited": 429}.get(code, 409)
    _claim_server(reg, (200, _approved()), start=(status, err))
    e = _launch(_ns(tmp_path))
    assert want in str(e) and str(e).endswith(". Nothing was stored")
    _nothing_stored(reg)
    _invite_nowhere(reg, out_of(capsys) + str(e))
    _join_state_clean()


# ---- the fallback: a server without the join on the claim --------------------------------------------------------
def _old_server(reg):
    seq = [(400, {"error": {"code": "bad_field", "message": "unknown field", "details": {"field": "join"}}}),
           (201, {"claim_id": CLM, "user_code": USER_CODE, "verification_url": f"http://{reg.base}/meshes/claim#{CLM}",
                  "poll_secret": SECRET, "expires_in": 600, "expires_at": "2026-10-30T21:10:00Z"})]
    reg.on("POST", r"/meshes/cells/claim", lambda _req: seq.pop(0) if len(seq) > 1 else seq[0])


def test_an_old_server_takes_two_steps_the_person_opens_the_link_then_enter_then_the_claim(
        launcher, tmp_path, capsys, seen_http, monkeypatch):
    reg = launcher
    _signed_out(monkeypatch)
    _claim_server(reg, (200, _approved()))
    _old_server(reg)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    asked = []
    monkeypatch.setattr("builtins.input", lambda p: asked.append(p) or "")
    assert str(_launch(_ns(tmp_path))) == "stop-at-ipc-preflight"
    claims = _claims(seen_http)
    assert [("join" in c["body"]) for c in claims] == [True, False]           # retried without the invite
    assert reg.opened == [f"http://{reg.base}/meshes/claim#{CLM}"]            # never the invite: a browser's argv
    assert asked == ["Press Enter once you have joined: "]
    out = out_of(capsys)
    assert "it takes two steps in your browser" in out and "Open your invite link in your browser" in out
    assert INVITE not in out                                                   # the link itself is never printed
    _join_state_clean()


def test_an_old_server_that_also_lacks_the_machine_fields_still_falls_back(launcher, tmp_path, seen_http,
                                                                          monkeypatch):
    reg = launcher
    _signed_out(monkeypatch)
    _claim_server(reg, (200, _approved()))
    fresh = {"claim_id": CLM, "user_code": USER_CODE, "verification_url": f"http://{reg.base}/meshes/claim#{CLM}",
             "poll_secret": SECRET, "expires_in": 600, "expires_at": "2026-10-30T21:10:00Z"}

    def start(req):
        body = req.body or {}
        if "host" in body:
            return 400, {"error": {"code": "bad_field", "details": {"field": "host"}}}
        if "join" in body:
            return 400, {"error": {"code": "bad_field", "details": {"field": "join"}}}
        return 201, fresh
    reg.on("POST", r"/meshes/cells/claim", start)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p: "")
    assert str(_launch(_ns(tmp_path))) == "stop-at-ipc-preflight"
    bodies = [c["body"] for c in _claims(seen_http)]
    assert ["host" in b for b in bodies] == [True, False, True, False] and ["join" in b for b in bodies] == [
        True, True, False, False]


def test_an_old_server_without_a_terminal_says_to_sign_in_first(launcher, tmp_path, capsys, seen_http, monkeypatch):
    reg = launcher
    _signed_out(monkeypatch)
    _claim_server(reg, (200, _approved()))
    _old_server(reg)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    e = _launch(_ns(tmp_path))
    assert "Sign in first with `a4sx login`, then run the same command again" in str(e)
    assert len(_claims(seen_http)) == 1 and not reg.opened
    _nothing_stored(reg)


def test_enter_never_given_stores_nothing(launcher, tmp_path, seen_http, monkeypatch):
    reg = launcher
    _signed_out(monkeypatch)
    _claim_server(reg, (200, _approved()))
    _old_server(reg)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    def eof(_p):
        raise EOFError
    monkeypatch.setattr("builtins.input", eof)
    e = _launch(_ns(tmp_path))
    assert "nothing was stored" in str(e) and len(_claims(seen_http)) == 1
    _nothing_stored(reg)


# ---- an older server, signed in here: the join is an API call, the claim the one trip ----------------------------
def _old(reg):
    _claim_server(reg, (200, _approved()))
    _old_server(reg)


def test_signed_in_joins_without_the_browser_then_claims_without_the_invite(launcher, tmp_path, capsys, seen_http):
    reg = launcher
    reg.on("POST", "/meshes/join", (201, {"mesh_id": MESH, "name": "pnp", "role": "member"}))
    _old(reg)
    assert str(_launch(_ns(tmp_path))) == "stop-at-ipc-preflight"
    joins = [c for c in seen_http if c["path"] == "/meshes/join"]
    assert len(joins) == 1 and joins[0]["body"] == {"invite": INVITE} and joins[0]["token"]
    claims = _claims(seen_http)
    assert [("join" in c["body"]) for c in claims] == [True, False]
    assert seen_http.index(joins[0]) < seen_http.index(claims[1])
    out = out_of(capsys)
    assert "joined «pnp» as member; starting the new cell for it." in out
    assert "If starting the cell stops here, you stay a member: start it later with `a4sx launch --new-cell`." in out
    assert not reg.opened[:-1]                                                 # only the claim page
    _invite_nowhere(reg, out)
    _join_state_clean()


def test_signed_in_and_already_a_member_goes_on(launcher, tmp_path, capsys, seen_http):
    reg = launcher
    reg.on("POST", "/meshes/join", (409, {"error": {"code": "already_member", "message": "You're already a member"}}))
    _old(reg)
    assert str(_launch(_ns(tmp_path))) == "stop-at-ipc-preflight"
    assert "you're already a member of this mesh; starting the new cell for it." in out_of(capsys)
    assert "join" not in _claims(seen_http)[-1]["body"]


def test_signed_in_and_removed_stops_with_the_servers_words_before_a_second_claim(launcher, tmp_path, capsys,
                                                                                    seen_http):
    reg = launcher
    reg.on("POST", "/meshes/join", (409, {"error": {"code": "member_removed", "message": "You were removed."}}))
    _old(reg)
    _launch(_ns(tmp_path))
    assert len(_claims(seen_http)) == 1                                       # only the one the old server refused
    assert "You were removed." in out_of(capsys)
    _nothing_stored(reg)
    _join_state_clean()


@pytest.mark.parametrize("st,code", [(401, "auth_invalid"), (403, "scope_denied"), (409, "needs_signin")])
def test_a_sign_in_that_cant_join_takes_the_browser_way(launcher, tmp_path, seen_http, monkeypatch, st, code):
    reg = launcher
    reg.on("POST", "/meshes/join", (st, {"error": {"code": code}}))
    _old(reg)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    asked = []
    monkeypatch.setattr("builtins.input", lambda p: asked.append(p) or "")
    assert str(_launch(_ns(tmp_path))) == "stop-at-ipc-preflight"
    assert asked == ["Press Enter once you have joined: "]


def test_a_sign_in_for_another_server_takes_the_browser_way(launcher, tmp_path, seen_http, monkeypatch):
    reg = launcher
    _old(reg)
    monkeypatch.setattr(amdx, "_mesh_session", lambda: sys.exit("a4sx: signed in elsewhere"))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p: "")
    assert str(_launch(_ns(tmp_path))) == "stop-at-ipc-preflight"
    assert not [c for c in seen_http if c["path"] == "/meshes/join"]


def test_the_claim_comes_after_the_local_checks(launcher, tmp_path, seen_http, monkeypatch):
    reg = launcher
    _claim_server(reg, (200, _approved()))
    monkeypatch.setattr(amdx, "_cell_launch_prechecks", lambda *a, **k: sys.exit("a4sx: local check refused"))
    assert str(_launch(_ns(tmp_path))) == "a4sx: local check refused"
    assert not [c for c in seen_http if c["path"] in ("/meshes/join", "/meshes/cells/claim")]   # the invite unused


def test_a_dash_is_read_only_after_the_hardening_and_the_local_checks(launcher, tmp_path, seen_http, monkeypatch):
    reg = launcher                                                            # review S1 (§8.8)
    _claim_server(reg, (200, _approved()))
    order = []
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: order.append("hardened") or True)
    monkeypatch.setattr(amdx, "_cell_launch_prechecks", lambda *a, **k: order.append("checked"))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(amdx.getpass, "getpass", lambda p: order.append(p) or LINK_HERE[0])
    LINK_HERE[0] = f"http://{reg.base}/meshes/invite#{INVITE}"
    assert str(_launch(_ns(tmp_path, join="-"))) == "stop-at-ipc-preflight"
    assert order.index("hardened") < order.index("invite link (hidden): ") and \
        order.index("checked") < order.index("invite link (hidden): ")
    assert _claims(seen_http)[0]["body"]["join"] == INVITE


# ---- the hub sentence: the server's, never made up here ----------------------------------------------------------
@pytest.mark.parametrize("card,shown", [
    ({"mesh_id": MESH, "name": "pnp", "hub_only": True,
      "hub_only_text": "In this mesh, your agent can only be reached by its hub: «guardian»."}, True),
    ({"mesh_id": MESH, "name": "pnp", "hub_only": False}, False),
    ({"mesh_id": MESH, "name": "pnp"}, False),
])
def test_the_hub_only_sentence_is_the_servers(launcher, tmp_path, capsys, seen_http, monkeypatch, card, shown):
    reg = launcher
    _signed_out(monkeypatch)
    _claim_server(reg, (200, _approved()))
    reg.on("GET", f"/meshes/{MESH}", (200, card))
    _launch(_ns(tmp_path))
    out = out_of(capsys)
    assert ("can only be reached by its hub" in out) is shown
    reads = [c for c in seen_http if c["method"] == "GET" and c["path"] == f"/meshes/{MESH}"]
    assert reads and all(c["token"] == "ge_read_" + "k" * 52 for c in reads[:1])   # the new cell's key


# ---- refusals before anything is sent, and argv ------------------------------------------------------------------
@pytest.mark.parametrize("kw,flag", [({"cell": "reviewer"}, "--cell"), ({"new_cell": True}, "--new-cell"),
                                     ({"mesh": MESH}, "--mesh"), ({"session": "base"}, "--a4sx-session"),
                                     ({"from_compact": True}, "--from-compact")])
def test_join_with_another_cell_choice_is_refused_before_anything(launcher, tmp_path, seen_http, kw, flag):
    e = _launch(_ns(tmp_path, **kw))
    assert f"so it doesn't take {flag}; start again without {flag}. Nothing was sent" in str(e)
    assert not seen_http


def test_a_value_that_isnt_an_invite_is_refused(launcher, tmp_path, seen_http):
    e = _launch(_ns(tmp_path, join="https://example.com/not-an-invite"))
    assert "that is not an a4sx mesh invite" in str(e) and not seen_http


@pytest.mark.parametrize("argv,masked", [
    (["launch", "--join", LINK], ["launch", "--join", amdx.MESH_JOIN_ARGV_MASK]),
    (["launch", f"--join={LINK}"], ["launch", "--join=" + amdx.MESH_JOIN_ARGV_MASK]),
    (["launch", "--jo", INVITE, "--as", "ada"], ["launch", "--jo", amdx.MESH_JOIN_ARGV_MASK, "--as", "ada"]),
    (["launch", "--join", "-"], ["launch", "--join", "-"]),
    (["launch", f"--j={LINK}"], ["launch", "--j=https://session-exchange.com/meshes/invite#" + amdx.MESH_JOIN_ARGV_MASK]),
])
def test_the_link_is_taken_out_of_argv(argv, masked):
    assert amdx._scrub_argv_codes(list(argv)) == masked
    assert INVITE not in " ".join(masked)
    if masked[-1] == "-":
        assert amdx._ARGV_JOINS == ["-"]
    elif argv[1].startswith("--j="):
        assert amdx._ARGV_JOINS == []                           # not ours: masked, argparse refuses the spelling
    else:
        assert amdx._ARGV_JOINS == [LINK if LINK in argv or f"--join={LINK}" in argv else INVITE]


def test_the_masked_value_reads_the_link_taken_from_argv(launcher, tmp_path, seen_http, monkeypatch):
    reg = launcher
    _signed_out(monkeypatch)
    _claim_server(reg, (200, _approved()))
    amdx._scrub_argv_codes(["launch", "--join", f"http://{reg.base}/meshes/invite#{INVITE}"])
    assert str(_launch(_ns(tmp_path, join=amdx.MESH_JOIN_ARGV_MASK))) == "stop-at-ipc-preflight"
    assert _claims(seen_http)[0]["body"]["join"] == INVITE


def test_a_dash_reads_the_link_hidden(launcher, tmp_path, seen_http, monkeypatch):
    reg = launcher
    _signed_out(monkeypatch)
    _claim_server(reg, (200, _approved()))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(amdx.getpass, "getpass", lambda p: INVITE)
    assert str(_launch(_ns(tmp_path, join="-"))) == "stop-at-ipc-preflight"
    assert _claims(seen_http)[0]["body"]["join"] == INVITE


def test_join_given_twice_is_refused():
    amdx._scrub_argv_codes(["launch", "--join", INVITE, "--join", INVITE])
    with pytest.raises(SystemExit) as e:
        amdx._launch_join_prepare(_launch_ns0_like(join=amdx.MESH_JOIN_ARGV_MASK))
    assert "give one invite link to --join" in str(e.value) and amdx._ARGV_JOINS == []


def _launch_ns0_like(**kw):
    import types
    base = dict(cell=None, new_cell=False, mesh=None, session=None, from_compact=False, join=None)
    base.update(kw)
    return types.SimpleNamespace(**base)


def test_a_cell_code_given_to_join_points_to_launch_cell(launcher, tmp_path, seen_http):
    e = _launch(_ns(tmp_path, join="a4sx_mcc_" + "c" * 22))
    assert "that is a cell code, not an invite link: start that cell with `a4sx launch --cell -`" in str(e)
    assert not seen_http


def test_a_link_for_another_server_is_refused_with_the_fix(launcher, tmp_path, seen_http):
    e = _launch(_ns(tmp_path, join=f"https://other.example/meshes/invite#{INVITE}"))
    assert "this invite link is for other.example, not for" in str(e) and "wasn't used" in str(e)
    assert "A4SX_BASE" not in str(e)                          # never advice to point a4sx at the link's server
    assert not seen_http


def test_after_dashdash_join_is_the_harnesss(monkeypatch):
    assert amdx._scrub_argv_codes(["launch", "--", "claude", "--join", "x"]) == ["launch", "--", "claude", "--join", "x"]
    assert amdx._ARGV_JOINS == []


@pytest.mark.parametrize("argv", [["launch", "--join", amdx.MESH_JOIN_ARGV_MASK, "--as", "ada"],
                                  ["launch", "--join=-", "--as", "ada"], ["launch", "--jo", "-"]])
def test_the_resume_line_names_the_stored_cell_never_join(argv):
    toks = amdx._cell_resume_tokens("ada", argv, "sid-1")
    assert not any(t.startswith("--j") for t in toks) and amdx.MESH_JOIN_ARGV_MASK not in toks
    assert toks[toks.index("--cell") + 1] == "ada" and "--as" not in toks



# ---- the re-review ------------------------------------------------------------------------------------
def test_the_retry_command_keeps_join_also_for_a_pasted_link(launcher, tmp_path, monkeypatch):
    forms = []
    monkeypatch.setattr(amdx, "_cell_launch_prechecks", lambda a, cfg, form, **k: forms.append(form) or sys.exit("x"))
    _launch(_ns(tmp_path, join="-"))
    assert forms and forms[0].startswith("a4sx launch --join -")


@pytest.mark.parametrize("argv,yes", [
    (["a4sx", "launch", "--join", amdx.MESH_JOIN_ARGV_MASK], True),
    (["a4sx", "launch", "--jo=-"], True),
    (["/usr/bin/python3", "/opt/a4sx.py", "launch", "--join", "-", "--as", "ada"], True),
    (["a4sx", "launch", "--", "claude", "--join", "x"], False),
    (["a4sx", "launch", "--json"], False),
])
def test_a_join_launch_is_a_cell_launch(argv, yes):
    assert amdx._argv_is_cell_launch(argv) is yes


def test_a_link_typed_on_the_command_line_gets_one_notice(launcher, tmp_path, capsys, monkeypatch):
    reg = launcher
    _signed_out(monkeypatch)
    _claim_server(reg, (200, _approved()))
    amdx._scrub_argv_codes(["launch", "--join", INVITE])
    _launch(_ns(tmp_path, join=amdx.MESH_JOIN_ARGV_MASK))
    out = out_of(capsys)
    assert out.count("stays visible to other users of this computer in its process list") == 1
    assert "Next time use `--join -` and paste it" in out and INVITE not in out


def test_a_pasted_link_gets_no_such_notice(launcher, tmp_path, capsys, monkeypatch):
    reg = launcher
    _signed_out(monkeypatch)
    _claim_server(reg, (200, _approved()))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(amdx.getpass, "getpass", lambda p: INVITE)
    _launch(_ns(tmp_path, join="-"))
    assert "process list" not in out_of(capsys)


def test_a_link_and_a_dash_are_refused():
    amdx._scrub_argv_codes(["launch", "--join", INVITE, "--join", "-"])
    with pytest.raises(SystemExit) as e:
        amdx._launch_join_prepare(_launch_ns0_like(join="-"))
    assert "give one invite link to --join" in str(e.value)


@pytest.mark.parametrize("given,ok", [
    ("https://{base}/meshes/invite#" + INVITE, True),
    ("https://www.{base}/meshes/invite#" + INVITE, True),
    ("{base}/meshes/invite#" + INVITE, True),                       # no scheme: still checked
    ("other.example/meshes/invite#" + INVITE, False),
    ("https://other.example:443/meshes/invite#" + INVITE, False),
])
def test_the_links_host_is_compared_as_a_host(launcher, tmp_path, monkeypatch, given, ok):
    reg = launcher
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: "srv.example")
    _signed_out(monkeypatch)
    v = given.format(base="srv.example")
    if ok:
        assert amdx._launch_join_secret_of(v) == INVITE
    else:
        with pytest.raises(SystemExit) as e:
            amdx._launch_join_secret_of(v)
        assert "this invite link is for other.example," in str(e.value)


def test_a_link_with_userinfo_is_refused_and_never_echoed(monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: "srv.example")
    with pytest.raises(SystemExit) as e:
        amdx._launch_join_secret_of(f"https://{INVITE}@evil.example/meshes/invite#{INVITE}")
    assert "not an a4sx mesh invite" in str(e.value) and INVITE not in str(e.value) and "evil" not in str(e.value)


@pytest.mark.parametrize("exc", [KeyboardInterrupt, EOFError])
def test_ctrl_c_at_the_hidden_prompt_sends_nothing(launcher, tmp_path, seen_http, monkeypatch, exc):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    def boom(_p):
        raise exc
    monkeypatch.setattr(amdx.getpass, "getpass", boom)
    e = _launch(_ns(tmp_path, join="-"))
    assert "nothing was sent" in str(e) and not _claims(seen_http)
    _join_state_clean()


def test_a_dash_pasted_at_the_prompt_is_no_invite(launcher, tmp_path, seen_http, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    calls = []
    monkeypatch.setattr(amdx.getpass, "getpass", lambda p: calls.append(p) or "-")
    e = _launch(_ns(tmp_path, join="-"))
    assert "that is not an a4sx mesh invite" in str(e) and len(calls) == 1 and not _claims(seen_http)


def test_an_api_join_into_one_mesh_and_a_cell_landing_in_another_is_said(launcher, tmp_path, capsys, seen_http,
                                                                         monkeypatch):
    reg = launcher                                                         # review S3
    reg.on("POST", "/meshes/join", (201, {"mesh_id": "msh_" + "9" * 32, "name": "pnp", "role": "member"}))
    _old(reg)                                                              # the claim lands in MESH (review-ring)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda p: "y")
    _launch(_ns(tmp_path, yes=False))
    out = out_of(capsys)
    assert ("you joined msh_" + "9" * 32 + " with --join, but the cell was added to the mesh above in the browser; "
            "answer y to start it there.") in out



def test_a_dash_and_then_a_link_are_refused_too():
    amdx._scrub_argv_codes(["launch", "--join", "-", "--join", INVITE])
    with pytest.raises(SystemExit) as e:
        amdx._launch_join_prepare(_launch_ns0_like(join=amdx.MESH_JOIN_ARGV_MASK))
    assert "give one invite link to --join" in str(e.value)


def test_a_link_with_a_port_that_isnt_one_is_no_invite(monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_reg_base", lambda: "srv.example")
    with pytest.raises(SystemExit) as e:
        amdx._launch_join_secret_of(f"https://srv.example:99999/meshes/invite#{INVITE}")
    assert "not an a4sx mesh invite" in str(e.value)



# ---- the merge with #2479 (the experimental Codex launch) ----------------------------------------------------------
def test_join_with_codex_is_refused_before_any_claim_and_names_join(launcher, tmp_path, seen_http, monkeypatch):
    reg = launcher
    _signed_out(monkeypatch)
    monkeypatch.setenv("A4SX_EXPERIMENTAL", "codex")
    _claim_server(reg, (200, _approved()))
    e = _launch(_ns(tmp_path, harness="codex"))
    assert "Codex doesn't run as a cell" in str(e) and "--join" in str(e)
    assert not _claims(seen_http) and not reg.opened                  # no invite spent, no cell claimed
    _nothing_stored(reg)



# ---- follow-ups after the server merged (#2487) --------------------------------------------------------------------
@pytest.mark.parametrize("secret", ["a4sx_minv_" + "x" * 16, "a4sx_minv_" + "x" * 30])
def test_an_invite_of_another_shape_than_the_servers_is_refused_before_anything(launcher, tmp_path, seen_http, secret):
    e = _launch(_ns(tmp_path, join=secret))
    assert "that is not an a4sx mesh invite" in str(e) and not seen_http


def test_an_archived_mesh_is_said_in_a_joiners_words(launcher, tmp_path, monkeypatch):
    reg = launcher
    _signed_out(monkeypatch)
    _claim_server(reg, (200, _approved()), start=(409, {"error": {"code": "mesh_archived",
                                                                  "message": "This mesh is archived. Restore it first."}}))
    e = _launch(_ns(tmp_path))
    assert "the mesh this invite is for is archived, so it can't be joined now; ask its admins." in str(e)
    assert "Restore it first" not in str(e)
