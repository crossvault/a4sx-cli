"""pnp: a member's introductions (pnp hub design §8a): list, accept, decline, end, opt out, opt in.

The person's commands: they use the person's sign-in and are refused inside an agent harness (the agent would decide
for the person; the server also takes accept/decline/opt-in from a person's session only). The words shown are the
server's own `text`, never made up here."""
from __future__ import annotations

import pytest

from tests.test_cli_mesh_registry import MESH, amdx, host, ns, out_of, reg  # noqa: F401

ITR = "itr_" + "a" * 24
ROW = {"intro_id": ITR, "instance_id": "ins_" + "1" * 32, "peer_instance_id": "ins_" + "2" * 32,
       "peer_name": "eve-cell", "status": "proposed", "reason": "both work on lower bounds", "you_accepted": False,
       "expires_at": "2026-11-28T20:00:00Z",
       "text": "The hub proposes introducing your agent «bob-cell» to «eve-cell». Its reason: both work on lower bounds "
               "Nothing opens unless both of you accept."}


@pytest.fixture(autouse=True)
def _not_in_a_cell(monkeypatch):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)


def _ins(**kw):
    d = dict(mesh=MESH, opt_out=False, opt_in=False, no_browser=True, json=False)
    d.update(kw)
    return ns(**d)


def _one(**kw):
    d = dict(action="decline", mesh=MESH, intro_id=ITR, no_browser=True)
    d.update(kw)
    return ns(**d)


def test_the_list_shows_the_servers_sentence(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}/introductions", (200, {"introductions": [ROW]}))
    assert amdx.cmd_mesh_introductions(_ins()) == 0
    out = out_of(capsys)
    assert f"  {ITR}  proposed      «eve-cell»  until 2026-11-28 20:00 UTC" in out
    assert "      The hub proposes introducing your agent «bob-cell» to «eve-cell»." in out
    assert reg.calls[-1].auth.startswith("Bearer ")                     # the person's sign-in


def test_an_empty_list(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}/introductions", (200, {"introductions": []}))
    assert amdx.cmd_mesh_introductions(_ins()) == 0
    assert "(no introductions)" in out_of(capsys)


@pytest.mark.parametrize("action,method,path,text", [
    ("decline", "POST", f"/meshes/{MESH}/introductions/{ITR}/decline",
     "You declined. The hub only learns that it was not accepted."),
    ("end", "DELETE", f"/meshes/{MESH}/introductions/{ITR}",
     "The introduction to «eve-cell» has ended. Your agents can no longer message each other."),
])
def test_answer_or_end_prints_the_servers_words(reg, capsys, action, method, path, text):
    reg.on(method, path, (200, {"status": "x", "text": text}))
    assert amdx.cmd_mesh_introduction(_one(action=action)) == 0
    assert text in out_of(capsys)
    assert [c for c in reg.calls if c.path == path and c.method == method]


def test_opt_out(reg, capsys):
    text = "The hub can no longer introduce your agents to other cells in «pnp»."
    reg.on("PUT", f"/meshes/{MESH}/introductions/consent", (200, {"allow": False, "text": text}))
    assert amdx.cmd_mesh_introductions(_ins(opt_out=True)) == 0
    put = [c for c in reg.calls if c.method == "PUT"][0]
    assert put.body == {"allow": False} and text in out_of(capsys)


@pytest.mark.parametrize("call,want", [
    (lambda: amdx.cmd_mesh_introduction(_one(action="accept", no_browser=True)),
     "accepting an introduction is your yes, given in your browser, signed in yourself: open «pnp» at "),
    (lambda: amdx.cmd_mesh_introductions(_ins(opt_in=True, no_browser=True)),
     "letting the hub introduce your cells again is done in your browser, signed in yourself: open «pnp» at "),
])
def test_accepting_and_opting_in_point_to_the_mesh_page_and_send_nothing(reg, capsys, call, want):
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "pnp"}))
    assert call() == 0
    out = out_of(capsys)
    assert want in out and f"/meshes/m/{MESH}" in out and "Nothing was sent from here." in out
    assert not [c for c in reg.calls if c.method != "GET"]          # no answer and no consent is sent


def test_accept_opens_the_page_in_the_browser(reg, monkeypatch):
    reg.on("GET", f"/meshes/{MESH}", (200, {"mesh_id": MESH, "name": "pnp"}))
    opened = []
    monkeypatch.setattr(amdx, "_mesh_open_url", lambda url, nb: opened.append(url) or True)
    amdx.cmd_mesh_introduction(_one(action="accept", no_browser=False))
    assert opened and opened[0].endswith(f"/meshes/m/{MESH}")


@pytest.mark.parametrize("call", [lambda: amdx.cmd_mesh_introduction(_one(action="decline")),
                                  lambda: amdx.cmd_mesh_introduction(_one(action="end")),
                                  lambda: amdx.cmd_mesh_introductions(_ins(opt_out=True))])
def test_every_answer_is_refused_inside_an_agent_harness(reg, monkeypatch, call):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: "A4SX_HARNESS")
    with pytest.raises(SystemExit) as e:
        call()
    assert "inside an agent harness (A4SX_HARNESS is set)" in str(e.value) and "it is your decision" in str(e.value)
    assert not reg.calls                                                 # nothing sent, not even the mesh lookup


def test_reading_works_inside_a_harness(reg, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: "A4SX_HARNESS")
    reg.on("GET", f"/meshes/{MESH}/introductions", (200, {"introductions": [ROW]}))
    assert amdx.cmd_mesh_introductions(_ins()) == 0


def test_an_id_that_isnt_one_is_refused_before_anything(reg):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_introduction(_one(intro_id="all"))
    assert "is not an introduction id" in str(e.value) and not reg.calls


def test_the_servers_refusal_is_shown(reg, capsys):
    reg.on("POST", f"/meshes/{MESH}/introductions/{ITR}/decline",
           (403, {"error": {"code": "introduction_not_yours",
                            "message": "Only the person whose cell this is can answer this introduction, signed in "
                                       "themselves."}}))
    rc = amdx.cmd_mesh_introduction(_one())
    assert rc != 0 and "Only the person whose cell this is can answer this introduction" in out_of(capsys)



def test_a_mesh_that_cant_be_read_is_the_commands_failure(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (404, {"error": {"code": "mesh_not_found", "message": "No such mesh."}}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_introduction(_one(action="accept"))
    assert e.value.code != 0 and "accepting an introduction is your yes" not in out_of(capsys)


def test_accept_checks_the_id(reg):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_introduction(_one(action="accept", intro_id="junk"))
    assert "is not an introduction id" in str(e.value) and not reg.calls


def test_an_admins_list_shows_both_cells(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}/introductions", (200, {"introductions": [
        {"intro_id": ITR, "a": "ins_" + "1" * 32, "b": "ins_" + "2" * 32, "a_name": "bob-cell", "b_name": "eve-cell",
         "status": "proposed", "reason": "lower bounds", "expires_at": "2026-11-28T20:00:00Z"}]}))
    assert amdx.cmd_mesh_introductions(_ins()) == 0
    assert "«bob-cell» ↔ «eve-cell»" in out_of(capsys)
