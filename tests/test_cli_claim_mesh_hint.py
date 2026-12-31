"""CLI 0.59.53: `a4sx launch --new-cell --mesh <id>` tells the claim page which mesh was asked for (`mesh_id` in the
claim start), so the page starts with it chosen (live /pnp test, 2026-11-28). A hint only: the page still needs the
person's Approve, and the landing check after it is unchanged. A server that doesn't know the field (400 bad_field
`mesh_id`) gets the same claim without it, also together with the §20.15 machine-field fallback."""
from __future__ import annotations

from tests.test_cli_mesh_registry import MESH, amdx, host, out_of, reg  # noqa: F401
from tests.test_cli_mesh_cell_first import _launch, launcher  # noqa: F401
from tests.test_cli_mesh_cell_claim import (CLM, SECRET, USER_CODE, _approved, _claim_server, _launch_ns,  # noqa: F401
                                            _host_name, seen_http)


def _starts(seen):
    return [c["body"] for c in seen if c["method"] == "POST" and c["path"] == "/meshes/cells/claim"]


def _fresh(reg):
    return {"claim_id": CLM, "user_code": USER_CODE, "verification_url": f"http://{reg.base}/meshes/claim#{CLM}",
            "poll_secret": SECRET, "expires_in": 600, "expires_at": "2026-10-30T21:10:00Z"}


def test_new_cell_with_mesh_sends_the_mesh_as_a_hint(launcher, tmp_path, seen_http):
    reg = launcher
    _claim_server(reg, (200, _approved()))
    assert str(_launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh=MESH))) == "stop-at-ipc-preflight"
    bodies = _starts(seen_http)
    assert len(bodies) == 1 and bodies[0]["mesh_id"] == MESH
    assert amdx.__version__ == "1.1.1"


def test_without_mesh_no_hint_is_sent(launcher, tmp_path, seen_http):
    reg = launcher
    _claim_server(reg, (200, _approved()))
    _launch(_launch_ns(tmp_path, cell=None, new_cell=True))
    assert ["mesh_id" in b for b in _starts(seen_http)] == [False]


def test_an_old_server_without_the_hint_gets_the_same_claim_without_it(launcher, tmp_path, seen_http):
    reg = launcher
    _claim_server(reg, (200, _approved()))

    def start(req):
        if "mesh_id" in (req.body or {}):
            return 400, {"error": {"code": "bad_field", "details": {"field": "mesh_id"}}}
        return 201, _fresh(reg)
    reg.on("POST", r"/meshes/cells/claim", start)
    assert str(_launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh=MESH))) == "stop-at-ipc-preflight"
    bodies = _starts(seen_http)
    assert ["mesh_id" in b for b in bodies] == [True, False] and all("host" in b for b in bodies)


def test_a_server_without_the_machine_fields_or_the_hint_still_claims(launcher, tmp_path, seen_http):
    reg = launcher
    _claim_server(reg, (200, _approved()))

    def start(req):
        body = req.body or {}
        if "host" in body:      # the older server names the first field it doesn't know, sorted
            return 400, {"error": {"code": "bad_field", "details": {"field": "host"}}}
        if "mesh_id" in body:
            return 400, {"error": {"code": "bad_field", "details": {"field": "mesh_id"}}}
        return 201, _fresh(reg)
    reg.on("POST", r"/meshes/cells/claim", start)
    assert str(_launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh=MESH))) == "stop-at-ipc-preflight"
    bodies = _starts(seen_http)
    assert [("host" in b, "mesh_id" in b) for b in bodies] == [(True, True), (False, True), (False, False)]


def test_another_refusal_of_the_hint_is_not_retried_forever(launcher, tmp_path, seen_http, capsys):
    reg = launcher
    reg.on("POST", r"/meshes/cells/claim", (400, {"error": {"code": "bad_field", "details": {"field": "name"}}}))
    e = _launch(_launch_ns(tmp_path, cell=None, new_cell=True, mesh=MESH))
    assert e.code not in (0, None) and len(_starts(seen_http)) == 1
