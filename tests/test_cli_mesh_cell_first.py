"""CLI 0.18.0: cell-first mesh pairing (specs/mesh-registry/v0.3 §19, #1756, lane B).

- `a4sx mesh cell create <mesh> <name> [--ttl MIN]` (§19.3): a CLI session gets the confirm intent; the CLI opens
  it, waits, and prints the next command (the code is shown on the confirm page, never to the CLI). A human
  session's direct 201 carries the code, which is printed exactly once.
- `a4sx launch --cell -|<code>|<name>` (§19.4/§19.5): redeem the code without a credential, store the cell's key
  (0600, sidecar, keyed by mesh and cell), launch as that cell (`--as` must not disagree), relaunch by name.
- the proxy registers with `instance_id` = the cell (`--mesh-cell`), and stops with a pointer to the cell flow on
  `403 key_not_instance_capable` / `reason: cell_first` (§19.6 strict mode) — and keeps registering when the flag
  is off or host pairing stays on (decision C: the default).
- `a4sx mesh cells` lists the stored cells, never a key; `a4sx mesh unpair --cell NAME` removes one.
- the code never reaches argv (after parsing), the output (beyond that one 201 print), a file or the environment.
"""
from __future__ import annotations

import contextlib

import io
import json
import os
import pathlib
import stat
import sys
import types

import pytest

from tests.test_cli_mesh_registry import (CFI, MESH, OTHER, SESSION, _run, _store_pinned, amdx, host, la,  # noqa: F401
                                          ns, out_of, reg)

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _mesh_fake_registry import FakeRegistry  # noqa: E402
from test_ipc_proxy_mesh import FAST, StubHost, ipc  # noqa: E402

CODE = "a4sx_mcc_" + "Kq7-_y" * 3 + "Wxyz"          # 9 + 22 characters
assert len(CODE) == 31 and amdx.MESH_CELL_CODE_RE.fullmatch(CODE)
CELL_KEY = "ge_read_" + "c" * 52
IID = "ins_" + "7" * 32
REDEEM = "/meshes/cells/redeem"
MASK = "<cell code>"
CARD = {"mesh_id": MESH, "name": "review-ring"}


@pytest.fixture(autouse=True)
def _no_argv_codes():
    amdx._ARGV_CODES.clear()
    yield
    amdx._ARGV_CODES.clear()


@pytest.fixture(autouse=True)
def _empty_xdg(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))   # the proxy's tier (c) store check


def _redeem_ok(**over):
    r = {"status": "ok", "token": CELL_KEY, "token_type": "library", "token_id": "rtk_9", "scopes": ["mesh:join"],
         "meshes": [MESH], "cells": [IID], "mesh_id": MESH, "instance_id": IID, "name": "reviewer",
         "expires_at": "2027-01-01T00:00:00Z"}
    r.update(over)
    return 200, r


def _cell_path(name="reviewer", mesh=MESH) -> pathlib.Path:
    return pathlib.Path(amdx._mesh_cell_key_path(mesh, name))


def _everything_written(reg) -> str:
    out = []
    for p in reg.home.rglob("*"):
        if p.is_file():
            try:
                out.append(p.read_text(errors="replace"))
            except OSError:
                pass
    return "\n".join(out)


def _store_cell(name="reviewer", mesh=MESH, iid=IID, key=CELL_KEY, mesh_name="review-ring"):
    p = _cell_path(name, mesh)
    meta = {"v": 1, "scopes": ["mesh:join"], "meshes": [mesh], "cells": [iid], "name": name, "instance_id": iid,
            "mesh_name": mesh_name}
    amdx._mesh_store_key(str(p), key, meta, amdx._state_home())
    return p


def _launch_ns(tmp_path, **kw):
    cfgp = tmp_path / "config.json"
    cfgp.write_text(json.dumps({"version": 1, "reasoning": {"upstream": "https://up.example"}}))
    base = dict(seed_only=False, set_api_key=None, preflight=False, mesh=None, ipc_proxy=None, explain=False,
                no_sandbox=False, mesh_reduced_isolation=True, config=str(cfgp), harness=None, reasoning_proxy=None,
                model=None, upstream=None, router_tenant=None, profile=None, agent_as=None, session=None,
                passthrough=[], trust_base=False, from_compact=False, cell="-", json=False)
    base.update(kw)
    return types.SimpleNamespace(**base)


@pytest.fixture
def launcher(host, monkeypatch):
    """cmd_launch up to the ipc-proxy preflight: it records the launch's mesh selection there and stops."""
    monkeypatch.setattr(amdx, "_mesh_set_nondumpable", lambda: True)
    seen = {}

    def stop(a, cfg, rp, cp, flags=None):
        seen["sel"], seen["a"] = a.mesh_sel, a
        raise SystemExit("stop-at-ipc-preflight")
    monkeypatch.setattr(amdx, "_ipc_preflight", stop)
    monkeypatch.setattr(amdx, "_launch_cell_proxy_ok", lambda: None)      # its own tests are below
    monkeypatch.setattr(amdx, "_cell_launch_prechecks", lambda *a, **k: None)   # its tests: test_cli_0211_*
    host.seen = seen
    return host


def _launch(a):
    with pytest.raises(SystemExit) as e:
        amdx.cmd_launch(a)
    return e.value


# ---- mesh cell create (§19.3) ---------------------------------------------------------------------------------
def test_create_on_a_cli_session_opens_the_confirm_link_waits_and_prints_the_next_command(reg, capsys):
    reg.on("POST", f"/meshes/{MESH}/cells", reg.needs_signin())
    reg.on("GET", f"/meshes/confirm/{CFI}/status", (200, {"status": "confirmed", "result_ref": IID}))
    assert amdx.cmd_mesh_cell_create(ns(mesh=MESH, name="reviewer", ttl=10)) == 0
    post = [c for c in reg.calls if c.path == f"/meshes/{MESH}/cells"]
    assert len(post) == 1 and post[0].body == {"name": "reviewer", "ttl_s": 600}
    assert post[0].auth == f"Bearer {SESSION}"
    assert reg.opened == [f"http://{reg.base}/meshes/confirm/{CFI}"]
    out = out_of(capsys)
    assert f"confirmed in the browser. ({IID})" in out
    assert "Its code is on the confirmation page in your browser, shown only there and only once" in out
    assert "for 10 minutes" in out
    assert "  a4sx launch --cell -\n" in out and "a4sx launch --cell reviewer" in out
    assert "a4sx_mcc_" not in out


def test_create_with_a_human_session_prints_the_code_exactly_once_and_stores_nothing(reg, capsys):
    reg.on("POST", f"/meshes/{MESH}/cells", (201, {"instance_id": IID, "name": "reviewer", "code": CODE,
                                                   "expires_at": "2026-10-29T12:15:00Z"}))
    assert amdx.cmd_mesh_cell_create(ns(mesh=MESH, name="reviewer", ttl=None)) == 0
    assert [c.body for c in reg.calls if c.path.endswith("/cells")] == [{"name": "reviewer"}]   # server default ttl
    o = capsys.readouterr()
    assert o.out.count(CODE) == 1 and CODE not in o.err
    assert "shown only this once" in o.out and "until 2026-10-29T12:15:00Z" in o.out
    assert "a4sx launch --cell -" in o.out
    assert CODE not in _everything_written(reg)
    assert all(CODE not in v for v in os.environ.values())


@pytest.mark.parametrize("kw,msg", [
    ({"name": "Reviewer"}, "a cell's name uses only a-z"),
    ({"name": "a.b"}, "a cell's name uses only a-z"),
    ({"name": "a" * 49}, "at most 48 characters"),
    ({"ttl": 4}, "--ttl takes 5 to 60 minutes"),
    ({"ttl": 61}, "--ttl takes 5 to 60 minutes"),
])
def test_create_refuses_bad_names_and_ttls_before_any_request(reg, kw, msg):
    args = dict(mesh=MESH, name="reviewer", ttl=None)
    args.update(kw)
    with pytest.raises(SystemExit, match=msg):
        amdx.cmd_mesh_cell_create(ns(**args))
    assert reg.calls == []


@pytest.mark.parametrize("answer,msg", [
    ((409, {"error": {"code": "cell_name_taken", "message": "x"}}), "you already have a cell named «reviewer»"),
    ((404, {"error": {"code": "not_found", "message": "No such route"}}), "doesn't offer cells yet"),
])
def test_create_explains_a_taken_name_and_a_server_without_cells(reg, answer, msg):
    reg.on("GET", "/meshes", (401, {"error": {"code": "auth_required", "message": "x"}}))   # meshes are on here
    reg.on("POST", f"/meshes/{MESH}/cells", answer)
    with pytest.raises(SystemExit, match=msg):
        amdx.cmd_mesh_cell_create(ns(mesh=MESH, name="reviewer", ttl=None))


def test_create_declined_in_the_browser_changes_nothing(reg, capsys):
    reg.on("POST", f"/meshes/{MESH}/cells", reg.needs_signin())
    reg.on("GET", f"/meshes/confirm/{CFI}/status", (200, {"status": "declined"}))
    assert amdx.cmd_mesh_cell_create(ns(mesh=MESH, name="reviewer", ttl=None)) == 1
    assert "it was declined in the browser; nothing changed." in out_of(capsys)


# ---- launch --cell: redeem, store, launch, relaunch by name (§19.4, §19.5) -------------------------------------
def test_create_then_redeem_then_launch_then_relaunch_by_name(launcher, monkeypatch, tmp_path, capsys):
    reg = launcher
    reg.on("POST", f"/meshes/{MESH}/cells", reg.needs_signin())
    reg.on("GET", f"/meshes/confirm/{CFI}/status", (200, {"status": "confirmed", "result_ref": IID}))
    assert amdx.cmd_mesh_cell_create(ns(mesh=MESH, name="reviewer", ttl=None)) == 0
    # the person copies the code from the confirm page and pastes it on the host
    reg.on("POST", REDEEM, _redeem_ok())
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    a = _launch_ns(tmp_path, cell="-")
    assert str(_launch(a)) == "stop-at-ipc-preflight"
    red = [c for c in reg.calls if c.path == REDEEM]
    assert len(red) == 1 and red[0].auth is None                        # no credential, not even the session
    assert red[0].body["code"] == CODE and red[0].body["label"].startswith("a4sx cell key")
    assert set(red[0].body) == {"code", "label"}
    card = [c for c in reg.calls if c.path == f"/meshes/{MESH}"]
    assert card and card[-1].auth == f"Bearer {CELL_KEY}"
    key = _cell_path()
    assert key.read_text().strip() == CELL_KEY and stat.S_IMODE(key.stat().st_mode) == 0o600
    side = key.with_suffix(".json")
    assert stat.S_IMODE(side.stat().st_mode) == 0o600 and stat.S_IMODE(key.parent.stat().st_mode) == 0o700
    meta = json.loads(side.read_text())
    assert set(meta) == {"v", "scopes", "token_id", "base", "created", "meshes", "cells", "name", "instance_id",
                         "mesh_name"}
    assert meta["meshes"] == [MESH] and meta["cells"] == [IID] and meta["name"] == "reviewer"
    assert CELL_KEY not in side.read_text()
    # the launch goes on as exactly that cell, in tier (c) with the cell key as the one pinned key
    assert (a.mesh, a.agent_as) == (MESH, "reviewer")
    sel = reg.seen["sel"]
    assert sel["tier"] == "reduced" and sel["ready"] and sel["key"] == str(key)
    assert sel["cell"]["instance_id"] == IID and sel["mesh_name"] == "review-ring"
    out = out_of(capsys)
    assert CODE not in out and CELL_KEY not in out
    assert "Later starts on this host: a4sx launch --cell reviewer" in out
    assert CODE not in _everything_written(reg)
    # relaunch by name: no code, no redeem
    n = len([c for c in reg.calls if c.path == REDEEM])
    b = _launch_ns(tmp_path, cell="reviewer")
    assert str(_launch(b)) == "stop-at-ipc-preflight"
    assert len([c for c in reg.calls if c.path == REDEEM]) == n
    assert (b.mesh, b.agent_as) == (MESH, "reviewer") and reg.seen["sel"]["key"] == str(key)


def test_the_cell_reaches_the_proxy_as_its_instance_id(host, tmp_path):
    key = _store_cell()
    cell = amdx._mesh_find_cell("reviewer", None)
    path = str(pathlib.Path(ipc.__file__))
    pre = {"mesh": {"tier": "reduced", "key": str(key), "mesh_id": MESH, "registry": "https://r.example",
                    "cell": cell}, "cfg": None, "name": "reviewer", "proxy_path": path}
    amdx._MESH_PROXY_CAPS.pop(path, None)
    with pytest.raises(amdx.ConfigError, match="--cell needs a newer ipc_proxy.py"):
        amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})   # an unasked (or older) proxy
    assert amdx._mesh_proxy_supports(path) and ipc.mesh_capabilities()["cell"] is True
    argv, fds, _t = amdx._mesh_launch_parts(pre, ["proxy"], str(tmp_path / "s.json"), {})
    for fd in fds:
        os.close(fd)
    assert argv[argv.index("--mesh-cell") + 1] == IID
    assert CELL_KEY not in " ".join(argv)


def test_the_cell_key_satisfies_reduced_isolation_and_needs_the_flag(host):
    _store_cell()
    a = la(mesh_cell=amdx._mesh_find_cell("reviewer", None), agent_as="reviewer")
    sel = amdx._mesh_select_tier(a, None)
    assert sel["tier"] == "reduced" and not sel["ready"] and sel["reason"] == amdx.MESH_TEXT_NO_TIER
    assert "a4sx launch --cell reviewer --mesh-reduced-isolation" in amdx._mesh_launch_refusal(sel)
    a.mesh_reduced_isolation = True
    assert amdx._mesh_select_tier(a, None)["ready"]


def test_another_cells_key_needs_the_flag_for_a_cell_and_still_blocks_a_pinned_key(host):
    _store_cell()
    _store_cell(name="other", iid="ins_" + "8" * 32, key="ge_read_" + "d" * 52)
    # 0.21.0: without the flag the cell doesn't start, and the flag is the only fix (no unpair)
    a = la(mesh_cell=amdx._mesh_find_cell("reviewer", None), agent_as="reviewer", mesh_reduced_isolation=False)
    sel = amdx._mesh_select_tier(a, None)
    assert not sel["ready"] and sel["reason"].startswith("The cell «reviewer» in «review-ring» didn't start: it would "
                                                         "run as your own user here (\"reduced isolation\")")
    why = amdx._mesh_launch_refusal(sel)
    assert "the key of the cell «other»" in why and "reviewer.key" not in why
    assert "unpair" not in why and "logout" not in why
    assert why.endswith("\n  a4sx launch --cell reviewer --mesh-reduced-isolation")
    # with the flag it is ready and keeps that key (listed)
    a.mesh_reduced_isolation = True
    sel = amdx._mesh_select_tier(a, None)
    assert sel["ready"] and sel["keep_signins"] and any("the key of the cell «other»" in c for c in sel["creds"])
    assert amdx._mesh_launch_refusal(sel) is None
    # and a cell key blocks a pinned-key launch the same way (it is another credential on the host)
    pin = amdx._mesh_select_tier(la(mesh=OTHER, mesh_reduced_isolation=True), None)
    assert not pin["ready"] and any("the key of the cell «reviewer»" in c for c in pin["creds"])


def test_a_conflicting_as_is_refused(launcher, tmp_path, monkeypatch):
    reg = launcher
    _store_cell()
    e = _launch(_launch_ns(tmp_path, cell="reviewer", agent_as="alice"))
    assert "--as 'alice' doesn't match the cell's name «reviewer»" in str(e)
    assert "stop-at" not in str(e)
    ok = _launch_ns(tmp_path, cell="reviewer", agent_as="reviewer")       # the same name is fine
    assert str(_launch(ok)) == "stop-at-ipc-preflight"
    # with a code: the code is spent, so the key stays stored and the message says how to start it (tier (a): the
    # stored «reviewer» key would otherwise block reduced isolation before the code is read, 0.19.2)
    monkeypatch.setattr(amdx, "_bwrap_ok", lambda: True)
    reg.on("POST", REDEEM, _redeem_ok(name="writer", token="ge_read_" + "w" * 52))
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    e = _launch(_launch_ns(tmp_path, cell="-", agent_as="alice"))
    assert "doesn't match the cell's name «writer»" in str(e) and "a4sx launch --cell writer" in str(e)
    assert _cell_path("writer").exists()


@pytest.mark.parametrize("answer,msg", [
    ((404, {"error": {"code": "cell_code_not_found", "message": "That cell code isn't valid."}}),
     "that cell code isn't valid: it is unknown or already used"),
    ((410, {"error": {"code": "cell_code_expired", "message": "x"}}), "that cell code has expired"),
    ((404, {"error": {"code": "not_found", "message": "No such route"}}), "this server doesn't offer cells yet"),
    ((429, {"error": {"code": "rate_limited", "message": "x"}}), "too many attempts from here"),
    ((429, {"error": {"code": "too_many_tokens", "message": "x"}}), "revoke one in your browser"),
])
def test_a_refused_redeem_gives_a_clear_message_stores_nothing_and_is_not_retried(launcher, tmp_path, monkeypatch,
                                                                                    answer, msg):
    reg = launcher
    reg.on("GET", "/meshes", (401, {"error": {"code": "auth_required", "message": "x"}}))   # meshes are on here
    reg.on("POST", REDEEM, answer)
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    e = _launch(_launch_ns(tmp_path, cell="-"))
    assert msg in str(e) and "nothing was stored" in str(e).lower() and CODE not in str(e)
    assert len([c for c in reg.calls if c.path == REDEEM]) == 1
    assert not list(pathlib.Path(amdx._mesh_cells_root()).rglob("*.key"))


@pytest.mark.parametrize("reply", [
    _redeem_ok(cells=[])[1], _redeem_ok(cells=[IID, "ins_" + "9" * 32])[1], _redeem_ok(meshes=[OTHER])[1],
    _redeem_ok(binding="pairing")[1], _redeem_ok(scopes=["mesh:join", "library:read"])[1],
    _redeem_ok(token_type="session")[1], _redeem_ok(instance_id="ins_" + "9" * 32)[1],
    _redeem_ok(scope={"meshes": [MESH], "cells": ["ins_" + "9" * 32]})[1],
])
def test_a_reply_that_is_not_a_key_for_one_cell_is_revoked_and_not_stored(launcher, tmp_path, monkeypatch, reply):
    reg = launcher
    reg.on("POST", REDEEM, (200, reply))
    reg.on("POST", "/library/keys/self/revoke", (200, {"ok": True}))
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    e = _launch(_launch_ns(tmp_path, cell="-"))
    assert "not a key for one cell; it was revoked and nothing was stored" in str(e)
    assert [c.auth for c in reg.calls if c.path == "/library/keys/self/revoke"] == [f"Bearer {CELL_KEY}"]
    assert not _cell_path().exists()


def test_a_malformed_code_is_refused_before_any_request_and_never_echoed(launcher, tmp_path, monkeypatch):
    reg = launcher
    for bad in ("a4sx_mcc_short", "a4sx_mpc_" + "A" * 22, "a4sx_mcc_" + "!" * 22):
        e = _launch(_launch_ns(tmp_path, cell=bad))
        assert "isn't a cell code" in str(e) and bad not in str(e)
    monkeypatch.setattr(sys, "stdin", io.StringIO("\n"))
    assert "isn't a cell code" in str(_launch(_launch_ns(tmp_path, cell="-")))
    assert reg.calls == []


def test_code_dash_on_a_terminal_asks_with_a_hidden_prompt(launcher, tmp_path, monkeypatch):
    reg = launcher
    reg.on("POST", REDEEM, _redeem_ok())

    class Tty(io.StringIO):
        def isatty(self):
            return True
    monkeypatch.setattr(sys, "stdin", Tty(""))
    asked = []
    monkeypatch.setattr(amdx.getpass, "getpass", lambda prompt: asked.append(prompt) or CODE)
    assert str(_launch(_launch_ns(tmp_path, cell="-"))) == "stop-at-ipc-preflight"
    assert asked == ["Cell code (from the mesh console or `a4sx mesh cell create`, not shown): "]


def test_preflight_takes_a_cell_name_but_never_a_code(launcher, tmp_path, capsys):
    reg = launcher
    e = _launch(_launch_ns(tmp_path, cell="-", preflight=True))
    assert "--preflight takes --cell <name>" in str(e) and reg.calls == []
    _store_cell()
    assert amdx.cmd_launch(_launch_ns(tmp_path, cell="reviewer", preflight=True, json=True,
                                      mesh_reduced_isolation=False)) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["tier"] == "reduced" and out["needs_flag"] and out["cell"] == {"name": "reviewer", "instance_id": IID}


def test_a_name_that_is_not_stored_or_ambiguous_is_explained(launcher, tmp_path):
    e = _launch(_launch_ns(tmp_path, cell="nope"))
    assert "«nope» isn't stored on this computer" in str(e)   # W3: a server without starts elsewhere says so
    _store_cell()
    _store_cell(mesh=OTHER, iid="ins_" + "8" * 32, key="ge_read_" + "e" * 52)
    e = _launch(_launch_ns(tmp_path, cell="reviewer"))
    assert "add --mesh <mesh id>" in str(e) and MESH in str(e) and OTHER in str(e)
    b = _launch_ns(tmp_path, cell="reviewer", mesh=OTHER)
    _launch(b)
    assert b.mesh == OTHER


# ---- the code never reaches argv, output, files or logs --------------------------------------------------------
@pytest.mark.parametrize("argv,masked", [
    (["launch", "--cell", CODE], ["launch", "--cell", MASK]),
    (["launch", f"--cell={CODE}"], ["launch", f"--cell={MASK}"]),
    (["launch", "--cel", CODE, "--mesh-reduced-isolation"], ["launch", "--cel", MASK, "--mesh-reduced-isolation"]),
    (["launch", "--ce", "Typo_Not_A_Name"], ["launch", "--ce", MASK]),                # a mistyped code is a code
    (["launch", "--mesh", MESH, "--bogus", CODE], ["launch", "--mesh", MESH, "--bogus", MASK]),
    (["push", f"x{CODE}y"], ["push", f"x{MASK}"]),               # code-shaped anywhere (to its last code char)
    (["mesh", "pair", "--code", CODE], ["mesh", "pair", "--code", "<pairing code>"]),
])
def test_every_spelling_of_a_cell_code_is_taken_out_of_argv(argv, masked):
    assert amdx._scrub_argv_codes(argv) == masked
    assert amdx._ARGV_CODES and MASK not in amdx._ARGV_CODES


@pytest.mark.parametrize("argv", [["launch", "--cell", "-"], ["launch", "--cell", "reviewer"],
                                  ["launch", "--cell", "--mesh-reduced-isolation"], ["launch", "--cell=reviewer"],
                                  ["mesh", "cell", "create", MESH, "reviewer"], ["mesh", "unpair", "--cell", "x"]])
def test_argv_without_a_cell_code_is_left_alone(argv):
    assert amdx._scrub_argv_codes(argv) == argv and amdx._ARGV_CODES == []


def test_a_masked_cell_value_is_the_one_code_taken_out(launcher, tmp_path, capsys):
    reg = launcher
    reg.on("POST", REDEEM, _redeem_ok())
    argv = amdx._scrub_argv_codes(["launch", "--cell", CODE])
    assert CODE not in " ".join(argv)
    assert amdx._ARGV_CODES == [CODE]                       # held for the redeem only ...
    assert str(_launch(_launch_ns(tmp_path, cell=argv[-1]))) == "stop-at-ipc-preflight"
    assert amdx._ARGV_CODES == []                           # ... and cleared after use
    assert [c.body["code"] for c in reg.calls if c.path == REDEEM] == [CODE]
    err = out_of(capsys)
    assert "shell history" in err and "`--cell -` reads it from stdin instead" in err and CODE not in err


def test_the_parser_never_echoes_a_cell_code(tmp_path):
    home = tmp_path / "h"
    home.mkdir()
    p = _run(home, "launch", "--cell", CODE, "--bogus")                      # an argparse error
    assert p.returncode != 0 and "unrecognized arguments" in p.stderr and CODE not in p.stdout + p.stderr
    p = _run(home, "launch", "--bogus", CODE)                                # a code where argparse echoes
    assert p.returncode != 0 and CODE not in p.stdout + p.stderr
    p = _run(home, "launch", "--cell", "a4sx_mcc_tooshort")
    assert p.returncode != 0 and "isn't a cell code" in p.stderr and "a4sx_mcc_tooshort" not in p.stdout + p.stderr
    helptext = " ".join(_run(home, "mesh", "cell", "create", "--help").stdout.split())
    assert "--ttl MIN" in helptext and "5-60 minutes" in helptext
    assert "cells" in _run(home, "mesh", "--help").stdout


# ---- mesh cells / mesh unpair --cell -----------------------------------------------------------------------------
def test_mesh_cells_lists_mesh_name_and_instance_id_never_a_key(host, capsys):
    assert amdx.cmd_mesh_cells(ns()) == 0
    assert "no cells are stored on this host" in out_of(capsys)
    _store_cell()
    assert amdx.cmd_mesh_cells(ns()) == 0
    out = out_of(capsys)
    assert MESH in out and "review-ring" in out and "reviewer" in out and IID in out
    assert "`a4sx launch --cell reviewer`" in out and CELL_KEY not in out
    assert amdx.cmd_mesh_cells(ns(json=True)) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc == {"v": 1, "default": None, "cells": [   # 0.25.0: the extension's contract
        {"name": "reviewer", "mesh_id": MESH, "mesh_name": "review-ring", "instance_id": IID, "profile": None,
         "local": {"state": "stored", "pid": None, "consent": "needed"}, "registry": {"state": "unknown"},
         "path": None,
         "mesh_policy": None, "tags": [], "policy": None, "default": False, "standalone": False,
         "needs_approval": False, "duplicate": False, "created": None, "base": None,
         # 0.27.0 (#1910, additive)
         "launch_profile": None, "profile_source": None, "operator": None, "router": None, "route_model": None,
         "route_effort": None, "moved_away": None, "last_session": None}], "elsewhere": [], "usage": None}


def test_a_sidecar_that_does_not_name_exactly_its_cell_is_ignored(host):
    p = _store_cell()
    side = p.with_suffix(".json")
    for bad in ({"cells": []}, {"cells": [IID, "ins_x"]}, {"name": "other"}, {"meshes": [OTHER]},
                {"binding": "pairing"}, {"instance_id": "ins_" + "1" * 32}):
        meta = json.loads(side.read_text())
        meta.update(bad)
        amdx._ipc_write_private(str(side), json.dumps(meta))
        assert amdx._mesh_stored_cells() == []
        _store_cell()
    assert len(amdx._mesh_stored_cells()) == 1


def test_unpair_cell_revokes_the_key_and_removes_both_files(reg, capsys):
    p = _store_cell()
    reg.on("POST", "/library/keys/self/revoke", (200, {"ok": True}))
    assert amdx.cmd_mesh_unpair(ns(pinned=None, cell="reviewer", mesh=None, list=False)) == 0
    assert [c.auth for c in reg.calls if c.path == "/library/keys/self/revoke"] == [f"Bearer {CELL_KEY}"]
    assert not p.exists() and not p.with_suffix(".json").exists()
    assert "which removes the cell «reviewer» there too" in out_of(capsys)


def test_unpair_list_shows_cells(reg, capsys):
    _store_cell()
    assert amdx.cmd_mesh_unpair(ns(pinned=None, cell=None, mesh=None, list=True)) == 0
    assert f"`a4sx mesh unpair --cell reviewer --mesh {MESH}`" in out_of(capsys)


# ---- the proxy: registration with the cell key (§19.5) ---------------------------------------------------------------
@pytest.fixture
def freg():
    r = FakeRegistry()
    yield r
    r.close()


PMESH = "msh_" + "a" * 32
PCELL = "ins_" + "c" * 32
PKEY = "a4sx_lib_" + "k" * 32


def _mode(freg, tmp_path, agent="reviewer", key=PKEY, key_root=None, **kw):
    host = StubHost(agent)
    mc = {"mesh_id": PMESH, "tier": "reduced", "registry": freg.origin, "key": key,
          "key_root": key_root or str(tmp_path / "keys"), "agent": agent, "listen": None, "allow_loopback": True,
          "timing": dict(FAST), "client_version": "0.18.0", "os": "linux", **kw}
    m = ipc.MeshMode(host, mc)
    host.mesh = m
    return m


def test_the_proxy_registers_exactly_its_cell_and_mints_for_it(freg, tmp_path):
    freg.cell_keys[PKEY] = {"mesh_id": PMESH, "instance_id": PCELL, "name": "reviewer"}
    freg.cell_first = True
    m = _mode(freg, tmp_path, cell=PCELL)
    m.register()
    assert freg.registrations[-1]["instance_id"] == PCELL and m.iid == PCELL   # the proof covered it
    m.mint()
    assert m.token_claims["sub"] == PCELL
    m.register()                                                       # a restart: the same key, 200
    assert m.iid == PCELL and len(freg.registrations) == 2
    other = _mode(freg, tmp_path, key_root=str(tmp_path / "keys2"), cell=PCELL)   # another instance key
    with pytest.raises(ipc.MeshError) as e:
        other.register()
    assert e.value.code == "cell_in_use"


def test_the_proxy_refuses_an_answer_for_another_instance(freg, tmp_path, monkeypatch):
    m = _mode(freg, tmp_path, cell=PCELL)
    monkeypatch.setattr(m, "_call", lambda method, path, *a, **k: (   # §4.3a: the challenge first, then registration
        (200, {"challenge": "A" * 43}) if path.endswith("/registration-challenge")
        else (201, {"instance": {"instance_id": "ins_" + "d" * 32}})))
    with pytest.raises(ipc.MeshError, match="another instance than this cell"):
        m.register()


def test_the_proxy_stops_when_the_key_is_for_another_cell(freg, tmp_path):
    freg.cell_keys[PKEY] = {"mesh_id": PMESH, "instance_id": "ins_" + "e" * 32}
    m = _mode(freg, tmp_path, cell=PCELL)
    m._bootstrap()
    assert m.stopped and m.host.ev("mesh_stopped") == [{"code": "key_not_instance_capable", "source": "registry", "reason": "other_cell"}]


def test_the_proxy_run_parser_takes_mesh_cell():
    src = pathlib.Path(ipc.__file__).read_text()
    assert '"--mesh-cell"' in src and "--mesh-cell INSTANCE_ID" in src


# ---- old paths: the cell_first pointer, and unchanged behaviour with the flag off (§19.6) ------------------------
def test_a_host_key_under_cell_first_stops_with_a_pointer_to_the_cell_flow(freg, reg, tmp_path, capsys):
    freg.cell_first = True
    root = amdx._mesh_key_root()
    m = _mode(freg, tmp_path, agent="alice", key_root=root, mesh_id=MESH)
    m._bootstrap()
    assert m.stopped
    assert m.host.ev("mesh_stopped") == [{"code": "key_not_instance_capable", "source": "registry", "reason": "cell_first"}]
    assert ("mesh-cell-first", ipc.MESH_TEXT_CELL_FIRST) in m.host.local
    assert "a4sx launch --cell -" in capsys.readouterr().err
    probs = amdx._mesh_publish_problems(MESH)
    assert probs == [{"agent": "alice", "kind": "cell_first"}]
    amdx._mesh_print_publish_problems(MESH)
    out = out_of(capsys)
    assert "your session alice on this host is not in the mesh" in out
    assert "Sessions now start from a cell" in out and "a4sx mesh cell create <mesh> <name>" in out


def test_cell_first_with_host_pairing_on_keeps_host_keys_working_and_shows_no_pointer(freg, reg, tmp_path, capsys):
    """decision C (§19.6): a cell-first server with AGENT_MDX_MESH_HOST_PAIRING on (the default) serves cells
    AND lets host keys add sessions. The CLI changes nothing: the cell-first text appears only on the refusal."""
    freg.cell_keys[PKEY] = {"mesh_id": PMESH, "instance_id": PCELL, "name": "reviewer"}   # cells are served
    freg.cell_first = False                                         # host pairing on: no strict-mode refusal
    root = amdx._mesh_key_root()
    seen = set()
    modes = []
    try:
        for agent in ("alice", "bob"):                              # many sessions on one machine, one host key
            m = _mode(freg, tmp_path, agent=agent, key="a4sx_lib_" + "h" * 32, key_root=root, mesh_id=MESH)
            modes.append(m)
            m._bootstrap()
            assert not m.stopped and m.iid in freg.instances and m.iid not in seen
            assert "instance_id" not in freg.registrations[-1]      # a host key's registration names no instance
            seen.add(m.iid)
            m.mint()
            assert m.host.ev("mesh_stopped") == []
            assert not [x for x in m.host.local if x[0] == "mesh-cell-first"]
    finally:
        for m in modes:     # their loops would run on into later tests (and stop them over a stored sign-in)
            with contextlib.suppress(Exception):     # never mask the test's own failure
                m.stop()
    assert amdx._mesh_publish_problems(MESH) == []
    assert "start from a cell" not in capsys.readouterr().err
    # `mesh pair --pinned` with a code stores the host key and points nowhere
    reg.on("POST", "/meshes/precodes/redeem", (200, {"status": "ok", "token": "ge_read_" + "q" * 52,
                                                     "token_type": "library", "token_id": "rtk_1",
                                                     "scopes": ["mesh:join"], "meshes": [MESH]}))
    precode = "a4sx_mpc_" + "Zq3-_x" * 3 + "Abcd"
    assert amdx.cmd_mesh_pair(ns(base=None, pinned=MESH, tier=None, rotate=False, code=precode)) == 0
    assert amdx._mesh_reduced_key(MESH)[0]
    assert "start from a cell" not in out_of(capsys)


def test_the_pair_help_does_not_call_host_pairing_gone():
    src = pathlib.Path(amdx.__file__).read_text()
    i = src.index('ms.add_parser("pair"')
    block = src[i:src.index("set_defaults(fn=cmd_mesh_pair)", i)].lower()
    assert not any(w in block for w in ("deprecated", "no longer", "removed", "legacy"))


def test_pairing_and_precodes_point_to_the_cell_flow_on_cell_first(reg, capsys):
    cf = (403, {"error": {"code": "key_not_instance_capable", "message": "Sessions now start from a cell.",
                          "details": {"reason": "cell_first"}}})
    reg.on("POST", "/meshes/precodes/redeem", cf)
    precode = "a4sx_mpc_" + "Zq3-_x" * 3 + "Abcd"
    with pytest.raises(SystemExit, match="nothing was stored"):
        amdx.cmd_mesh_pair(ns(base=None, pinned=MESH, tier=None, rotate=False, code=precode))
    err = out_of(capsys)
    assert "a4sx: Sessions now start from a cell. Create one in the mesh console or with `a4sx mesh cell create " \
           "<mesh> <name>`, then start it with `a4sx launch --cell -`." in err
    reg.on("POST", "/auth/cli/start", cf)
    with pytest.raises(SystemExit):
        amdx.cmd_mesh_pair(ns(base=None, pinned=MESH, tier=None, rotate=False, code=None))
    assert "Sessions now start from a cell" in out_of(capsys)
    # any other 403 gets no pointer
    reg.on("POST", "/auth/cli/start", (403, {"error": {"code": "key_not_instance_capable", "message": "x"}}))
    with pytest.raises(SystemExit):
        amdx.cmd_mesh_pair(ns(base=None, pinned=MESH, tier=None, rotate=False, code=None))
    assert "start from a cell" not in out_of(capsys)


def test_the_proxy_counts_another_cells_key_as_a_stored_credential(freg, tmp_path):
    root = tmp_path / "keys"
    own = root / "cells" / PMESH / "reviewer.key"
    own.parent.mkdir(parents=True)
    for d in (root, root / "cells", own.parent):
        d.chmod(0o700)
    own.write_text(PKEY)
    m = _mode(freg, tmp_path, key_root=str(root), cell=None, key_file=str(own))   # a session that isn't a cell
    m._credcheck()                                                     # its own key is fine
    (root / "cells" / PMESH / "writer.key").write_text("x")
    with pytest.raises(ipc.MeshError) as e:
        m._credcheck()
    assert e.value.code == "credential_store" and m.host.local == [("mesh-stopped", ipc.MESH_TEXT_STOPPED)]


def test_a_second_cell_saved_during_the_session_leaves_this_cell_on_the_mesh(freg, tmp_path):
    """One person, one host, two cells of one mesh. Pairing the second cell saves its key; the first cell goes on: it
    registers, mints and says nothing about it."""
    root = tmp_path / "keys"
    own = root / "cells" / PMESH / "reviewer.key"
    own.parent.mkdir(parents=True)
    for d in (root, root / "cells", own.parent):
        d.chmod(0o700)
    own.write_text(PKEY)
    freg.cell_keys[PKEY] = {"mesh_id": PMESH, "instance_id": PCELL, "name": "reviewer"}
    m = _mode(freg, tmp_path, key_root=str(root), cell=PCELL, key_file=str(own))
    m.register()
    m.mint()
    (root / "cells" / PMESH / "second-cell.key").write_text("x")      # the second cell, paired after the start
    m._credcheck()
    m.register()
    m.mint()
    assert m.token_claims["sub"] == PCELL and len(freg.registrations) == 2
    assert not m.stopped and m.host.local == [] and m.host.ev("mesh_stopped") == []
    assert m._cell_restart() == "a4sx launch --cell reviewer"
    # a cell of the same name stored for another mesh too: the restart names this mesh
    twin = root / "cells" / ("msh_" + "e" * 32)
    twin.mkdir()
    (twin / "reviewer.key").write_text("x")
    assert m._cell_restart() == f"a4sx launch --cell reviewer --mesh {PMESH}"
    # a plain --mesh session (no cell) keeps its old notice
    assert _mode(freg, tmp_path, key_root=str(root), cell=None, key_file=str(own))._cell_restart() is None
    # the proxy's cell-key name is the CLI's cell name plus `.key` (the two copies can't drift apart)
    assert ipc.MESH_CELL_KEY_NAME_RE.pattern == amdx.MESH_CELL_NAME_RE.pattern[:-1] + r"\.key$"


# ---- #1758 review ---------------------------------------------------------------------------------------------
def test_a_proxy_user_host_refuses_a_cell_before_any_code_is_read_or_sent(launcher, tmp_path, monkeypatch):
    reg = launcher
    cfgp = tmp_path / "uid-config.json"
    cfgp.write_text(json.dumps({"version": 1, "reasoning": {"upstream": "https://up.example"},
                                "mesh": {"proxy_user": "a4sx-proxy"}}))
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    e = _launch(_launch_ns(tmp_path, cell="-", config=str(cfgp)))
    assert "can't run on a host set up for separate-user isolation" in str(e) and "Nothing was sent" in str(e)
    assert sys.stdin.read() == CODE + "\n"                          # the code was never read
    assert reg.calls == []
    _store_cell()                                                   # a stored cell: refused the same way
    e = _launch(_launch_ns(tmp_path, cell="reviewer", config=str(cfgp)))
    assert "separate-user isolation" in str(e) and "unpair" not in str(e)
    # the preflight answers it instead of exiting, and never suggests removing the cell it is about
    assert amdx.cmd_launch(_launch_ns(tmp_path, cell="reviewer", config=str(cfgp), preflight=True, json=True)) == 0


def test_the_tier_b_preflight_answer_names_no_unpair(launcher, tmp_path, capsys):
    cfgp = tmp_path / "uid-config.json"
    cfgp.write_text(json.dumps({"version": 1, "mesh": {"proxy_user": "a4sx-proxy"}}))
    _store_cell()
    assert amdx.cmd_launch(_launch_ns(tmp_path, cell="reviewer", config=str(cfgp), preflight=True, json=True)) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["tier"] == "none" and not out["ready"] and out["reason"] == amdx.MESH_TEXT_CELL_UID
    assert "unpair" not in json.dumps(out)


def test_an_old_proxy_is_found_before_the_code_is_spent(launcher, tmp_path, monkeypatch):
    reg = launcher
    monkeypatch.setattr(amdx, "_launch_cell_proxy_ok", lambda: "--cell needs a newer ipc_proxy.py; run `a4sx update`")
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    e = _launch(_launch_ns(tmp_path, cell="-"))
    assert "needs a newer ipc_proxy.py" in str(e) and "nothing was sent" in str(e) and reg.calls == []


def test_the_proxy_check_reads_the_cell_capability(monkeypatch):
    monkeypatch.setattr(amdx, "_ipc_proxy_path", lambda: "/p")
    monkeypatch.setattr(amdx, "_mesh_proxy_supports", lambda p: True)
    amdx._MESH_PROXY_CAPS["/p"] = {"mesh": [amdx.MESH_PROTO], "client_info": True}          # before 0.18.0
    assert "needs a newer ipc_proxy.py" in amdx._launch_cell_proxy_ok()
    amdx._MESH_PROXY_CAPS["/p"]["cell"] = True
    assert amdx._launch_cell_proxy_ok() is None
    monkeypatch.setattr(amdx, "_mesh_proxy_supports", lambda p: False)
    assert "no mesh mode" in amdx._launch_cell_proxy_ok()
    amdx._MESH_PROXY_CAPS.pop("/p", None)


def test_a_name_over_48_from_the_server_is_not_stored_and_not_revoked(launcher, tmp_path, monkeypatch):
    reg = launcher
    reg.on("POST", REDEEM, _redeem_ok(name="a" * 60))
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    e = _launch(_launch_ns(tmp_path, cell="-"))
    assert "more than 48 characters" in str(e) and "Remove the cell in the mesh console" in str(e)
    assert not [c for c in reg.calls if c.path == "/library/keys/self/revoke"]
    assert not list(pathlib.Path(amdx._mesh_key_root()).rglob("*.key"))
    with pytest.raises(SystemExit, match="at most 48 characters"):    # create refuses it before any request
        amdx.cmd_mesh_cell_create(ns(mesh=MESH, name="a" * 49, ttl=None))


def test_no_answer_on_redeem_says_the_code_may_be_used(launcher, tmp_path, monkeypatch):
    monkeypatch.setattr(amdx, "_http", lambda *a, **k: (0, {"error": {"code": "network_error", "message": "x"}}))
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    e = _launch(_launch_ns(tmp_path, cell="-"))
    assert "the code may be used" in str(e) and "Remove the cell in the mesh console" in str(e)


@pytest.mark.parametrize("frag", [CODE[:-1], "a4sx_mcc_", "a4sx_mcc_x", "a4sx_mpc_" + "A" * 21, CODE + "!tail",
                                  "a4sx_mpc_" + "B" * 40])
def test_anything_that_starts_like_a_code_is_masked_whatever_its_length(frag):
    out = amdx._scrub_argv_codes(["launch", "--bogus", frag])
    joined = " ".join(out)
    assert "a4sx_mcc_" not in joined and "a4sx_mpc_" not in joined
    assert amdx._ARGV_CODES


def test_a_short_code_never_reaches_an_argparse_error(tmp_path):
    home = tmp_path / "h"
    home.mkdir()
    for frag in (CODE[:-1], "a4sx_mpc_" + "Q" * 21):
        p = _run(home, "launch", "--model", "x", "--bogus", frag)
        assert p.returncode != 0 and frag[9:] not in p.stdout + p.stderr


@pytest.mark.parametrize("v", ["a4sx_mcc_" + "abcdefghij-klmnop-qrst", "a4sx-mcc-" + "a" * 22])
def test_a_code_that_looks_like_a_name(v, launcher, tmp_path, monkeypatch):
    """No cell name has an `_`, so a real code is never taken for a name; a name-shaped string is a name."""
    reg = launcher
    if "_" in v:
        assert amdx._scrub_argv_codes(["launch", "--cell", v]) == ["launch", "--cell", MASK]
        reg.on("POST", REDEEM, _redeem_ok())
        assert str(_launch(_launch_ns(tmp_path, cell=MASK))) == "stop-at-ipc-preflight"
        assert [c.body["code"] for c in reg.calls if c.path == REDEEM] == [v]
    else:
        assert amdx._scrub_argv_codes(["launch", "--cell", v]) == ["launch", "--cell", v]
        e = _launch(_launch_ns(tmp_path, cell=v))
        # taken as a name: never redeemed (W3: an older server's refusal no longer says "no cell named")
        assert f"«{v}» isn't stored on this computer" in str(e) and not [c for c in reg.calls if c.path == REDEEM]


@pytest.mark.parametrize("name,mesh", [("../reviewer", None), ("reviewer/../../x", None), ("Reviewer", None),
                                       ("reviewer", "../" + MESH), ("reviewer", MESH + "/.."), (".", None),
                                       ("reviewer\x00", None), ("reviewer", "msh_bad-id")])
def test_crafted_unpair_names_touch_nothing(reg, name, mesh):
    p = _store_cell()
    with pytest.raises(SystemExit):
        amdx.cmd_mesh_unpair(ns(pinned=None, cell=name, mesh=mesh, list=False))
    assert p.exists() and p.with_suffix(".json").exists() and reg.calls == []


def test_unpair_mesh_without_cell_is_an_error(reg):
    _store_pinned()
    with pytest.raises(SystemExit, match="--mesh goes with --cell"):
        amdx.cmd_mesh_unpair(ns(pinned=None, cell=None, mesh=MESH, list=False))
    assert reg.calls == []


def test_unpair_removes_a_key_whose_sidecar_is_broken(reg, capsys):
    p = _store_cell()
    side = p.with_suffix(".json")
    amdx._ipc_write_private(str(side), "{not json")
    assert amdx._mesh_stored_cells() == []
    reg.on("POST", "/library/keys/self/revoke", (200, {"ok": True}))
    assert amdx.cmd_mesh_unpair(ns(pinned=None, cell="reviewer", mesh=None, list=False)) == 0
    assert [c.auth for c in reg.calls if c.path == "/library/keys/self/revoke"] == [f"Bearer {CELL_KEY}"]
    assert not p.exists() and not side.exists()
    side_less = _store_cell()
    side_less.with_suffix(".json").unlink()
    assert amdx.cmd_mesh_unpair(ns(pinned=None, cell="reviewer", mesh=MESH, list=False)) == 0
    assert not side_less.exists()


def test_the_cell_key_hint_warns_and_never_prints_placeholders(host):
    _store_cell()
    _store_cell(name="other", iid="ins_" + "8" * 32, key="ge_read_" + "d" * 52)
    odd = pathlib.Path(amdx._mesh_cells_root()) / "not-a-mesh"
    odd.mkdir(mode=0o700)
    (odd / "x.key").write_text("k")
    found = amdx._mesh_stored_credentials(None, allow_key=str(_cell_path()))
    cells = [f for f in found if "cell" in f]
    assert any("removing it also removes that cell" in f and f"--cell other --mesh {MESH}`" in f for f in cells)
    assert any(f.endswith(f"`rm -- {odd / 'x.key'}`") for f in cells)
    assert not any("<" in f.split("fix:")[1] for f in cells)
    assert not any("--cell reviewer" in f for f in found)                # never the cell being launched


def test_the_stopped_text_names_cell_keys():
    for t in (amdx.MESH_TEXT_STOPPED, ipc.MESH_TEXT_STOPPED):
        assert "mesh unpair --cell" in t and "also removes that cell" in t


def test_the_code_never_reaches_a_child_env(launcher, tmp_path, monkeypatch):
    """Drive the launch through _ipc_launch with the harness supervisor stubbed: neither the harness's nor the
    proxy's environment (nor their argv) carries the code or the cell key."""
    reg = launcher
    reg.on("POST", REDEEM, _redeem_ok())
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    monkeypatch.setattr(sys, "stdin", io.StringIO(CODE + "\n"))
    a = _launch_ns(tmp_path, cell="-")
    assert str(_launch(a)) == "stop-at-ipc-preflight"
    seen = {}

    def supervise(hargv, env, proxy_argv, proxy_env, **kw):
        seen.update(hargv=hargv, env=env, proxy_argv=proxy_argv, proxy_env=proxy_env)
        return 0
    monkeypatch.setattr(amdx, "_ipc_supervise", supervise)
    monkeypatch.setattr(amdx, "_ipc_recheck", lambda p: None)
    monkeypatch.setattr(amdx, "_ipc_identity", lambda p, n, i: {"aid": "A" * 44, "short_id": "abcd"})
    path = str(pathlib.Path(ipc.__file__))
    amdx._mesh_proxy_supports(path)
    sel = dict(reg.seen["sel"], mesh_id=MESH, registry="https://r.example")
    pre = {"name": "reviewer", "island": "isl", "mesh": sel, "proxy_path": path, "sandbox": False,
           "config_path": None, "cfg": None, "rate": {}}
    assert amdx._ipc_launch(pre, ["claude"], dict(os.environ), 4242, "s3cret", "") == 0
    blob = json.dumps(seen)
    assert CODE not in blob and CELL_KEY not in blob and seen["proxy_argv"][seen["proxy_argv"].index("--mesh-cell") + 1] == IID
    assert all(CODE not in v for v in os.environ.values())


def test_a_running_cell_is_refused_as_running_before_its_folder_is(launcher, tmp_path, monkeypatch):
    """#2289: `launch --cell <running cell>` from the home folder said "refusing to run in ~"
    first; the person learned only in another folder that the cell runs elsewhere. Now "already running" (with the
    stop command) comes before the folder and isolation checks, through cmd_launch's real path."""
    _store_cell()
    checks = []

    def folder_refusal(*a, **k):   # what _cell_launch_prechecks says from ~ (its own tests: test_cli_0211_*)
        checks.append(1)
        raise SystemExit("a4sx: --ipc-proxy: refusing to run in ~: it contains the a4sx state dir")
    monkeypatch.setattr(amdx, "_cell_launch_prechecks", folder_refusal)
    island = amdx._ipc_island(None)
    pre = {"name": "reviewer", "island": island, "mesh": {"cell": {"name": "reviewer"}}}
    fd = amdx._ipc_launch_lock(pre)                         # another launch of the cell holds it
    amdx._LAUNCH_LOCKS.pop(("reviewer", island))
    try:
        e = str(_launch(_launch_ns(tmp_path, cell="reviewer")))
        assert e.startswith("a4sx: refusing to start the cell reviewer: it is already running on this host")
        assert "`a4sx mesh cell stop reviewer`" in e and checks == []
    finally:
        os.close(fd)
    assert ("reviewer", island) not in amdx._LAUNCH_LOCKS     # the probe took nothing
    e = str(_launch(_launch_ns(tmp_path, cell="reviewer")))   # not running: the folder check says its piece
    assert "refusing to run in ~" in e and checks == [1]


def test_the_running_refusal_names_the_mesh_of_the_cell_that_runs(launcher, tmp_path, monkeypatch):
    """Review: two stored cells named «reviewer» (one in a mesh, one standalone): the stop command in the refusal
    names the running one's mesh, from its key's sidecar (meshes[0]), never `--mesh standalone` for it."""
    _store_cell()                                             # in MESH
    p2 = _cell_path("reviewer", OTHER)
    amdx._mesh_store_key(str(p2), "ge_read_" + "e" * 52, {"v": 1, "scopes": ["mesh:join"], "meshes": [OTHER],
                         "cells": ["ins_" + "8" * 32], "name": "reviewer", "instance_id": "ins_" + "8" * 32,
                         "mesh_name": "other"}, amdx._state_home())
    monkeypatch.setattr(amdx, "_cell_launch_prechecks", lambda *a, **k: None)
    monkeypatch.setattr(amdx, "_mesh_cells_list", lambda write=True: {"cells": [
        {"name": "reviewer", "mesh_id": MESH}, {"name": "reviewer", "mesh_id": None}]})
    island = amdx._ipc_island(None)
    fd = amdx._ipc_launch_lock({"name": "reviewer", "island": island, "mesh": {"cell": {"name": "reviewer"}}})
    amdx._LAUNCH_LOCKS.pop(("reviewer", island))
    try:
        e = str(_launch(_launch_ns(tmp_path, cell="reviewer", mesh=MESH)))
        assert f"`a4sx mesh cell stop reviewer --mesh {MESH}`" in e and "standalone" not in e
    finally:
        os.close(fd)


@pytest.mark.parametrize("status", [502, 504])
def test_redeem_gateway_error_warns_code_may_be_used(status, monkeypatch):
    monkeypatch.setattr(amdx, "_http", lambda *a, **kw: (status, None))
    with pytest.raises(SystemExit) as ei:
        amdx._mesh_cell_redeem("https://example.test", CODE, "cell-a")
    assert "the code may be used" in str(ei.value) and "nothing was stored" in str(ei.value)


def test_mesh_join_invite_is_masked_in_argv_and_unmasked_by_helper():
    secret = "a4sx_minv_" + "A" * 22
    url = f"https://example.test/meshes/invite#{secret}"
    amdx._ARGV_JOINS.clear()
    out = amdx._scrub_argv_codes(["mesh", "join", url, "--yes"])
    assert secret not in " ".join(out)
    assert out == ["mesh", "join", "https://example.test/meshes/invite#<invite link>", "--yes"]
    assert amdx._mesh_invite_secret(out[2]) == secret
