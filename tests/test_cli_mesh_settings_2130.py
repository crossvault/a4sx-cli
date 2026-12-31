"""CLI 0.32.2 (#2130 Phase 2): `a4sx mesh settings MESH` — the mesh's delivery time limit (spec mesh-registry v0.9
§28.8). Show (with who may change it, and this computer's cells' own shorter limits); an admin's shorter limit is
direct, a longer one goes to the browser; `--offline queue` is refused locally; `--cell NAME` writes or removes that
cell's own shorter limit, never a longer one; an older server says so.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys

import pytest

from tests.test_cli_mesh_registry import CARD, CFI, MESH, amdx, ns, out_of, reg  # noqa: F401
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]


def S(**kw):
    base = dict(mesh=MESH, delivery_ttl=None, offline=None, cell=None)
    base.update(kw)
    return ns(**base)


def cell_dir(cell="worker"):
    d = pathlib.Path(amdx._mesh_key_root()) / cell / "mesh" / MESH
    d.mkdir(parents=True, mode=0o700)
    for p in (d, d.parent, d.parent.parent, d.parent.parent.parent):
        os.chmod(p, 0o700)
    return d


def test_version():
    assert amdx.__version__ == "1.1.0"


@pytest.mark.parametrize("spec,s", [("30", 30), ("90s", 90), ("5m", 300), ("2h", 7200), ("1h30m", 5400),
                                    ("24h", 86400), (" 15M ", 900)])
def test_durations(spec, s):
    assert amdx._mesh_parse_ttl(spec) == s


@pytest.mark.parametrize("spec", ["29s", "25h", "0", "", "5 min", "-5m", "1d", "abc", "m"])
def test_bad_durations_are_refused_with_the_fix(spec, capsys):
    with pytest.raises(SystemExit) as e:
        amdx._mesh_parse_ttl(spec)
    assert str(e.value) == ("a4sx: --delivery-ttl: use a duration from 30s to 24h, e.g. 90s, 5m, 2h or 1h30m, so "
                            "nothing was changed.")


def test_show_for_an_admin(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, {**CARD, "delivery": {"ttl_s": 900, "offline": "drop"}}))
    assert amdx.cmd_mesh_settings(S()) == 0
    text = out_of(capsys)
    assert ("«review-ring» delivery: a message that hasn't reached the other cell within 15 min is dropped, and its "
            "sender is told. A message for an offline or restarting cell is kept by the sending cell's a4sx until then "
            "(up to 20 per cell) and delivered if that cell is back in time.") in text
    assert ("You can change it: `a4sx mesh settings review-ring --delivery-ttl 5m` (30s to 24h; a longer limit is "
            "confirmed in the browser).") in text
    assert [c.method for c in reg.calls] == ["GET"]


def test_show_for_a_member_with_a_local_limit(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, {**CARD, "role": "member", "delivery": {"ttl_s": 600, "offline": "drop"}}))
    d = cell_dir()
    (d / amdx.MESH_DELIVERY_LOCAL_FILE).write_text(json.dumps({"v": 1, "ttl_s": 120}))
    assert amdx.cmd_mesh_settings(S()) == 0
    text = out_of(capsys)
    assert "within 10 min is dropped" in text
    assert ("Admins of «review-ring» set it. For a cell of yours on this computer you can set a shorter one: "
            "`a4sx mesh settings review-ring --cell NAME --delivery-ttl 2m`.") in text
    assert ("Your cell «worker» on this computer uses a shorter limit for what it sends: 2 min (`a4sx mesh settings "
            "review-ring --cell worker --delivery-ttl mesh` removes it).") in text


def test_show_json(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, {**CARD, "delivery": {"ttl_s": 900, "offline": "drop"}}))
    assert amdx.cmd_mesh_settings(S(json=True)) == 0
    assert json.loads(out_of(capsys)) == {"mesh_id": MESH, "delivery": {"ttl_s": 900, "offline": "drop"}, "local": {}}


def test_an_older_server_says_the_default(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, CARD))
    assert amdx.cmd_mesh_settings(S()) == 0
    text = out_of(capsys)
    assert "doesn't report a delivery setting for «review-ring» (it is older), so the default applies: 15 min" in text


def test_a_shorter_limit_is_direct(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, {**CARD, "delivery": {"ttl_s": 900, "offline": "drop"}}))
    reg.on("PUT", f"/meshes/{MESH}/delivery",
           lambda r: (200, {"delivery": {"ttl_s": r.body["ttl_s"], "offline": "drop"}, "rev": 3}))
    assert amdx.cmd_mesh_settings(S(delivery_ttl="5m")) == 0
    assert reg.calls[-1].body == {"ttl_s": 300}
    assert ("«review-ring» delivery time limit: now 5 min. Running cells pick it up at their next refresh of the "
            "mesh's list; messages that aren't confirmed by then are dropped and their sender told.") in out_of(capsys)


def test_a_longer_limit_goes_to_the_browser(reg, capsys):
    url = f"http://{reg.base}/meshes/confirm/{CFI}"
    reg.on("GET", f"/meshes/{MESH}", (200, {**CARD, "delivery": {"ttl_s": 900, "offline": "drop"}}))
    reg.on("PUT", f"/meshes/{MESH}/delivery",
           (202, {"intent_id": CFI, "confirm_url": url, "expires_at": "2026-11-18T20:00:00Z"}))
    assert amdx.cmd_mesh_settings(S(delivery_ttl="2h")) == amdx.MESH_EXIT_NEEDS_BROWSER
    assert reg.opened == [url]
    assert amdx.MESH_TEXT_NEEDS_BROWSER in out_of(capsys)
    reg.on("PUT", f"/meshes/{MESH}/delivery", reg.needs_signin())       # a key's answer: the same
    assert amdx.cmd_mesh_settings(S(delivery_ttl="2h")) == amdx.MESH_EXIT_NEEDS_BROWSER


def test_offline_queue_is_sent_with_its_size_and_overflow(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, {**CARD, "delivery": {"ttl_s": 900, "offline": "drop"}}))
    reg.on("PUT", f"/meshes/{MESH}/delivery", (200, {"delivery": {"ttl_s": 900, "offline": "queue", "queue_max": 50,
                                                                  "overflow": "drop_oldest"}, "rev": 3}))
    assert amdx.cmd_mesh_settings(S(offline="queue", queue_max=50, overflow="drop_oldest")) == 0
    assert reg.calls[-1].body == {"offline": "queue", "queue_max": 50, "overflow": "drop_oldest"}
    assert "now keeps a backlog for offline cells: up to 50 messages" in out_of(capsys)


def test_queue_flags_go_only_with_offline_queue_and_within_range(reg):
    for kw, text in (({"queue_max": 50}, amdx.MESH_TEXT_DELIVERY_QUEUE_FLAGS),
                     ({"overflow": "drop_oldest"}, amdx.MESH_TEXT_DELIVERY_QUEUE_FLAGS),
                     ({"offline": "queue", "queue_max": 19}, amdx.MESH_TEXT_DELIVERY_QUEUE_MAX),
                     ({"offline": "queue", "queue_max": 201}, amdx.MESH_TEXT_DELIVERY_QUEUE_MAX)):
        with pytest.raises(SystemExit) as e:
            amdx.cmd_mesh_settings(S(**kw))
        assert str(e.value) == f"a4sx: {text}", kw
    assert reg.calls == []


def test_offline_drop_is_already_so(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, {**CARD, "delivery": {"ttl_s": 900, "offline": "drop"}}))
    assert amdx.cmd_mesh_settings(S(offline="drop")) == 0
    assert "already uses the default for offline cells" in out_of(capsys)
    assert [c.method for c in reg.calls] == ["GET"]


def test_a_cells_own_limit_only_shortens(reg, capsys):
    reg.on("GET", f"/meshes/{MESH}", (200, {**CARD, "role": "member", "delivery": {"ttl_s": 600, "offline": "drop"}}))
    d = cell_dir()
    f = d / amdx.MESH_DELIVERY_LOCAL_FILE
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_settings(S(cell="worker", delivery_ttl="1h"))
    assert str(e.value) == ("a4sx: «worker» can only use a shorter limit than the mesh's (10 min), so nothing was "
                            "changed. Pick 10 min or less, or ask an admin of «review-ring» to lengthen the mesh's "
                            "limit.")
    assert not f.exists()
    assert amdx.cmd_mesh_settings(S(cell="worker", delivery_ttl="2m")) == 0
    assert json.loads(f.read_text()) == {"v": 1, "ttl_s": 120}
    if sys.platform != "win32":
        assert (f.stat().st_mode & 0o777) == 0o600
    assert ("«worker» on this computer now drops a message it sends that isn't confirmed within 2 min (the mesh's "
            "limit is 10 min), and tells its sender.") in out_of(capsys)
    assert [c.method for c in reg.calls] == ["GET", "GET"]               # nothing sent to the server
    assert amdx.cmd_mesh_settings(S(cell="worker", delivery_ttl="mesh")) == 0
    assert not f.exists()
    assert "«worker» on this computer uses the mesh's delivery time limit again (10 min)." in out_of(capsys)
    assert amdx.cmd_mesh_settings(S(cell="worker", delivery_ttl="mesh")) == 0
    assert "has no shorter limit of its own, so nothing was changed" in out_of(capsys)


def test_the_proxy_reads_what_the_cli_writes(reg, tmp_path):
    reg.on("GET", f"/meshes/{MESH}", (200, {**CARD, "delivery": {"ttl_s": 600, "offline": "drop"}}))
    d = cell_dir()
    assert amdx.cmd_mesh_settings(S(cell="worker", delivery_ttl="90s")) == 0
    ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_settings_2130", cache=False)
    assert ipc.DELIVERY_LOCAL_FILE == amdx.MESH_DELIVERY_LOCAL_FILE
    m = object.__new__(ipc.MeshMode)
    m.ident = type("I", (), {"dir": str(d)})()
    m.event = lambda *a, **k: None
    assert m.delivery_local() == 90


def test_an_unknown_cell_is_refused(reg):
    reg.on("GET", f"/meshes/{MESH}", (200, {**CARD, "delivery": {"ttl_s": 600, "offline": "drop"}}))
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_settings(S(cell="nobody", delivery_ttl="1m"))
    assert str(e.value) == ("a4sx: no cell «nobody» of yours in «review-ring» on this computer (it has no key dir "
                            "here), so nothing was changed. Check the name with `a4sx mesh cells`, or start the cell "
                            "here once and try again.")
    with pytest.raises(SystemExit) as e:
        amdx.cmd_mesh_settings(S(cell="worker"))
    assert "--cell needs --delivery-ttl" in str(e.value)


def test_deliveries_shows_a_ttl_expiry_plainly():
    assert amdx.MESH_DELIVERY_SHOW_WHY[("expired", "ttl")] == \
        "expired: not confirmed within the mesh's delivery time limit"


def test_the_parser():
    import argparse
    p = argparse.ArgumentParser()
    amdx._mesh_add_parser(p.add_subparsers(dest="cmd"))
    a = p.parse_args(["mesh", "settings", "lab", "--delivery-ttl", "5m"])
    assert a.fn is amdx.cmd_mesh_settings and a.delivery_ttl == "5m" and a.cell is None
    a = p.parse_args(["mesh", "settings", "lab", "--cell", "w", "--delivery-ttl", "mesh"])
    assert a.cell == "w"
    a = p.parse_args(["mesh", "settings", "lab", "--offline", "queue"])
    assert a.offline == "queue"
    with pytest.raises(SystemExit):
        p.parse_args(["mesh", "settings", "lab", "--offline", "later"])
