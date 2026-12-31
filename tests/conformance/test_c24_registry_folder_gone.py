"""C24: the folder in which the cells of one computer find each other goes away while they run (systemd removes
/run/user/<uid> with the last login session). Each cell makes it again, for its owner only, with its name lock, its link
socket and its entry; its `mesh cells` row and `mesh cell stop` read that entry. The cells stay connected meanwhile."""
from __future__ import annotations

import fcntl
import json
import os
import shutil
import stat
import time

from ._proc import Cell, wait_for


def _entry(c):
    try:
        e = json.loads((c.island_reg / f"{c.proxy_id}.json").read_text())
    except (OSError, ValueError):
        return None
    return e if e["pid"] == c.proc.pid and stat.S_ISSOCK(os.stat(e["sock"]).st_mode) else None


def _held(c):
    with open(c.island_reg / f"name-{c.name}.lock", "r+b") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
    return False


def _cell(root, name, impl, reg, base):
    reg.mkdir(parents=True, exist_ok=True)
    for d in (reg, reg.parent):
        d.chmod(0o700)
    return Cell(root, name, impl, island_reg=reg,
                extra_conf={"registry_base": str(base), "flows_file": str(root / "flows.json")})


def _flows(root, *pairs):
    tmp = root / "flows.tmp"
    tmp.write_text(json.dumps({"version": 1, "rev": len(pairs), "flows": [
        {"from_aid": a.aid, "to_aid": b.aid, "from_name": a.name, "to_name": b.name, "direction": "both"} for a, b in pairs]}))
    os.replace(tmp, root / "flows.json")


def test_a_cell_makes_the_folder_again(short_tmp, impls):
    reg = short_tmp / "a4sx-mesh" / "isl"
    cells = [_cell(short_tmp, n, i, reg, short_tmp) for n, i in zip(("alice", "bob"), impls)]
    a, b = cells
    _flows(short_tmp, (a, b))
    try:
        a.start()
        b.start()
        assert wait_for(lambda: a.mirror("bob") and b.mirror("alice"), timeout=30), (a.stderr(), b.stderr())
        shutil.rmtree(reg.parent)
        assert wait_for(lambda: _entry(a) and _entry(b), timeout=12), (a.events()[-6:], b.events()[-6:], a.stderr()[-500:])
        for d in (reg.parent, reg):
            assert stat.S_IMODE(d.stat().st_mode) == 0o700
        assert _held(a) and _held(b), "another cell could take the name"
        assert wait_for(lambda: all((reg / f"{c.proxy_id}.rules").exists() for c in (a, b))), "`mesh deny` waits for it"
        time.sleep(9)   # past the time in which nobody counts as gone
        assert not a.events("peer_gone") and not b.events("peer_gone")
        a.send("bob", "still here")
        assert wait_for(lambda: b.cc.got("still here"))
        # one that starts now finds alice by her new entry and socket
        late = _cell(short_tmp, "carol", impls[1], reg, short_tmp)
        cells.append(late)
        _flows(short_tmp, (a, b), (late, a))
        late.start()
        assert wait_for(lambda: late.mirror("alice"), timeout=20), (late.events()[-8:], a.events()[-8:])
        late.send("alice", "hello, new here")
        assert wait_for(lambda: a.cc.got("hello, new here"))
        a.stop()
        assert a.proc.returncode == 0
        assert not (reg / f"{a.proxy_id}.json").exists() and not (reg / f"{a.proxy_id}.sock").exists()
    finally:
        for c in cells:
            c.close()


def test_a_cell_runs_on_while_the_folder_cant_be_made(short_tmp, impl):
    base = short_tmp / "user"
    reg = base / "a4sx-mesh" / "isl"
    a = _cell(short_tmp, "alice", impl, reg, base)
    try:
        a.start()
        assert wait_for(lambda: _entry(a))
        shutil.rmtree(base)      # as systemd does it: /run/user/<uid> itself, which only the system can make again
        time.sleep(7)
        assert a.proc.poll() is None and not base.exists()
        assert len(a.events("registry_republish")) <= 3, "tried every second"
        base.mkdir(mode=0o700)   # the next login
        assert wait_for(lambda: _entry(a), timeout=12), a.events()[-6:]
        assert stat.S_IMODE(reg.stat().st_mode) == stat.S_IMODE(reg.parent.stat().st_mode) == 0o700
    finally:
        a.close()


def test_a_folder_that_others_can_read_is_refused(short_tmp, impl):
    reg, other = short_tmp / "a4sx-mesh" / "isl", short_tmp / "other"
    a = _cell(short_tmp, "alice", impl, reg, short_tmp)
    try:
        a.start()
        assert wait_for(lambda: _entry(a))
        other.mkdir()
        other.chmod(0o755)
        shutil.rmtree(reg)
        other.rename(reg)
        assert wait_for(lambda: "must be 0o700" in a.stderr(), timeout=12), (a.events()[-6:], a.stderr()[-500:])
        time.sleep(8)
        assert a.proc.poll() is None and list(reg.iterdir()) == []
        assert a.stderr().count("must be 0o700") == 1, "said again and again"
    finally:
        a.close()
