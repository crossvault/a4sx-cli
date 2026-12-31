"""C04 launcher notices (#2080): what `a4sx launch` learns once Claude Code runs reaches the session as an ipc-proxy
notice, cleaned and capped, from the proxy's own notice socket. Conformance plan §3 C04; spec.md A §5.4."""
from __future__ import annotations

import time

from ._proc import NOTICE, wait_for

LABEL = "a4sx launch (proxy notice)"


def _cell(island, impl):
    c = island("alice", impl)
    c.start(notices=True)
    assert wait_for(lambda: c.events("harness"), timeout=10)
    return c


def _launch_notices(c):
    return [f for f in c.cc.frames() if (f[2] or {}).get("from-name") == LABEL]


def test_a_launcher_notice_reaches_the_session_with_its_tag(island, impl):
    c = _cell(island, impl)
    c.notice("the mesh is on after all", key="mesh-up")
    hit = wait_for(lambda: _launch_notices(c))
    assert hit, c.events()[-10:]
    pp, fr, attrs, body = hit[0]
    assert body.startswith(f"{NOTICE} the mesh is on after all\n[a4sx msg ") and body.endswith("]")
    assert attrs["from-mode"] == "prompting" and attrs["from"].startswith("uds:")
    ev = wait_for(lambda: c.events("launcher_notice"))
    assert ev and ev[0]["key"] == "mesh-up" and ev[0]["nid"].startswith("launch-")


def test_non_printables_are_replaced_and_the_text_is_capped(island, impl):
    c = _cell(island, impl)
    c.notice("bell\x07tab\tok\nline two", key="k e*y!")
    c.notice("x" * 1600, key="")
    hit = wait_for(lambda: len(_launch_notices(c)) == 2 and _launch_notices(c))
    assert hit
    bodies = sorted((f[3] for f in hit), key=len)
    assert bodies[0].startswith(f"{NOTICE} bell�tab�ok\nline two\n[a4sx msg ")
    assert bodies[1].startswith(f"{NOTICE} {'x' * 1500}\n[a4sx msg ")
    keys = [e["key"] for e in c.events("launcher_notice")]
    assert sorted(keys) == ["key", "launcher"]               # [-_.a-z0-9] only; nothing left: "launcher"


def test_at_most_twenty_notices_per_run(island, impl):
    c = _cell(island, impl)
    for i in range(25):
        c.notice(f"notice {i}")
    assert wait_for(lambda: len(_launch_notices(c)) == 20, timeout=30)
    time.sleep(1.0)
    assert len(_launch_notices(c)) == 20


def test_lines_that_are_not_notices_are_skipped(island, impl):
    c = _cell(island, impl)
    import os
    os.write(c.notice_w, b"not json\n[1, 2]\n" + b'{"key": "k"}\n' + b'{"text": 5}\n')
    c.notice("the real one")
    hit = wait_for(lambda: _launch_notices(c))
    assert hit and "the real one" in hit[0][3]
    time.sleep(0.5)
    assert len(_launch_notices(c)) == 1
