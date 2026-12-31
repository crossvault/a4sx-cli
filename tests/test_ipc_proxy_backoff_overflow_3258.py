"""#3258 (the review, a 511 MB proxy.stderr.log on the Windows VM): `_dial_seq`'s back-off was
`backoff_start_s * 2 ** (n - 1)`. For a peer that never connects n grows without bound, and past about 1024 failures
the float product raises OverflowError inside the `finally`: `self.backoff[iid]` was never written, the dial thread
died with a traceback, and the peer was dialled again at once, with no back-off, in a loop that filled the disk.

Every doubling back-off in ipc_proxy.py now stops doubling at BACKOFF_DOUBLINGS_MAX while its counter keeps counting:
the dial (the bug), the punch, the relay link cap, the mirror and zygote restarts, and the delivery retries."""
from __future__ import annotations

import ast
import pathlib
import sys
import time
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_ipc_proxy_mesh import ipc, nodes, reg  # noqa: E402,F401
from tests.test_ipc_proxy_delivery_queue import _qstub, ipc as dipc  # noqa: E402  (its own module copy)

PEER = "ins_" + "e" * 32
FAILS = 5000          # far past the ~1024 where float * 2**(n-1) overflows


def _failing(a):
    a.peers[PEER] = {"instance_id": PEER, "candidates": []}
    a.dial_record = lambda rec: None          # every step fails: a peer that never connects
    return a


# --- the dial (the bug) -------------------------------------------------------------------------------------------

def test_5000_failed_dials_in_a_row_keep_a_bounded_back_off_and_never_raise(nodes):
    a = _failing(nodes("alice", listen=False, start=False))
    for i in range(FAILS):
        a.dialing.add(PEER)
        a._dial_seq(PEER)                      # an OverflowError here was the dial thread's death (#3258)
    n, until = a.backoff[PEER]
    assert n == FAILS                          # the count goes on
    assert 0 <= until - time.monotonic() <= a.timing["backoff_max_s"]
    assert PEER not in a.dialing


def test_one_failed_dial_at_a_huge_count_writes_its_back_off(nodes):
    a = _failing(nodes("alice", listen=False, start=False))
    a.backoff[PEER] = (10 ** 6, 0.0)
    a.dialing.add(PEER)
    a._dial_seq(PEER)
    n, until = a.backoff[PEER]
    assert n == 10 ** 6 + 1 and 0 <= until - time.monotonic() <= a.timing["backoff_max_s"]
    assert PEER not in a.dialing


# --- the same pattern elsewhere ---------------------------------------------------------------------------------

def test_the_punch_back_off_stays_at_its_cap(nodes):
    a = nodes("alice", listen=False, start=False)
    for _ in range(FAILS):
        a._punch_result(PEER, False)
    n, until = a.punch_backoff[PEER]
    assert n == FAILS and 0 <= until - time.monotonic() <= a.timing["punch_backoff_max_s"]


def test_the_relay_link_cap_back_off_stays_at_its_cap(nodes):
    a = nodes("alice", listen=False, start=False)
    rec = {"instance_id": PEER, "candidates": []}

    def refused(*args, **kw):
        raise ipc.MeshError(ipc.RELAY_LINK_CAP_CODES[0])
    a._relay_ws = refused
    a._relay_fast_retry = lambda *args: None
    a.relay_link_refused = lambda *args: None
    a.relay_limited[PEER] = FAILS
    assert a._relay_dial(rec, PEER, True) is None
    n, until = a.backoff[PEER]
    assert n == FAILS + 1 and 0 <= until - time.monotonic() <= ipc.RELAY_LIMIT_BACKOFF_MAX_S


def _proxy_like():
    return types.SimpleNamespace(mirror_fails={}, zygote=None, zygote_fails=0, events=[],
                                 retry_sync_at=lambda d: None,
                                 event=lambda kind, **kw: None)


def test_the_mirror_and_zygote_back_offs_stay_at_their_cap():
    p = _proxy_like()
    for _ in range(FAILS):
        ipc.Proxy._mirror_backoff(p, "bob", "EMFILE")
        ipc.Proxy._zygote_failed(p)
    most = ipc.ZYGOTE_BACKOFF_MAX_S * 1.5      # the cap times its jitter (0.5 .. 1.5)
    n, until = p.mirror_fails["bob"]
    assert n == FAILS and until - time.monotonic() <= most
    assert p.zygote_fails == FAILS and p.zygote_next - time.monotonic() <= most


def test_a_requeued_message_at_a_huge_try_count_keeps_the_retry_cap(tmp_path):
    p, _said = _qstub(tmp_path)
    p.by_name["bob"] = object()                # back but not ready: the next try is backed off
    sent = int(time.time() * 1000)
    assert p.queue_offline("bob", "I" + "b" * 43, "hello", "M1", front=sent, tries=FAILS)
    item = p.queues["bob"][0]
    assert item["tries"] == FAILS + 1
    assert 0 <= item["next_try"] - time.monotonic() <= dipc.DELIVERY_RETRY_MAX_S


# --- no unbounded doubling is left --------------------------------------------------------------------------------

SRC = pathlib.Path(ipc.__file__).read_text(encoding="utf-8")
#: `2 ** x` whose x is bounded where it is: (the function, the exponent's source)
BOUNDED = {("_replace_briefly", "i"),                   # for i in range(DEDUP_REPLACE_TRIES)
           ("mesh_full_jitter", "min(step - 1, 30)"),   # capped already (as the Go port's fullJitter)
           ("held", "min(k - 1, 9)")}                   # capped already (KEPT_REST_MAX_S)


def test_every_doubling_in_the_proxy_has_a_bounded_exponent():
    """A `2 ** x` / `2.0 ** x` with a variable x is capped by min(..., BACKOFF_DOUBLINGS_MAX), or listed in BOUNDED."""
    tree = ast.parse(SRC)
    loose = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(fn):
            if not (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow)
                    and isinstance(node.left, ast.Constant) and node.left.value == 2
                    and not isinstance(node.right, ast.Constant)):
                continue
            exp = ast.unparse(node.right)
            capped = (isinstance(node.right, ast.Call) and getattr(node.right.func, "id", None) == "min"
                      and "BACKOFF_DOUBLINGS_MAX" in exp)
            if not capped and (fn.name, exp) not in BOUNDED:
                loose.append((fn.name, node.lineno, exp))
    assert loose == []


def test_the_cap_is_past_every_back_off_maximum():
    biggest = max(ipc.ZYGOTE_BACKOFF_MAX_S, ipc.DELIVERY_RETRY_MAX_S, ipc.RELAY_LIMIT_BACKOFF_MAX_S,
                  *(v for k, v in ipc.MESH_TIMING.items() if k.endswith("backoff_max_s")))
    smallest_start = min(0.5, 1.0, 2.0, ipc.RELAY_LIMIT_BACKOFF_S,
                         *(v for k, v in ipc.MESH_TIMING.items() if k.endswith(("backoff_start_s", "backoff_s"))))
    assert smallest_start * 2 ** ipc.BACKOFF_DOUBLINGS_MAX > biggest
