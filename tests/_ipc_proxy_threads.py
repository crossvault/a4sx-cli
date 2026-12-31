"""Stop the endless loops of a cli/ipc_proxy.py Proxy that a test started, and find the ones still running.

The product has no stop for them: `Proxy.shutdown()` ends the process (`os._exit(0)`), and `_supervisor`, `_syncer`,
`watch_harness`, `listen` and the notice socket's `drain` are `while True` loops with no flag. A test that starts one
leaves it running for the rest of the xdist worker: in the 0.823.0 cut ~25 proxies' loops had piled up on one worker
(17 `watch_harness` loops, spinning once a later test patched `time.sleep` to a no-op), and
test_ipc_proxy_grok_slots_2990 timed out under them. `stop_proxy_threads(p)` ends each loop of `p` from the test side,
through the loop's own exits (no product change):

- `_supervisor`: a queued job that raises SystemExit (it catches only Exception);
- `_syncer`: `sync_mirrors` (an instance attribute) raises SystemExit, and the loop is woken;
- `watch_harness`: `harness` (an instance attribute) raises SystemExit when the watch loop asks, None to anyone else;
- `listen` / the notice socket's `drain`: the listening socket is shut down, so the blocked accept() fails; the
  socket is closed afterwards.

`stop_person_hold(h)` does the same for a PersonHold's (or HcPinControl's) `_accept` loop: its own `expire_all()`
sets `stopped` and closes the socket, but close() never wakes the accept() it blocks in (Linux), so the loop lived on;
here the socket is shut down first. `stop_proxy_threads(p)` stops `p.host_hold` and `p.pin_ctl` that way too, and
calls `p.human.stop()` (HcSession's own stop) when there is one.

A loop's SystemExit or OSError on that way out is kept out of threading.excepthook (pytest reports both otherwise).

Then each thread is joined with a bounded timeout. `proxy_loop_threads()` names the loops still alive in this
process; tests/conftest.py fails an ipc_proxy test that leaves one behind.
"""
from __future__ import annotations

import os
import socket
import sys
import threading
from time import monotonic as _monotonic   # bound now: a test may patch time.monotonic

#: the endless loops of a Proxy, by the function each thread runs (its target), as a stack dump names them
PROXY_LOOPS = frozenset({"watch_harness", "_supervisor", "_syncer", "listen", "drain", "registry_loop",
                         "launcher_notices", "_accept", "_sweep_loop"})
# _accept: PersonHold's (and HcPinControl's) socket, and UpdateHook's (§43.5); _sweep_loop: UpdateHook's timer loop
#: frames inside those loops a stack dump shows too (for the message: where it was when it leaked)
PROXY_LOOP_INNER = frozenset({"delivery_tick", "sweep_deliveries", "accept", "queue_drain", "sync_mirrors"})


def _proxy_frames(ident):
    """The frames of thread `ident` that are in cli/ipc_proxy.py (any loaded copy), outermost first."""
    f = sys._current_frames().get(ident)
    out = []
    while f is not None:
        if os.path.basename(f.f_code.co_filename) == "ipc_proxy.py":
            out.append(f)
        f = f.f_back
    out.reverse()
    return out


def _loop_of(t):
    """(the loop's name, the frames) if thread `t` runs one of a Proxy's endless loops, else (None, frames)."""
    frames = _proxy_frames(t.ident) if t.ident is not None else []
    for f in frames:
        if f.f_code.co_name in PROXY_LOOPS:
            return f.f_code.co_name, frames
    return None, frames


def proxy_loop_threads(exclude=()):
    """[(thread, description)] of every alive thread running a Proxy loop, except the threads in `exclude`."""
    skip = set(exclude)
    found = []
    for t in threading.enumerate():
        if t in skip or not t.is_alive():
            continue
        loop, frames = _loop_of(t)
        if loop is None:
            continue
        inner = [f.f_code.co_name for f in frames if f.f_code.co_name != loop]
        found.append((t, f"{t.name}: {loop}" + (f" (in {' > '.join(inner[-3:])})" if inner else "")))
    return found


def _owner(frames, p):
    """True if these frames run a loop of proxy `p`: a method frame whose `self` is p, or the notice socket's
    drain (a closure over the socket only) listening on p's note_sock."""
    for f in frames:
        try:
            loc = f.f_locals
        except Exception:
            continue
        if loc.get("self") is p:
            return True
        if f.f_code.co_name == "drain" and isinstance(loc.get("s"), socket.socket):
            try:
                if loc["s"].getsockname() == getattr(p, "note_sock", None):
                    return True
            except OSError:
                pass
    return False


def _exit(*_a, **_k):
    raise SystemExit(0)


def accept_polls_stopped(h, every_s=0.2):
    """For a test that calls `h.expire_all()` itself (before its teardown): give the hold's listening socket a timeout
    BEFORE `h.start()`, so its `_accept` loop wakes every `every_s` (a timeout is an OSError it already handles) and
    sees `stopped`. Without it expire_all's close() leaves the loop blocked in accept() on a socket no fd names any
    more, which nothing can wake. Returns `h`."""
    h.sock.settimeout(every_s)
    return h


def stop_person_hold(h, timeout=5.0):
    """End the `_accept` loop of PersonHold (or HcPinControl) `h` and join it. Returns the threads still alive."""
    if h is None:
        return []
    mine = []
    for t in threading.enumerate():
        if t.is_alive() and t is not threading.current_thread():
            for f in _proxy_frames(t.ident):
                if f.f_code.co_name == "_accept" and f.f_locals.get("self") is h:
                    mine.append(t)
                    break
    h.stopped = True
    sock = getattr(h, "sock", None)
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)   # the loop's accept() fails, sees `stopped` and returns
        except OSError:
            pass
    end = _monotonic() + timeout
    for t in mine:
        t.join(max(0.0, end - _monotonic()))
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass
    return [t for t in mine if t.is_alive()]


def stop_proxy_threads(p, timeout=5.0):
    """End every endless loop of proxy `p` that runs in this process and join it, and the `_accept` loops of its
    `host_hold` / `pin_ctl`. Each of the three groups (host_hold, pin_ctl, the proxy's own loops) gets up to `timeout`
    s, so a call takes at most about 3 x `timeout`. Returns the threads still alive after that (empty when all
    stopped). Safe to call twice, or on a proxy whose loops never started.
    `registry_loop` and `launcher_notices` are detected by the guard (PROXY_LOOPS) but NOT ended here: no
    test_ipc_proxy* test starts them today; a test that does must stop them itself, or this returns them as alive."""
    left = []
    human = getattr(p, "human", None)
    if human is not None and callable(getattr(human, "stop", None)):
        try:   # HcSession has a stop of its own: its workers end within their 5 s queue wait (not joined here)
            human.stop()
        except Exception:
            pass
    for attr in ("host_hold", "pin_ctl"):
        h = getattr(p, attr, None)
        if h is not None and hasattr(h, "_accept"):
            left += stop_person_hold(h, timeout)
    left += stop_update_hook(getattr(p, "update_hook", None))
    return left + _stop_own_loops(p, timeout)


def stop_update_hook(h):
    """End UpdateHook `h`'s two loops (its own stop(): the socket shut down, the stop Event set, both joined).
    Returns the threads still alive."""
    if h is None or not callable(getattr(h, "stop", None)):
        return []
    try:
        h.stop()
    except Exception:
        pass
    return [t for t in getattr(h, "threads", ()) if t.is_alive()]


def _stop_own_loops(p, timeout):
    mine = []
    for t in threading.enumerate():
        if not t.is_alive() or t is threading.current_thread():
            continue
        loop, frames = _loop_of(t)
        if loop is not None and loop != "_accept" and _owner(frames, p):
            mine.append((t, loop, frames))
    if not mine:
        return []
    socks, stopping = [], {t for t, _, _ in mine}
    prev_hook = threading.excepthook

    def hook(args):   # a loop ends in SystemExit (or OSError: an accept loop whose socket is shut down): that is the
        # stop, not a failure. Python's own excepthook ignores SystemExit; pytest's, set in its place, reports it
        if args.thread in stopping and issubclass(args.exc_type, (SystemExit, OSError)):
            return
        prev_hook(args)
    threading.excepthook = hook
    try:
        for t, loop, frames in mine:
            if loop == "_supervisor":
                p.sup_q.put((_exit, (), threading.Event(), []))
            elif loop == "_syncer":
                p.sync_mirrors = _exit
                p.sync_wanted.set()
            elif loop == "watch_harness":
                def harness(_real=None):
                    if sys._getframe(1).f_code.co_name == "watch_harness":
                        raise SystemExit(0)
                    return None
                p.harness = harness
            elif loop in ("listen", "drain"):
                for f in frames:
                    if f.f_code.co_name == loop:
                        s = f.f_locals.get("srv" if loop == "listen" else "s")
                        if isinstance(s, socket.socket):
                            socks.append(s)
                            try:
                                s.shutdown(socket.SHUT_RDWR)
                            except OSError:
                                pass
        end = _monotonic() + timeout
        if sys.platform == "darwin":   # there shutdown() doesn't wake a blocked accept(), close() does (ECONNABORTED)
            for s in socks:
                try:
                    s.close()
                except OSError:
                    pass
        for t, _, _ in mine:
            t.join(max(0.0, end - _monotonic()))
    finally:
        threading.excepthook = prev_hook
    for s in socks:
        try:
            s.close()
        except OSError:
            pass
    return [t for t, _, _ in mine if t.is_alive()]
