"""A frozen copy of develop's MeshWarmGate (origin/develop, cli/ipc_proxy.py, from the comment above
MESH_RETRY_AFTER_MIN_S up to _MESH_WARM_LAZY_LOCK), the baseline the registry-outage tests compare the branch's gate
against: for any sequence of registry answers it must never probe more than this (fix/ipc-reconnect-pacing, delta
reviews D1, E1, F1). Verbatim between the markers; test_ipc_proxy_registry_outage pins its sha256. Not a test module
(no test_ prefix) and not under cli/, so no second definition there."""
import random
import re
import threading
import time

# ---- develop, verbatim ------------------------------------------------------------------------------------
#: A registry that answers `503 warming` (it is starting up) says when to come back in Retry-After: seconds or an
#: HTTP date, taken within these bounds. Without one the proxy backs off on its own (MeshWarmGate).
MESH_RETRY_AFTER_MIN_S, MESH_RETRY_AFTER_MAX_S = 1.0, 300.0
#: a server's Retry-After is stretched by a random factor in this range, so cells don't all come back at one instant
MESH_RETRY_AFTER_JITTER = (1.0, 1.5)


def mesh_retry_after(v, now=None):
    """A Retry-After value (RFC 9110 §10.2.3: delay-seconds or an HTTP date; a number from an answer's
    details.retry_after_s too) as seconds within MESH_RETRY_AFTER_MIN_S..MESH_RETRY_AFTER_MAX_S, else None. A
    negative delay is no delay-seconds (None, as text or as a number); a date in the past is the minimum."""
    if isinstance(v, bool) or v is None:
        return None
    s = None
    if isinstance(v, (int, float)):
        s = float(v) if v >= 0 else None
    elif isinstance(v, str) and len(v) <= 64:
        t = v.strip()
        if re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]{1,6})?", t):
            s = float(t)
        elif t and not t.startswith("-"):
            import email.utils
            try:
                d = email.utils.parsedate_to_datetime(t)
            except (TypeError, ValueError, IndexError, OverflowError):
                d = None
            if d is not None:
                if d.tzinfo is None:   # an HTTP date is always GMT
                    import datetime as _dt
                    d = d.replace(tzinfo=_dt.timezone.utc)
                s = max(0.0, d.timestamp() - (time.time() if now is None else now))
    if s is None or s != s:   # NaN
        return None
    return min(MESH_RETRY_AFTER_MAX_S, max(MESH_RETRY_AFTER_MIN_S, s))


class MeshWarmGate:
    """One backoff per proxy for a registry that is starting up, shared by every registry call (the mint, the
    revocation and peer polls, the record publish, link tokens, rendezvous and its echo probe, the relay listen and
    dials), so the loops never each retry on their own. It closes on a `503 warming`, on a 503 without the JSON
    envelope (a maintenance page in front of the registry) and on a 502 / 504 (the registry process is down or hung)
    — never on any other refusal, which is that one call's error with its own retry (a relay `503
    limit_check_unavailable` concerns one peer). Closed: no call goes out until its Retry-After (1..300 s, stretched
    by MESH_RETRY_AFTER_JITTER) has passed, or without one a full-jitter backoff (random 0..min(max_s, start_s *
    2^n), n counted once per closing, not per answer in flight). Then ONE call goes out as the probe while the
    others still wait. A success, or a JSON refusal other than those, opens it for all; no answer at all (status 0)
    or one without the envelope (a 403 from a server that can't send a denial body) says nothing either way. Never
    sleeps: a call refused here raises at once and its loop waits `remaining()`. `last` / `last_at`: what the last
    answer said ("warming", "down", "ok", "unreachable") and when (wall clock), for the diagnose."""

    def __init__(self, start_s=1.0, max_s=30.0, clock=None, rand=None):
        self.start_s, self.max_s = float(start_s), float(max_s)
        self.clock, self.rand = clock or time.monotonic, rand or random.uniform
        self.lock = threading.Lock()
        self.fails, self.until, self.probing, self.probe_at = 0, 0.0, False, 0.0
        self.last_wait, self.last, self.last_at = None, None, None
        self.opened_at = None   # `clock` when it last opened after being closed (the registry was starting up)

    def _held(self, now):
        return now < self.until or (self.probing and now - self.probe_at < self.max_s + 60)

    def admit(self):
        """May a registry call go out now? While closed, only the one probe after the wait."""
        with self.lock:
            if not self.fails:
                return True
            now = self.clock()
            # a probe that never reported back (a thread that died with it) doesn't hold the others forever
            if self._held(now):
                return False
            self.probing, self.probe_at = True, now
            return True

    def waiting(self):
        """True while no call may go out (the wait, or another call's probe in flight); never takes the probe."""
        with self.lock:
            return bool(self.fails) and self._held(self.clock())

    def warming(self, retry_after=None, why="warming"):
        """A warming (or down) answer: closed for its Retry-After (stretched, clamped), or the next full-jitter step.
        Answers that come back while it is already closed (calls in flight when it closed) don't add a step."""
        with self.lock:
            now = self.clock()
            if not (self.fails and now < self.until):
                self.fails += 1
            if retry_after is not None:
                wait = float(retry_after) * self.rand(*MESH_RETRY_AFTER_JITTER)
                wait = min(MESH_RETRY_AFTER_MAX_S, max(MESH_RETRY_AFTER_MIN_S, wait))
            else:
                wait = self.rand(0.0, min(self.max_s, self.start_s * 2 ** min(self.fails - 1, 30)))
            self.until = max(self.until, now + wait)
            self.probing, self.last_wait = False, wait
            self.last, self.last_at = why, time.time()
            return wait

    def ok(self):
        """The registry answered: it is up, every call goes again."""
        with self.lock:
            if self.fails:
                self.opened_at = self.clock()
            self.fails, self.until, self.probing, self.last_wait = 0, 0.0, False, None
            self.last, self.last_at = "ok", time.time()

    def done(self, last=None):
        """An answer that says nothing about warming (none at all, or one call's own refusal): the next call may
        probe again; the gate stays as it is."""
        with self.lock:
            self.probing = False
            if last is not None:
                self.last, self.last_at = last, time.time()

    def active(self):
        return self.fails > 0

    def recent(self, within):
        """Closed now, or opened again less than `within` seconds ago: the registry was (just) starting up."""
        with self.lock:
            return self.fails > 0 or (self.opened_at is not None and self.clock() - self.opened_at < within)

    def remaining(self):
        with self.lock:
            return max(0.0, self.until - self.clock()) if self.fails else 0.0

    def note(self, status, code, retry_after=None, envelope=True):
        """Feed one registry answer into the gate: `status` 0 = none, `code` the error code (None for a success),
        `envelope` whether it came with the JSON error envelope. True when it closed the gate."""
        if (status == 503 and (code == "warming" or not envelope)) or status in (502, 504):
            self.warming(retry_after, why="warming" if status == 503 else "down")
            return True
        if status == 0:
            self.done("unreachable")
        elif 200 <= status < 300 or status == 101 or (envelope and status != 503):
            self.ok()
        else:   # one call's own 503 (its own retry), or an answer without the envelope: no news
            self.done()
        return False
# ---- end of the verbatim copy ---------------------------------------------------------------------------------------
