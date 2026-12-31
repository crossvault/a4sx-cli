"""ipc-proxy at scale, unit level: link reconcile (B1), route cleanup per link (B2), links only where flows
exist, the flow index, the flows size cap, the dedup log, block-reserved seqs and the rate limit config.
No proxy process, socket listener or mirror is started, so these run anywhere."""
import importlib.util, json, os, queue, socket, subprocess, sys, threading, time
from pathlib import Path

import pytest
from tests._builders import load_python_module
from tests._ipc_proxy_threads import stop_proxy_threads

ROOT = Path(__file__).resolve().parents[1]
ipc = load_python_module(ROOT / "cli" / "ipc_proxy.py", "ipc_proxy_scale", cache=False)

ME = "I" + "m" * 43
PEER = "I" + "p" * 43
OTHER = "I" + "o" * 43


class Stub:
    """Just enough of a Proxy for the methods under test."""


_STUBS = []   # every stub proxy of the running test: its supervisor loop (some tests start one) is stopped after it


@pytest.fixture(autouse=True)
def _stop_stub_loops():
    yield
    while _STUBS:
        left = stop_proxy_threads(_STUBS.pop())
        assert not left, f"stub proxy loops still running: {[t.name for t in left]}"


def stub(tmp, flows=None):
    p = object.__new__(ipc.Proxy)
    _STUBS.append(p)
    p.id, p.aid, p.agent, p.island = ipc.proxy_id_of(ME), ME, "me", "isl"
    p.lock, p.log_lock, p.log_fh = threading.RLock(), threading.Lock(), None
    p.state = str(tmp)
    p.events = []
    p.event = lambda kind, **kw: p.events.append((kind, kw))
    p.links, p.dialing, p.routes, p.by_name, p.mirrors = {}, set(), {}, {}, {}
    p.conf, p.rate = {}, ipc.rate_conf(None)
    p.harness_present = False
    p.sync_mirrors = lambda: None
    p.seq_lock, p.seq_next, p.seq_hi = threading.Lock(), 0, -1
    p.sync_lock, p.sync_again, p.sync_wanted, p.sync_retry_at = threading.Lock(), False, threading.Event(), None
    p.zygote, p.zygote_fails, p.zygote_next = None, 0, 0.0
    p.mirror_fails, p.drain_queued, p.windows, p._flows_polled_at = {}, False, {}, float("-inf")
    p.pending_notices = []
    p.mdeliv, p.mdeliv_rid = {}, 0   # deliveries waiting on a mirror (__init__ sets them; _mirror_gone reads them)
    p.sup_abandon_lock = threading.Lock()
    p.sessions, p.sockdir = str(Path(tmp) / "sessions"), str(Path(tmp) / "socks")
    path = Path(tmp) / "flows.json"
    write(path, flows or [])
    p.flows = ipc.FlowSource(p, path=str(path))
    return p


def write(path, flows, rev=1):
    tmp = str(path) + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"version": 1, "rev": rev, "flows": flows}, f)
    os.replace(tmp, path)


def fl(a, b, direction="one-way", replies="none", **kw):
    return {"from_aid": a, "to_aid": b, "direction": direction, "replies": replies, **kw}


@pytest.fixture
def tmp(short_tmp_dir):
    return str(short_tmp_dir)   # short (AF_UNIX paths), removed at teardown


class FakeLink:
    def __init__(self, entry):
        self.entry, self.alive, self.unwanted_since, self.closed = entry, True, None, False

    def close(self):
        self.closed, self.alive = True, False


def entry(aid, pid=4242):
    return {"proxy_id": ipc.proxy_id_of(aid), "aid": aid, "pid": pid}


# ---------------------------------------------------------------- B1

def test_b1_a_link_accepted_after_the_snapshot_is_not_closed(tmp):
    p = stub(tmp, [fl(ME, PEER, "both")])
    e = entry(PEER)
    link = FakeLink(e)
    p.links[e["proxy_id"]] = link

    class Reg:
        def read(self, pid_):
            return e                 # the entry exists now; it was published after the scan snapshot
    p.reg = Reg()
    p.reconcile_links({})            # an old snapshot without the peer
    assert not link.closed and not [k for k, _ in p.events if k == "peer_gone"]


def test_b1_a_peer_that_is_really_gone_loses_its_link(tmp):
    p = stub(tmp, [fl(ME, PEER, "both")])
    e = entry(PEER)
    link = FakeLink(e)
    p.links[e["proxy_id"]] = link

    class Reg:
        def read(self, pid_):
            return None
    p.reg = Reg()
    p.reconcile_links({})
    assert link.closed and [k for k, _ in p.events if k == "peer_gone"]


def test_b1_a_restarted_peer_with_another_pid_loses_the_old_link(tmp):
    p = stub(tmp, [fl(ME, PEER, "both")])
    link = FakeLink(entry(PEER, pid=1))

    class Reg:
        def read(self, pid_):
            return entry(PEER, pid=2)
    p.reg = Reg()
    p.links[ipc.proxy_id_of(PEER)] = link
    p.reconcile_links({})
    assert link.closed


# ---------------------------------------------------------------- B2

def test_b2_closing_an_old_link_keeps_the_routes_its_replacement_announced(tmp):
    p = stub(tmp, [fl(ME, PEER, "both")])
    peer = ipc.proxy_id_of(PEER)
    a, b = socket.socketpair()
    old = ipc.Link(p, peer, a)
    new = object()
    p.routes = {PEER: {"name": "peer", "origin": peer, "slots": {"s1": {"launch": "L2", "seq": 9, "epoch": 1}},
                       "link": new},
                OTHER: {"name": "other", "origin": peer, "slots": {"s1": {"launch": "L1", "seq": 1, "epoch": 1}},
                        "link": old}}
    p.by_name = {"peer": PEER, "other": OTHER}
    b.close()                        # the old link's peer end goes away
    p._link_reader(old)
    assert PEER in p.routes and p.by_name.get("peer") == PEER        # re-announced on the new link: kept
    assert OTHER not in p.routes and "other" not in p.by_name        # learned on the old link only: dropped


# ---------------------------------------------------------------- links only where flows exist

def test_want_link_needs_a_live_flow_in_either_direction(tmp):
    p = stub(tmp, [fl(PEER, ME)])
    assert p.want_link(PEER) and not p.want_link(OTHER)
    write(Path(tmp) / "flows.json", [fl(ME, "*")], rev=2)
    p.flows.poll(force=True)
    assert p.want_link(PEER) and p.want_link(OTHER)
    write(Path(tmp) / "flows.json", [fl("*", OTHER)], rev=3)   # anyone -> other: nothing between me and peer
    p.flows.poll(force=True)
    assert not p.want_link(PEER) and p.want_link(OTHER)
    write(Path(tmp) / "flows.json", [fl(ME, PEER, expires="2001-01-01T00:00:00Z")], rev=4)
    p.flows.poll(force=True)
    assert not p.want_link(PEER)


def test_reconcile_dials_only_peers_with_a_flow_and_closes_unneeded_links_after_the_linger(tmp, monkeypatch):
    p = stub(tmp, [fl(ME, PEER)])
    dialed = []
    p.dial_entry = lambda e: dialed.append(e["aid"])
    started = []
    monkeypatch.setattr(ipc.threading, "Thread", lambda target, args, daemon: type(
        "T", (), {"start": lambda self: (started.append(1), target(*args))})())
    lo = "I" + "z" * 43                                               # proxy ids sort above ours: we dial them
    write(Path(tmp) / "flows.json", [fl(ME, lo)], rev=2)
    p.flows.poll(force=True)
    p.id = "p-0000000000"
    live = {ipc.proxy_id_of(lo): entry(lo), ipc.proxy_id_of(OTHER): entry(OTHER)}

    class Reg:
        def read(self, pid_):
            return live.get(pid_)
    p.reg = Reg()
    p.reconcile_links(live)
    assert dialed == [lo]
    link = FakeLink(entry(OTHER))
    p.links[ipc.proxy_id_of(OTHER)] = link                           # a link no flow needs
    p.reconcile_links(live)
    assert not link.closed and link.unwanted_since is not None       # lingers first
    link.unwanted_since -= ipc.LINK_LINGER_S + 1
    p.reconcile_links(live)
    assert link.closed and [k for k, _ in p.events if k == "link_unneeded"]


def test_flow_lookup_matches_the_old_linear_scan(tmp):
    flows = [fl(ME, PEER), fl(PEER, OTHER, "both"), fl(OTHER, ME, replies="allowed"), fl("*", PEER),
             fl(PEER, "*", "both")]
    p = stub(tmp, flows)
    p.by_name = {"peer": PEER, "other": OTHER}
    p.tenant_deny = lambda a, b: False

    def linear(src, dst):
        s, d = p.who(src), p.who(dst)
        live = p.flows.live()
        for f in live:
            if (ipc._side(f, "from", s) and ipc._side(f, "to", d)) or (
                    f["direction"] == "both" and ipc._side(f, "from", d) and ipc._side(f, "to", s)):
                return "direct"
        for f in live:
            if f["direction"] == "one-way" and f["replies"] == "allowed" and ipc._side(f, "from", d) and ipc._side(f, "to", s):
                return "reply"
        return None
    names = ["me", "peer", "other", "nobody"]
    for s in names:
        for d in names:
            assert p.flow(s, d) == linear(s, d), (s, d)


# ---------------------------------------------------------------- flows file

def test_flows_file_over_the_cap_is_deny_all_and_logged_as_an_error(tmp, monkeypatch):
    p = stub(tmp, [fl(ME, PEER)])
    assert p.want_link(PEER)
    monkeypatch.setattr(ipc, "MAX_FLOWS_BYTES", 200)
    write(Path(tmp) / "flows.json", [fl(ME, PEER, note="x" * 300)], rev=2)
    p.flows.poll()
    assert p.flows.state == "too_big" and not p.want_link(PEER)
    ev = [kw for k, kw in p.events if k == "flows" and kw["state"] == "too_big"]
    assert ev and ev[-1]["level"] == "error"


def settle(p, path):
    """`path` as if last written 10 s ago, and read: from then on its stat stands for its content (stat_settled)."""
    old = time.time_ns() - 10 * 10 ** 9
    os.utime(path, ns=(old, old))
    p.flows.poll()


def test_flows_poll_sees_a_size_change_at_once_and_skips_an_unchanged_file(tmp, monkeypatch):
    p = stub(tmp, [fl(ME, PEER)])
    settle(p, Path(tmp) / "flows.json")
    reads = []
    real_open = open
    monkeypatch.setattr("builtins.open", lambda f, *a, **k: (reads.append(f), real_open(f, *a, **k))[1])
    for _ in range(50):
        p.flows.poll()
    assert not [r for r in reads if str(r).endswith("flows.json")]   # a stat each time, no re-read
    write(Path(tmp) / "flows.json", [], rev=2)
    assert p.flows.poll() is True and not p.want_link(PEER)


def test_bad_flows_notice_goes_to_the_harness_once_per_bad_state(tmp):
    p = stub(tmp, [])
    sent = []
    p.deliver = lambda label, sock, mode, text, mid, **kw: (sent.append((label, text)), True)[1]
    p.note_sock, p.harness_present, p.flows_bad_noticed = "/x/1-abc.sock", True, None
    p.flows.state = "invalid"
    p._flows_state_notice()
    p._flows_state_notice()
    assert len(sent) == 1 and sent[0][0] == "a4sx mesh (proxy notice)" and "not a valid" in sent[0][1]
    p.flows.state = "ok"
    p._flows_state_notice()
    p.flows.state = "too_big"
    p._flows_state_notice()
    assert len(sent) == 2 and "MiB limit" in sent[1][1]


# ---------------------------------------------------------------- dedup log, seq, rate

def test_dedup_log_survives_a_restart_and_honours_removals(tmp):
    d = ipc.Dedup(tmp)
    assert d.add("m1") and d.add("m2") and not d.add("m1")
    d.remove("m2")
    d.tick()
    again = ipc.Dedup(tmp)                       # a restart: no fsync forced, the lines are in the file
    assert "m1" in again and "m2" not in again and not again.add("m1") and again.add("m2")


def test_dedup_reads_the_old_json_file_and_expires_old_ids(tmp):
    now = time.time()
    (Path(tmp) / "dedup.json").write_text(json.dumps({"old": now - ipc.DEDUP_WINDOW_S - 5, "new": now}))
    d = ipc.Dedup(tmp)
    assert "new" in d and "old" not in d


def test_dedup_log_is_compacted(tmp, monkeypatch):
    d = ipc.Dedup(tmp)
    for i in range(3000):
        d.add(f"m{i}")
        d.remove(f"m{i}")
    lines = (Path(tmp) / "dedup.log").read_text().splitlines()
    assert len(lines) < 2 * 1024 + 10


def test_seq_is_monotonic_across_restarts_and_writes_once_per_block(tmp):
    p = stub(tmp)
    seqs = [p.next_seq() for _ in range(ipc.SEQ_BLOCK + 5)]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
    q = stub(tmp)                                # restart: starts above everything already handed out
    assert q.next_seq() > seqs[-1]
    assert int((Path(tmp) / "seq").read_text()) >= seqs[-1]


def test_rate_conf_defaults_and_bounds():
    assert ipc.rate_conf(None) == ipc.RATE_DEFAULT == {"burst": 10, "per_min": 60, "total_burst": 20,
                                                       "total_per_min": 120}
    d = ipc.RATE_DEFAULT
    assert d["burst"] < d["total_burst"] and d["per_min"] < d["total_per_min"]   # one peer can't use it all
    assert ipc.rate_conf({"burst": 7})["burst"] == 7 and ipc.rate_conf({"total_per_min": 900})["total_per_min"] == 900
    for bad in ({"burst": 0}, {"per_min": 60001}, {"burst": True}, {"burst": "5"}, {"other": 1}, "x",
                {"total_burst": 0}, {"total_per_min": 60001}):
        with pytest.raises(SystemExit) as e:
            ipc.rate_conf(bad)
        assert e.value.code == ipc.EXIT_CONFIG


def test_bucket_allows_the_burst_then_refills():
    b = ipc.Bucket(3, 60)
    assert [b.take() for _ in range(4)] == [True, True, True, False]
    b.t -= 1.0                                   # one second later: one token back at 60/min
    assert b.take() and not b.take()


# ---------------------------------------------------------------- zygote: a slow request is not a dead zygote

class FakeZygote:
    """Speaks the zygote protocol (SEQPACKET, rid, SCM_RIGHTS) from a thread; each 'mirror' is a socket end
    that has already written its ready line."""

    def __init__(self, delay_first=0.0):
        self.ours, self.theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.killed, self.requests, self.delay_first, self.keep = False, [], delay_first, []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def poll(self):
        return 0 if self.killed else None

    def kill(self):
        self.killed = True

    def close(self):
        """The test is done: every mirror end and the control pair (a 120-mirror test held 240+ fds otherwise)."""
        self.killed = True
        try:
            self.ours.close()            # first: serve()'s recv() then reads EOF and returns (#2402 review nit A:
        except OSError:                  # closing `theirs` under that recv() raised EBADF in the thread)
            pass
        self.thread.join(5)
        for s_ in self.keep + [self.theirs]:
            try:
                s_.close()
            except OSError:
                pass

    def serve(self):
        n = 0
        while True:
            raw = self.theirs.recv(65536)
            if not raw:
                return
            req = json.loads(raw)
            if req.get("op") == "ping":
                self.theirs.send(json.dumps({"rid": req["rid"], "pong": True}).encode())
                continue
            n += 1
            self.requests.append(req["name"])
            if n == 1 and self.delay_first:
                time.sleep(self.delay_first)
            a, b = socket.socketpair()
            pid = 100000 + n
            b.sendall(json.dumps({"ready": True, "pid": pid, "sock": f"/x/{pid}.sock"}).encode() + b"\n")
            self.keep.append(b)
            socket.send_fds(self.theirs, [json.dumps({"rid": req["rid"], "pid": pid}).encode()], [a.fileno()])
            a.close()


def zyg_stub(tmp, fz):
    p = stub(tmp)
    p.zygote = (fz, fz.ours)
    p.from_harness = lambda *a: None
    p.sup_q = queue.Queue()
    p.sup_thread = threading.Thread(target=p._supervisor, daemon=True)
    p.sup_thread.start()
    return p


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX zygote uses AF_UNIX SOCK_SEQPACKET and SCM_RIGHTS")
def test_a_slow_zygote_request_is_retried_and_drops_no_other_mirror(tmp, monkeypatch):
    monkeypatch.setattr(ipc, "ZYGOTE_TIMEOUT_S", 0.3)
    monkeypatch.setattr(ipc, "ZYGOTE_PING_S", 3.0)
    fz = FakeZygote()
    p = zyg_stub(tmp, fz)
    first = p.ensure_mirror("bob")
    assert first and not fz.killed
    fz2 = FakeZygote(delay_first=0.8)            # a zygote whose next answer is late
    p.zygote = (fz2, fz2.ours)
    m = p.ensure_mirror("carol")
    assert m and m["pid"] == 100002                 # the retried request, not the late one
    assert not fz2.killed and p.zygote[0] is fz2    # still the same zygote
    assert p.mirrors["bob"] is first                # the other mirror is untouched
    evs = [k for k, _ in p.events]
    assert "zygote_error" in evs and "zygote_down" not in evs
    assert wait_until(lambda: "zygote_stale_reply" in [k for k, _ in p.events])


def wait_until(fn, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.05)
    return False


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX zygote uses AF_UNIX SOCK_SEQPACKET and SCM_RIGHTS")
def test_a_dead_zygote_is_replaced_after_a_backoff(tmp, monkeypatch):
    fz = FakeZygote()
    p = zyg_stub(tmp, fz)
    fz.kill()                                        # it died
    started = []
    p._start_zygote = lambda: started.append(1)
    assert p.ensure_mirror("bob") is None            # not restarted at once ...
    assert not started and p.zygote is None and p.zygote_fails == 1 and p.zygote_next > time.monotonic()
    assert p.sync_retry_at is not None               # ... a resync is scheduled for when the backoff ends


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX zygote uses AF_UNIX SOCK_SEQPACKET and SCM_RIGHTS")
def test_a_widening_to_120_peers_converges_in_a_few_passes(tmp, monkeypatch):
    fz = FakeZygote()
    p = zyg_stub(tmp, fz)
    del p.sync_mirrors                               # stub() replaces it with a no-op; this test needs the real one
    names = [f"peer{i:03d}" for i in range(120)]
    p.by_name = {n: f"I{n}" for n in names}
    p.want_mirror = lambda n: True
    passes = []
    real = p._sync_mirrors_once
    p._sync_mirrors_once = lambda: (passes.append(1), real())[1]
    before = threading.active_count()
    ts = [threading.Thread(daemon=True, target=p.sync_mirrors) for _ in range(150)]   # e.g. 150 mirror_lost events at once
    try:
        for t in ts:
            t.start()
        for t in ts:
            t.join(60)
        assert not any(t.is_alive() for t in ts)
        assert set(p.mirrors) == set(names) and len(fz.requests) == 120     # each mirror asked for exactly once
        assert len(passes) <= 3                                            # coalesced, not one pass per caller
        assert threading.active_count() - before <= 120 + 5                # one reader per mirror, no sync threads
    finally:
        p.want_mirror = lambda n: False          # the readers see EOF next: nothing may ask for a mirror again
        handles = [m["proc"] for m in list(p.mirrors.values())]   # before: each reader drops its entry at EOF
        fz.close()
        for h in handles:                        # #2402 review nit B: the proxy's ends too, once each reader is done
            if h.wait(5):
                for f in (h.rfile, h.chan):
                    try:
                        f.close()
                    except OSError:
                        pass


def test_request_sync_is_one_flag_not_a_thread(tmp):
    p = stub(tmp)
    before = threading.active_count()
    for _ in range(500):
        p.request_sync()
    assert p.sync_wanted.is_set() and threading.active_count() == before


# ---------------------------------------------------------------- dedup migration, log rotation

def test_old_dedup_json_is_removed_after_migration(tmp):
    (Path(tmp) / "dedup.json").write_text(json.dumps({"kept": time.time()}))
    d = ipc.Dedup(tmp)
    assert "kept" in d and not (Path(tmp) / "dedup.json").exists()
    assert "kept" in ipc.Dedup(tmp)                 # and it survives the next start from dedup.log alone


def test_proxy_log_rotates_at_the_size_limit_and_stays_private(tmp, monkeypatch):
    monkeypatch.setattr(ipc, "PROXY_LOG_MAX", 2000)
    p = object.__new__(ipc.Proxy)
    p.id, p.state = "p-test000000", str(tmp)
    p.log_lock, p.log_fh, p.log_size = threading.Lock(), None, 0
    log = Path(tmp) / "proxy.log"
    log.write_text("")
    os.chmod(log, 0o644)                             # left by an older version
    for i in range(100):
        p.event("x", i=i)
    assert (Path(tmp) / "proxy.log.1").exists() and log.stat().st_size < 2000
    if sys.platform != "win32":
        assert oct(log.stat().st_mode & 0o777) == "0o600"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows forbids renaming an open file without FILE_SHARE_DELETE")
def test_rotation_leaves_a_replaced_log_file_alone(tmp, monkeypatch):
    monkeypatch.setattr(ipc, "PROXY_LOG_MAX", 500)
    p = object.__new__(ipc.Proxy)
    p.id, p.state = "p-test000000", str(tmp)
    p.log_lock, p.log_fh, p.log_size = threading.Lock(), None, 0
    p.event("first")
    log = Path(tmp) / "proxy.log"
    os.rename(log, Path(tmp) / "moved.log")
    log.write_text("someone else's file\n")
    for i in range(30):
        p.event("x", i=i)
    assert not (Path(tmp) / "proxy.log.1").exists() or "someone else" not in (Path(tmp) / "proxy.log.1").read_text()


def test_a_slow_mirror_request_is_logged_as_blocking_the_supervisor(tmp, monkeypatch):
    p = stub(tmp)
    monkeypatch.setattr(ipc, "SUPERVISOR_SLOW_S", 0.05)
    p._ensure_mirror_once = lambda name: (time.sleep(0.1), None)[1]
    assert p._ensure_mirror("bob") is None
    ev = [kw for k, kw in p.events if k == "supervisor_blocked"]
    assert ev and ev[0]["name"] == "bob" and ev[0]["seconds"] >= 0.05


def test_rate_bucket_survives_a_wall_clock_step_back(monkeypatch):
    b = ipc.Bucket(1, 60)
    assert b.take() and not b.take()
    real = time.time
    monkeypatch.setattr(ipc.time, "time", lambda: real() - 3600)   # NTP steps the clock back an hour
    b.t -= 1.1                                                       # 1.1 s have passed on the monotonic clock
    assert b.take()                                                  # refilled; not refused for an hour


class NoPidZygote(FakeZygote):
    """Answers every mirror request with an error *and* an fd (a broken or hostile zygote)."""

    def serve(self):
        while True:
            raw = self.theirs.recv(65536)
            if not raw:
                return
            req = json.loads(raw)
            if req.get("op") == "ping":
                self.theirs.send(json.dumps({"rid": req["rid"], "pong": True}).encode())
                continue
            a, b = socket.socketpair()
            self.keep.append(b)
            socket.send_fds(self.theirs, [json.dumps({"rid": req["rid"], "error": "x"}).encode()], [a.fileno()])
            a.close()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX zygote uses AF_UNIX SOCK_SEQPACKET and SCM_RIGHTS")
def test_an_fd_that_arrives_without_a_pid_is_closed(tmp, monkeypatch):
    monkeypatch.setattr(ipc, "ZYGOTE_TIMEOUT_S", 1.0)
    fz = NoPidZygote()
    p = zyg_stub(tmp, fz)
    assert p.ensure_mirror("bob") is None and not p.mirrors
    assert len(fz.keep) == 2 and not fz.killed                       # tried twice; the zygote itself is fine
    for b in fz.keep:                                                # our end of each was closed: EOF here
        b.settimeout(2)
        assert b.recv(10) == b""


def _zygote_with(patch):
    """A real zygote process (no fork happens: `patch` replaces the failing call) and our control end."""
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    code = (f"import importlib.util,sys; s=importlib.util.spec_from_file_location('z', {str(ROOT / 'cli' / 'ipc_proxy.py')!r}); "
            f"m=importlib.util.module_from_spec(s); s.loader.exec_module(m); {patch}; m.zygote_main(sys.argv[1])")
    proc = subprocess.Popen([sys.executable, "-c", code, str(theirs.fileno())], pass_fds=[theirs.fileno()])
    theirs.close()
    ours.settimeout(10)
    return proc, ours


def _ask(ctl, req):
    ctl.send(json.dumps(req).encode())
    msg, fds, _, _ = socket.recv_fds(ctl, 65536, 1)
    return json.loads(msg), fds


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX zygote uses AF_UNIX SOCK_SEQPACKET and SCM_RIGHTS")
def test_zygote_answers_bad_requests_with_their_request_id():
    proc, ctl = _zygote_with("pass")
    try:
        r, fds = _ask(ctl, {"rid": "r1", "name": "Not A Name", "sessions": "/x", "sockdir": "/y"})
        assert r == {"rid": "r1", "error": "bad request"} and not fds
        r, _ = _ask(ctl, {"rid": "r2", "op": "ping"})
        assert r == {"rid": "r2", "pong": True}                     # still serving
    finally:
        ctl.close()
        proc.wait(10)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX zygote uses AF_UNIX SOCK_SEQPACKET and SCM_RIGHTS")
@pytest.mark.parametrize("patch,what", [
    ("import os; os.fork = lambda: (_ for _ in ()).throw(OSError(11, 'Resource temporarily unavailable'))", "fork"),
    ("import socket; socket.socketpair = lambda *a: (_ for _ in ()).throw(OSError(24, 'Too many open files'))",
     "socketpair")])
def test_zygote_reports_a_failed_fork_or_socketpair_and_keeps_serving(patch, what):
    proc, ctl = _zygote_with(patch)
    try:
        r, fds = _ask(ctl, {"rid": "r1", "name": "bob", "sessions": "/x", "sockdir": "/y"})
        assert r["rid"] == "r1" and r["error"].startswith(what) and not fds
        r, _ = _ask(ctl, {"rid": "r2", "op": "ping"})
        assert r == {"rid": "r2", "pong": True} and proc.poll() is None
    finally:
        ctl.close()
        proc.wait(10)


# ---------------------------------------------------------------- clocks, zygote hardening (follow-up to #1557)

class FakeClock:
    """A monotonic clock we move by hand, and a wall clock that NTP steps back an hour."""

    def __init__(self, monkeypatch):
        self.mono = 1000.0
        real = time.time
        monkeypatch.setattr(ipc.time, "monotonic", lambda: self.mono)
        self.step_back = lambda: monkeypatch.setattr(ipc.time, "time", lambda: real() - 3600)


def test_a_revoked_flow_is_enforced_after_a_wall_clock_step_back(tmp, monkeypatch):
    p = stub(tmp, [fl(ME, PEER, "both")])
    p.by_name["bob"] = PEER
    clock = FakeClock(monkeypatch)
    assert p.flows_due() and not p.flows_due()          # polled now; the next poll is FLOW_POLL_S away
    assert p.may_send("me", "bob", False)
    clock.step_back()
    write(Path(tmp) / "flows.json", [], rev=2)          # the owner revokes the flow
    clock.mono += ipc.FLOW_POLL_S
    assert p.flows_due()                                # still due: the step back does not pause the poll
    p.flows.poll()
    assert not p.may_send("me", "bob", False)


def test_a_reply_window_closes_on_time_after_a_wall_clock_step_back(tmp, monkeypatch):
    p = stub(tmp, [fl(ME, PEER, replies="allowed")])
    p.by_name["bob"] = PEER
    p.window_s, p.reply_cap = 60, 5
    clock = FakeClock(monkeypatch)
    p.open_window("me", "bob")
    assert p.window_open("me", "bob") and p.may_send("bob", "me", False)
    clock.step_back()
    clock.mono += 61
    assert not p.window_open("me", "bob") and not p.may_send("bob", "me", False)


def test_an_unneeded_link_closes_after_the_linger_despite_a_wall_clock_step_back(tmp, monkeypatch):
    p = stub(tmp, [])
    clock = FakeClock(monkeypatch)
    live = {ipc.proxy_id_of(OTHER): entry(OTHER)}

    class Reg:
        def read(self, pid_):
            return live.get(pid_)
    p.reg = Reg()
    link = FakeLink(entry(OTHER))
    p.links[ipc.proxy_id_of(OTHER)] = link
    p.reconcile_links(live)
    assert not link.closed
    clock.step_back()
    clock.mono += ipc.LINK_LINGER_S + 1
    p.reconcile_links(live)
    assert link.closed


def test_dedup_fsync_interval_survives_a_wall_clock_step_back(tmp, monkeypatch):
    clock = FakeClock(monkeypatch)
    d = ipc.Dedup(tmp)
    synced = []
    real = d._sync
    d._sync = lambda: (synced.append(1), real())[1]
    assert d.add("m1")
    clock.step_back()
    clock.mono += ipc.DEDUP_FSYNC_S
    d.tick()
    assert synced


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX 0o600 file mode bits")
def test_dedup_log_and_seq_are_private(tmp):
    os.chmod(tmp, 0o755)
    d = ipc.Dedup(tmp)
    assert d.add("m1")
    assert os.stat(Path(tmp) / "dedup.log").st_mode & 0o777 == 0o600
    p = stub(tmp)
    p.next_seq()
    assert os.stat(Path(tmp) / "seq").st_mode & 0o777 == 0o600


def test_os_reason_never_says_none():
    assert ipc._os_reason(OSError("boom")) == "boom"
    assert ipc._os_reason(OSError()) == "OSError"
    assert ipc._os_reason(OSError(24, "Too many open files")) == "Too many open files"


def test_a_resource_refusal_backs_off_that_mirror(tmp, monkeypatch):
    p = stub(tmp)
    clock = FakeClock(monkeypatch)
    calls = []
    p.zygote = (type("P", (), {"poll": lambda self: None})(), None)
    p._drain_zygote = lambda: None
    p._zygote_call = lambda req, timeout: (calls.append(req["name"]), ({"rid": "x", "error": "fork: EAGAIN", "resource": True}, []))[1]
    assert p._ensure_mirror_once("bob") is None
    assert calls == ["bob"]                               # one try, no immediate second attempt
    ev = [kw for k, kw in p.events if k == "mirror_backoff"]
    assert ev and ev[0]["fails"] == 1
    assert p._ensure_mirror_once("bob") is None and calls == ["bob"]   # held back: no request at all
    clock.mono += ipc.ZYGOTE_BACKOFF_MAX_S + 1
    assert p._ensure_mirror_once("bob") is None and calls == ["bob", "bob"]
    assert [kw for k, kw in p.events if k == "mirror_backoff"][-1]["fails"] == 2


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX zygote uses AF_UNIX SOCK_SEQPACKET and SCM_RIGHTS")
def test_a_stale_zygote_reply_is_drained_and_its_fd_closed(tmp):
    p = stub(tmp)
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    a, b = socket.socketpair()
    socket.send_fds(theirs, [json.dumps({"rid": "late", "pid": 123}).encode()], [a.fileno()])
    a.close()
    p.zygote = (None, ours)
    p._drain_zygote()
    assert [k for k, _ in p.events if k == "zygote_stale_reply"]
    b.settimeout(2)
    assert b.recv(1) == b""                               # the mirror side sees EOF and exits on its own
    assert ours.getblocking()
    ours.close(), theirs.close(), b.close()


def test_the_supervisor_survives_a_failing_event_and_callers_do_not_hang(tmp, monkeypatch):
    p = stub(tmp)
    monkeypatch.setattr(ipc, "SUPERVISOR_WAIT_S", 0.5)
    p.sup_q = queue.Queue()
    p.sup_thread = threading.Thread(target=p._supervisor, daemon=True)
    p.sup_thread.start()

    def bad_event(kind, **kw):
        if kind == "supervisor_error":
            raise OSError(28, "No space left on device")
        p.events.append((kind, kw))
    p.event = bad_event
    assert p._on_sup(lambda: 1 / 0) is None              # fn raises, event() raises too
    assert p._on_sup(lambda: 42) == 42                    # the supervisor thread is still alive
    blocker = threading.Event()
    p.sup_q.put((blocker.wait, (), threading.Event(), []))   # wedge it
    assert p._on_sup(lambda: 7) is None                   # the caller gives up instead of hanging
    assert [k for k, _ in p.events if k == "supervisor_timeout"]
    blocker.set()


def test_link_reader_and_announce_hand_the_sync_to_the_syncer(tmp):
    src = (ROOT / "cli" / "ipc_proxy.py").read_text()
    body = src[src.index("    def _link_reader"):src.index("    def _one_frame")]
    assert "self.request_sync()" in body and "self.sync_mirrors()" not in body
    ann = src[src.index("    def on_announce"):src.index("    def _same_cell")]
    assert "    def _take_announce" in ann
    assert "self.request_sync()" in ann and "self.sync_mirrors()" not in ann


# ---------------------------------------------------------------- #1560: expiry, re-reads, zygote, supervisor


class WallClock:
    """Both clocks by hand: `mono` only moves forward, `wall` can be stepped back like NTP does."""

    def __init__(self, monkeypatch):
        self.mono, self.wall = 1000.0, time.time()
        monkeypatch.setattr(ipc.time, "monotonic", lambda: self.mono)
        monkeypatch.setattr(ipc.time, "time", lambda: self.wall)

    def advance(self, s):
        self.mono += s
        self.wall += s


def _iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def test_an_expired_flow_stays_expired_after_a_wall_clock_step_back(tmp, monkeypatch):
    clock = WallClock(monkeypatch)
    path = Path(tmp) / "flows.json"
    flow = fl(ME, PEER, "both", expires=_iso(clock.wall + 60))
    p = stub(tmp, [flow])
    p.by_name["bob"] = PEER
    assert p.may_send("me", "bob", False)
    clock.advance(61)
    assert not p.may_send("me", "bob", False)          # expired
    clock.wall -= 3600                                  # NTP steps the wall clock back an hour
    assert not p.may_send("me", "bob", False)           # still expired: its monotonic deadline has passed
    write(path, [flow], rev=2)
    p.flows.poll(force=True)                            # a re-read of the same flow keeps its first deadline
    assert not p.may_send("me", "bob", False)
    with open(path, "w") as f:
        f.write("{not json")                            # an invalid file in between must not reset deadlines
    p.flows.poll(force=True)
    write(path, [flow], rev=3)
    p.flows.poll(force=True)
    assert not p.may_send("me", "bob", False)


def test_a_wall_clock_step_forward_still_ends_a_flow_early(tmp, monkeypatch):
    clock = WallClock(monkeypatch)
    p = stub(tmp, [fl(ME, PEER, "both", expires=_iso(clock.wall + 600))])
    p.by_name["bob"] = PEER
    assert p.may_send("me", "bob", False)
    clock.wall += 601                                   # only narrowing: the wall date has passed
    assert not p.may_send("me", "bob", False)


def test_a_new_flow_with_a_later_date_gets_its_own_deadline(tmp, monkeypatch):
    clock = WallClock(monkeypatch)
    path = Path(tmp) / "flows.json"
    p = stub(tmp, [fl(ME, PEER, "both", expires=_iso(clock.wall + 60))])
    p.by_name["bob"] = PEER
    clock.advance(61)
    assert not p.may_send("me", "bob", False)
    write(path, [fl(ME, PEER, "both", expires=_iso(clock.wall + 600))], rev=2)   # the owner renews it
    p.flows.poll(force=True)
    assert p.may_send("me", "bob", False)


def test_a_same_size_same_mtime_rewrite_is_seen_at_the_next_full_re_read(tmp, monkeypatch):
    clock = FakeClock(monkeypatch)
    path = Path(tmp) / "flows.json"
    p = stub(tmp, [fl(ME, PEER, "both")])
    p.by_name["bob"], p.by_name["olga"] = PEER, OTHER
    settle(p, path)
    assert p.may_send("me", "bob", False) and not p.may_send("me", "olga", False)
    st = os.stat(path)
    raw = path.read_bytes().replace(PEER.encode(), OTHER.encode())
    assert len(raw) == st.st_size
    with open(path, "r+b") as f:                        # in place: same inode, same size ...
        f.write(raw)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))  # ... and the same mtime
    assert not p.flows.poll()                           # the stat alone cannot see it
    clock.step_back()                                   # the wall clock steps back: the re-read must not wait
    clock.mono += ipc.FLOW_FULL_S
    assert p.flows.poll()
    assert not p.may_send("me", "bob", False) and p.may_send("me", "olga", False)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX zygote uses AF_UNIX SOCK_SEQPACKET and SCM_RIGHTS")
def test_the_zygote_stops_a_mirror_whose_reply_could_not_be_sent(tmp):
    pidfile = Path(tmp) / "mirror.pid"
    # the reply carrying the mirror's fd fails; a second holder of that fd keeps the mirror from seeing EOF,
    # so only the zygote's own stop can end it
    patch = ("import os; _o = m._zygote_reply; _keep = []\n"
             "def _r(c, o, fds=()):\n"
             "    if 'pid' not in o: return _o(c, o, fds)\n"
             f"    _keep.extend(os.dup(f) for f in fds); open({str(pidfile)!r}, 'w').write(str(o['pid'])); return False\n"
             "m._zygote_reply = _r")
    sessions = Path(tmp) / "s"
    sessions.mkdir()                                    # the mirror needs it, or it exits on its own
    proc, ctl = _zygote_with(patch)
    try:
        ctl.send(json.dumps({"rid": "r1", "name": "bob", "sessions": str(sessions),
                             "sockdir": str(Path(tmp) / "k")}).encode())
        assert wait_until(lambda: pidfile.exists() and pidfile.read_text())
        pid = int(pidfile.read_text())
        assert wait_until(lambda: not os.path.exists(f"/proc/{pid}") or
                          Path(f"/proc/{pid}/stat").read_text().split(") ")[1][0] == "Z")
        assert wait_until(lambda: not (sessions / f"{pid}.json").exists())   # stopped cleanly: no peer row left
        r, _ = _ask(ctl, {"rid": "r2", "op": "ping"})
        assert r == {"rid": "r2", "pong": True}           # and keeps serving
    finally:
        ctl.close()
        proc.wait(10)


def _stale_reply_on(ctl_peer):
    a, b = socket.socketpair()
    socket.send_fds(ctl_peer, [json.dumps({"rid": "late", "pid": 123}).encode()], [a.fileno()])
    a.close()
    b.settimeout(2)
    return b


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX zygote uses AF_UNIX SOCK_SEQPACKET and SCM_RIGHTS")
def test_a_mirror_request_drains_stale_replies_before_replacing_a_dead_zygote(tmp):
    fz = FakeZygote()
    p = zyg_stub(tmp, fz)
    b = _stale_reply_on(fz.theirs)
    fz.kill()
    p._start_zygote = lambda: None
    p.zygote_next = float("inf")
    assert p._ensure_mirror_once("bob") is None
    assert b.recv(1) == b""                                # the late mirror's fd was closed: it exits


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX zygote uses AF_UNIX SOCK_SEQPACKET and SCM_RIGHTS")
def test_the_watch_loop_queues_a_drain_of_stale_replies(tmp, monkeypatch):
    fz = FakeZygote()
    p = zyg_stub(tmp, fz)
    b = _stale_reply_on(fz.theirs)
    p.harness, p.flows_due = (lambda: None), (lambda: False)
    p.presence_tick = lambda h: None
    p.dedup = type("D", (), {"tick": lambda self: None})()

    class Stop(Exception):
        pass

    def one_pass(_s):
        raise Stop()
    monkeypatch.setattr(ipc.time, "sleep", one_pass)
    with pytest.raises(Stop):
        p.watch_harness()
    assert b.recv(1) == b""


def test_a_link_command_started_after_the_supervisor_timeout_is_killed(tmp, monkeypatch):
    p = stub(tmp)
    monkeypatch.setattr(ipc, "SUPERVISOR_WAIT_S", 0.3)
    p.sup_q = queue.Queue()
    p.sup_thread = threading.Thread(target=p._supervisor, daemon=True)
    p.sup_thread.start()
    blocker = threading.Event()
    p.sup_q.put((blocker.wait, (), threading.Event(), []))   # the supervisor is busy past the timeout
    started = []

    def spawn():
        started.append(subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]))
        return started[-1]
    assert p._on_sup(spawn, on_abandon=ipc._kill_abandoned) is None
    blocker.set()
    assert wait_until(lambda: started and started[0].poll() is not None)


def test_a_supervisor_result_in_time_is_not_cleaned_up(tmp):
    p = stub(tmp)
    p.sup_q = queue.Queue()
    p.sup_thread = threading.Thread(target=p._supervisor, daemon=True)
    p.sup_thread.start()
    cleaned = []
    assert p._on_sup(lambda: 5, on_abandon=cleaned.append) == 5
    time.sleep(0.1)
    assert cleaned == []


def test_dial_closes_its_end_of_the_link_command_socket_on_the_supervisor(tmp, monkeypatch):
    """#1576: behavioral check that dial() passes on_abandon=_kill_abandoned and closes theirs on the supervisor."""
    p = stub(tmp)
    seen = {}

    class _Done(BaseException):
        pass

    class _FakeProc:
        def poll(self):
            return 0
        def kill(self):
            pass

    def fake_popen(cmd, stdin=None, stdout=None, **kw):
        seen["theirs"] = stdin
        seen["open_during_popen"] = stdin.fileno() != -1
        return _FakeProc()

    def fake_on_sup(fn, *args, on_abandon=None):
        seen["on_abandon"] = on_abandon
        res = fn(*args)
        seen["closed_after_spawn"] = seen["theirs"].fileno() == -1
        raise _Done()

    monkeypatch.setattr(ipc.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(p, "_on_sup", fake_on_sup)
    with pytest.raises(_Done):
        p.dial("peer-b", cmd=["true"], delay=0)
    assert seen["on_abandon"] is ipc._kill_abandoned
    assert seen["open_during_popen"] is True
    assert seen["closed_after_spawn"] is True


def test_dial_closes_socket_when_hello_fails(tmp, monkeypatch):
    p = stub(tmp)
    closed = []

    class _FakeSock:
        def connect(self, addr):
            pass

        def sendall(self, data):
            pass

        def settimeout(self, t):
            pass

        def close(self):
            closed.append(True)

    monkeypatch.setattr(ipc, "pf_unix_socket", lambda: _FakeSock())
    monkeypatch.setattr(ipc, "read_line", lambda c, timeout=5, exact=True: b'{"proxy":"wrong-peer"}\n')

    class _Stop(BaseException):
        pass

    calls = [0]

    def _sleep(_s):
        calls[0] += 1
        if calls[0] >= 2:
            raise _Stop()

    monkeypatch.setattr(ipc.time, "sleep", _sleep)
    with pytest.raises(_Stop):
        p.dial("wanted-peer", addr="/tmp/unused.sock")
    assert closed == [True]
    assert any(ev == "dial_failed" and kw.get("peer") == "wanted-peer" for ev, kw in p.events)


def test_backoff_entries_for_peers_no_longer_wanted_are_pruned(tmp):
    p = stub(tmp)
    p.sender_checks = False
    p.by_name["bob"] = PEER
    p.ensure_mirror = lambda n: None
    p.mirror_fails = {"bob": (2, 0.0), "gone": (5, 0.0)}
    p._sync_mirrors_once()
    assert p.mirror_fails == {"bob": (2, 0.0)}


def test_rate_conf_skips_its_warning_when_the_launcher_already_warned(monkeypatch, capsys):
    monkeypatch.delenv("A4SX_IPC_RATE_WARNED", raising=False)
    ipc.rate_conf({"burst": 50})
    assert "per-link rate above the harness total" in capsys.readouterr().err
    monkeypatch.setenv("A4SX_IPC_RATE_WARNED", "1")
    ipc.rate_conf({"burst": 50})
    assert capsys.readouterr().err == ""


def test_on_sup_does_not_log_supervisor_timeout_when_result_arrives_just_after_timeout(tmp, monkeypatch):
    """#1576: supervisor_timeout is not logged when the supervisor result arrives before abandonment."""
    import queue
    import threading
    p = stub(tmp)
    p.sup_thread = object()
    p.sup_q = queue.Queue()
    p.sup_abandon_lock = threading.Lock()

    def fake_wait(self, _timeout=None):
        fn, args, _done, box = p.sup_q.get_nowait()
        box.append(fn(*args))
        return False

    monkeypatch.setattr(ipc.threading.Event, "wait", fake_wait)
    assert p._on_sup(lambda: "ok") == "ok"
    assert not any(ev == "supervisor_timeout" for ev, _ in p.events)


def test_backoff_entries_for_flapping_peer_survive_until_retry_at(tmp):
    """#1576: pruning mirror_fails keeps active backoff windows for peers whose flow flaps."""
    p = stub(tmp)
    p.sender_checks = False
    p.by_name["bob"] = PEER
    p.ensure_mirror = lambda n: None
    future = ipc.time.monotonic() + 30.0
    p.mirror_fails = {"bob": (2, 0.0), "flapping": (4, future), "expired": (5, 0.0)}
    p._sync_mirrors_once()
    assert p.mirror_fails == {"bob": (2, 0.0), "flapping": (4, future)}
def test_dedup_compact_closes_peer_handle_on_windows(tmp, monkeypatch):
    """On Windows, a second Dedup(state) closes any open in-process handle on dedup.log before os.replace."""
    monkeypatch.setattr(ipc.sys, "platform", "win32")
    d = ipc.Dedup(tmp)
    assert d.add("m1")
    d.tick()
    assert d.fh is not None and not d.fh.closed
    peer_closed_before_replace = []
    real_replace = ipc._pf_os.replace

    def checked_replace(src, dst):
        if dst == d.path:
            peer_closed_before_replace.append(d.fh is None or d.fh.closed)
        return real_replace(src, dst)

    monkeypatch.setattr(ipc._pf_os, "replace", checked_replace)
    again = ipc.Dedup(tmp)
    assert peer_closed_before_replace == [True]
    assert "m1" in again
    # If the old instance is ever written to again, it lazily reopens its handle.
    assert d.add("m2")
    assert d.fh is not None and not d.fh.closed
    d.close()
    again.close()
