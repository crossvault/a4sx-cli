"""KeptMessages: the messages that wait for a deployed cell's agent, on disk (mesh-registry §28.11)."""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import time

import pytest

CLI = pathlib.Path(__file__).resolve().parents[1] / "cli" / "ipc_proxy.py"
spec = importlib.util.spec_from_file_location("ipc_proxy_kept", CLI)
ipc = importlib.util.module_from_spec(spec)
sys.modules["ipc_proxy_kept"] = ipc
spec.loader.exec_module(ipc)

WIN = sys.platform == "win32"
IID, A, B, C, D = ("ins_" + x * 32 for x in "0abcd")
DAY = 86400


class Clock:
    """`t` passes; jump() sets the computer's clock, which the steady one (`up`) doesn't notice."""

    def __init__(self):
        self.t, self.set = time.time(), 0

    def __call__(self):
        return self.t

    def up(self):
        return self.t - self.set

    def jump(self, by):
        self.t, self.set = self.t + by, self.set + by


@pytest.fixture
def box(tmp_path):
    """A folder `inbox` as a4sx makes it, a clock, and stores that are closed at the end."""
    class Box:
        dir, clock, log, all = tmp_path / "state" / "a4sx" / "inbox", Clock(), [], []
        file = dir / (IID + ".json")
        bad = dir / (IID + ".json.bad")

        def store(self):
            s = ipc.KeptMessages(str(self.dir), IID, log=lambda ev, **k: self.log.append((ev, k)), clock=self.clock, steady=self.clock.up)
            self.all.append(s)
            return s

        def open(self):
            return self.store().open()

        def again(self):
            for s in self.all:
                s.close()
            return self.open()

        def names(self):
            return sorted(p.name[len(IID):] for p in self.dir.iterdir())
    b = Box()
    yield b
    for s in b.all:
        s.close()


def add(s, mid, peer=A, own=True, person="me", body="hello", **k):
    return s.add(peer, person, own, mid, "name", body, **k)


def nobody_knows(s):
    """After a start: the runner has no clear answer about the hand-over that the last process didn't end."""
    for m in s.handing():
        s.interrupted(m["peer"], m["msg_id"])
    return s


def through(s, mid, peer=A):
    s.begin(peer, mid)
    s.taken(peer, mid)


def tell(box, ev):
    return [k for e, k in box.log if e == ev]


# -- who can read it: the system's own answer, not our helper's
def may_use(path):
    """Who the access list names besides us and SYSTEM; None: the list is inherited."""
    if not WIN:
        return {oct(os.lstat(path).st_mode & 0o077)} - {"0o0"}
    out = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, check=True).stdout
    me = out.strip().split(",")[-1].strip('"')
    save = str(path) + ".acl-of-test"
    try:
        subprocess.run(["icacls", str(path), "/save", save], capture_output=True, check=True)
        sddl = pathlib.Path(save).read_bytes().decode("utf-16-le")
    finally:
        os.unlink(save)
    flags, aces = re.search(r"D:([A-Z]*)((?:\([^)]*\))*)", sddl).groups()
    if "P" not in flags:
        return None
    return {a.split(";")[5] for a in re.findall(r"\(([^)]*)\)", aces) if a.startswith("A;")} - {me, "SY"}


def widen(path):
    """Everybody may read it."""
    if WIN:
        subprocess.run(["icacls", str(path), "/grant", "*S-1-1-0:R"], capture_output=True, check=True)
    else:
        os.chmod(path, os.lstat(path).st_mode | 0o044)


def test_only_the_person_can_read_the_folder_and_the_file(box):
    s = box.open()
    assert add(s, "m1") == "kept"
    assert may_use(box.dir) == set() and may_use(box.file) == set()
    widen(box.file)
    assert may_use(box.file)   # the check above does see a wider list


def test_a_folder_that_others_can_read_is_not_used(box):
    s = box.open()
    add(s, "m1")
    before = box.file.read_bytes()
    widen(box.dir)
    with pytest.raises(PermissionError):
        add(s, "m2")
    assert [m["msg_id"] for m in s.waiting()] == ["m1"] and box.file.read_bytes() == before
    s.close()
    with pytest.raises(PermissionError):
        box.store().open()
    assert tell(box, "kept_unavailable") and box.file.read_bytes() == before and may_use(box.dir) != set()


def test_a_parent_folder_that_others_can_change_is_not_used(box):
    box.open().close()
    if WIN:
        subprocess.run(["icacls", str(box.dir.parent), "/grant", "*S-1-1-0:(W)"], capture_output=True, check=True)
    else:
        os.chmod(box.dir.parent, 0o777)
    with pytest.raises(PermissionError):
        box.store().open()


def link(at, to):
    if WIN:
        subprocess.run(["cmd", "/c", "mklink", "/J", str(at), str(to)], capture_output=True, check=True)
    else:
        os.symlink(to, at)


def test_a_folder_that_is_a_link_is_not_used(box, tmp_path):
    real = tmp_path / "elsewhere"
    ipc.pf_makedirs_private(str(real))
    ipc.pf_makedirs_private(str(box.dir.parent))
    link(box.dir, real)
    with pytest.raises(OSError):
        box.store().open()
    assert not list(real.iterdir())


def test_a_folder_in_the_files_place_is_left_alone(box):
    box.open().close()
    box.file.mkdir()
    with pytest.raises(OSError):
        box.store().open()
    assert box.file.is_dir()


# -- the lock file goes away between open and lock (`cell forget`, delete())
def swap_once(monkeypatch, mod, lock):
    """The first lock is taken on a file that has lost its name by then."""
    real, n = mod.pf_lock, []

    def pf_lock(fd, *a, **k):
        n.append(1)
        if len(n) == 1:
            os.unlink(lock)
            os.close(os.open(lock, os.O_RDWR | os.O_CREAT, 0o600))
        return real(fd, *a, **k)
    monkeypatch.setattr(mod, "pf_lock", pf_lock)
    return n


@pytest.mark.skipif(os.name == "nt", reason="Windows deletes no file that is open")
def test_a_lock_on_a_file_that_lost_its_name_doesnt_count(box, monkeypatch):
    box.open().close()
    with monkeypatch.context() as m:
        n = swap_once(m, ipc, str(box.file) + ".lock")
        s = box.open()
    assert len(n) == 2 and add(s, "m1") == "kept"
    with pytest.raises(BlockingIOError):
        box.store().open()


def test_a_lock_file_that_keeps_going_away_gives_no_store(box, monkeypatch):
    box.open().close()
    with monkeypatch.context() as m:
        m.setattr(ipc.os.path, "samestat", lambda *a: False)
        with pytest.raises(BlockingIOError):
            box.store().open()
    assert box.open().waiting() == [], "and nothing stays locked"


# -- a damaged file
@pytest.mark.parametrize("raw", [b"", b"{", b"\xff\xfe", b"[]", b'{"messages":[],"ids":[],"lost":{},"hold":null}',
                                 b'{"v":"2","messages":[],"ids":[],"lost":{}}', b'{"v":true,"messages":[]}',
                                 b'{"v":1,"messages":[{}],"ids":[],"lost":{}}', b"[" * 100000,
                                 b'{"v":1,"messages":[],"ids":[],"lost":{"x":1}}', b'{"v":1,"messages":5}',
                                 b'{"v":1,"messages":[],"ids":[],"lost":{},"hold":{"at":1,"until":1,"probes":1,"why":"x"}}'])
def test_a_damaged_file_is_put_aside_and_the_cell_goes_on(box, raw):
    box.open().close()
    box.file.write_bytes(raw)
    box.file.chmod(0o600)              # a4sx's own file, only damaged
    s = box.open()
    assert s.waiting() == [] and box.bad.read_bytes() == raw and may_use(box.bad) == set()
    assert tell(box, "kept_damaged")
    assert add(s, "m1") == "kept" and s.waiting()[0]["repeat"], "nobody knows what was in the damaged file"


def test_an_end_right_after_putting_the_file_aside_keeps_the_mark(box, monkeypatch):
    box.open().close()
    box.file.write_bytes(b"{")
    with monkeypatch.context() as m:
        m.setattr(ipc, "pf_write_private", lambda *a: (_ for _ in ()).throw(OSError(28, "no space")))
        with pytest.raises(OSError):
            box.store().open()
    assert box.bad.exists() and not box.file.exists()
    s = box.open()
    assert add(s, "m1") == "kept" and s.waiting()[0]["repeat"]


def test_a_file_others_could_read_is_put_aside_as_private(box):
    s = box.open()
    add(s, "m1")
    s.close()
    widen(box.file)
    s = box.open()
    assert s.waiting() == [] and tell(box, "kept_rights") and may_use(box.bad) == set() and may_use(box.file) == set()


def test_the_folder_is_made_durable_after_every_write(box, monkeypatch):
    """Else a power cut can bring the old file back, without a message whose sender was told that it is kept."""
    s, seen = box.open(), []
    monkeypatch.setattr(ipc, "hc_fsync_dir", lambda d: seen.append((d, len(json.loads(box.file.read_bytes())["messages"]))))
    add(s, "m1")
    through(s, "m1")
    assert seen == [(str(box.dir), 1), (str(box.dir), 1), (str(box.dir), 0)]


def test_a_message_with_too_much_beside_its_text_is_refused(box):
    s = box.open()
    assert add(s, "m1", info={"x": "y" * ipc.KEPT_FACTS_MAX}) == "share"
    assert add(s, "m2", person="p" * ipc.KEPT_FACTS_MAX, own=False) == "share"
    assert s.waiting() == [] and s.known(A, "m1") is None and add(s, "m1", info={"x": "y" * 9000}) == "kept"


def test_the_file_never_grows_larger_than_what_is_read_again(box, monkeypatch):
    monkeypatch.setattr(ipc, "KEPT_FILE_MAX", 9000)
    monkeypatch.setattr(ipc, "KEPT_SPARE", 3000)
    s, n = box.open(), 0
    while add(s, f"m{n}", body="x" * 500) == "kept":
        n += 1
    assert 3 < n < ipc.KEPT_MSGS_MAX // 2 and len(s.waiting()) == n
    assert add(s, "again", body="x" * 500) == "full"
    for m in s.waiting():                  # what is there can still end in every way
        s.begin(A, m["msg_id"])
        s.interrupted(A, m["msg_id"])
        s.drop(A, m["msg_id"], "dropped", "d" * 5000)
    s = box.again()
    assert s.waiting() == [] and [len(d) for _m, _s, d in s.untold(A)] == [ipc.KEPT_DETAIL_MAX] * n


def test_a_write_that_would_be_too_large_changes_nothing(box, monkeypatch):
    s = box.open()
    add(s, "m1")
    raw = box.file.read_bytes()
    monkeypatch.setattr(ipc, "KEPT_FILE_MAX", 100)
    with pytest.raises(OSError):
        s.begin(A, "m1")
    assert box.file.read_bytes() == raw and [m["state"] for m in s.waiting()] == ["waiting"]


def test_a_second_damaged_file_takes_the_place_of_the_first(box):
    for raw in (b"first", b"second"):
        s = box.again()
        s.close()
        box.file.write_bytes(raw)
        s = box.open()
    assert box.names() == [".json", ".json.bad", ".json.lock"] and box.bad.read_bytes() == b"second"
    assert may_use(box.bad) == set()


def test_the_damaged_file_goes_after_7_days_also_without_a_restart(box):
    box.open().close()
    box.file.write_bytes(b"first")
    old = time.time() - 30 * DAY
    os.utime(box.file, (old, old))     # last written long ago: its 7 days begin when it is put aside
    s = box.open()
    box.clock.t += 7 * DAY - 60
    s.tick()
    assert box.bad.exists()
    box.clock.t += 120
    s.tick()
    assert not box.bad.exists() and tell(box, "kept_bad_removed")


@pytest.mark.parametrize("messages", [[], [{"msg_id": "m1", "from": "x", "body": "text", "read": False,
                                            "received_at": "2026-12-24T00:00:00Z"}]])
def test_the_inbox_of_an_attached_session_is_left_as_it_is(box, messages):
    """The Go proxy's inbox has the same place: it isn't read as ours, moved or written over."""
    box.open().close()
    raw = json.dumps({"v": 1, "messages": messages}).encode()
    box.file.write_bytes(raw)
    with pytest.raises(FileExistsError):
        box.store().open()
    assert box.file.read_bytes() == raw and not box.bad.exists() and tell(box, "kept_not_ours")


@pytest.mark.parametrize("what", ["version", "number", "field", "field of a message", "field of an id", "size"])
@pytest.mark.parametrize("wide", [False, True])
def test_the_file_of_a_later_a4sx_is_left_as_it_is(box, monkeypatch, what, wide):
    """Somebody went back one version: its messages wait until the newer one is there again."""
    s = box.open()
    for m in ("m1", "m2"):
        add(s, m, body="text")
    through(s, "m1")
    s.close()
    doc = json.loads(box.file.read_bytes())
    if what == "version":
        doc = {"v": 2, "store": "something else"}
    elif what == "number":
        doc["v"] = 2
    elif what == "size":
        monkeypatch.setattr(ipc, "KEPT_FILE_MAX", 100)
    else:
        {"field": doc, "field of a message": doc["messages"][0], "field of an id": doc["ids"][0]}[what]["new"] = 1
    box.file.write_bytes(json.dumps(doc).encode())
    if wide:
        widen(box.file)
    raw, rights = box.file.read_bytes(), may_use(box.file)
    for _ in range(2):
        with pytest.raises(FileExistsError):
            box.store().open()
    assert box.file.read_bytes() == raw and may_use(box.file) == rights and box.names() == [".json", ".json.lock"]
    assert tell(box, "kept_not_ours") and not tell(box, "kept_damaged") and not tell(box, "kept_rights")


# -- two processes, and an end at every step
CHILD = """
import importlib.util, os, signal, sys, time
spec = importlib.util.spec_from_file_location("ipc_proxy_kept", sys.argv[1])
ipc = importlib.util.module_from_spec(spec); sys.modules["ipc_proxy_kept"] = ipc; spec.loader.exec_module(ipc)
d, iid, a, step, do = sys.argv[2:7]
s = ipc.KeptMessages(d, iid).open()
s.add(a, "me", True, "m1", "name", "first")
if do == "hold":
    print("open", flush=True); sys.stdin.read(1); os._exit(7)
if do == "hand":
    s.begin(a, "m1"); print("went out", flush=True)
    os.kill(os.getpid(), getattr(signal, "SIGKILL", signal.SIGTERM))   # Windows: TerminateProcess
    s.taken(a, "m1")
if do == "stay":
    s.begin(a, "m1"); print("went out", flush=True)
    sys.stdin.read(); os._exit(0)
real_new, real_put, real_sync = ipc.pf_create_private, ipc.pf_replace, os.fsync
def new(p, *x):
    if step == "before": os._exit(7)
    fd = real_new(p, *x)
    if step == "made": os._exit(7)
    if step == "half": os.write(fd, b'{"v":1,"mess'); os._exit(7)
    return fd
def sync(fd):
    real_sync(fd)
    if step == "written": os._exit(7)
def put(x, y):
    real_put(x, y)
    if step == "replaced": os._exit(7)
ipc.pf_create_private, ipc.pf_replace, os.fsync = new, put, sync
s.add(a, "me", True, "m2", "name", "second") if do == "add" else s.begin(a, "m1") if do == "begin" else None
"""


def child(box, step, do, **k):
    return subprocess.Popen([sys.executable, "-X", "utf8", "-c", CHILD, str(CLI), str(box.dir), IID, A, step, do],
                            **{"stdin": subprocess.DEVNULL, **k})


@pytest.mark.parametrize("step", ["before", "made", "half", "written", "replaced"])
def test_an_end_at_any_step_of_writing_loses_and_invents_nothing(box, step):
    assert child(box, step, "add").wait(60) == 7
    s = box.open()
    assert [m["msg_id"] for m in s.waiting()] == (["m1", "m2"] if step == "replaced" else ["m1"])
    assert box.names() == [".json", ".json.lock"], "no temp file with texts is left"
    assert not tell(box, "kept_damaged") and not any(m["repeat"] for m in s.waiting())


@pytest.mark.parametrize("step", ["written", "replaced"])
def test_an_end_while_handing_over_marks_it_as_a_possible_repeat(box, step):
    assert child(box, step, "begin").wait(60) == 7
    m, = nobody_knows(box.open()).waiting()
    assert (m["repeat"], m["tries"]) == ((True, 1) if step == "replaced" else (False, 0))


def test_a_process_killed_after_the_line_went_out_and_before_it_was_noted(box):
    """The agent has the message, the store doesn't know it yet."""
    p = child(box, "", "hand", stdout=subprocess.PIPE)
    assert p.communicate(timeout=60)[0].strip() == b"went out" and p.returncode
    s = box.open()
    assert s.waiting() == [] and [(m["msg_id"], m["goes"], m["repeat"]) for m in s.handing()] == [("m1", 1, False)]
    m, = nobody_knows(s).waiting()
    assert (m["msg_id"], m["repeat"], m["tries"], m["goes"]) == ("m1", True, 1, 1)


def test_one_process_has_the_store_at_a_time(box):
    p = child(box, "", "hold", stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert p.stdout.readline().strip() == b"open"
        with pytest.raises(BlockingIOError):
            box.store().open()
    finally:
        p.stdin.close()       # it ends at once, without closing the store
        assert p.wait(20) == 7
        p.stdout.close()
    assert [m["msg_id"] for m in box.open().waiting()] == ["m1"]


def test_a_failed_write_changes_nothing(box, monkeypatch):
    s = box.open()
    add(s, "m1")
    before = box.file.read_bytes()

    def full(*a):
        raise OSError(28, "no space")
    monkeypatch.setattr(ipc, "pf_write_private", full)
    for do in (lambda: add(s, "m2"), lambda: s.begin(A, "m1"), lambda: s.drop(A, "m1", "refused", "policy")):
        with pytest.raises(OSError):
            do()
    assert [(m["msg_id"], m["state"]) for m in s.waiting()] == [("m1", "waiting")] and box.file.read_bytes() == before


def test_a_closed_store_takes_nothing(box):
    s = box.open()
    s.close()
    with pytest.raises(OSError):
        add(s, "m1")


# -- the way of a message
def test_a_message_comes_back_whole_and_in_order(box):
    s = box.open()
    texts = ["plain", "zwei\nZeilen «ä»", "half \ud83d char", "\0\x1b[31m", ""]
    for i, t in enumerate(texts):
        assert add(s, f"m{i}", body=t, exp=1_800_000_000_000 + i, info={"mesh": "x"}) == "kept"
    s = box.again()
    assert [m["body"] for m in s.waiting()] == texts
    m = s.waiting()[0]
    assert (m["peer"], m["from"], m["exp"], m["info"]) == (A, "name", 1_800_000_000_000, {"mesh": "x"})
    assert m["at"] == box.clock.t


def test_taken_deletes_the_text_and_keeps_the_id(box):
    s = box.open()
    add(s, "m1", body="a secret text")
    through(s, "m1")
    assert b"secret" not in box.file.read_bytes() and add(s, "m1") == "known" and s.waiting() == []
    assert add(s, "m1", peer=B) == "kept", "an id belongs to its sender"


def test_put_back_is_as_if_never_begun(box):
    s = box.open()
    add(s, "m1")
    was = s.waiting()
    for _ in range(5):
        s.begin(A, "m1")
        assert s.waiting() == [] and add(s, "m1") == "known"
        s.put_back(A, "m1")
    assert s.waiting() == [{**was[0], "goes": 5, "backs": 5}]


@pytest.mark.parametrize("how", ["said", "restart"])
def test_the_third_interrupted_hand_over_is_the_last(box, how):
    s = box.open()
    add(s, "m1")
    for n in (1, 2, 3):
        s.begin(A, "m1")
        if how == "said":
            assert s.interrupted(A, "m1") is (n < 3)
        else:
            s = nobody_knows(box.again())
        assert [(m["tries"], m["repeat"]) for m in s.waiting()] == ([(n, True)] if n < 3 else [])
    assert s.untold(A) == [("m1", "dropped", "not_taken")] and add(s, "m1") == "known"


def test_a_used_up_plan_does_not_use_up_the_store(box):
    """Nobody knows until when: only the first message is tried, at 30 minutes, after four of them at 2 hours, and no
    message is given up for it."""
    s, waits = box.open(), []
    add(s, "m1"), add(s, "m2")
    for n in range(1, 9):
        assert s.not_before() <= box.clock.t
        assert s.begin(A, s.waiting()[0]["msg_id"])["goes"] == n
        s.held(A, "m1", "plan")
        waits.append(round(s.not_before() - box.clock.t) // 60)
        assert [(m["msg_id"], m["tries"], m["repeat"]) for m in s.waiting()] == [("m1", 0, True), ("m2", 0, False)]
        box.clock.t = s.not_before()
    assert waits == [30, 30, 30, 30, 120, 120, 120, 120]
    through(s, "m1")
    assert s.not_before() == 0
    s.begin(A, "m2"), s.held(A, "m2", "plan")
    assert round(s.not_before() - box.clock.t) == 1800                 # it answered in between: from the beginning


@pytest.mark.parametrize("why, until", [("plan", None), ("plan", 5 * 3600), ("signin", None), ("access", None)])
def test_a_start_allows_one_try_soon_and_the_count_goes_on(box, why, until):
    """The person may have signed in again or changed the plan. Quick restarts are no way around the wait."""
    s = box.open()
    add(s, "m1")
    for n in range(1, 7):
        s.begin(A, "m1"), s.held(A, "m1", why, until and box.clock.t + until)
        assert s.not_before() - box.clock.t >= 1800
        box.clock.t += 5
        s = box.again()
        assert round(s.not_before() - box.clock.t) == 55
        assert s.hold["probes"] == (0 if until or why == "signin" else n)
        s = box.again()                                               # a further start, nothing tried: no second one
        assert round(s.not_before() - box.clock.t) == 55
        box.clock.t += 3600
        s = box.again()
        assert s.not_before() <= box.clock.t


@pytest.mark.parametrize("answer, tries, repeat", [("taken", None, None), ("put_back", 0, False), ("held", 0, True),
                                                   ("interrupted", 1, True)])
def test_after_a_start_the_runner_is_asked_and_until_then_nothing_goes(box, answer, tries, repeat):
    s = box.open()
    add(s, "m1"), add(s, "m2")
    s.begin(A, "m1")
    for _ in range(3):                                                # starts that end before the answer count nothing
        s = box.again()
    old, = s.handing()
    assert (old["msg_id"], old["goes"], old["tries"], old["state"]) == ("m1", 1, 0, "handing")
    assert [m["msg_id"] for m in s.waiting()] == ["m2"] and add(s, "m1") == "known" and add(s, "m3") == "kept"
    box.clock.t += 8 * DAY
    s.tick()                                                          # nor does it go while nobody has the answer
    add(s, "m4")
    before = box.file.read_bytes()
    with pytest.raises(RuntimeError):
        s.begin(A, "m4")
    assert box.file.read_bytes() == before and [m["msg_id"] for m in s.handing()] == ["m1"]
    getattr(s, answer)(A, "m1", *["plan"] * (answer == "held"))
    assert s.handing() == [] and s.known(A, "m1").get("tries") == tries and s.known(A, "m1").get("repeat") == repeat
    assert s.begin(A, "m4")["goes"] == 1


def test_a_second_process_can_neither_ask_nor_hand_over(box):
    """The first one has the store and a hand-over that hasn't ended; the lock goes with the process that has it."""
    p = child(box, "", "stay", stdout=subprocess.PIPE, stdin=subprocess.PIPE)
    try:
        assert p.stdout.readline().strip() == b"went out"
        before = box.file.read_bytes()
        s = box.store()
        with pytest.raises(BlockingIOError):
            s.open()
        assert s.handing() == s.waiting() == [] and box.file.read_bytes() == before
        for do in (s.begin, s.taken, s.put_back, s.interrupted, lambda p, m: s.held(p, m, "plan")):
            with pytest.raises(KeyError):
                do(A, "m1")
        with pytest.raises(OSError):
            add(s, "m2")
        assert box.file.read_bytes() == before
    finally:
        p.communicate(timeout=60)
    assert [m["msg_id"] for m in s.open().handing()] == ["m1"]


def test_a_store_that_was_closed_hands_nothing_over(box):
    """A process that gave the store up can't end or begin anything in the one that has it now."""
    old = box.open()
    add(old, "m1"), add(old, "m2")
    old.begin(A, "m1")
    s = box.again()
    before = box.file.read_bytes()
    for do in (lambda: old.taken(A, "m1"), lambda: old.interrupted(A, "m1"), lambda: old.begin(A, "m2")):
        with pytest.raises(KeyError):
            do()
    assert box.file.read_bytes() == before and [m["msg_id"] for m in s.handing()] == ["m1"]


def test_only_interrupted_hand_overs_count_as_tries(box):
    s = box.open()
    add(s, "m1")
    for end in ("held", "interrupted", "held", "held", "interrupted", "held"):
        s.begin(A, "m1")
        s.held(A, "m1", "plan") if end == "held" else s.interrupted(A, "m1")
        s = box.again()
    m = s.waiting()[0]
    assert (m["tries"], m["goes"], s.hold["probes"]) == (2, 6, 4)
    s.begin(A, "m1")
    assert s.interrupted(A, "m1") is False and s.untold(A) == [("m1", "dropped", "not_taken")]


def test_a_known_time_holds_everything_until_then_and_free_ends_it(box):
    s = box.open()
    add(s, "m1")
    s.begin(A, "m1"), s.held(A, "m1", "plan", box.clock.t + 5 * 3600)
    assert (round(s.not_before() - box.clock.t), s.hold["probes"]) == (5 * 3600, 0)
    s.free()
    assert s.not_before() == 0 and box.again().not_before() == 0


@pytest.mark.parametrize("ahead", [-3600, 0, 5, 60, 7 * DAY + 1, 9e13, float("nan"), float("inf")])
def test_a_reset_time_that_cannot_be_true_counts_as_not_known(box, ahead):
    """Over or seconds away: the clocks differ, and the plan is still used up. More than 7 days ahead: no message lives
    that long. Never at once again, round after round, and never longer than a probe's wait."""
    s = box.open()
    add(s, "m1")
    for n in range(1, 6):
        s.begin(A, "m1"), s.held(A, "m1", "plan", box.clock.t + ahead)
        assert (round(s.not_before() - box.clock.t), s.hold["probes"]) == (7200 if n == 5 else 1800, n)
        box.clock.t = s.not_before()


@pytest.mark.parametrize("what", ["tomorrow", "1798000000", True, [], {}])
def test_a_reset_time_that_is_no_number_counts_as_not_known(box, what):
    s = box.open()
    add(s, "m1")
    s.begin(A, "m1"), s.held(A, "m1", "plan", what)
    assert (round(s.not_before() - box.clock.t), s.hold["probes"]) == (1800, 1)


def test_a_refused_model_access_is_tried_again_like_an_unknown_reset(box):
    """A launch profile's key: nobody says when it works again, so a time that comes with it means nothing."""
    s = box.open()
    add(s, "m1")
    for n in range(1, 7):
        s.begin(A, "m1"), s.held(A, "m1", "access", box.clock.t + 5 * 3600)
        assert (s.held_for(), round(s.not_before() - box.clock.t)) == ("access", 1800 if n < 5 else 7200)
        box.clock.t = s.not_before()
    assert s.held_for() is None and s.waiting()[0]["tries"] == 0 and s.waiting()[0]["repeat"]


def test_an_expired_sign_in_holds_until_free_and_is_no_probe(box):
    s = box.open()
    add(s, "m1")
    s.begin(A, "m1"), s.held(A, "m1", "signin")
    box.clock.t += 6 * DAY
    assert s.held_for() == "signin" and s.not_before() > box.clock.t and s.hold["probes"] == 0
    s.free()
    assert s.held_for() is None and s.waiting()[0]["repeat"]
    with pytest.raises(ValueError):
        s.begin(A, "m1"), s.held(A, "m1", "another reason")


def test_a_wild_time_in_the_file_holds_nothing(box):
    s = box.open()
    add(s, "m1")
    s.begin(A, "m1"), s.held(A, "m1", "plan")
    s.close()
    doc = json.loads(box.file.read_text("utf-8"))
    for at, until in ((box.clock.t, 9e13), (9e13, 9e13), (0, 9e13)):
        doc["hold"].update(at=at, until=until)
        box.file.write_text(json.dumps(doc), "utf-8")
        s = box.open()
        assert s.not_before() - box.clock.t <= 60 and [m["msg_id"] for m in s.waiting()] == ["m1"]
        s.close()


@pytest.mark.parametrize("by", [-300 * DAY, -3600, 3600, 8 * DAY, 300 * DAY])
def test_the_computers_clock_is_set_while_the_store_is_open(box, by):
    """All times move along: no message goes early, no wait gets longer or shorter, and the ids stay as long."""
    s = box.open()
    add(s, "m0"), through(s, "m0"), add(s, "m1")
    s.begin(A, "m1"), s.held(A, "m1", "plan")
    box.clock.t += 600
    box.clock.jump(by)
    s.tick()
    assert [m["msg_id"] for m in s.waiting()] == ["m1"] and add(s, "m0") == "known"
    assert round(s.not_before() - box.clock.t) == 1200 and [k["by"] for k in tell(box, "kept_clock_set")] == [by]
    s = box.again()
    assert [m["msg_id"] for m in s.waiting()] == ["m1"] and add(s, "m0") == "known"
    box.clock.t += 7 * DAY - 601
    s.tick()
    assert [m["msg_id"] for m in s.waiting()] == ["m1"]
    box.clock.t += 2
    s.tick()
    assert s.waiting() == [] and s.untold(A) == [("m1", "dropped", "kept_too_long")]


@pytest.mark.parametrize("end", ["taken", "third try", "drop", "held", "add"])
def test_what_happens_right_after_the_clock_was_set_has_the_right_time(box, end):
    s = box.open()
    add(s, "m1")
    if end == "third try":
        for _ in range(2):
            s.begin(A, "m1"), s.interrupted(A, "m1")
    if end not in ("drop", "add"):
        s.begin(A, "m1")
    box.clock.jump(-2 * DAY)
    {"taken": lambda: s.taken(A, "m1"), "third try": lambda: s.interrupted(A, "m1"), "add": lambda: add(s, "m2"),
     "drop": lambda: s.drop(A, "m1", "refused", "policy"), "held": lambda: s.held(A, "m1", "plan")}[end]()
    s.tick()
    if end == "held":
        assert round(s.not_before() - box.clock.t) == 1800
    elif end == "add":
        assert [m["at"] for m in s.waiting()] == [pytest.approx(box.clock.t)] * 2
    else:
        assert add(s, "m1") == "known"                                # not forgotten two days early
        e = s.known(A, "m1")
        assert e["until"] - box.clock.t >= 3600 and (not e["outcome"] or round(e["tell_until"] - box.clock.t) == 7 * DAY)


def test_a_clock_set_a_little_changes_nothing(box):
    s = box.open()
    add(s, "m1")
    at = s.waiting()[0]["at"]
    for _ in range(5):
        box.clock.jump(50)
        s.tick()
    assert s.waiting()[0]["at"] == at and not tell(box, "kept_clock_set")


def test_a_clock_put_back_does_not_hold_longer(box):
    s = box.open()
    add(s, "m1")
    s.begin(A, "m1"), s.held(A, "m1", "plan")
    s.close()
    box.clock.jump(-2 * DAY)                                          # while the store was closed: nobody knows
    s = box.open()
    assert s.not_before() - box.clock.t <= 60 and s.hold["probes"] == 1


def test_the_sender_is_told_once_also_after_a_restart(box):
    s = box.open()
    add(s, "m1")
    assert s.waiting()[0]["said"] is False
    s.said(A, "m1"), s.said(A, "gone")
    assert box.again().waiting()[0]["said"] is True


def test_only_the_right_state_goes_on(box):
    s = box.open()
    add(s, "m1")
    for do in (s.taken, s.put_back, s.interrupted, lambda p, m: s.held(p, m, "plan")):
        with pytest.raises(KeyError):
            do(A, "m1")
    s.begin(A, "m1")
    for do in (s.begin, lambda p, m: s.drop(p, m, "refused", "policy")):
        with pytest.raises(KeyError):
            do(A, "m1")


# -- limits
def fill(s, n, **k):
    return [add(s, f"{k.get('peer', A)[-1]}{i}", **k) for i in range(n)]


def test_the_shares_by_number(box):
    s = box.open()
    assert fill(s, 33) == ["kept"] * 32 + ["share"]                                            # one own cell: half
    assert fill(s, 9, peer=B, own=False, person="p1").count("kept") == 9
    assert fill(s, 8, peer=C, own=False, person="p1") == ["kept"] * 7 + ["share"]              # one person: a quarter
    assert fill(s, 17, peer=D, own=False, person="") == ["kept"] * 16 + ["share"]
    assert add(s, "x", peer=B, own=False, person="p2") == "share"                              # all others: half
    assert add(s, "y", peer=C) == "full"
    assert len(s.waiting()) == 64 and s.waiting()[0]["msg_id"] == "a0", "a refusal pushes nothing out"
    through(s, "a0")
    assert add(s, "y", peer=C) == "kept"


def test_others_have_half_also_when_the_rest_is_free(box):
    s = box.open()
    for p, who in ((B, "p1"), (C, "p2")):
        assert fill(s, 16, peer=p, own=False, person=who) == ["kept"] * 16
    assert add(s, "x", peer=D, own=False, person="p3") == "share" and add(s, "y") == "kept"


def test_senders_whose_person_is_not_known_count_as_one(box):
    s = box.open()
    assert fill(s, 16, peer=B, own=False, person="") == ["kept"] * 16
    assert add(s, "x", peer=C, own=False, person="") == "share"


def test_the_shares_by_size(box):
    s, big = box.open(), "ä" * ipc.MAX_BODY        # one of the largest: characters count, not bytes
    assert add(s, "o1", peer=B, own=False, person="p1", body=big) == "kept"
    assert add(s, "o2", peer=B, own=False, person="p1", body="x") == "share"
    assert add(s, "o3", peer=C, own=False, person="p2", body=big) == "kept"
    assert add(s, "o4", peer=D, own=False, person="p3", body="x") == "share"
    assert [add(s, m, body=big) for m in ("m1", "m2")] == ["kept", "kept"]
    assert add(s, "m3", body="x") == "share" and add(s, "m4", peer=D, body="x") == "full"
    assert len(box.again().waiting()) == 4


# -- time
def test_7_days(box):
    s = box.open()
    add(s, "old")
    box.clock.t += DAY
    add(s, "new")
    box.clock.t += 6 * DAY - 1
    s.tick()
    assert len(s.waiting()) == 2
    box.clock.t += 1
    s.tick()
    assert [m["msg_id"] for m in s.waiting()] == ["new"] and s.untold(A) == [("old", "dropped", "kept_too_long")]
    box.clock.t += DAY
    assert box.again().waiting() == [], "also while a4sx was off"


def test_a_clock_put_back_does_not_keep_a_text_longer(box):
    box.clock.t += 300 * DAY
    s = box.open()
    add(s, "m1")
    s.close()
    box.clock.jump(-300 * DAY)
    s = box.open()
    box.clock.t += 7 * DAY
    s.tick()
    assert s.waiting() == []


def test_an_outcome_is_told_once_and_for_7_days(box):
    s = box.open()
    for m in ("m1", "m2"):
        add(s, m)
        s.drop(A, m, "refused", "policy")
    add(s, "m3", peer=B)
    s.told(A, "m1")
    s = box.again()
    assert s.untold(A) == [("m2", "refused", "policy")] and s.untold(B) == []
    box.clock.t += 7 * DAY - 1
    s.tick()
    assert s.untold(A) == [("m2", "refused", "policy")]
    box.clock.t += 1
    s.tick()
    assert s.untold(A) == [] and s.known(A, "m2") is None


@pytest.mark.parametrize("exp_in, known_for", [(None, DAY), (60, 3600), (2 * 3600, 2 * 3600 + 60)])
def test_an_id_stays_until_a_repeat_would_be_expired(box, exp_in, known_for):
    s = box.open()
    add(s, "m1", exp=None if exp_in is None else (box.clock.t + exp_in) * 1000)
    through(s, "m1")
    box.clock.t += known_for - 1
    s.tick()
    assert add(s, "m1") == "known"
    box.clock.t += 2
    s.tick()
    assert s.known(A, "m1") is None


# -- the ids are full
def used(peer, i, who=None, until=0):
    return {"msg_id": f"id{i}", "peer": peer, "who": who or "cell:" + peer, "until": until, "outcome": None,
            "tell_until": 0}


def test_a_sender_that_fills_the_ids_loses_only_its_own_and_its_repeats_are_marked(box):
    s = box.open()
    end = box.clock.t + 5000
    s._save([], [used(B, 0, until=end)] + [used(A, i, until=end) for i in range(ipc.KEPT_IDS_MAX - 1)])
    assert len(s.ids) == 4096
    add(s, "one-more")
    assert not s.waiting()[0]["repeat"]
    through(s, "one-more")
    assert len(s.ids) == 4096 and s.known(A, "id0") is None and s.known(A, "id1") and s.known(A, "one-more")
    s = box.again()
    assert add(s, "id0", peer=B) == "known", "another sender's id stays"
    assert add(s, "id0") == "kept" and s.waiting()[0]["repeat"], "forgotten, so it may be a repeat"
    s.begin(A, "id0")
    s.put_back(A, "id0")
    assert s.waiting()[0]["repeat"]
    assert add(s, "new", peer=B) == "kept" and not s.waiting()[1]["repeat"], "nobody else is marked"
    box.clock.t = end + 1                       # now a repeat of the forgotten one would be refused as expired
    s.tick()
    assert add(s, "later") == "kept" and not s.waiting()[2]["repeat"] and s.lost == {}


def test_the_one_that_adds_loses_its_own_when_two_have_as_many(box):
    s, end, half = box.open(), box.clock.t + 5000, ipc.KEPT_IDS_MAX // 2
    s._save([], [used(B, i, until=end) for i in range(half)] + [used(A, i, until=end) for i in range(half - 1)]
            + [used(D, 0, until=end)])
    add(s, "n")
    through(s, "n")
    assert s.known(B, "id0") and s.known(A, "id0") is None and set(s.lost) == {A}


def test_the_cells_of_one_other_person_count_together(box):
    s, end = box.open(), box.clock.t + 5000
    s._save([], [used(D, i, until=end) for i in range(1500)]
            + [used(B if i % 2 else C, i, "person:p1", end) for i in range(ipc.KEPT_IDS_MAX - 1500)])
    add(s, "n", peer=D)
    through(s, "n", D)
    assert s.known(D, "id0") and s.known(C, "id0") is None and set(s.lost) == {C}


# -- the cell is gone for good
def test_delete_leaves_nothing_of_this_cell_and_everything_of_another(box):
    s = box.open()
    for m in ("m1", "m2", "m3"):
        add(s, m)
    s.begin(A, "m1")
    other = box.dir / ("ins_" + "f" * 32 + ".json")
    other.write_text("{}")
    box.bad.write_text("not ours to read")
    (box.dir / (IID + ".json." + "a" * 16 + ".tmp")).write_text("half")
    assert s.delete() == (3, True)
    assert [p.name for p in box.dir.iterdir()] == [other.name]
    assert s.waiting() == [] and s.handing() == [] and s.lock_fd is None
    with pytest.raises(OSError):
        add(s, "m4")
    with pytest.raises(OSError):
        s.delete()
    assert box.open().delete() == (0, False)


def test_only_the_process_that_has_the_store_can_delete_it(box):
    p = child(box, "", "hold", stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert p.stdout.readline().strip() == b"open"
        with pytest.raises(OSError):
            box.store().delete()
        assert box.names() == [".json", ".json.lock"]
    finally:
        p.communicate(b"x", timeout=60)


def test_delete_takes_nothing_when_something_there_is_no_file(box):
    s = box.open()
    add(s, "m1")
    box.bad.mkdir()
    with pytest.raises(OSError):
        s.delete()
    assert box.bad.is_dir() and box.file.exists() and s.lock_fd is None


def test_delete_never_follows_a_link(box, tmp_path):
    s = box.open()
    add(s, "m1")
    outside = tmp_path / "outside"
    outside.write_text("stays")
    try:
        os.symlink(outside, box.bad)
    except OSError:
        pytest.skip("no links here")
    with pytest.raises(OSError):
        s.delete()
    assert outside.read_text() == "stays" and box.bad.is_symlink() and box.file.exists() and s.lock_fd is None
