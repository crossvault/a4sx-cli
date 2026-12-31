"""a4sx and its proxy read the same rules file: real commands (cli/amdx.py) and real proxies (cli/ipc_proxy.py, and the Go one
that A4SX_TEST_GO_PROXY names), with $XDG_CONFIG_HOME in every place it can have."""
from __future__ import annotations

import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import threading
import time
import types

import pytest

from cli import amdx
from tests._netguard import guarded_env
from tests.test_ipc_proxy_block_file import Clock, Host, put
from tests.test_ipc_proxy_delivery_queue import FakeLink, _qstub
from tests.test_ipc_proxy_poc import FakePeer, Local, ipc, mark_dirs, wait_for

ROOT = pathlib.Path(__file__).resolve().parents[1]
ISL = "isl-rules"
PY = [sys.executable, str(ROOT / "cli" / "ipc_proxy.py")]
CMD = ("import sys; sys.path.insert(0, sys.argv.pop(1)); reg = sys.argv.pop(1); import amdx; "
       "amdx._ipc_registry_dir = lambda island: reg; sys.exit(amdx.main())")
ROOT_USER = getattr(os, "geteuid", lambda: 1)() == 0   # (Windows has no geteuid, and loads this file)
pytestmark = [pytest.mark.skipif(os.name == "nt", reason="POSIX harness"),
              pytest.mark.skipif(os.path.exists("/tmp/cc-socks"), reason="host /tmp/cc-socks visible")]


class Agent(Local):
    def __init__(self, w, name):   # noqa: its folders are the ones the commands look in
        self.w, self.name = w, name
        self.dir, self.state, self.reg = w.root / name, w.home / ".local/state/a4sx/agents" / name / "state", str(w.reg)
        r = subprocess.run([*w.proxy, "identity", "--agent", name, "--island", ISL, "--state", str(self.state)],
                           capture_output=True, text=True, timeout=20, env=w.env())
        assert r.returncode == 0, r.stderr
        ident = json.loads(r.stdout.splitlines()[-1])
        self.aid, self.proxy_id = ident["aid"], ident["proxy_id"]
        self.cfg, self.run = self.dir / "cfg", self.dir / "run"
        mark_dirs(self.cfg, self.run, self.aid)
        self.env = dict(os.environ, CLAUDE_CONFIG_DIR=str(self.cfg), XDG_RUNTIME_DIR=str(self.run),
                        FAKE_HARNESS_LOG=str(self.dir / "inbox.log"))
        self.penv = w.env()
        self.proxy = self.harness = None

    def argv(self):
        return [*self.w.proxy, "run", "--agent", self.name, "--island", ISL, *self.w.flags, "--harness-pid",
                str(self.harness.pid), "--config-dir", str(self.cfg), "--runtime-dir", str(self.run), "--registry", self.reg,
                "--state", str(self.state)]


class World:
    def __init__(self, root, proxy, xdg):
        self.root, self.proxy, self.flags, self.made = root, proxy, [], []
        self.home, self.reg = root / "h", root / "reg"
        self.home.mkdir()
        self.reg.mkdir(mode=0o700)
        self.xdg = xdg.format(home=self.home, root=root) if xdg else xdg
        self.ours = self.home / ".config/a4sx/mesh" / ISL / "flows.json"

    def env(self, **more):
        e = {k: v for k, v in os.environ.items() if not k.startswith(("XDG_", "CLAUDE", "A4SX_", "AMDX_"))}
        e.update(HOME=str(self.home), XDG_RUNTIME_DIR=str(self.root / "ur"), A4SX_NO_UPDATE_NOTICE="1", **more)
        (self.root / "ur").mkdir(exist_ok=True)
        if self.xdg is not None:
            e["XDG_CONFIG_HOME"] = self.xdg
        return e

    def mesh(self, *args, rc=0):
        r = subprocess.run([sys.executable, "-c", CMD, str(ROOT / "cli"), str(self.reg), "mesh", *args, "--island", ISL],
                           env=self.env(), capture_output=True, text=True, timeout=60, cwd=self.root)
        assert rc is None or r.returncode == rc, (r.returncode, r.stdout + r.stderr)
        return r

    def second(self, flows=(), denies=()):
        """The rules file below $XDG_CONFIG_HOME, as a person may have made it."""
        p = pathlib.Path(self.root, self.xdg, "a4sx", "mesh", ISL, "flows.json")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.parent.chmod(0o700)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": 1, "rev": 1, "flows": [
            {"id": f"f-{i}", "from_aid": a, "to_aid": b, "direction": "both"} for i, (a, b) in enumerate(flows)],
            "denies": [{"id": f"d-{i}", "from_aid": a, "to_aid": b} for i, (a, b) in enumerate(denies)]}))
        tmp.chmod(0o600)
        os.replace(tmp, p)
        return p

    def pair(self):
        self.made += [Agent(self, "alice"), Agent(self, "bob")]
        return self.made

    def stands_in(self, agent):
        """A stand-in for `agent`'s proxy that checks nothing itself: what arrives is up to the other side's own check."""
        (self.reg / f"{agent.proxy_id}.json").write_text(json.dumps({
            "v": 1, "proxy_id": agent.proxy_id, "aid": agent.aid, "name": agent.name, "island": ISL, "pid": os.getpid(),
            "proc_start": ipc.proc_start(os.getpid()), "sock": str(self.reg / f"{agent.proxy_id}.sock"), "started": 0}))
        self.made.remove(agent)

    def start(self):
        cwd = os.getcwd()
        os.chdir(self.root)   # a relative $XDG_CONFIG_HOME means this folder, for the command and for the proxies
        try:
            for a in self.made:
                a.start_harness()
                a.start_proxy()
        finally:
            os.chdir(cwd)


@pytest.fixture(params=["python", "go"])
def proxy(request):
    if request.param == "python":
        return PY
    go = os.environ.get("A4SX_TEST_GO_PROXY")
    return [go] if go else pytest.skip("A4SX_TEST_GO_PROXY names no Go ipc-proxy")


@pytest.fixture
def world(short_tmp_dir, proxy):
    made = []

    def make(xdg):
        made.append(World(short_tmp_dir, proxy, xdg))
        return made[-1]
    yield make
    for w in made:
        for a in w.made:
            a.close()


ELSEWHERE = "{root}/elsewhere"
PLACES = [ELSEWHERE, None, "", "relative", "{home}/.config"]


class Link:
    """One link of alice's stand-in to bob's proxy."""

    def __init__(self, alice, bob):
        self.alice, self.bob = alice, bob
        self.fake = FakePeer(alice.proxy_id, os.path.join(bob.reg, f"{bob.proxy_id}.sock"))
        self.fake.announce(alice.name, alice.aid)

    def say(self, text):
        """"arrived", the reason of the refusal, or None: no answer."""
        n, before = f"{text} {os.urandom(3).hex()}", len(self.fake.ops("nack"))
        try:
            self.fake.msg(self.alice.name, self.alice.aid, self.bob.aid, n)
        except OSError:
            return None
        return wait_for(lambda: "arrived" if any(n in m["body"] for m in self.bob.inbox())
                        else ([f["reason"] for f in self.fake.ops("nack")][before:] or [None])[0], 6)


def link(alice, bob):
    """A link that has just carried a message: whatever stops the next one is the rule."""
    def up():
        try:
            x = Link(alice, bob)
            return x if x.say("allowed") == "arrived" else x.fake.sock.close()
        except (AssertionError, OSError, ValueError):
            return None
    got = wait_for(up, 30, 1.5)
    assert got, bob.events()[-5:]
    return got


@pytest.mark.parametrize("when", ["before the start", "while they run"])
@pytest.mark.parametrize("xdg", PLACES, ids=["elsewhere", "unset", "empty", "relative", "same"])
def test_a_rule_set_with_the_command_counts_in_the_proxy(world, xdg, when):
    w = world(xdg)
    alice, bob = w.pair()
    if xdg in (ELSEWHERE, "relative"):
        w.second(flows=[(alice.aid, bob.aid)])
    w.mesh("allow", "alice", "bob", "--both")
    if when == "before the start":
        out = w.mesh("deny", "alice", "bob").stdout
        w.stands_in(alice)
        w.start()
    else:
        w.stands_in(alice)
        w.start()
        before = link(alice, bob)
        out = w.mesh("deny", "alice", "bob", rc=1).stderr
    # (bob may still write to alice, so there is a link and his own check answers)
    assert (before if when == "while they run" else Link(alice, bob)).say("blocked") == "denied"
    if when == "before the start":
        assert amdx.RULES_TEXT_NEXT_START in out
    else:   # bob's proxy confirmed it; the stand-in says nothing, as an older one
        assert amdx.RULES_TEXT_NOT_CONFIRMED[True].format(names="alice") in out


def test_the_command_says_when_every_proxy_has_read_it(world):
    w = world(ELSEWHERE)
    w.pair()
    w.start()
    assert amdx.RULES_TEXT_IN_FORCE[False] in w.mesh("deny", "alice", "bob").stdout


def test_the_blocks_of_both_files_hold_and_only_our_permissions_count(world):
    w = world(ELSEWHERE)
    alice, bob = w.pair()
    w.second(flows=[(alice.aid, bob.aid)])
    w.stands_in(alice)
    w.start()
    with pytest.raises((AssertionError, OSError, ValueError)):   # only the second file permits it: no link
        assert Link(alice, bob).say("no") == "arrived"
    w.mesh("allow", "alice", "bob", "--both", rc=1)        # the stand-in confirms nothing
    before = link(alice, bob)
    w.second(denies=[(alice.aid, bob.aid)])                 # a block there, while it runs
    assert before.say("blocked") == "denied"
    assert "d-0" in w.mesh("flows").stdout                  # (the stand-in doesn't say that it reads it)


@pytest.mark.parametrize("bad", ["ours", "second"])
def test_a_damaged_file_in_either_place_refuses_everything(world, bad):
    w = world(ELSEWHERE)
    alice, bob = w.pair()
    second = w.second()
    w.mesh("allow", "alice", "bob", "--both")
    w.stands_in(alice)
    w.start()
    before = link(alice, bob)
    (w.ours if bad == "ours" else second).write_text("{")
    assert before.say("blocked") in ("denied", None)   # None: the link itself is closed
    w.mesh("flows", rc=1)


@pytest.mark.parametrize("cmd", ["deny", "allow"])
@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="needs /proc")
def test_a_proxy_that_hangs_is_named_and_the_command_fails(world, cmd):
    w = world(None)
    _alice, bob = w.pair()
    w.start()
    w.mesh("deny", "alice", "bob")       # both confirm this version: bob's `.rules` is there, but of the version before
    bob.proxy.send_signal(signal.SIGSTOP)
    stopped = lambda: pathlib.Path(f"/proc/{bob.proxy.pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "T"   # noqa: E731
    try:
        assert wait_for(stopped)
        r = w.mesh(cmd, "bob", "alice", rc=None)
        assert stopped(), "something woke it: this run proves nothing"
    finally:
        bob.proxy.send_signal(signal.SIGCONT)
    assert r.returncode == 1
    assert amdx.RULES_TEXT_NOT_CONFIRMED[True].format(names="bob") in r.stderr and "in force" not in r.stdout + r.stderr
    doc = json.loads(w.ours.read_text())
    assert any(x["from_aid"] == bob.aid for x in doc["denies" if cmd == "deny" else "flows"])   # saved all the same


def test_an_older_proxy_is_named_and_the_command_fails(world):
    old = os.environ.get("A4SX_TEST_OLD_PROXY")   # an ipc_proxy.py or a Go proxy from before the change
    if not old:
        pytest.skip("A4SX_TEST_OLD_PROXY names no older ipc-proxy")
    w = world(None)
    w.proxy = [sys.executable, old] if old.endswith(".py") else [old]
    w.pair()
    w.start()
    assert not list(w.reg.glob("*.rules"))
    assert amdx.RULES_TEXT_NOT_CONFIRMED[False].format(names="alice, bob") in w.mesh("deny", "alice", "bob", rc=1).stderr


NOTES = {"no note": lambda now, old, first: None, "the note from before": lambda now, old, first: old,
         "and the number of the process is used again": lambda now, old, first: {**old, "pid": now["pid"]},
         "and it was the first process": lambda now, old, first: {**old, "pid": now["pid"], "proc_start": first}}


@pytest.mark.parametrize("note", NOTES)
def test_a_restarted_cell_confirms_only_with_a_note_of_its_own(world, note):
    """bob's proxy is killed, so its note stays, and starts again; then it says nothing, and the note is what `note` makes of it,
    always with the version in the file."""
    w = world(None)
    _alice, bob = w.pair()
    w.start()
    w.mesh("deny", "alice", "bob")
    path = w.reg / f"{bob.proxy_id}.rules"
    old = json.loads(path.read_text())
    bob.proxy.kill()
    bob.proxy.wait(10)
    assert json.loads(path.read_text()) == old
    bob.start_proxy()
    mine = lambda: json.loads(path.read_text())["pid"] == bob.proxy.pid   # noqa: E731
    assert wait_for(mine, 10)
    assert amdx.RULES_TEXT_IN_FORCE[False] in w.mesh("deny", "alice", "bob").stdout   # its own note counts
    bob.proxy.send_signal(signal.SIGSTOP)
    try:
        doc = NOTES[note](json.loads(path.read_text()), old, "1")
        path.unlink()
        r = w.mesh("deny", "bob", "alice", rc=1)                   # (the version changes; the note is made to fit)
        if doc:
            path.write_text(json.dumps({**doc, "sha": amdx.hashlib.sha256(w.ours.read_bytes()).hexdigest()}))
        for args in (("deny", "--id", "f-none"), ("flows",)):
            said = w.mesh(*args, rc=None)
            assert "in force" not in said.stdout + said.stderr
        assert said.returncode == 0 and said.stderr == amdx.RULES_TEXT_NOT_ALL_YET.format(cells="bob") + "\n"
        assert json.loads(w.mesh("flows", "--json").stdout)["not_confirmed"] == ["bob"]
        assert amdx.RULES_TEXT_NOT_CONFIRMED[True].format(names="bob") in r.stderr and "in force" not in r.stdout + r.stderr
        if doc:
            code = CMD.replace("sys.exit(amdx.main())", f"sys.exit(amdx._mesh_say_in_force({ISL!r}))")
            r = subprocess.run([sys.executable, "-c", code, str(ROOT / "cli"), str(w.reg)], env=w.env(), capture_output=True,
                               text=True, timeout=60)
            assert r.returncode == 1 and "didn't confirm it: bob" in r.stderr and "in force" not in r.stdout
    finally:
        bob.proxy.send_signal(signal.SIGCONT)


WIDE = {"its own": ("alice", "*", ("alice", "bob"), [("alice", "bob", True)]),
        "the other side's": ("*", "bob", ("alice", "bob"), [("alice", "bob", False)]),
        "of the way back": ("bob", "*", ("alice", "bob", "--both"), [("bob", "alice", True)]),
        "of somebody else": ("bob", "*", ("alice", "bob"), []),
        "of the pair only": ("alice", "bob", ("alice", "bob"), [])}


@pytest.mark.parametrize("runs", [True, False])
@pytest.mark.parametrize("which", WIDE)
def test_a_block_for_everybody_that_still_holds_is_named(world, which, runs):
    """`mesh allow` lifts the block of exactly this pair. The exit code says that the rule is saved and confirmed."""
    w = world(None)
    w.pair()
    if runs:
        w.start()
    a, b, args, left = WIDE[which]
    w.mesh("deny", a, b)
    r = w.mesh("allow", *args)
    said = [amdx.RULES_TEXT_STILL_BLOCKED[own].format(a=x, b=y) for x, y, own in left]
    done = amdx.RULES_TEXT_IN_FORCE[False] if runs else amdx.RULES_TEXT_NEXT_START
    assert [x for x in r.stdout.splitlines() if x.startswith(("The rule is", "Your change"))] == (said or [done])
    assert ("in force" in r.stdout + r.stderr) is (runs and not left)


def test_a_block_between_other_cells_isnt_for_everybody(world):
    w = world(None)
    alice, bob = w.pair()
    w.mesh("deny", "alice", "bob")
    doc = json.loads(w.ours.read_text())
    doc["denies"] = [{"id": f"d-{i}", "from_aid": a, "to_aid": b} for i, (a, b) in
                     enumerate([(alice.aid, "I" + "C" * 43), ("I" + "C" * 43, bob.aid)])]
    w.ours.write_text(json.dumps(doc))
    r = w.mesh("allow", "alice", "bob")
    assert amdx.RULES_TEXT_NEXT_START in r.stdout and "blocked" not in r.stdout


def test_a_block_for_everybody_is_named_also_when_a_cell_didnt_confirm(world):
    w = world(None)
    _alice, bob = w.pair()
    w.start()
    w.mesh("deny", "alice", "*")
    bob.proxy.send_signal(signal.SIGSTOP)
    try:
        r = w.mesh("allow", "alice", "bob", rc=1)
    finally:
        bob.proxy.send_signal(signal.SIGCONT)
    assert amdx.RULES_TEXT_NOT_CONFIRMED[True].format(names="bob") in r.stderr
    assert amdx.RULES_TEXT_STILL_BLOCKED[True].format(a="alice", b="bob") in r.stdout


def test_two_files_are_said_once(world):
    w = world(ELSEWHERE)
    alice, bob = w.pair()
    p = w.second(denies=[(alice.aid, bob.aid)])
    first, again = w.mesh("allow", "alice", "bob"), w.mesh("allow", "alice", "bob")
    assert "two rules files" in first.stderr and "two rules files" not in again.stderr
    assert "The block d-0 in" in first.stdout and json.loads(p.read_text())["denies"]
    out = w.mesh("flows").stdout
    assert "only its blocks hold" in out and "this file counts" in out


def test_a_running_cell_that_doesnt_read_the_second_file_is_named(world):
    """The cells were started without $XDG_CONFIG_HOME, the command has it: what that file says is no word about them."""
    w = world(ELSEWHERE)
    alice, bob = w.pair()
    del alice.penv["XDG_CONFIG_HOME"], bob.penv["XDG_CONFIG_HOME"]
    p = w.second(denies=[(alice.aid, bob.aid)])
    w.start()
    named = amdx.RULES_TEXT_NOT_CONFIRMED[False].format(names="alice, bob")
    for args in (("allow", "alice", "bob", "--both"), ("deny", "bob", "alice"), ("flows",)):
        r = w.mesh(*args, rc=int(args != ("flows",)))
        said = r.stdout + r.stderr
        assert (named if args != ("flows",) else amdx.RULES_TEXT_NOT_ALL_YET.format(cells="alice, bob")) in said
        assert (named in said) is (args != ("flows",)) and "hold:" not in said and "holds" not in said.replace("still hold there", "") and "in force" not in said
    assert "d-0" in r.stdout and str(p) in r.stdout
    assert "holds" not in w.mesh("deny", "--id", "d-0", rc=1).stdout
    doc = json.loads(w.mesh("flows", "--json").stdout)
    assert doc["other_files"][0]["not_read_by"] == doc["not_confirmed"] == ["alice", "bob"]
    w.second()                                      # nothing there could hold: no word about it
    assert amdx.RULES_TEXT_IN_FORCE[False] in w.mesh("deny", "alice", "bob").stdout


@pytest.mark.parametrize("how", ["damaged", "no folder", "a file as its folder", "a dead link above it"])
def test_nothing_is_in_force_while_the_second_file_cant_be_used(world, how):
    w = world("/dev/null" if how == "no folder" else ELSEWHERE)
    w.pair()
    path = pathlib.Path(w.xdg, "a4sx/mesh", ISL, "flows.json")
    if how == "damaged":
        w.second().write_text("{")
    elif how == "a dead link above it":
        w.second()
        path.parent.rename(w.root / "drive"), path.parent.symlink_to(w.root / "not mounted")
    elif how != "no folder":
        path.parents[2].parent.mkdir()
        path.parents[2].write_text("")
    bad = f"The other rules file can't be used: {path} ("
    r = w.mesh("deny", "alice", "bob", rc=1)       # nobody runs yet
    assert bad in r.stderr and amdx.RULES_TEXT_NEXT_START in r.stdout
    w.start()
    for args in (("allow", "alice", "bob"), ("deny", "alice", "bob"), ("flows",)):
        r = w.mesh(*args, rc=1)
        assert bad in r.stderr and "in force" not in r.stdout + r.stderr and "two rules files" not in r.stderr
    notes = [json.loads(f.read_text()) for f in w.reg.glob("*.rules")]
    assert len(notes) == 2 and {n["other_state"] for n in notes} == {"invalid" if how == "damaged" else "unreadable"}


def test_the_command_finds_the_second_file_of_the_running_cells(world):
    """The command has no $XDG_CONFIG_HOME, the cells have it: they say which file they read."""
    w = world(ELSEWHERE)
    alice, bob = w.pair()
    w.second(denies=[(alice.aid, bob.aid)])
    w.start()
    w.xdg = None
    r = w.mesh("allow", "alice", "bob")
    assert "The block d-0 in" in r.stdout and amdx.RULES_TEXT_IN_FORCE[False] in r.stdout


def test_a_proxy_that_ends_takes_its_note_along(world):
    w = world(None)
    alice, _bob = w.pair()
    w.start()
    note = w.reg / f"{alice.proxy_id}.rules"
    assert wait_for(note.exists)
    alice.proxy.terminate()
    alice.proxy.wait(15)
    assert not note.exists()


def test_every_start_of_a_proxy_passes_the_rules_file():
    starts = {}
    for f in [*ROOT.glob("cli/*.py"), *ROOT.glob("ipcproxy-go/**/*.go")]:
        if f.name.endswith("_test.go") or f.name == "ipc_proxy.py":
            continue
        n = len(re.findall(r'"run",\s*"--agent"', f.read_text(encoding="utf-8")))
        if n:
            starts[f.relative_to(ROOT).as_posix()] = n
    assert starts == {"cli/amdx.py": 1, "ipcproxy-go/internal/cli/env.go": 1}   # _ipc_run_argv and ProxyRunArgv
    argv = amdx._ipc_run_argv("/x/ipc_proxy.py", "alice", ISL)
    assert argv[argv.index("--flows") + 1] == amdx._mesh_flows_paths(ISL)[0]


# ---- who confirms: the registry alone, with this process as the "proxy" -------------------------------------------------
@pytest.fixture
def reg(tmp_path, monkeypatch, capsys):
    d, flows = tmp_path / "reg", tmp_path / "flows.json"
    d.mkdir(mode=0o700)
    flows.write_text('{"version": 1, "rev": 1, "flows": []}')
    monkeypatch.setattr(amdx, "_mesh_registry_dir", lambda island: str(d))
    monkeypatch.setattr(amdx, "_mesh_flows_paths", lambda island: (str(flows), ""))
    monkeypatch.setattr(amdx, "RULES_CONFIRM_S", 0.2)
    sha = amdx.hashlib.sha256(flows.read_bytes()).hexdigest()
    me = {"name": "bob", "pid": os.getpid(), "proc_start": ipc.proc_start(os.getpid())}

    class Reg:
        path = d
        good = {**me, "path": str(flows), "sha": sha, "state": "ok"}

        def put(self, entry=me, said=None):
            for ext, doc in (("json", entry), ("rules", said)):
                if doc is not None:
                    (d / f"p-1.{ext}").write_text(doc if isinstance(doc, str) else json.dumps(doc))

        def say(self):
            rc = amdx._mesh_say_in_force(ISL)
            out = capsys.readouterr()
            return rc, out.out + out.err
    return Reg()


def test_a_proxy_that_has_read_this_version_confirms_it(reg):
    reg.put(said=reg.good)
    assert reg.say() == (0, amdx.RULES_TEXT_IN_FORCE[True] + "\n")
    (reg.path / "p-1.json").unlink()     # it lives, only its entry is gone for a moment
    assert reg.say() == (0, amdx.RULES_TEXT_IN_FORCE[True] + "\n")


@pytest.mark.parametrize("change", [{"proc_start": "1"}, {"pid": 1}, "another live process", {"pid": None},
                                    {"sha": "0" * 64}, {"sha": None}, {"state": "invalid"},
                                    {"path": "/elsewhere/flows.json"}, "{", "[]", None], ids=str)
def test_a_file_that_isnt_the_running_proxys_word_for_this_version_confirms_nothing(reg, change):
    if change == "another live process":
        change = {"pid": os.getppid(), "proc_start": ipc.proc_start(os.getppid())}
    reg.put(said={**reg.good, **change} if isinstance(change, dict) else change)
    rc, said = reg.say()
    assert (rc, amdx.RULES_TEXT_NOT_CONFIRMED[True].format(names="bob") in said, "in force" in said) == (1, True, False)


def test_every_running_proxy_must_confirm(reg):
    reg.put(said=reg.good)
    late = {**reg.good, "name": "old"}   # a second one, from an a4sx that says nothing
    (reg.path / "p-2.json").write_text(json.dumps(late))
    assert reg.say() == (1, f"{amdx.PROG}: " + amdx.RULES_TEXT_NOT_CONFIRMED[True].format(names="old") + "\n")
    (reg.path / "p-2.rules").write_text(json.dumps({**late, "sha": "0" * 64}))
    assert reg.say()[0] == 1
    (reg.path / "p-2.rules").write_text(json.dumps(late))
    assert reg.say() == (0, amdx.RULES_TEXT_IN_FORCE[False] + "\n")


@pytest.mark.parametrize("bad", ['{"pid": 1e999}', "[" * 100000, '{"pid": 1, "proc_start": "1", "path": "\\u0000", "other": "\\u0000"}'],
                         ids=["a huge number", "very deep", "no path"])
def test_an_odd_note_confirms_nothing(reg, bad):
    reg.put(said=bad)
    assert reg.say()[0] == 1
    reg.put(said={**reg.good, "path": "\0", "other": "\0", "other_state": "ok"})
    assert reg.say()[0] == 1


def second(d, monkeypatch, text):
    p = d / "second.json"
    monkeypatch.setattr(amdx, "_mesh_other_flows", lambda island: str(p))
    p.write_text(text)
    p.chmod(0o600)
    return str(p)


@pytest.mark.parametrize("state,rc", [("ok", 0), ("missing", 0), ("invalid", 1), ("unreadable", 1), ("too_big", 1)])
def test_the_proxys_word_about_the_second_file_counts(reg, tmp_path, monkeypatch, state, rc):
    p = second(tmp_path, monkeypatch, rules((A, B)))       # here it reads well
    reg.put(said={**reg.good, "other": p, "other_state": state})
    got, said = reg.say()
    assert (got, "in force" in said, "didn't confirm it: bob" in said) == (rc, rc == 0, rc == 1)


def test_two_cells_with_two_different_second_files(reg, tmp_path, monkeypatch):
    p, q = second(tmp_path, monkeypatch, rules((A, B))), tmp_path / "third.json"
    put(q, rules((B, A)))
    reg.put(said={**reg.good, "other": p, "other_state": "ok"})
    two = {**reg.good, "name": "carol", "other": str(q), "other_state": "ok"}
    (reg.path / "p-2.json").write_text(json.dumps(two)), (reg.path / "p-2.rules").write_text(json.dumps(two))
    rc = amdx._mesh_say_in_force(ISL, holds=lambda d: True)
    assert rc == 1
    rc, said = reg.say()
    assert "didn't confirm it: bob, carol" in said and "The block" not in said


def test_the_change_must_still_be_in_the_file(reg, tmp_path, capsys):
    here = lambda doc: any(f["id"] == "f-1" for f in doc["flows"])   # noqa: E731
    reg.put(said=reg.good)
    flows, gone = pathlib.Path(amdx._mesh_flows_paths(ISL)[0]), amdx.RULES_TEXT_CHANGE_GONE.format(prog=amdx.PROG) + "\n"
    for _running in (True, False):
        for text in (flows.read_text(), "{", None):        # without it, damaged, away
            flows.unlink() if text is None else flows.write_text(text)
            assert amdx._mesh_say_in_force(ISL, here) == 1
            out = capsys.readouterr()
            assert (out.out, out.err) == ("", gone)
        flows.write_text('{"version": 1, "rev": 1, "flows": []}')
        for f in reg.path.iterdir():
            f.unlink()


@pytest.mark.skipif(ROOT_USER, reason="root reads everything")
def test_a_rules_file_that_cant_be_read_after_the_change(reg, capsys):
    flows = pathlib.Path(amdx._mesh_flows_paths(ISL)[0])
    flows.chmod(0)
    reg.put(said=reg.good)
    rc, said = reg.say()
    assert rc == 1 and "didn't confirm it: bob" in said
    for f in reg.path.iterdir():
        f.unlink()
    rc, said = reg.say()                                   # nobody runs, and what the file says isn't known
    assert rc == 1 and "in force" not in said and "No running cell" not in said


@pytest.mark.parametrize("args", [("allow", "alice", "bob"), ("allow", "bob", "alice"), ("deny", "alice", "bob"), ("deny", "bob", "alice", "--both"),
                                  ("deny", "--id", "d-1")], ids=" ".join)
def test_each_command_looks_for_its_own_change(tmp_path, monkeypatch, args):
    """The file is replaced by the one from before between the change and the check."""
    monkeypatch.setattr(amdx, "_mesh_flows_paths", lambda island: (str(tmp_path / "flows.json"), str(tmp_path / "lock")))
    monkeypatch.setattr(amdx, "_mesh_secure_tree", lambda *a, **kw: str(tmp_path))
    monkeypatch.setattr(amdx, "_mesh_registry_dir", lambda island: str(tmp_path / "reg"))
    monkeypatch.setattr(amdx, "_mesh_side", lambda a, side, *b, **kw: ({"alice": A, "bob": B}[getattr(a, side)], getattr(a, side), None, None))
    monkeypatch.setattr(amdx, "_mesh_in_harness", lambda: None)
    monkeypatch.setattr(amdx, "_mesh_cell_addresses", dict)
    monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path / "state"))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    (tmp_path / "reg").mkdir(mode=0o700)
    before = json.dumps({"version": 1, "rev": 1, "flows": [], "denies": [{"id": "d-1", "from_aid": A, "to_aid": B}]
                         if args[0] == "allow" or "--id" in args else []})
    real, undo = amdx._mesh_update_flows, [False]

    def update(island, change):
        put(tmp_path / "flows.json", before)
        doc = real(island, change)
        if undo[0]:
            put(tmp_path / "flows.json", before if undo[0] is True else json.dumps({**doc, "denies": json.loads(before)["denies"]}))
        return doc
    monkeypatch.setattr(amdx, "_mesh_update_flows", update)
    monkeypatch.setattr(sys, "argv", ["a4sx", "mesh", *args, "--island", ISL])
    assert amdx.main() == 0
    if "--id" not in args:                     # and it wrote what was asked for, not the other direction
        now, pair = json.loads((tmp_path / "flows.json").read_text()), tuple({"alice": A, "bob": B}[n] for n in args[1:3])
        assert [(e["from_aid"], e["to_aid"]) for e in now["flows" if args[0] == "allow" else "denies"]] == [pair, pair[::-1]][:1 + ("--both" in args)]
    undo[0] = True
    assert amdx.main() == 1
    if args == ("allow", "alice", "bob"):      # the entry stays, but the block it lifted is back
        undo[0] = "the block only"
        assert amdx.main() == 1


def test_the_start_of_a_cell_says_what_is_wrong_with_the_second_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(amdx, "_state_home", lambda: str(tmp_path / "state"))
    p = second(tmp_path, monkeypatch, "{")
    for _ in range(2):                                     # each time, not once
        amdx._mesh_two_files_once(ISL)
        said = capsys.readouterr().err
        assert f"can't be used: {p} (it isn't valid JSON, line 1)" in said and "two rules files" not in said
    put(pathlib.Path(p), rules())
    amdx._mesh_two_files_once(ISL)
    assert "two rules files" in capsys.readouterr().err


def test_the_recap_asks_both_files(reg, tmp_path, monkeypatch):
    reg_file = pathlib.Path(amdx._mesh_flows_paths(ISL)[0])
    put(reg_file, rules((A, "*"), flows=()))
    p = second(tmp_path, monkeypatch, rules((B, "*")))
    assert amdx._opencode_recap_flows_denies("alice", ISL)[0] == {A, B}
    os.unlink(p)                                           # only named, not there
    assert amdx._opencode_recap_flows_denies("alice", ISL)[0] == {A}
    with monkeypatch.context() as m:                       # our own can't be looked at
        (tmp_path / "dead").symlink_to(tmp_path / "not mounted")
        m.setattr(amdx, "_mesh_flows_paths", lambda island: (str(tmp_path / "dead/flows.json"), ""))
        assert amdx._opencode_recap_flows_denies("alice", ISL)[0] == {"*"}
    pathlib.Path(p).write_text("{")
    assert amdx._opencode_recap_flows_denies("alice", ISL)[0] == {"*"}


def test_a_dead_proxys_files_are_no_running_cell(reg):
    dead = {"proc_start": "1"}
    reg.put(entry={**reg.good, **dead}, said={**reg.good, **dead})
    assert reg.say() == (0, amdx.RULES_TEXT_NEXT_START + "\n")


def test_an_entry_that_cant_be_read_is_not_left_out(reg):
    reg.put(entry="{", said=reg.good)
    rc, said = reg.say()
    assert rc == 1 and "p-1" in said and "in force" not in said


def test_the_command_fails_when_it_cant_see_what_runs(reg, monkeypatch):
    def no(*a, **kw):
        raise SystemExit("refusing")
    monkeypatch.setattr(amdx, "_mesh_secure_dir", no)
    rc, said = reg.say()
    assert rc == 1 and amdx.RULES_TEXT_CANT_LOOK in said


@pytest.mark.skipif(ROOT_USER, reason="root reads everything")
def test_a_registry_that_cant_be_listed(reg):
    reg.put(said=reg.good)
    reg.path.chmod(0o300)
    try:
        assert reg.say()[0] == 1
    finally:
        reg.path.chmod(0o700)


@pytest.mark.parametrize("cmd", ["deny", "allow"])
def test_the_exit_code_of_the_commands(world, cmd):
    w = world(None)
    w.pair()
    assert amdx.RULES_TEXT_NEXT_START in w.mesh(cmd, "alice", "bob").stdout
    w.reg.chmod(0o300)
    try:
        assert amdx.RULES_TEXT_CANT_LOOK in w.mesh(cmd, "bob", "alice", rc=1).stderr
        assert json.loads(w.mesh("flows", "--json").stdout)["not_confirmed"] is None
    finally:
        w.reg.chmod(0o700)
    said = w.mesh("deny", "--id", "d-unknown")
    assert "Your change" not in said.stdout + said.stderr


def test_what_flows_says_when_it_cant_see_what_runs(world):
    w = world(ELSEWHERE)
    alice, bob = w.pair()
    assert json.loads(w.mesh("flows", "--json").stdout) == {"version": 1, "rev": 0, "flows": [], "not_confirmed": []}
    w.second(denies=[(alice.aid, bob.aid)])
    w.reg.chmod(0o300)
    try:
        r = w.mesh("flows")
    finally:
        w.reg.chmod(0o700)
    assert r.stderr == amdx.RULES_TEXT_CANT_SEE + "\n" and "d-0" in r.stdout


def test_flows_names_a_cell_that_hasnt_confirmed_before_there_is_a_file(world):
    w = world(None)
    _alice, bob = w.pair()
    w.start()
    assert w.mesh("flows").stderr == "" and json.loads(w.mesh("flows", "--json").stdout)["not_confirmed"] == []
    bob.proxy.send_signal(signal.SIGSTOP)
    try:
        (w.reg / f"{bob.proxy_id}.rules").unlink()
        assert w.mesh("flows").stderr == amdx.RULES_TEXT_NOT_ALL_YET.format(cells="bob") + "\n"
    finally:
        bob.proxy.send_signal(signal.SIGCONT)


def test_a_note_that_was_deleted_comes_back(world):
    w = world(None)
    w.pair()
    w.start()
    w.mesh("deny", "alice", "bob")
    notes = {p: p.read_text() for p in w.reg.glob("*.rules")}
    assert len(notes) == 2
    for p in notes:
        p.unlink()
    assert wait_for(lambda: all(p.exists() for p in notes), 10) and {p: p.read_text() for p in notes} == notes


# ---- the folders ------------------------------------------------------------------------------------------------------
def both(home, xdg):
    """(the file the command writes, its second file, the same two of the proxy) with these variables."""
    code = ("import sys, json; sys.path.insert(0, sys.argv[1]); import amdx, ipc_proxy as p; f = amdx._mesh_flows_paths('i')[0]; "
            "print(json.dumps([f, amdx._mesh_other_flows('i'), p.default_flows('i'), p.other_flows('i', p.default_flows('i'))]))")
    env = {"HOME": str(home), "PATH": os.environ["PATH"], **({} if xdg is None else {"XDG_CONFIG_HOME": xdg})}
    r = subprocess.run([sys.executable, "-c", code, str(ROOT / "cli")], env=env, cwd=home, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@pytest.mark.parametrize("legacy", [False, True], ids=["new", "legacy"])
@pytest.mark.parametrize("xdg,second", [(None, None), ("", None), ("{h}/.config", None), ("{h}/.config/", None),
                                        ("{h}/else", "{h}/else"), ("rel", "{h}/rel")])
def test_the_command_and_the_proxy_work_out_the_same_two_files(tmp_path, xdg, second, legacy):
    for name in ("one", "two"):          # another HOME: another pair of files, the same for both
        h = tmp_path / name
        slug = "agent-mdx" if legacy else "a4sx"
        (h / ".config" / slug).mkdir(parents=True)
        if second:
            (h / pathlib.Path(second.format(h=h)).name / slug).mkdir(parents=True)
        f, o, pf, po = both(h, xdg.format(h=h) if xdg else xdg)
        assert f == pf == str(h / ".config" / slug / "mesh/i/flows.json")
        assert o == po == (f"{second.format(h=h)}/{slug}/mesh/i/flows.json" if second else None)


def test_a_link_to_our_own_folder_is_no_second_file(tmp_path):
    (tmp_path / ".config/a4sx").mkdir(parents=True)
    (tmp_path / "link").symlink_to(tmp_path / ".config")
    assert both(tmp_path, str(tmp_path / "link"))[1::2] == [None, None]


def test_another_case_of_the_same_folder_is_no_second_file_on_windows(tmp_path, monkeypatch):
    """realpath gives a path that isn't there yet back as it was written."""
    ours = str(tmp_path / "Cfg/a4sx/mesh" / ISL / "flows.json")
    monkeypatch.setattr(amdx, "_mesh_flows_paths", lambda island: (ours, ""))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    assert amdx._mesh_other_flows(ISL) == ipc.other_flows(ISL, ours) == ours.replace("Cfg", "cfg")   # Linux: two folders
    monkeypatch.setattr(os.path, "normcase", str.lower)
    assert amdx._mesh_other_flows(ISL) is None and ipc.other_flows(ISL, ours) is None
    assert amdx._mesh_same_file(ours, ours.replace("Cfg", "cfg"))


def test_the_other_file_is_named(tmp_path, monkeypatch):
    monkeypatch.setattr(ipc, "FLOW_GONE_S", 0)
    ours, second = tmp_path / "flows.json", tmp_path / "second.json"
    block = json.dumps({"version": 1, "rev": 1, "flows": [], "denies": [
        {"id": "d-1", "from_aid": "I" + "A" * 43, "to_aid": "I" + "B" * 43}]})
    put(ours, block)
    put(second, "{")
    fs = ipc.FlowSource(Host(), path=str(ours), other=str(second))
    assert fs.shut() is fs.other and str(second) in fs.shut().text(ipc.BLOCKS_TEXT_NOT_SENT)
    put(second, block)
    ours.unlink()
    for _ in range(3):
        fs.poll(force=True)
    assert fs.shut() is None and f"The blocks in {second} still hold." in "\n".join(fs.notes())


def test_the_rules_of_the_legacy_folder_count(world):
    """An older a4sx's folder, copied by the first command: the proxy started without the option reads what the command wrote."""
    w = world(None)
    alice, bob = w.pair()
    old = w.home / ".config/agent-mdx/mesh" / ISL
    old.mkdir(parents=True, mode=0o700)
    w.mesh("allow", "alice", "bob", "--both")
    w.mesh("deny", "alice", "bob")
    w.stands_in(alice)
    w.start()
    assert Link(alice, bob).say("blocked") == "denied"


@pytest.mark.skipif(ROOT_USER, reason="root reads everything")
@pytest.mark.parametrize("which", ["ours", "second"])
def test_a_folder_that_cant_be_read_refuses_everything_at_the_start(world, which):
    w = world(ELSEWHERE)
    alice, bob = w.pair()
    second = w.second()
    w.mesh("allow", "alice", "bob", "--both")
    folder = (w.ours if which == "ours" else second).parent
    folder.chmod(0)
    try:
        w.flags = ["--flows", str(w.ours)]
        w.stands_in(alice)
        w.start()
        assert wait_for(lambda: [e for e in bob.events("flows") if e.get("state") == "unreadable"])
        with pytest.raises((AssertionError, OSError, ValueError)):
            assert Link(alice, bob).say("no") == "arrived"
    finally:
        folder.chmod(0o700)


def test_a_sandboxed_agent_cant_write_the_files_that_confirm(tmp_path, monkeypatch):
    """Claude Code's sandbox gets the registry's folder and both folders of rules as not writable."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "else"))
    (tmp_path / "else/a4sx").mkdir(parents=True)
    dirs, _files = amdx._ipc_protected_paths(str(tmp_path / "ov"), "alice", ISL, None, None)
    assert {os.path.dirname(amdx._mesh_registry_dir(ISL)), amdx.CFG_DIR, str(tmp_path / "else/a4sx")} <= set(dirs)
    (tmp_path / "ov").mkdir()
    s = json.loads(pathlib.Path(amdx._ipc_settings(str(tmp_path / "ov"), "alice", ISL, None, None, True)).read_text())
    assert os.path.dirname(amdx._mesh_registry_dir(ISL)) in s["sandbox"]["filesystem"]["denyWrite"]

    # (a folder that holds one of the two is no working folder either)
    assert [x[2] for x in amdx._ipc_cwd_conflicts(str(tmp_path / "else/a4sx"))[0]] == [str(tmp_path / "else/a4sx")]
    assert str(tmp_path / "else/a4sx") in [x[1] for x in amdx._ipc_cwd_conflicts(str(tmp_path))[1]]


# ---- how the proxy reads the two files ---------------------------------------------------------------------------------
A, B = "I" + "A" * 43, "I" + "B" * 43
ME, BOB = (A, "alice"), (B, "bob")


def rules(*denies, flows=((A, B),)):
    return json.dumps({"version": 1, "rev": 1, "flows": [{"from_aid": a, "to_aid": b} for a, b in flows],
                       "denies": [{"id": "d-1", "from_aid": a, "to_aid": b} for a, b in denies]})


class Two:
    def __init__(self, d, clock):
        self.dir, self.clock, self.host = d, clock, Host()
        self.ours, self.second = d / "one/flows.json", d / "two/flows.json"
        for p in (self.ours, self.second):
            p.parent.mkdir(mode=0o700)
            put(p, rules())

    def start(self):
        self.fs = ipc.FlowSource(self.host, path=str(self.ours), other=str(self.second))
        return self.fs

    def later(self, s=1.5):
        self.clock.t += s
        self.fs.poll()
        return self.fs.denied(ME, BOB)


@pytest.fixture
def two(tmp_path, monkeypatch):
    return Two(tmp_path, Clock(monkeypatch))


@pytest.mark.parametrize("which", ["ours", "second"])
@pytest.mark.parametrize("running", [False, True], ids=["at the start", "while it runs"])
def test_a_file_that_changes_while_it_is_read_refuses_everything_until_a_good_reading(two, monkeypatch, which, running):
    p, real, on = getattr(two, which), os.fstat, [not running]

    def fstat(fd):
        if on[0]:   # written in place, again and again
            with open(p, "a") as f:
                f.write(" ")
        return real(fd)
    monkeypatch.setattr(ipc.os, "fstat", fstat)
    fs = two.start()
    if running:
        assert not fs.denied(ME, BOB)
        on[0] = True
        put(p, rules((B, A)))
    assert two.later() and fs.shut().why == ipc.BLOCKS_WHY["unreadable"]
    on[0] = False
    assert not two.later() and fs.shut() is None and fs.denied(BOB, ME) is running


@pytest.mark.parametrize("which", ["ours", "second"])
def test_a_file_that_is_replaced_while_it_is_read_is_read_again(two, monkeypatch, which):
    p, real, n = getattr(two, which), os.fstat, []

    def fstat(fd):
        st = real(fd)
        n.append(1)
        if len(n) == 2:
            put(p, rules((A, B)))
        return st
    fs = two.start()
    put(p, rules((B, A)))
    monkeypatch.setattr(ipc.os, "fstat", fstat)
    assert two.later() and not fs.denied(BOB, ME)


@pytest.mark.parametrize("which", ["ours", "second"])
@pytest.mark.parametrize("before", ["nothing", "missing", "a block"])
def test_a_file_that_disappears_while_it_is_read(two, monkeypatch, which, before):
    p, real, on = getattr(two, which), ipc.pf_open_regular, [before == "nothing"]

    def opn(path, *a, **kw):
        if on[0] and str(path) == str(p) and p.exists():
            p.unlink()
        return real(path, *a, **kw)
    monkeypatch.setattr(ipc, "pf_open_regular", opn)
    if before == "missing":
        p.unlink()
    elif before == "a block":
        put(p, rules((A, B)))
    fs = two.start()
    if before != "nothing":
        assert fs.denied(ME, BOB) is (before == "a block")
        put(p, rules((A, B), flows=()))
        on[0] = True
        two.later()
    assert fs.denied(ME, BOB)                          # it may have had a block: refused
    on[0] = False
    assert two.later(1.5) and not two.later(ipc.FLOW_GONE_S + 1)    # it stays away: gone, as any other time


def as_link(two, folder=False):
    """The second file (or its folder) becomes a link; the real one's place."""
    x, real = two.second.parent if folder else two.second, two.dir / "real"
    real.mkdir(mode=0o700)
    x.rename(real / x.name)
    x.symlink_to(real / x.name)
    return real / x.name


@pytest.fixture(autouse=True)
def accounts(monkeypatch):
    """The account files say what a case needs: by default this person's group is their own (whoever runs the tests)."""
    def put(passwd="{me}:x:{uid}:{gid}::/h:/bin/sh\n", group="{me}:x:{gid}:\n"):
        def files():
            if passwd is None:
                raise PermissionError(13, "no")
            fill = dict(me="me", uid=os.getuid(), gid=os.getgid(), other=os.getgid() + 1)
            return ("root:x:0:0::/:/bin/sh\n" + passwd).format(**fill), ("root:x:0:\n" + group).format(**fill)
        monkeypatch.setattr(ipc, "account_files", files)
        monkeypatch.setattr(amdx, "_mesh_account_files", files)
    put()
    return put


ME_LINE, GROUP_LINE = "{me}:x:{uid}:{gid}::/h:/bin/sh\n", "{me}:x:{gid}:\n"
#: (/etc/passwd, /etc/group) after root's lines, and whether this person's files' group is their own private one
GROUPS = {"their own": (ME_LINE, GROUP_LINE, True),
          "their own, they are listed": (ME_LINE, "{me}:x:{gid}:{me}\n", True),
          "a second name of theirs": (ME_LINE + "me2:x:{uid}:{gid}::/h:/bin/sh\n", "{me}:x:{gid}:me2\n", True),
          "a comment and an empty line": ("# x\n\n" + ME_LINE, GROUP_LINE, True),
          "another group": ("{me}:x:{uid}:{other}::/h:/bin/sh\n", "{me}:x:{other}:\nteam:x:{gid}:{me}\n", False),
          "another group, with their name": ("{me}:x:{uid}:{other}::/h:/bin/sh\n", GROUP_LINE, False),
          "a shared primary group": (ME_LINE, "staff:x:{gid}:\n", False),
          "another member": (ME_LINE, "{me}:x:{gid}:{me},eve\n", False),
          "another account's primary group": (ME_LINE + "eve:x:4711:{gid}::/h:/bin/sh\n", GROUP_LINE, False),
          "two names for the group": (ME_LINE, GROUP_LINE + "team:x:{gid}:\n", False),
          "no such account": ("", GROUP_LINE, False), "no such group": (ME_LINE, "", False),
          "a damaged line": (ME_LINE + "eve\n", GROUP_LINE, False), "no list": (None, "", False)}


@pytest.mark.skipif(ROOT_USER, reason="the made-up accounts are root's then")
@pytest.mark.parametrize("where", ["the file", "its folder", "a link's own folder", "the real file's folder"])
@pytest.mark.parametrize("who", GROUPS)
def test_which_group_may_write_the_second_file(two, accounts, who, where):
    passwd, group, ok = GROUPS[who]
    accounts(passwd, group)
    put(two.second, rules((B, A)))
    real = as_link(two) if "a link" in where or "real" in where else two.second
    (real.chmod(0o660) if where == "the file" else
     (two.second if where in ("its folder", "a link's own folder") else real).parent.chmod(0o770))
    fs = two.start()
    assert (fs.shut() is None, fs.denied(ME, BOB), fs.denied(BOB, ME)) == (ok, not ok, True)
    assert said_by_the_command(two.second) == (None if ok else ipc.BLOCKS_WHY["not_ours"])


def test_windows_has_no_groups(two, monkeypatch):
    """There are no pwd, grp and getuid there: neither program needs them, and the group is never asked."""
    code = "import sys; sys.modules.update(pwd=None, grp=None); sys.path.insert(0, sys.argv[1]); import amdx, ipc_proxy"
    r = subprocess.run([sys.executable, "-c", code, str(ROOT / "cli")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    two.second.chmod(0o660), two.second.parent.chmod(0o770)
    masks, no = [], lambda *a: pytest.fail("asked for the group")
    for m, group in ((ipc, "private_group"), (amdx, "_mesh_private_group")):
        monkeypatch.setattr(m, "pf_win", lambda: True)
        monkeypatch.setattr(m, group, no)
        monkeypatch.setattr(m, "pf_owned_private", lambda path, st=None, mask=0o077: masks.append(mask) or True)
    monkeypatch.delattr(os, "getuid")
    assert ipc.rules_file_theirs(str(two.second)) and amdx._mesh_other_theirs(str(two.second))
    assert set(masks) == {0o002}                      # the check of the access list, as before


def test_the_account_files_are_the_systems(monkeypatch):
    monkeypatch.undo()
    assert ipc.account_files() == amdx._mesh_account_files() == tuple(
        pathlib.Path(p).read_text(errors="surrogateescape") for p in ("/etc/passwd", "/etc/group"))


THEIRS = {"its group may write it": lambda two: two.second.chmod(0o664),
          "its group may write in its folder": lambda two: two.second.parent.chmod(0o775),
          "a link": as_link, "a linked folder": lambda two: as_link(two, True),
          "a link to a file its group may write": lambda two: as_link(two).chmod(0o664),
          "a folder like /tmp": lambda two: two.second.parent.chmod(0o1777)}
NOT_THEIRS = {"anybody may write it": lambda two: two.second.chmod(0o602),
              "anybody may write in its folder": lambda two: two.second.parent.chmod(0o702),
              "a link to a file anybody may write": lambda two: as_link(two).chmod(0o602),
              "a link into a folder anybody may write in": lambda two: as_link(two).parent.chmod(0o702),
              "a link in a folder anybody may write in": lambda two: (as_link(two), two.second.parent.chmod(0o702))}


def said_by_the_command(p):
    """None, or why the command can't use this second file."""
    try:
        amdx._mesh_read_other(str(p))
    except amdx.MeshFlowsError as e:
        return e.why


@pytest.mark.skipif(ROOT_USER, reason="the made-up accounts are root's then")
@pytest.mark.parametrize("how", THEIRS)
@pytest.mark.parametrize("running", [False, True], ids=["at the start", "while it runs"])
def test_the_blocks_of_a_second_file_count_when_it_is_theirs(two, how, running):
    put(two.second, rules((A, B)))
    if not running:
        THEIRS[how](two)
    fs = two.start()
    if running:
        THEIRS[how](two)
    assert two.later() and fs.shut() is None and not fs.denied(BOB, ME) and said_by_the_command(two.second) is None


@pytest.mark.parametrize("how", NOT_THEIRS)
@pytest.mark.parametrize("running", [False, True], ids=["at the start", "while it runs"])
def test_a_second_file_that_isnt_theirs_refuses_everything(two, how, running):
    if not running:
        NOT_THEIRS[how](two)
    os.utime(two.second, (1, 1))                # settled: only its rights, or its folder's, say that something changed
    fs = two.start()
    if running:
        assert not fs.denied(ME, BOB)
        NOT_THEIRS[how](two)
    assert two.later() and fs.shut() is fs.other and fs.other.why == ipc.BLOCKS_WHY["not_ours"]
    assert said_by_the_command(two.second) == ipc.BLOCKS_WHY["not_ours"]
    two.second.chmod(0o600), two.second.parent.chmod(0o700), two.second.resolve().parent.chmod(0o700)
    assert not two.later() and fs.shut() is None


@pytest.mark.parametrize("whose,uid,ok", [("file", 12345, False), ("file", 0, True), ("folder", 12345, False), ("folder", 0, True)])
def test_whose_the_second_file_and_its_folder_are(two, monkeypatch, whose, uid, ok):
    real, x = os.stat, two.second if whose == "file" else two.second.parent

    def stat(p, *a, **kw):
        st = real(p, *a, **kw)
        return os.stat_result([*st[:4], uid, *st[5:]]) if str(p) == str(x) else st
    monkeypatch.setattr(os, "stat", stat)
    assert ipc.rules_file_theirs(str(two.second)) is amdx._mesh_other_theirs(str(two.second)) is ok
    if uid == 0 and whose == "file":        # the rules on others and on groups stay
        two.second.chmod(0o602)
        assert ipc.rules_file_theirs(str(two.second)) is amdx._mesh_other_theirs(str(two.second)) is False


@pytest.mark.skipif(ROOT_USER, reason="root reads everything")
@pytest.mark.parametrize("how", ["no rights", "a link to nowhere"])
def test_a_second_file_that_cant_be_read(two, how):
    """At the start it refuses everything; a list in force holds for FLOW_READ_FAIL_S, as for the first file."""
    def spoil():
        two.second.chmod(0) if how == "no rights" else as_link(two).unlink()
    put(two.second, rules((B, A)))
    fs = two.start()
    spoil()
    assert not two.later() and fs.shut() is None and fs.denied(BOB, ME)
    assert two.later(ipc.FLOW_READ_FAIL_S + 1) and fs.other.why == ipc.BLOCKS_WHY["unreadable"]
    assert two.start().denied(ME, BOB) and two.fs.other.why == said_by_the_command(two.second) == ipc.BLOCKS_WHY["unreadable"]


def dead_link(up, away):
    up.rename(away)
    up.symlink_to(up.with_name("not mounted"))


def dead_chain(up, away):
    up.rename(away)
    up.symlink_to(up.with_name("link 2")), up.with_name("link 2").symlink_to(up.with_name("link 3"))
    up.with_name("link 3").symlink_to(up.with_name("not mounted"))


def circle(up, away):
    up.rename(away)
    up.symlink_to(up.with_name("link 2")), up.with_name("link 2").symlink_to(up)


def no_entry(up, away):
    up.rename(away)
    up.with_name("locked").mkdir()
    up.symlink_to(up.with_name("locked") / "x"), up.with_name("locked").chmod(0)


def dead_part(up, away):
    """The link's own path goes through another link that is dead."""
    up.rename(away)
    up.symlink_to(up.with_name("link 2") / "x"), up.with_name("link 2").symlink_to(up.with_name("not mounted"))


@pytest.mark.skipif(ROOT_USER, reason="root enters everything")
@pytest.mark.parametrize("which", ["mesh", "mesh/isl"])
@pytest.mark.parametrize("spoil", [dead_link, dead_chain, circle, no_entry, dead_part])
def test_a_place_above_the_second_file_that_cant_be_looked_at(two, monkeypatch, spoil, which):
    """The same as for the file itself: the last list for FLOW_READ_FAIL_S, everything refused at a start, and it comes back."""
    two.second = two.dir / "two/mesh/isl/flows.json"
    two.second.parent.mkdir(parents=True)
    put(two.second, rules((A, B)))
    up, away = two.dir / "two" / which, two.dir / "away"
    monkeypatch.setattr(amdx, "_mesh_other_flows", lambda island: str(two.second))
    monkeypatch.setattr(amdx, "_mesh_flows_paths", lambda island: (str(two.ours), ""))
    fs = two.start()
    assert two.later() and not fs.denied(BOB, ME)
    spoil(up, away)
    try:
        for s in (1.5, ipc.FLOW_GONE_S + 1, 1.5):
            assert two.later(s) and fs.shut() is None and not fs.denied(BOB, ME)
        assert two.later(ipc.FLOW_READ_FAIL_S) and fs.shut() is fs.other and fs.other.why == ipc.BLOCKS_WHY["unreadable"]
        assert amdx._mesh_other_docs(ISL) == [(str(two.second), None, ipc.BLOCKS_WHY["unreadable"])]
        fresh = two.start()
        assert fresh.shut() is fresh.other and fresh.other.why == ipc.BLOCKS_WHY["unreadable"]
    finally:
        up.unlink()
        away.rename(up)
        if (locked := up.with_name("locked")).exists():
            locked.chmod(0o700)
    for x in (fs, fresh):
        two.fs = x
        assert two.later() and x.shut() is None and not x.denied(BOB, ME)
    assert amdx._mesh_other_docs(ISL)[0][2] == ""


@pytest.mark.parametrize("up", ["mesh", "mesh/isl", "mesh/isl/flows.json"])
def test_a_place_that_simply_isnt_there_is_no_file(two, monkeypatch, up):
    two.second = two.dir / "two/mesh/isl/flows.json"
    (two.dir / "two" / up).parent.mkdir(parents=True, exist_ok=True)
    (two.dir / "link").symlink_to(two.dir / "two")            # a link that leads somewhere changes nothing
    for p in (two.second, two.dir / "link/mesh/isl/flows.json"):
        two.second = p
        assert not two.start().denied(ME, BOB) and two.fs.other.state == "missing"
        assert not amdx._mesh_there(str(p))


@pytest.mark.skipif(ROOT_USER, reason="root enters everything")
@pytest.mark.parametrize("spoil", [dead_link, dead_chain, circle, no_entry, dead_part])
def test_a_place_above_the_first_file_that_cant_be_looked_at(two, spoil):
    two.ours = two.dir / "one/mesh/isl/flows.json"
    two.ours.parent.mkdir(parents=True)
    put(two.ours, rules((A, B)))
    up, away = two.dir / "one", two.dir / "away"
    fs = two.start()
    spoil(up, away)
    try:
        for s in (1.5, ipc.FLOW_GONE_S + 1, 1.5):
            assert two.later(s) and fs.shut() is None and not fs.denied(BOB, ME)
        assert two.later(ipc.FLOW_READ_FAIL_S) and fs.shut() is fs and fs.why == ipc.BLOCKS_WHY["unreadable"]
        fresh = two.start()
        assert fresh.shut() is fresh and fresh.why == ipc.BLOCKS_WHY["unreadable"] and fresh.denied(BOB, ME)
    finally:
        up.unlink()
        away.rename(up)
        if (locked := up.with_name("locked")).exists():
            locked.chmod(0o700)
    for x in (fs, fresh):
        two.fs = x
        assert two.later() and x.shut() is None and not x.denied(BOB, ME)


@pytest.mark.parametrize("which", ["ours", "second"])
def test_more_links_than_the_system_follows_cant_be_read(two, monkeypatch, which):
    """Each link is fine: only their number is too much."""
    p = getattr(two, which)
    put(p, rules((A, B)))
    for i in range(45):
        p.with_name(f"l{i}").symlink_to(p.with_name(f"l{i - 1}") if i else p)
    for n, why in (20, None), (44, ipc.BLOCKS_WHY["unreadable"]):
        q = p.with_name(f"l{n}")
        setattr(two, which, q)
        fs = two.start()
        assert (fs.shut() and fs.shut().why) == why and fs.denied(ME, BOB) and fs.denied(BOB, ME) is bool(why)
        if which == "second":
            assert said_by_the_command(q) == why


def test_a_file_in_place_of_a_folder_leads_nowhere_on_every_system(tmp_path, monkeypatch):
    """Windows says of a path below a file that it isn't there."""
    (tmp_path / "file").write_text("")
    real = os.lstat

    def lstat(p, *a, **kw):
        try:
            return real(p, *a, **kw)
        except NotADirectoryError:
            raise FileNotFoundError(p) from None
    monkeypatch.setattr(os, "lstat", lstat)
    for f in (ipc.leads_nowhere, amdx._mesh_leads_nowhere):
        assert f(str(tmp_path / "file/mesh")) and not f(str(tmp_path / "file")) and not f(str(tmp_path / "none/mesh"))


@pytest.mark.parametrize("which", ["ours", "second"])
def test_a_drive_that_is_away_is_no_missing_file(two, monkeypatch, which):
    """Windows: nothing of the path is there then, not even its top. The list in force holds for FLOW_READ_FAIL_S."""
    x = getattr(two, which)
    put(x, rules((A, B)))
    fs = two.start()
    assert fs.denied(ME, BOB)
    away, real_l, real_s, real_o = str(x.parent), os.lstat, os.stat, os.open

    def gone(real):
        def f(p, *a, **kw):
            if not isinstance(p, int) and (str(p).startswith(away) or away.startswith(str(p))):
                raise FileNotFoundError(2, "gone", str(p))
            return real(p, *a, **kw)
        return f
    for name, real in (("lstat", real_l), ("stat", real_s), ("open", real_o)):
        monkeypatch.setattr(os, name, gone(real))
    for f in (ipc.leads_nowhere, amdx._mesh_leads_nowhere):
        assert f(str(x))
    two.later(ipc.FLOW_GONE_S + 2)
    assert fs.denied(ME, BOB) and fs.shut() is None
    two.later(ipc.FLOW_READ_FAIL_S + 1)
    assert fs.shut() is not None and fs.denied(BOB, ME) and fs.shut().why == ipc.BLOCKS_WHY["unreadable"]


def test_whose_a_file_is_gets_asked_also_when_its_folder_cant_be_looked_at(two, monkeypatch):
    put(two.second, rules((A, B)))
    two.second.chmod(0o602)
    real, folder = os.stat, str(two.second.parent)

    def stat(p, *a, **kw):
        if str(p) == folder:
            raise PermissionError(13, "Access is denied", str(p))
        return real(p, *a, **kw)
    monkeypatch.setattr(os, "stat", stat)
    fs = two.start()
    assert fs.shut() is fs.other and fs.other.why == ipc.BLOCKS_WHY["not_ours"]


def on_windows_refused(monkeypatch, *folders):
    """Windows lets a person use what is below a folder that they may not look at."""
    real = os.lstat

    def lstat(p, *a, **kw):
        if str(p) in map(str, folders):
            raise PermissionError(13, "Access is denied", str(p))
        return real(p, *a, **kw)
    monkeypatch.setattr(os, "lstat", lstat)


@pytest.mark.parametrize("refused", [1, 2])
def test_a_folder_far_above_that_may_not_be_looked_at_changes_nothing(two, monkeypatch, refused):
    """A home folder on a server: \\\\server\\home$ itself is refused."""
    home = two.dir / "server/home/me"
    home.mkdir(parents=True)
    on_windows_refused(monkeypatch, *(home.parent, home.parents[1])[:refused])
    two.second = home / ".config/a4sx/mesh/isl/flows.json"
    for f in (ipc.leads_nowhere, amdx._mesh_leads_nowhere):
        assert not f(str(two.second)) and not f(str(home))
    assert not two.start().denied(ME, BOB) and two.fs.other.state == "missing" and not amdx._mesh_there(str(two.second))
    (home / ".config").symlink_to(home / "not mounted")              # below it everything counts as before
    for f in (ipc.leads_nowhere, amdx._mesh_leads_nowhere):
        assert f(str(two.second))
    assert two.start().other.why == ipc.BLOCKS_WHY["unreadable"]


@pytest.mark.skipif(ROOT_USER, reason="root enters everything")
@pytest.mark.parametrize("mode,nowhere", [(0o100, False), (0o300, False), (0o400, True), (0o600, True), (0, True)])
def test_a_folder_above_that_may_be_entered_but_not_listed(tmp_path, mode, nowhere):
    (tmp_path / "home/me").mkdir(parents=True)
    (tmp_path / "home").chmod(mode)
    try:
        for f in (ipc.leads_nowhere, amdx._mesh_leads_nowhere):
            assert f(str(tmp_path / "home/me/.config/a4sx/mesh")) is nowhere
    finally:
        (tmp_path / "home").chmod(0o700)


OLDER = {"an older rules file": True, "an empty old folder": False, "no old folder": None}
SPOILED = {"a dead link": lambda new: (new.rename(new.with_name("away")), new.symlink_to(new.with_name("not mounted"))),
           "no entry": lambda new: new.chmod(0),
           "a file": lambda new: (new.rename(new.with_name("away")), new.write_text(""))}


def set_up(w, older, new=True):
    """alice may write to bob and is blocked; an older rules file (`older`) beside it doesn't have the block. Not `new`: there
    is only the old folder, and its rules file has the block."""
    alice, bob = w.pair()
    flow = {"id": "f-0", "from_aid": alice.aid, "to_aid": bob.aid, "direction": "both", "replies": "none"}
    deny = {"id": "d-0", "from_aid": alice.aid, "to_aid": bob.aid}
    for name, there, rules_, denies in (("a4sx", new, True, [deny]), ("agent-mdx", older is not None, older, [] if new else [deny])):
        d = w.home / ".config" / name
        if there:
            for x in (d, d / "mesh", d / "mesh" / ISL)[:3 if rules_ else 1]:
                x.mkdir(mode=0o700, parents=True)
        if there and rules_:
            put(d / "mesh" / ISL / "flows.json", json.dumps({"version": 1, "rev": 1, "flows": [flow], "denies": denies}))
    return alice, bob


def its_note(w, cell):
    p = w.reg / f"{cell.proxy_id}.rules"
    assert wait_for(p.exists, 10)
    return json.loads(p.read_text())


def tree(d):
    return {p.relative_to(d).as_posix(): p.read_bytes() if p.is_file() else None for p in d.rglob("*")} if d.is_dir() else None


def as_a4sx_starts_it(w):
    code = f"import sys; sys.path.insert(0, sys.argv[1]); import amdx; print(amdx._ipc_run_argv('p', 'a', {ISL!r})[-1])"
    return subprocess.run([sys.executable, "-c", code, str(ROOT / "cli")], env=w.env(), capture_output=True, text=True,
                          timeout=60).stdout.strip()


@pytest.mark.skipif(ROOT_USER, reason="root enters everything")
@pytest.mark.parametrize("passed", [True, False], ids=["the path is passed", "the proxy looks itself"])
@pytest.mark.parametrize("how", SPOILED)
@pytest.mark.parametrize("older", OLDER)
def test_the_old_folder_doesnt_count_while_a4sx_cant_be_followed(world, older, how, passed):
    w = world(None)
    alice, bob = set_up(w, OLDER[older])
    new, old = w.home / ".config/a4sx", w.home / ".config/agent-mdx"
    before = tree(old)
    SPOILED[how](new)
    try:
        w.stands_in(alice)
        w.flags = ["--flows", as_a4sx_starts_it(w)] if passed else []
        w.start()
        note = its_note(w, bob)
        assert (note["state"], note["path"]) == ("unreadable", str(w.ours))
        with pytest.raises((AssertionError, OSError, ValueError)):
            assert Link(alice, bob).say("no") == "arrived"
        why = amdx.MESH_FLOWS_WHY["unreadable"]
        for args in (("flows",), ("flows", "--json")):
            r = w.mesh(*args, rc=1)
            assert f"~/.config/a4sx/mesh/{ISL}/flows.json is invalid ({why})" in r.stderr and "f-0" not in r.stdout
            assert "for now" not in r.stderr
        for args in (("allow", "alice", "bob"), ("deny", "alice", "bob"), ("deny", "--id", "f-0")):
            r = w.mesh(*args, rc=1)
            assert amdx.MESH_TEXT_FLOWS_BAD.format(path=f"~/.config/a4sx/mesh/{ISL}/flows.json", why=why) in r.stderr
            assert r.stdout == "" and "for now" not in r.stderr
        if OLDER[older] is not None:                                    # another command does use the other settings there
            assert "using ~/.config/agent-mdx for now" in w.mesh("list-of-nothing", rc=None).stderr
        assert tree(old) == before
    finally:
        if how == "no entry":
            new.chmod(0o700)


def test_a_cell_keeps_its_list_when_a4sx_cant_be_followed_any_more(world):
    w = world(None)
    alice, bob = set_up(w, True)
    w.flags = ["--flows", as_a4sx_starts_it(w)]
    w.start()
    note = lambda: its_note(w, bob)   # noqa: E731
    was = note()
    assert was["state"] == "ok"
    SPOILED["a dead link"](w.home / ".config/a4sx")
    time.sleep(ipc.FLOW_GONE_S + 3)
    assert note() == was and not [e for e in bob.events() if "blocked now" in str(e)]


def test_the_commands_refuse_without_an_island_too(tmp_path):
    """No --island and no old folder: which island it is can't be looked up."""
    (tmp_path / ".config").mkdir()
    (tmp_path / ".config/a4sx").symlink_to(tmp_path / "not mounted")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("XDG_", "CLAUDE", "A4SX_", "AMDX_"))}
    env.update(HOME=str(tmp_path), A4SX_NO_UPDATE_NOTICE="1")
    env = guarded_env(env)
    for args in (("flows",), ("allow", "alice", "bob"), ("deny", "alice", "bob")):
        r = subprocess.run([sys.executable, str(ROOT / "cli/amdx.py"), "mesh", *args], env=env, capture_output=True, text=True,
                           timeout=60)
        assert r.returncode == 1 and "~/.config/a4sx/mesh" in r.stderr and amdx.MESH_FLOWS_WHY["unreadable"] in r.stderr
        assert "Traceback" not in r.stderr and r.stdout == ""


@pytest.mark.parametrize("passed", [True, False], ids=["the path is passed", "the proxy looks itself"])
def test_an_installation_with_only_the_old_folder_goes_on_working(world, passed):
    w = world(None)
    alice, bob = set_up(w, True, new=False)
    old = w.home / ".config/agent-mdx/mesh" / ISL / "flows.json"
    assert not (w.home / ".config/a4sx").exists() and as_a4sx_starts_it(w) == str(old)
    w.stands_in(alice)
    w.flags = ["--flows", str(old)] if passed else []
    w.start()
    note = its_note(w, bob)
    assert (note["state"], note["path"]) == ("ok", str(old))
    it = Link(alice, bob)
    assert it.say("blocked") == "denied"
    doc = json.loads(old.read_text())
    old.write_text(json.dumps({**doc, "denies": []}))
    assert wait_for(lambda: it.say("allowed") == "arrived", 20)         # its permission counts too
    r = w.mesh("deny", "bob", "alice", rc=1)                            # a4sx copies the old folder first, as before
    assert "copied your config" in r.stderr and json.loads(w.ours.read_text())["denies"] and w.mesh("flows").returncode == 0


def test_a_change_whose_file_cant_be_looked_at_any_more_isnt_called_gone(reg, monkeypatch):
    (reg.path.parent / "dead").symlink_to(reg.path.parent / "not mounted")
    reg.put(said=reg.good)
    monkeypatch.setattr(amdx, "_mesh_flows_paths", lambda island: (str(reg.path.parent / "dead/flows.json"), ""))
    rc, said = reg.say()
    assert rc == 1 and amdx.RULES_TEXT_NOT_CONFIRMED[True].format(names="bob") in said and "another program" not in said


def test_a_dead_link_doesnt_make_the_old_folder_count(tmp_path):
    """a4sx is a link that leads nowhere, and there is an agent-mdx folder beside it."""
    (tmp_path / ".config/a4sx").mkdir(parents=True), (tmp_path / "else/agent-mdx").mkdir(parents=True)
    old, new = (str(tmp_path / "else" / n / "mesh/i/flows.json") for n in ("agent-mdx", "a4sx"))
    assert both(tmp_path, str(tmp_path / "else"))[1::2] == [old, old]
    (tmp_path / "else/a4sx").symlink_to(tmp_path / "not mounted")
    assert both(tmp_path, str(tmp_path / "else"))[1::2] == [new, new]
    (tmp_path / "else/a4sx").unlink(), (tmp_path / "else/a4sx").write_text("")
    assert both(tmp_path, str(tmp_path / "else"))[1::2] == [new, new]


def test_the_confirmation_names_the_version_in_force(two, monkeypatch):
    fs, sha = two.start(), lambda: ipc.hashlib.sha256(two.ours.read_bytes()).hexdigest()
    good = sha()
    said = lambda: (fs.read_state()["sha"], fs.read_state()["state"])   # noqa: E731
    assert (fs.read_state()["other"], fs.read_state()["other_state"]) == (str(two.second), "ok")
    assert said() == (good, "ok")
    for bad in ("{", '{"version": 1, "rev": %s, "flows": []}' % ("7" * 4301), rules((A + "\n", B))):
        put(two.ours, bad)
        two.later()
        assert said() == (sha(), "invalid")            # never "ok": nothing is confirmed
    put(two.ours, rules())
    two.later()
    assert said() == (good, "ok")
    real, on = ipc.pf_open_regular, [True]

    def opn(path, *a, **kw):
        if on[0]:
            raise PermissionError(13, "no")
        return real(path, *a, **kw)
    monkeypatch.setattr(ipc, "pf_open_regular", opn)
    put(two.ours, rules((A, B)))
    assert not two.later() and said() == (good, "ok") and good != sha()   # the list before is in force, and it says that one
    on[0] = False
    assert two.later() and said() == (sha(), "ok")


@pytest.mark.parametrize("which", ["ours", "second", "second, damaged"])
def test_a_waiting_message_is_asked_against_both_files_when_it_goes(two, which):
    p, said = _qstub(two.dir)
    fs = two.start()
    p.flows, p.agent = fs, "alice"
    aid, peer = "I" + "b" * 43, "ins_" + "b" * 32
    link = FakeLink(peer)
    p.links[peer], p.routes[aid], p.by_name["bob"] = link, {"origin": peer, "slots": {"x"}, "name": "bob"}, aid
    p.cell_aid = lambda name: aid
    p.sender_checks = False
    for mid in ("M0", "M1"):
        assert p.queue_offline("bob", aid, "hello", mid)
    put(two.second if "second" in which else two.ours, "{" if "damaged" in which else rules((p.aid, aid)))
    two.clock.t += 1.5
    p.drain_queue("bob")
    assert not link.sent and not p.queues.get("bob")
    assert [e for e in said if "NOT delivered" in e[1] or "Not sent" in e[1]]


def test_the_confirmation_waits_for_a_reading_that_isnt_finished(two):
    """Never the new file's sum before its rules are in force."""
    fs, got = two.start(), []
    t = threading.Thread(target=lambda: got.append(fs.read_state()))
    with fs.lock:
        t.start()
        t.join(0.3)
        assert not got
    t.join(10)
    assert got


def odd_files():
    d, f = {"id": "d-1", "from_aid": A, "to_aid": B}, {"from_aid": A, "to_aid": B}
    for name, more in {"odd name": {"from_name": "Big Name!"}, "empty id": {"id": ""}, "long note": {"note": "n" * 201},
                       "id is a number": {"id": 1}, "to itself": {"to_aid": A}, "a star": {"from_aid": "*"},
                       "two stars": {"from_aid": "*", "to_aid": "*"}, "no aid": {"to_aid": "x"}, "aid is a list": {"to_aid": []}}.items():
        yield f"block, {name}", {"version": 1, "rev": 1, "flows": [], "denies": [{**d, **more}]}
        yield f"flow, {name}", {"version": 1, "rev": 1, "flows": [{**f, **more}], "denies": [d]}
    for name, more in {"expires null": {"expires": None}, "expires soon": {"expires": "soon"}, "February 30": {
            "expires": "2030-02-30T00:00:00Z"}, "direction": {"direction": "up"}, "direction list": {"direction": []},
            "replies": {"replies": "x"}}.items():
        yield f"flow, {name}", {"version": 1, "flows": [{**f, **more}], "denies": [d]}
    for name, doc in {"rev 1.0": {"version": 1, "rev": 1.0, "flows": []}, "version 2": {"version": 2, "flows": []}, "a list": [],
                      "no flows": {"version": 1}, "denies null": {"version": 1, "flows": [], "denies": None}}.items():
        yield name, doc


@pytest.mark.parametrize("doc", [pytest.param(d, id=n) for n, d in odd_files()])
def test_the_command_takes_a_second_file_as_the_proxies_do(two, doc):
    put(two.second, json.dumps(doc))
    fs = two.start()
    assert said_by_the_command(two.second) == fs.other.why
    if fs.other.why is None:
        got = amdx._mesh_read_other(str(two.second))["denies"]
        assert len(got) == len(fs.other.denies) and all(d["id"] for d in got)


DIRTY = "bo\x1b[2Jb\nx"


def test_the_names_of_the_cells_are_cleaned(reg, monkeypatch, capsys):
    reg.put(entry={**reg.good, "name": DIRTY})
    monkeypatch.setattr(amdx, "_mesh_secure_tree", lambda *a, **kw: "x")
    assert amdx.cmd_mesh_flows(types.SimpleNamespace(island=ISL)) == 0
    clean = amdx._mesh_clean(DIRTY, 48)
    assert capsys.readouterr().err == amdx.RULES_TEXT_NOT_ALL_YET.format(cells=clean) + "\n" and "\x1b" not in clean + "\n"


def test_no_word_about_a_block_when_the_change_is_gone(reg, capsys):
    assert amdx._mesh_say_in_force(ISL, blocked=lambda doc: ["it is blocked"]) == 0
    assert capsys.readouterr().out == "it is blocked\n"
    assert amdx._mesh_say_in_force(ISL, kept=lambda doc: False, blocked=lambda doc: ["it is blocked"]) == 1
    said = capsys.readouterr()
    assert said.out == "" and "another program changed the file" in said.err


def what_allow_says(monkeypatch, denies, a=(A, "alice"), b=(B, "bob"), both=False, same=None):
    """The lines about blocks that still stand, of `mesh allow a b` with these blocks in the file."""
    got, sides = [], iter([(*a, None, None), (*b, None, None)])
    for name, f in {"_mesh_in_harness": lambda: None, "_mesh_refuse_unfollowed": lambda a: None, "_mesh_island": lambda *a, **kw: ISL,
                    "_mesh_side": lambda *a, **kw: next(sides), "_mesh_cell_addresses": lambda: same or {},
                    "_mesh_update_flows": lambda island, change: {"rev": 1, "flows": []}, "_mesh_remote_ref": lambda r: None,
                    "_mesh_say_in_force": lambda island, kept, holds, blocked: got.extend(blocked({"denies": [
                        {"id": "d-0", "from_aid": x, "to_aid": y} for x, y in denies]})) or 0}.items():
        monkeypatch.setattr(amdx, name, f)
    assert amdx.cmd_mesh_allow(types.SimpleNamespace(a=a[1], b=b[1], both=both, island=None, replies=None, duration=None, note=None,
                                                     create_identity=False)) == 0
    return got


@pytest.mark.parametrize("own", [True, False])
def test_the_names_in_the_text_about_a_block_for_everybody_are_cleaned(monkeypatch, own):
    got = what_allow_says(monkeypatch, [(A, "*") if own else ("*", B)], (A, DIRTY), (B, DIRTY + "2"))
    a, b = (amdx._mesh_clean(x, 80) for x in (DIRTY, DIRTY + "2"))
    assert got == [amdx.RULES_TEXT_STILL_BLOCKED[own].format(a=a, b=b)] and "\x1b" not in got[0] and "\n" not in got[0]


@pytest.mark.parametrize("own", [True, False])
def test_a_block_for_everybody_with_another_address_of_the_cell(monkeypatch, own):
    c = "I" + "C" * 43
    deny = [(c, "*") if own else ("*", c)]
    assert what_allow_says(monkeypatch, deny) == []                     # somebody else's
    assert what_allow_says(monkeypatch, deny, same={A if own else B: frozenset((c,))}) == [
        amdx.RULES_TEXT_STILL_BLOCKED[own].format(a="alice", b="bob")]


@pytest.mark.parametrize("a,b", [((A, "alice"), ("*", "*")), (("*", "*"), (B, "bob"))])
def test_everybody_isnt_asked_like_a_cell(monkeypatch, a, b):
    assert what_allow_says(monkeypatch, [(A, "*"), ("*", B), ("*", "*")], a, b) == []


def test_flows_as_json_without_an_island(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("XDG_", "CLAUDE", "A4SX_", "AMDX_"))}
    r = subprocess.run([sys.executable, str(ROOT / "cli/amdx.py"), "mesh", "flows", "--json"], capture_output=True, text=True,
                       timeout=60, env={**env, "HOME": str(tmp_path), "A4SX_NO_UPDATE_NOTICE": "1"})
    assert r.returncode == 0 and json.loads(r.stdout) == {"version": 1, "rev": 0, "flows": [], "not_confirmed": []}
