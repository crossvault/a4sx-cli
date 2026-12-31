"""The launch order where the permission questions go to the person's devices: the ipc-proxy's process first, waiting, then Claude
Code, then the proxy in the same process. The launcher here is the real one (amdx._ipc_supervise, in a process of its own), so are
the hook and the settings; the proxy and Claude Code are small programs that do what these do for this."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.test_ipc_proxy_mesh import short_tmp  # noqa: F401
from tests.test_local_mode_p2_launch import amdx

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="these questions are Linux only so far")
ROOT = Path(__file__).resolve().parents[1]
YES = {"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": {"behavior": "allow"}}}

COMMON = r'''
import ctypes, json, os, signal, socket, subprocess, sys, threading, time
def stat(p):
    with open("/proc/%s/stat" % p) as f: x = f.read().rsplit(")", 1)[1].split()
    return {"ppid": int(x[1]), "start": int(x[19])}
def note(d, name, x):
    new = "%s/%s.%d.new" % (d, name, os.getpid())                             # two programs write prompt.json at the same time
    with open(new, "w") as f: json.dump(x, f)
    os.replace(new, d + "/" + name)
def wait(what, s=20):
    end = time.monotonic() + s
    while not what():
        if time.monotonic() > end: raise SystemExit("it didn't happen")
        time.sleep(.01)
def yes(run, name, again):
    """Answers every question with Yes, on a socket that prompt.json names."""
    s = socket.socket(socket.AF_UNIX); s.bind(run + "/" + name); s.listen(8)
    def point():
        while True:
            note(run, "prompt.json", {"v": 1, "pid": os.getpid(), "sock": run + "/" + name}); note(run, name + ".named", 1); time.sleep(again or 1e6)
    threading.Thread(target=point, daemon=True).start()
    while True:
        c, _ = s.accept()
        if not c.recv(1 << 20): continue                                      # looked at, and told nothing
        open(run + "/" + name + ".asked", "a").write("x")
        try: c.sendall(b'{"ok":true}\n{"decision":"yes"}\n'); c.recv(16)
        except OSError: pass
'''
# argv: run dir, how it behaves, --harness-pid N
PROXY = COMMON + r'''
run, how = sys.argv[1:3]
note(run, "proxy.json", {**stat("self"), "pid": os.getpid(), "argv": sys.argv[3:], "deaths": open(run + "/deaths").read() if os.path.exists(run + "/deaths") else ""})
if how == "answers": yes(run, "p.sock", 0)
time.sleep(60)
'''
# argv: run dir, settings, whether a stand-in comes in between
CLAUDE = COMMON + r'''
run, settings, other = sys.argv[1:4]
note(run, "claude.json", {**stat("self"), "pid": os.getpid()})
s = json.load(open(settings))
if other == "cut loose":
    subprocess.run([sys.executable, run + "/other.py", run])
    wait(lambda: os.path.exists(run + "/other.json"))
if other in ("cut loose", "older"):
    wait(lambda: os.path.exists(run + "/p.sock.named"))                        # the proxy names its socket once: after that only the stand-in does
    wait(lambda: json.load(open(run + "/prompt.json"))["sock"].endswith("o.sock") if os.path.exists(run + "/prompt.json") else False)
h = s.get("hooks", {}).get("PermissionRequest")
if h and other != "no question":
    if other == "no": wait(lambda: os.path.exists(run + "/prompt.json"))
    call = {"session_id": "s", "cwd": "/x", "permission_mode": "default", "hook_event_name": "PermissionRequest", "tool_name": "Bash", "tool_input": {"command": "ls"}}
    out = subprocess.run(["/bin/sh", "-c", h[0]["hooks"][0]["command"]], input=json.dumps(call), capture_output=True, text=True, timeout=30)
    note(run, "hook.json", {"out": out.stdout, "err": out.stderr})
else:
    wait(lambda: os.path.exists(run + "/proxy.json"))
time.sleep(.2)
'''
# a stand-in, cut loose from its parent: whoever collects orphans becomes its parent. argv: run dir
OTHER = COMMON + r'''
if os.fork(): os._exit(0)
os.setsid()
if os.fork(): os._exit(0)
os.dup2(os.open("/dev/null", os.O_RDWR), 1); os.dup2(1, 2)                    # it outlives the launcher, and nobody waits for it
time.sleep(.2); note(sys.argv[1], "other.json", {**stat("self"), "pid": os.getpid()}); yes(sys.argv[1], "o.sock", .02)
'''
LAUNCHER = COMMON + r'''
cfg = json.loads(sys.argv[1]); sys.path.insert(0, cfg["cli"]); sys.dont_write_bytecode = True
import amdx
run = cfg["run"]
for k, v in cfg.get("set", {}).items(): setattr(amdx, k, v)
if cfg.get("old_hook"): amdx._IPC_PROMPT_HOOK_PY = amdx._IPC_PROMPT_HOOK_PY.replace(*cfg["old_hook"])
if cfg.get("collects"): ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)
if cfg["other"] == "older":
    subprocess.run([sys.executable, run + "/other.py", run]); wait(lambda: os.path.exists(run + "/other.json")); time.sleep(.05)
note(run, "launcher.json", {"pid": os.getpid()})
said = []
class Notices(amdx._LaunchNotices):
    def say(self, key, headline, *d, **kw): said.append([key, headline]); note(run, "said.json", said)
    def print_after(self): pass
want = {"settings": run + "/settings.json", "run_dir": run, "timeout_s": 30, "args": ["--only-then"]}
amdx._launch_notices_of = lambda holder: Notices(None)
if cfg.get("wait"): signal.signal(signal.SIGUSR1, signal.SIG_DFL)
rc = None
try: rc = amdx._ipc_supervise(cfg["claude"], dict(os.environ), cfg["proxy"], dict(os.environ), holder={"prompts": want if cfg["on"] else None})
except OSError as e:
    with open("/proc/self/task/%d/children" % os.getpid()) as f: note(run, "failed.json", {"why": str(e), "left": f.read().split()})
note(run, "rc.json", rc)
'''


class Launch:
    def __init__(self, d):
        self.d = d
        for n, src in (("proxy", PROXY), ("claude", CLAUDE), ("other", OTHER), ("launcher", LAUNCHER)):
            (d / f"{n}.py").write_text(src)
        (d / "settings.json").write_text(json.dumps({"permissions": {"deny": ["Read(//x)"]}, "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "true"}]}]}}))

    def start(self, *, on=True, other="no", how="answers", before=(), claude=None, **cfg):
        run = str(self.d)
        cfg = {"cli": str(ROOT / "cli"), "run": run, "on": on, "other": other, "proxy": [sys.executable, run + "/proxy.py", run, how],
               "claude": claude or [sys.executable, run + "/claude.py", run, run + "/settings.json", other], **cfg}
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        return subprocess.Popen([*before, sys.executable, run + "/launcher.py", json.dumps(cfg)], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def run(self, **kw):
        p = self.start(**kw)
        out, _ = p.communicate(timeout=60)
        assert p.returncode == 0, out
        return self

    def __getattr__(self, name):
        f = self.d / f"{name}.json"
        return json.loads(f.read_text()) if f.exists() else None

    def hook_said(self):
        assert self.hook["err"] == ""
        return json.loads(self.hook["out"]) if self.hook["out"] else None

    def left(self):
        """What still runs of this launch."""
        out = []
        for p in Path("/proc").glob("[0-9]*"):
            try:
                if str(self.d).encode() in (p / "cmdline").read_bytes() and (p / "stat").read_text().rsplit(")", 1)[1].split()[0] != "Z":
                    out.append(int(p.name))
            except OSError:
                pass
        return out


def until(what, s=15.0):
    end = time.monotonic() + s
    while not what():
        assert time.monotonic() < end, "it didn't happen"
        time.sleep(0.02)


@pytest.fixture
def launch(short_tmp):  # noqa: F811
    x = Launch(short_tmp)
    yield x
    for pid in x.left():
        os.kill(pid, signal.SIGKILL)


# --- the usual way ---------------------------------------------------------------------------------------------------------------------
def test_the_proxy_is_the_older_one_and_its_yes_counts(launch):
    x = launch.run()
    assert x.hook_said() == YES and x.rc == 0 and x.said is None
    assert x.proxy["ppid"] == x.claude["ppid"] == x.launcher["pid"]
    assert x.proxy["start"] < x.claude["start"]
    assert x.proxy["argv"] == ["--only-then", "--harness-pid", str(x.claude["pid"])]   # the command line that a4sx looks for
    s = json.loads((x.d / "settings.json").read_text())
    assert s["hooks"]["PermissionRequest"][0]["hooks"][0]["command"].endswith(f" 30 {x.proxy['pid']}.{x.proxy['start']}")
    assert len(s["hooks"]["Stop"]) == 2 and s["hooks"]["Stop"][0]["hooks"][0]["command"] == "true"
    assert {f"Edit(/{x.d}/**)", f"Edit(/{x.d})", "Read(//x)"} <= set(s["permissions"]["deny"])
    until(lambda: not x.left(), 5)


def test_without_these_questions_the_order_is_as_it_was(launch):
    before = (launch.d / "settings.json").read_text()
    x = launch.run(on=False)
    assert x.claude["pid"] < x.proxy["pid"] and x.proxy["argv"] == ["--harness-pid", str(x.claude["pid"])]
    assert (x.d / "settings.json").read_text() == before and x.said is None


# --- a stand-in -------------------------------------------------------------------------------------------------------------------------
NOT_LOOKED = [" if uid!=os.getuid() or not ours():return\n", " if uid!=os.getuid():return\n ours=lambda:True\n"]


def in_pid_1():
    how = ["unshare", "--user", "--map-current-user", "--pid", "--fork", "--mount-proc"]
    try:
        r = subprocess.run([*how, sys.executable, "-c", "import os;print(os.getpid())"], capture_output=True, text=True, timeout=20)
    except OSError:
        r = None
    if r is None or r.stdout.strip() != "1":
        pytest.skip("no process 1 of our own here")
    return how


@pytest.mark.parametrize("other", ["cut loose", "older"])
@pytest.mark.parametrize("where", ["process 1", "collects orphans", "neither"])
def test_a_stand_in_cut_loose(launch, where, other):
    kw = {"before": in_pid_1()} if where == "process 1" else {"collects": where == "collects orphans"}
    x = launch.run(other=other, **kw)
    assert x.hook_said() is None
    assert (x.other["ppid"] == x.launcher["pid"]) is (where != "neither")     # it does look like one of the launcher's own
    assert (x.launcher["pid"] == 1) is (where == "process 1")
    assert (x.other["start"] < x.claude["start"]) is (other == "older")
    assert not (x.d / "o.sock.asked").exists()


def test_the_stand_in_would_get_through_without_the_check(launch):
    x = launch.run(other="cut loose", collects=True, old_hook=NOT_LOOKED)
    assert x.hook_said() == YES and (x.d / "o.sock.asked").exists()


REUSED = COMMON + r'''
run, hook = sys.argv[1], json.loads(sys.argv[2])
def child():
    r, w = os.pipe(); p = os.fork()
    if p: os.read(r, 1); return p
    for f in ("o.sock", "prompt.json"):
        try: os.unlink(run + "/" + f)
        except OSError: pass
    threading.Timer(.3, lambda: os.write(w, b"x")).start(); yes(run, "o.sock", 0)
def end(p): os.kill(p, 9); os.waitpid(p, 0)
def ask(who):
    call = {"session_id": "s", "cwd": "/x", "permission_mode": "default", "hook_event_name": "PermissionRequest", "tool_name": "Bash", "tool_input": {"command": "ls"}}
    return subprocess.run(["/bin/sh", "-c", hook.replace("WHO", who)], input=json.dumps(call), capture_output=True, text=True, timeout=30).stdout
a = child(); first = "%d.%d" % (a, stat(a)["start"]); one = ask(first); end(a); time.sleep(.05)
try: open("/proc/sys/kernel/ns_last_pid", "w").write(str(a - 1))
except OSError: print(json.dumps(None)); sys.exit()
b = child(); second = "%d.%d" % (b, stat(b)["start"])
print(json.dumps({"same": a == b, "one": one, "old entry": ask(first), "new entry": ask(second)})); end(b)
'''


def test_the_real_ones_number_used_again(launch):
    in_pid_1()
    (launch.d / "reused.py").write_text(REUSED)
    cmd = amdx._ipc_prompt_hook(str(launch.d), 30, "WHO")["PermissionRequest"][0]["hooks"][0]["command"]
    r = subprocess.run(["unshare", "--user", "--map-root-user", "--pid", "--fork", "--mount-proc", sys.executable, str(launch.d / "reused.py"), str(launch.d), json.dumps(cmd)],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    got = json.loads(r.stdout)
    if got is None:
        pytest.skip("this system doesn't let us choose a number")
    assert got["same"] and json.loads(got["one"]) == json.loads(got["new entry"]) == YES
    assert got["old entry"] == ""


# --- it doesn't start, or goes in between: Claude Code starts as usual ---------------------------------------------------------------
def usual(x):
    """The usual order, without these questions, said once."""
    assert x.claude["pid"] < x.proxy["pid"] and x.proxy["argv"] == ["--harness-pid", str(x.claude["pid"])]
    assert x.said == [["prompts-here", amdx.IPC_PROMPT_TEXT_NOT_STARTED]] and x.rc == 0
    until(lambda: not x.left(), 5)


@pytest.mark.parametrize("wait", ["import os;os._exit(1)", "import time;time.sleep(60)", "print(", "import os,sys;os.write(int(sys.argv[1]),b'what\\n');import time;time.sleep(60)"])
def test_it_never_says_that_it_is_there(launch, wait):
    x = launch.run(set={"_IPC_PROXY_WAIT_PY": wait, "IPC_PROXY_READY_S": 1.0})
    assert "PermissionRequest" not in json.loads((x.d / "settings.json").read_text())["hooks"]
    usual(x)


HERE = "import os,sys,time;f=int(sys.argv[1]);os.write(f,b'here\\n');"


@pytest.mark.parametrize("then", ["os._exit(0)", "os.read(f,32);os._exit(0)", "os.read(f,32);time.sleep(60)", "os.read(f,32);os.write(f,b'no\\n');time.sleep(60)"])
def test_it_goes_before_claude_code_is_named_to_it(launch, then):
    usual(launch.run(set={"_IPC_PROXY_WAIT_PY": HERE + then, "IPC_PROXY_ON_S": 1.0}, other="no question"))


def test_the_settings_cant_be_written(launch):
    (launch.d / "settings.json").write_text("{}")                             # no `permissions`: not what the launcher wrote
    x = launch.run()
    assert (x.d / "settings.json").read_text() == "{}"
    usual(x)


def test_it_ends_later(launch):
    x = launch.run(how="ends", claude=[sys.executable, "-c", "import time;time.sleep(1.5)"], set={"IPC_PROXY_WAIT_S": 5.0})
    assert x.said is None and x.rc == 0                                       # nothing went wrong here; the proxy stops with the cell
    until(lambda: not x.left(), 5)


# --- nothing is left running ---------------------------------------------------------------------------------------------------------------
def test_claude_code_cant_be_started(launch):
    x = launch.run(claude=[str(launch.d / "isnt-there")])
    assert x.failed["left"] == [] and x.proxy is None and x.claude is None                 # gone before the launcher is
    until(lambda: not x.left(), 5)


SLOW = {"_ipc_prompt_settings": None}


@pytest.mark.parametrize("sig", [signal.SIGKILL, signal.SIGTERM])
@pytest.mark.parametrize("tied", [True, False])
def test_the_launcher_dies_while_it_waits(launch, sig, tied):
    """`tied` False: without the signal that the kernel sends when the launcher dies, so the closed socket alone ends it."""
    hold = launch.d / "launcher.py"
    hold.write_text(hold.read_text().replace("said = []\n", "said = []\namdx._ipc_prompt_settings = lambda *a: (note(run, 'waits.json', 1), time.sleep(60))\n"
                                             + ("" if tied else "amdx._pdeath_preexec = lambda: None\n"), 1))
    p = launch.start()
    until(lambda: launch.waits)
    held = [n for n in launch.left() if n != p.pid]
    assert len(held) == 1
    p.send_signal(sig)
    p.wait(10)
    p.stdout.close()
    until(lambda: not launch.left(), 3)                                       # long before its own time is up
    assert launch.proxy is None and launch.claude is None


def test_its_own_time_is_up(launch):
    """Claude Code never starts and the launcher goes on living without a word."""
    import socket
    ours, theirs = socket.socketpair()
    p = subprocess.Popen([*amdx._self_pyc_argv("ipc-proxy-wait"), str(theirs.fileno()), "1.0", sys.executable, str(launch.d / "proxy.py"), str(launch.d), "answers"],
                         pass_fds=(theirs.fileno(),))
    theirs.close()
    assert ours.recv(16) == b"here\n"
    t0 = time.monotonic()
    assert p.wait(5) == 0 and 0.5 < time.monotonic() - t0 < 3 and launch.proxy is None
    ours.close()
    assert 0 < amdx.IPC_PROXY_READY_S + amdx.IPC_PROXY_ON_S < amdx.IPC_PROXY_WAIT_S <= 15


@pytest.mark.parametrize("word", [b"", b"12", b"\n", b"-1\n", b"1 2\n", b"x\n", b"1\n2\n"])
def test_another_word_than_a_number_ends_it(launch, word):
    import socket
    ours, theirs = socket.socketpair()
    p = subprocess.Popen([*amdx._self_pyc_argv("ipc-proxy-wait"), str(theirs.fileno()), "5", sys.executable, str(launch.d / "proxy.py"), str(launch.d), "answers"],
                         pass_fds=(theirs.fileno(),))
    theirs.close()
    assert ours.recv(16) == b"here\n"
    ours.sendall(word)
    if not word:
        ours.close()
    assert p.wait(4) == 0 and launch.proxy is None
    ours.close()
