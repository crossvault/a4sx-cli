"""Keeps the tests away from the folders of an a4sx that runs on this computer.

HOME and the XDG variables don't move them: a4sx also uses /tmp/a4sx-h-<uid>, /tmp/a4sx-mesh-<uid>, /run/user/<uid> and
/usr/local/bin. On 25 December 2026 a test ran a real `a4sx uninstall --yes` with only HOME moved. It deleted
/tmp/a4sx-h-0 and cut every cell on that computer off its mesh. Two things stop that now:

  * `uninstall_refusal`: a test can't start `a4sx uninstall --yes`, except with a copy of the program that doesn't know those
    folders (`own_folders`), or with the Go program and both --dir (in a temporary folder) and --skip-stop-proxies.
  * `install`: what was in those folders when the tests began can't be deleted, renamed or given away by a Python process,
    neither by pytest itself nor by a child that has the suite's guard (tests/_netguard.py). Loaded by tests/conftest.py and
    by sitecustomize.py. What a test makes there itself stays its own.

Both raise RealFolderBlocked, which is no OSError (the program catches those), and write a line into the log that lets the
running test fail."""
import json
import os
import re
import shlex
import sys
import tempfile

KEEP_ENV = "PYTEST_A4SX_KEEP"          # JSON: what was there when the tests began
LOG_ENV = "PYTEST_A4SX_KEEP_LOG"
REAL_HOME_ENV = "PYTEST_A4SX_REAL_HOME"  # real user HOME captured at pytest startup
_LIFECYCLE_CMDS = frozenset({"uninstall", "install", "update", "login", "logout", "autostart", "launch"})
_EVENTS = {"os.remove": ((0, 1),), "os.rmdir": ((0, 1),), "shutil.rmtree": ((0, 1),), "os.rename": ((0, 2), (1, 3)),
           "os.chown": ((0, 3),)}      # audit event -> (index of the path, index of its dir_fd)
_PROGRAM = re.compile(r"(a4sx|amdx)(\.py|\.exe)?\Z")
_YES = re.compile(r"(--y(es?)?|-y)\Z")  # argparse takes a shortened --yes too
#: how the program's source names them -> what own_folders puts there
FIXED = (('"/tmp/a4sx-', '"{root}/tmp/a4sx-'), ('"/run/user/', '"{root}/run/user/'), ('"/usr/local/bin"', '"{root}/usr/local/bin"'))


class RealFolderBlocked(RuntimeError):
    pass


def real_folders(uid=None, runtime=None):
    uid = (os.getuid() if hasattr(os, "getuid") else None) if uid is None else uid
    if uid is None:                    # Windows: %LOCALAPPDATA%, which the tests move
        return []
    out = [f"/tmp/a4sx-h-{uid}", f"/tmp/a4sx-mesh-{uid}"]
    for base in (f"/run/user/{uid}", os.environ.get("XDG_RUNTIME_DIR") if runtime is None else runtime):
        if base and os.path.isabs(base):
            out += [os.path.join(base, "a4sx"), os.path.join(base, "a4sx-mesh")]
    return out


def what_is_there(folders, files=("/usr/local/bin/a4sx", "/usr/local/bin/amdx")):
    """What exists now: the folders, what lies directly in them, and the program's launchers."""
    out = {"folders": [], "entries": [f for f in files if os.path.lexists(f)]}
    for d in folders:
        try:
            names = os.listdir(d)
        except OSError:
            continue
        out["folders"].append(d)
        out["entries"] += [os.path.join(d, n) for n in names]
    return out


def _say(text):
    log = os.environ.get(LOG_ENV)
    if log:
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")
    raise RealFolderBlocked(text)


def _full(path, dir_fd):
    if isinstance(path, int):
        path = os.readlink(f"/proc/self/fd/{path}")
    path = os.fsdecode(path)
    if not os.path.isabs(path) and isinstance(dir_fd, int) and dir_fd >= 0:
        path = os.path.join(os.readlink(f"/proc/self/fd/{dir_fd}"), path)
    path = os.path.abspath(path)
    return os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))


def _started(event, args):
    """(argv, env) of a program that this process is about to start, or (None, None)."""
    if event == "subprocess.Popen":
        return args[1], (args[3] if len(args) > 3 else None)
    if event in ("os.exec", "os.posix_spawn"):
        return args[1], (args[2] if len(args) > 2 else None)
    if event == "os.spawn":
        return args[2], (args[3] if len(args) > 3 else None)
    return (args[0], None) if event == "os.system" else (None, None)


def install(keep):
    """From here on this process can't start a real uninstall, nor delete, rename or give away what is in `keep`: the folders
    themselves and everything that lay in them."""
    def real(p):
        return os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p))
    folders = {real(p) for p in keep.get("folders", ())}
    entries = tuple(real(p) for p in keep.get("entries", ()))
    below = tuple(p + os.sep for p in entries)

    def hook(event, args):
        spots = _EVENTS.get(event)
        if spots is None:
            start, env = _started(event, args)
            if start:
                check_start(start, env=env)
            return
        for at, fd_at in spots:
            try:
                p = _full(args[at], args[fd_at] if len(args) > fd_at else -1)
            except (OSError, TypeError, ValueError):
                continue
            if p in folders or p in entries or p.startswith(below):
                _say(f"{event} on {p}: it belongs to an a4sx on this computer, not to the tests "
                     "(tests/_netguard_site/a4sx_real_folders.py)")
    sys.addaudithook(hook)


_installed = []


def install_from_env():
    if _installed:                     # an audit hook can't be taken back: once per process
        return
    _installed.append(True)
    try:
        keep = json.loads(os.environ.get(KEEP_ENV) or "{}")
    except ValueError:
        keep = {}
    install(keep if isinstance(keep, dict) else {})


def own_folders(source, root):
    """The program's source with its fixed folders below `root`: the only copy a test may run `uninstall --yes` with."""
    for a, b in FIXED:
        if a not in source:
            raise ValueError(f"the program doesn't say {a} any more: look how it names its folders now")
        source = source.replace(a, b.format(root=str(root)))
    return source


def _in_tmp(path):
    return bool(path) and os.path.realpath(path).startswith(os.path.realpath(tempfile.gettempdir()) + os.sep)


def _effective_env(env, key):
    if isinstance(env, dict):
        v = env.get(key)
        return os.fsdecode(v) if isinstance(v, (str, bytes)) else None
    return os.environ.get(key)


def _is_real_home(home, real_home):
    if not home or not real_home:
        return False
    rh = os.path.realpath(real_home)
    if _in_tmp(rh):
        return False
    return os.path.realpath(home) == rh


def _is_real_runtime_dir(rt):
    if not rt:
        return False
    norm = os.path.normpath(rt)
    return norm.startswith("/run/user/") or norm.startswith("/tmp/a4sx-")


def uninstall_refusal(argv, env=None, real_home=None):
    """Why this command may not be started by a test, or None."""
    if isinstance(argv, (str, bytes)):
        try:
            argv = shlex.split(os.fsdecode(argv))
        except ValueError:
            return None
    words = []
    for w in argv:
        try:
            words.append(os.fsdecode(w))
        except TypeError:
            words.append(str(w))
    for w in [w for w in words if " " in w]:                    # sh -c "a4sx uninstall --yes"
        try:
            inner = shlex.split(w)
        except ValueError:
            continue
        if len(inner) > 1 and (why := uninstall_refusal(inner, env=env, real_home=real_home)):
            return why
    rh = os.environ.get(REAL_HOME_ENV) if real_home is None else real_home
    for i, w in enumerate(words):
        if not _PROGRAM.match(re.split(r"[/\\]", w)[-1]):
            continue
        tail = words[i + 1:]
        if not tail or any(x in ("-h", "--help") for x in tail):
            continue
        # 1. Fixed-folders check for `uninstall --yes` (even if HOME was moved).
        if "uninstall" in tail:
            at = words.index("uninstall", i + 1)
            if not words[at - 1].endswith("plugin"):            # `a4sx plugin uninstall …`: below HOME only
                rest = words[i + 1:at] + words[at + 1:]
                if any(_YES.match(x) for x in rest):
                    try:
                        with open(w, encoding="utf-8") as fh:
                            text = fh.read() if w.endswith(".py") else ""
                        known = [a for a, _b in FIXED if a in text]
                    except (OSError, UnicodeDecodeError):
                        known = None
                    allowed = (known == [] and w.endswith(".py"))
                    if not allowed and not w.endswith(".py"):
                        where = [rest[k + 1] for k, x in enumerate(rest[:-1]) if x == "--dir"]
                        if where and all(_in_tmp(x) for x in where) and "--skip-stop-proxies" in rest:
                            allowed = True
                    if not allowed:
                        return ("a test may not run `a4sx uninstall --yes` like this: it would delete the folders of an a4sx on this computer, "
                                "whatever HOME says. Use a copy made with own_folders (tests/_netguard_site/a4sx_real_folders.py)")
        # 2. Real-HOME and real-runtime-dir check for mutating lifecycle subcommands.
        sub_at = next((k for k, tok in enumerate(tail) if tok in _LIFECYCLE_CMDS), None)
        if sub_at is not None:
            sub = tail[sub_at]
            prev = tail[sub_at - 1] if sub_at > 0 else ""
            if not prev.endswith("plugin"):
                eff_home = _effective_env(env, "HOME")
                if _is_real_home(eff_home, rh):
                    return (f"a test may not run `a4sx {sub}` with HOME={eff_home!r} (the real user HOME): "
                            "isolate HOME to a temporary directory (tests/_netguard_site/a4sx_real_folders.py)")
                if sub == "uninstall":
                    eff_rt = _effective_env(env, "XDG_RUNTIME_DIR")
                    if _is_real_runtime_dir(eff_rt):
                        return (f"a test may not run `a4sx uninstall` with XDG_RUNTIME_DIR={eff_rt!r}: "
                                "isolate XDG_RUNTIME_DIR to a temporary directory (tests/_netguard_site/a4sx_real_folders.py)")
    return None


def check_start(argv, env=None, real_home=None):
    why = uninstall_refusal(argv, env=env, real_home=real_home)
    if why:
        _say(why)
