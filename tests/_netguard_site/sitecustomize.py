"""The test suite's network, Claude, and desktop-opener isolation guard for Python CHILD processes (tests/conftest.py
puts this directory first on PYTHONPATH / review M1, M2, #3362, #3381). Python imports it
at start-up in every child that keeps PYTHONPATH and runs without -I/-E/-S.

Note on `python -I` (and `-E`/`-S`): Python's isolated mode (`-I`) ignores PYTHONPATH and skips `sitecustomize.py`.
For that reason, tests/conftest.py enforces the same Claude & desktop-opener spawn backstop, add-only env injection,
`os.startfile`, and `webbrowser.*` guards directly in the pytest process, AND puts executable refusal stubs for
`claude` and all desktop openers in the session stub bin/ on PATH plus `BROWSER=<stub>` so even `python -I`
children and grandchildren cannot launch real host openers or `claude`.

With PYTEST_NET_GUARD=1 in its environment it:

  * refuses a socket connect / connect_ex / sendto / sendmsg to a non-loopback IPv4/IPv6 address (ConnectionRefusedError
    naming the guard): proxies only cover HTTP clients, this covers a child's raw sockets too;
  * keeps loopback direct for urllib (and what uses its proxy_bypass, e.g. requests): NO_PROXY can't say "all of
    127/8" or "[::1]" to Python, so a stub on 127.0.0.2 or [::1] would otherwise go to the guard's closed proxy port.

With PYTEST_CLAUDE_ISOLATED=1 (or PYTEST_NET_GUARD=1) in its environment it:

  * refuses spawning `claude` / `claude.exe` / `claude.cmd` outside `PYTEST_CLAUDE_TEMP_ROOT` (defaults to
    `tempfile.gettempdir()`) across subprocess.Popen (and run/call/check_*), shell strings, `sh -c`,
    `env` / `sudo` / `command` / `PATH=` / `setsid` / `timeout` / `xargs` / `nice` / `ionice` / `stdbuf` /
    `chrt` / `taskset` / `flock` prefixes, `os.exec*`, `os.spawn*`, `os.posix_spawn*`, and `os.system`,
    with missing-PATH fallback to `os.defpath`.
  * refuses spawning desktop openers (`xdg-open`, `gio open`, `wslview`, `wsl-open`, `explorer.exe`/`explorer`,
    `rundll32`/`rundll32.exe`, `cmd /c start`/`cmd.exe /c start`, `start`, `open`, `osascript`,
    `sensible-browser`, `x-www-browser`, `firefox`, `gnome-open`, `gvfs-open`, `kde-open5`, and
    `powershell`/`powershell.exe`/`pwsh`/`pwsh.exe` with `Start-Process`) outside `PYTEST_CLAUDE_TEMP_ROOT`
    across all of the same spawn routes, and blocks unstubbed `os.startfile` and
    `webbrowser.open`/`open_new`/`open_new_tab`/`get`.

Then it runs the sitecustomize this one shadows (Debian's apport hook, say), so nothing else changes. The pytest
process itself (an xdist worker inherits PYTHONPATH) turns the socket part off again: tests/conftest.py has its own
guard there, which a live_probe test can lift.
"""
import importlib.machinery as _machinery
import ipaddress as _ipaddress
import os as _os
import re as _re
import shlex as _shlex
import sys as _sys
import tempfile as _tempfile

GUARD_ENV = "PYTEST_NET_GUARD"
_HERE = _os.path.dirname(_os.path.abspath(__file__))
_REAL = {}


def is_loopback_host(host) -> bool:
    """A literal loopback (or unspecified) address, `localhost`, or an AF_UNIX path: never leaves the machine."""
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if not isinstance(host, str):
        return False
    h = host.strip().strip("[]").split("%", 1)[0].lower()
    if h in ("localhost", ""):
        return True
    try:
        ip = _ipaddress.ip_address(h)
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_loopback or ip.is_unspecified


def _refuse(sock, address):
    import socket
    if sock.family in (socket.AF_INET, socket.AF_INET6) and isinstance(address, tuple) and address \
            and not is_loopback_host(address[0]):
        import errno
        raise ConnectionRefusedError(errno.ECONNREFUSED, "refused by the test suite's network guard "
                                     f"(tests/_netguard_site): non-loopback {address!r}")


def install_socket_guard():
    import socket
    if _REAL:
        return
    cls = socket.socket
    _REAL.update(connect=cls.connect, connect_ex=cls.connect_ex, sendto=cls.sendto)

    def connect(self, address):
        _refuse(self, address)
        return _REAL["connect"](self, address)

    def connect_ex(self, address):
        _refuse(self, address)
        return _REAL["connect_ex"](self, address)

    def sendto(self, data, *args):
        if args:
            _refuse(self, args[-1])
        return _REAL["sendto"](self, data, *args)

    cls.connect, cls.connect_ex, cls.sendto = connect, connect_ex, sendto
    if hasattr(cls, "sendmsg"):
        _REAL["sendmsg"] = cls.sendmsg

        def sendmsg(self, buffers, *args, **kwargs):
            address = kwargs.get("address", args[2] if len(args) > 2 else None)
            if address is not None:
                _refuse(self, address)
            return _REAL["sendmsg"](self, buffers, *args, **kwargs)

        cls.sendmsg = sendmsg


def uninstall_socket_guard():
    """The pytest process (tests/conftest.py): its own guard takes over."""
    import socket
    if _REAL:
        for k, v in _REAL.items():
            setattr(socket.socket, k, v)
        _REAL.clear()


def patch_urllib(mod):
    """urllib.request: a loopback host never goes through a proxy."""
    real = getattr(mod, "proxy_bypass_environment", None)
    if real is None or getattr(real, "_netguard", False):
        return
    bypass = getattr(mod, "proxy_bypass", real)

    def _host(host):
        h = str(host)
        if h.startswith("["):
            return h[1:].split("]", 1)[0]
        return h.rsplit(":", 1)[0] if h.count(":") == 1 else h

    def proxy_bypass_environment(host, proxies=None):
        return is_loopback_host(_host(host)) or real(host, proxies)

    def proxy_bypass(host):
        return is_loopback_host(_host(host)) or bypass(host)

    proxy_bypass_environment._netguard = proxy_bypass._netguard = True
    mod.proxy_bypass_environment, mod.proxy_bypass = proxy_bypass_environment, proxy_bypass


class _UrllibHook:
    """Patches urllib.request right after it is imported (never imported here just for that: start-up stays cheap)."""

    def find_spec(self, name, path=None, target=None):
        if name != "urllib.request":
            return None
        _sys.meta_path.remove(self)
        try:
            import importlib.util
            spec = importlib.util.find_spec(name)
        finally:
            _sys.meta_path.insert(0, self)
        if spec is None or spec.loader is None:
            return spec
        loader = spec.loader
        real_exec = loader.exec_module

        class _Loader:
            def __getattr__(self, a):
                return getattr(loader, a)

            def create_module(self, s):
                return loader.create_module(s)

            def exec_module(self, module):
                real_exec(module)
                patch_urllib(module)
        spec.loader = _Loader()
        return spec


# ---------------------------------------------------------------------------------------------
# Claude binary + desktop-opener spawn backstop (reusing the command parser & exec wrapper
# model from tests/conftest.py's docker guard, #3362 S2, #3381 B1/B2/S1/S2).
# ---------------------------------------------------------------------------------------------
_CLAUDE_BIN_NAMES = ("claude", "claude.exe", "claude.cmd")
_OPENER_BIN_NAMES = (
    "xdg-open",
    "wslview",
    "wsl-open",
    "explorer.exe",
    "explorer",
    "rundll32",
    "rundll32.exe",
    "start",
    "open",
    "osascript",
    "sensible-browser",
    "x-www-browser",
    "firefox",
    "iceweasel",
    "seamonkey",
    "mozilla-firefox",
    "mozilla",
    "google-chrome",
    "chrome",
    "chromium",
    "chromium-browser",
    "microsoft-edge",
    "opera",
    "epiphany",
    "konqueror",
    "kfm",
    "kfmclient",
    "www-browser",
    "links",
    "elinks",
    "lynx",
    "w3m",
    "gnome-open",
    "gvfs-open",
    "kde-open",
    "kde-open5",
)
_POWERSHELL_BINS = ("powershell", "powershell.exe", "pwsh", "pwsh.exe")
_START_PROCESS_RE = _re.compile(r"\b(?:Start-Process|Invoke-Item|saps)\b|\b(?:start|ii)\s+(?:['\"]?(?:https?://|file://)|-)", _re.IGNORECASE)
_WEBBROWSER_FUNCS = ("open", "open_new", "open_new_tab", "get")
_ASSIGNMENT = _re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_PATH_ASSIGNMENT = _re.compile(r"^PATH\+?=")
_SHELLS = ("sh", "bash", "dash", "zsh", "ksh", "mksh", "ash")
_SHELL_SPLIT = _re.compile(r"\|\||&&|\$\(|[;&|()`\n]")
_PATH_CHANGE = _re.compile(r"\bPATH\+?=|\bunset\b[^;&|\n]*\bPATH\b")
_ENV_ARG_OPTS = ("-u", "--unset", "-C", "--chdir")
_PATH_PREFIXES = ("sudo", "command")
_PASS_WORDS = _PATH_PREFIXES + ("exec", "nohup", "time", "setsid", "!", "{", "then", "do", "else", "if", "while",
                                "until")
# Wrapper commands that take option-arguments and/or a positional parameter before the target command (S2).
_WRAPPER_SPECS = {
    # name: (options_taking_value, positional_args_before_cmd)
    "timeout": (("-s", "--signal", "-k", "--kill-after"), 1),
    "xargs": (("-a", "--arg-file", "-d", "--delimiter", "-E", "--eof", "-I", "--replace",
               "-L", "--max-lines", "-l", "-n", "--max-args", "-P", "--max-procs", "-s", "--max-chars"), 0),
    "nice": (("-n", "--adjustment"), 0),
    "ionice": (("-c", "--class", "-n", "--classdata", "-p", "-P", "-u"), 0),
    "stdbuf": (("-i", "--input", "-o", "--output", "-e", "--error"), 0),
    "chrt": (("-p", "--pid"), 1),
    "taskset": (("-c", "--cpu-list", "-p", "--pid"), 1),
    "flock": (("-w", "--wait", "--timeout", "-E", "--conflict-exit-code"), 1),
}
_CLAUDE_SHELL_WORD = _re.compile(
    r"(?:^|[\s;&|()`])((?:[^\s;&|()`'\"]*[\\/])?claude(?:\.(?:exe|cmd))?)(?=$|[\s;&|()`])",
    _re.IGNORECASE,
)


def _claude_guard_active() -> bool:
    return _os.environ.get("PYTEST_CLAUDE_ISOLATED") == "1" or _os.environ.get(GUARD_ENV) == "1"


def _claude_temp_roots() -> list:
    """Allowed roots for fake claude/opener stubs: PYTEST_CLAUDE_TEMP_ROOT or tempfile.gettempdir()."""
    raw = _os.environ.get("PYTEST_CLAUDE_TEMP_ROOT") or ""
    roots = [_os.path.realpath(p) for p in raw.split(_os.pathsep) if p.strip()]
    tmp = _os.path.realpath(_tempfile.gettempdir())
    if tmp not in roots:
        roots.append(tmp)
    return roots


def _is_under_temp_root(path_str: str) -> bool:
    if not path_str:
        return False
    roots = _claude_temp_roots()
    if not roots:
        return False
    real = _os.path.realpath(path_str)
    for root in roots:
        try:
            if _os.path.commonpath([root, real]) == root:
                return True
        except ValueError:
            continue
    return False


def _is_under_stub_bin(path_str: str) -> bool:
    """True iff path_str is inside conftest's own refusal stub bin/ (never a test-owned fake opener)."""
    if not path_str:
        return False
    real = _os.path.realpath(path_str)
    parent = _os.path.dirname(real)
    if _os.path.basename(parent) == "bin" and _os.path.basename(_os.path.dirname(parent)).startswith("a4sx-pytest-claude-"):
        return True
    stub_bin = (_os.environ.get("PYTEST_CLAUDE_STUB_BIN") or "").strip()
    if not stub_bin:
        return False
    try:
        real_bin = _os.path.realpath(stub_bin)
        return _os.path.commonpath([real_bin, real]) == real_bin
    except ValueError:
        return False


def _env_path(env):
    if env is None:
        return _os.environ.get("PATH")
    for k in ("PATH", b"PATH"):
        if k in env:
            v = env[k]
            return _os.fsdecode(v) if isinstance(v, (bytes, bytearray)) else v
    return None


def _which_in_path(prog: str, path_str: str):
    """Platform-independent PATH lookup (never calls shutil.which so monkeypatching sys.platform='win32'
    on Linux cannot crash with nt.NeedCurrentDirectoryForExePath errors)."""
    if not prog or not path_str:
        return None
    check_exec = _os.name != "nt"
    names = [prog]
    if _os.name == "nt" and "." not in _os.path.basename(prog):
        pathext = _os.environ.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD"
        names.extend(prog + ext.lower() for ext in pathext.split(";") if ext.startswith("."))
    for d in path_str.split(_os.pathsep):
        if not d:
            continue
        for n in names:
            cand = _os.path.join(d, n)
            try:
                if _os.path.isfile(cand) and (not check_exec or _os.access(cand, _os.X_OK)):
                    return cand
            except OSError:
                continue
    return None


def _words(text: str) -> list:
    try:
        return _shlex.split(text, comments=True)
    except ValueError:
        return text.split()


def _word(w) -> str:
    if isinstance(w, _os.PathLike):
        w = _os.fspath(w)
    return _os.fsdecode(w) if isinstance(w, (bytes, bytearray)) else str(w)


def _bin_base(word: str) -> str:
    return _os.path.basename(word.replace("\\", "/")).lower()


def _is_claude_bin_name(word: str) -> bool:
    return _bin_base(word) in _CLAUDE_BIN_NAMES


def _is_opener_bin_name(word: str) -> bool:
    return _bin_base(word) in _OPENER_BIN_NAMES


def _has_dir_component(word: str) -> bool:
    return "/" in word or "\\" in word


def _resolve_claude_exec(prog: str, env_path, search: bool = True):
    if _has_dir_component(prog) or not search:
        return _os.path.abspath(prog)
    return _which_in_path(prog, _os.defpath if env_path is None else env_path)


def _refuse_claude(detail: str) -> None:
    raise PermissionError(
        f"refused by pytest Claude isolation guard (tests/_netguard_site): {detail} "
        f"(allowed temp roots: {_claude_temp_roots()!r})"
    )


def _refuse_opener(detail: str) -> None:
    raise PermissionError(
        f"refused by pytest desktop-opener guard (tests/_netguard_site): {detail} "
        f"(allowed temp roots: {_claude_temp_roots()!r})"
    )


def _check_claude_word(prog, env_path, search: bool = True, path_changed: bool = False) -> None:
    if prog is None:
        return
    try:
        word = _word(prog)
    except (TypeError, ValueError):
        return
    if not word or not _is_claude_bin_name(word):
        return
    if _has_dir_component(word) or not search:
        resolved = _os.path.abspath(word)
        if not _is_under_temp_root(resolved):
            _refuse_claude(f"attempted to execute {resolved!r} outside temp root")
        return
    if path_changed:
        _refuse_claude(f"attempted to execute {word!r} with command-controlled PATH")
    resolved = _resolve_claude_exec(word, env_path, search=True)
    if resolved and not _is_under_temp_root(resolved):
        _refuse_claude(f"attempted to execute {resolved!r} outside temp root")


def _check_opener_word(prog, env_path, search: bool = True, path_changed: bool = False, label: str = None) -> None:
    if prog is None:
        return
    try:
        word = _word(prog)
    except (TypeError, ValueError):
        return
    if not word:
        return
    if label is None and not _is_opener_bin_name(word):
        return
    what = label or word
    if _has_dir_component(word) or not search:
        resolved = _os.path.abspath(word)
        if not _is_under_temp_root(resolved) or _is_under_stub_bin(resolved):
            _refuse_opener(f"attempted to execute desktop opener {what!r} ({resolved!r}) outside temp root")
        return
    if path_changed:
        _refuse_opener(f"attempted to execute desktop opener {what!r} with command-controlled PATH")
    resolved = _resolve_claude_exec(word, env_path, search=True)
    if resolved and _is_under_temp_root(resolved) and not _is_under_stub_bin(resolved):
        return
    _refuse_opener(f"attempted to execute desktop opener {what!r} (resolved={resolved!r}) outside temp root")


def _skip_wrapper(words: list, i: int, base: str) -> int:
    """Advance past a wrapper command (timeout, xargs, nice, ionice, stdbuf, chrt, taskset, flock) and its args."""
    val_opts, pos_args = _WRAPPER_SPECS[base]
    i += 1
    saw_cpu_list = False
    while i < len(words):
        a = words[i]
        if a == "--":
            i += 1
            break
        if a.startswith("-") and a != "-":
            if base == "taskset" and (a in ("-c", "--cpu-list") or a.startswith("--cpu-list=")):
                saw_cpu_list = True
            if a in val_opts:
                i += 2
            else:
                i += 1
        else:
            break
    skip_pos = 0 if (base == "taskset" and saw_cpu_list) else pos_args
    for _ in range(skip_pos):
        if i < len(words):
            i += 1
    return i


def _check_claude_argv(argv, env_path, depth: int = 0, path_changed: bool = False) -> None:
    words = [_word(w) for w in argv]
    prefixed, i = path_changed, 0
    while i < len(words):
        w = words[i]
        base = _os.path.basename(w.replace("\\", "/"))
        if _ASSIGNMENT.match(w):
            if _PATH_ASSIGNMENT.match(w):
                prefixed = True
            i += 1
        elif base == "env":
            prefixed, i = True, i + 1
            while i < len(words):
                a = words[i]
                if a == "--":
                    i += 1
                    break
                if a in ("-S", "--split-string"):
                    words[i:i + 2] = _words(words[i + 1]) if i + 1 < len(words) else []
                elif a.startswith("--split-string="):
                    words[i:i + 1] = _words(a.split("=", 1)[1])
                elif a.startswith("-S"):
                    words[i:i + 1] = _words(a[2:])
                elif a in _ENV_ARG_OPTS:
                    i += 2
                elif a.startswith("-") or _ASSIGNMENT.match(a):
                    i += 1
                else:
                    break
        elif base in _PASS_WORDS:
            prefixed, i = prefixed or base in _PATH_PREFIXES, i + 1
            while i < len(words) and words[i].startswith("-") and words[i] != "-":
                i += 1
        elif base in _WRAPPER_SPECS:
            i = _skip_wrapper(words, i, base)
        else:
            break
    if i >= len(words):
        return
    target = words[i]
    base = _bin_base(target)
    if base in _CLAUDE_BIN_NAMES:
        _check_claude_word(target, env_path, search=True, path_changed=prefixed)
        return
    if base in _OPENER_BIN_NAMES:
        _check_opener_word(target, env_path, search=True, path_changed=prefixed)
        return
    if base == "gio":
        for a in words[i + 1:]:
            if a.startswith("-"):
                continue
            if a.lower() == "open":
                _check_opener_word(target, env_path, search=True, path_changed=prefixed, label="gio open")
            break
        return
    if base in _POWERSHELL_BINS:
        rest_str = " ".join(words[i + 1:])
        if _START_PROCESS_RE.search(rest_str):
            _check_opener_word(target, env_path, search=True, path_changed=prefixed, label=f"{base} Start-Process")
        return
    if base in ("cmd", "cmd.exe") and depth < 4:
        for j in range(i + 1, len(words)):
            if words[j].lower() in ("/c", "/k"):
                rest = words[j + 1:]
                if not rest:
                    return
                if not prefixed:
                    resolved = _resolve_claude_exec(target, env_path, search=True)
                    if resolved and _is_under_temp_root(resolved) and not _is_under_stub_bin(resolved):
                        return
                if len(rest) == 1:
                    _check_claude_shell(rest[0], env_path, depth + 1, path_changed=prefixed)
                else:
                    _check_claude_argv(rest, env_path, depth + 1, path_changed=prefixed)
                return
        return
    if base in _SHELLS and depth < 4:
        for j in range(i + 1, len(words)):
            a = words[j]
            if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
                if j + 1 < len(words):
                    _check_claude_shell(words[j + 1], env_path, depth + 1, path_changed=prefixed)
                return
            if not a.startswith(("-", "+")):
                break


def _check_claude_shell(cmd, env_path, depth: int = 0, path_changed: bool = False) -> None:
    if not isinstance(cmd, (str, bytes)):
        return
    if isinstance(cmd, bytes):
        cmd = _os.fsdecode(cmd)
    changed = path_changed or bool(_PATH_CHANGE.search(cmd))
    for seg in _SHELL_SPLIT.split(cmd):
        toks = _words(seg)
        if toks:
            _check_claude_argv(toks, env_path, depth=depth, path_changed=changed)
    for m in _CLAUDE_SHELL_WORD.finditer(cmd):
        _check_claude_word(m.group(1), env_path, search=True, path_changed=changed)


def check_claude_popen(args, executable=None, shell: bool = False, env=None) -> None:
    if not _claude_guard_active():
        return
    env_path = _env_path(env)
    if shell:
        cmd = args if isinstance(args, (str, bytes)) else " ".join(_word(x) for x in args)
        _check_claude_shell(cmd, env_path)
        if executable is not None:
            _check_claude_word(executable, env_path, search=True)
            _check_opener_word(executable, env_path, search=True)
        return
    prog = executable
    if not isinstance(args, (str, bytes, _os.PathLike)):
        try:
            argv = list(args)
        except TypeError:
            argv = []
        if argv:
            eff_argv = ([prog] + argv[1:]) if prog is not None else argv
            _check_claude_argv(eff_argv, env_path)
        if prog is None and argv:
            prog = argv[0]
    else:
        if prog is None:
            prog = args
    if prog is not None:
        _check_claude_word(prog, env_path, search=True)
        _check_opener_word(prog, env_path, search=True)


def check_claude_exec(path, argv=None, env=None, search: bool = False) -> None:
    if not _claude_guard_active():
        return
    env_path = _env_path(env)
    _check_claude_word(path, env_path, search=search)
    _check_opener_word(path, env_path, search=search)
    if argv is not None and not isinstance(argv, (str, bytes)):
        try:
            argv_list = list(argv)
        except TypeError:
            argv_list = []
        if argv_list:
            _check_claude_argv([path] + argv_list[1:], env_path)


def check_claude_shell(command, env=None) -> None:
    if not _claude_guard_active():
        return
    _check_claude_shell(command, _env_path(env))


def patch_os_startfile():
    real_sf = getattr(_os, "startfile", None)
    if real_sf is None or getattr(real_sf, "_opener_guard", False):
        return

    def _guarded_startfile(*args, **kwargs):
        if _claude_guard_active():
            _refuse_opener("os.startfile(...) is blocked under pytest; stub it with monkeypatch")
        return real_sf(*args, **kwargs)

    _guarded_startfile.__name__ = "startfile"
    _guarded_startfile._opener_guard = True
    _os.startfile = _guarded_startfile


def patch_webbrowser(mod):
    for name in _WEBBROWSER_FUNCS:
        real = getattr(mod, name, None)
        if real is None or getattr(real, "_opener_guard", False):
            continue

        def _make_guard(fn_name, real_fn):
            def _guarded(*args, **kwargs):
                if _claude_guard_active():
                    _refuse_opener(f"webbrowser.{fn_name}(...) is blocked under pytest; stub it with monkeypatch")
                return real_fn(*args, **kwargs)

            _guarded.__name__ = fn_name
            _guarded._opener_guard = True
            return _guarded

        setattr(mod, name, _make_guard(name, real))


def patch_subprocess(mod):
    real_popen = getattr(mod, "Popen", None)
    if real_popen is None or getattr(real_popen, "_claude_guard", False):
        return
    real_init = real_popen.__init__

    def _guarded_init(self, args, *pargs, **kwargs):
        executable = kwargs.get("executable", pargs[1] if len(pargs) > 1 else None)
        shell = kwargs.get("shell", pargs[7] if len(pargs) > 7 else False)
        env = kwargs.get("env", pargs[9] if len(pargs) > 9 else None)
        check_claude_popen(args, executable=executable, shell=bool(shell), env=env)
        return real_init(self, args, *pargs, **kwargs)

    real_popen.__init__ = _guarded_init
    real_popen._claude_guard = True


def patch_os_exec():
    def _wrap(name, path_arg, env_arg=None, search=False):
        real = getattr(_os, name, None)
        if real is None or getattr(real, "_claude_guard", False):
            return

        def guarded(*args, **kw):
            env = args[env_arg] if env_arg is not None and len(args) > env_arg else kw.get("env")
            argv = args[path_arg + 1] if len(args) > path_arg + 1 else None
            check_claude_exec(args[path_arg], argv=argv, env=env, search=search)
            return real(*args, **kw)

        guarded.__name__ = name
        guarded._claude_guard = True
        setattr(_os, name, guarded)

    _wrap("execv", 0)
    _wrap("execve", 0, 2)
    _wrap("spawnv", 1)
    _wrap("spawnve", 1, 3)
    _wrap("spawnvp", 1, None, search=True)
    _wrap("spawnvpe", 1, 3, search=True)
    _wrap("posix_spawn", 0, 2)
    _wrap("posix_spawnp", 0, 2, search=True)

    real_sys = getattr(_os, "system", None)
    if real_sys is not None and not getattr(real_sys, "_claude_guard", False):
        def _guarded_system(command):
            check_claude_shell(command)
            return real_sys(command)

        _guarded_system.__name__ = "system"
        _guarded_system._claude_guard = True
        _os.system = _guarded_system

    patch_os_startfile()


class _SubprocessHook:
    def find_spec(self, name, path=None, target=None):
        if name != "subprocess":
            return None
        _sys.meta_path.remove(self)
        try:
            import importlib.util
            spec = importlib.util.find_spec(name)
        finally:
            _sys.meta_path.insert(0, self)
        if spec is None or spec.loader is None:
            return spec
        loader = spec.loader
        real_exec = loader.exec_module

        class _Loader:
            def __getattr__(self, a):
                return getattr(loader, a)

            def create_module(self, s):
                return loader.create_module(s)

            def exec_module(self, module):
                real_exec(module)
                patch_subprocess(module)
        spec.loader = _Loader()
        return spec


class _WebbrowserHook:
    def find_spec(self, name, path=None, target=None):
        if name != "webbrowser":
            return None
        _sys.meta_path.remove(self)
        try:
            import importlib.util
            spec = importlib.util.find_spec(name)
        finally:
            _sys.meta_path.insert(0, self)
        if spec is None or spec.loader is None:
            return spec
        loader = spec.loader
        real_exec = loader.exec_module

        class _Loader:
            def __getattr__(self, a):
                return getattr(loader, a)

            def create_module(self, s):
                return loader.create_module(s)

            def exec_module(self, module):
                real_exec(module)
                patch_webbrowser(module)
        spec.loader = _Loader()
        return spec


def _install_claude_child():
    if "subprocess" in _sys.modules:
        patch_subprocess(_sys.modules["subprocess"])
    else:
        _sys.meta_path.insert(0, _SubprocessHook())
    if "webbrowser" in _sys.modules:
        patch_webbrowser(_sys.modules["webbrowser"])
    else:
        _sys.meta_path.insert(0, _WebbrowserHook())
    patch_os_exec()


def _install_child():
    install_socket_guard()
    if "urllib.request" in _sys.modules:
        patch_urllib(_sys.modules["urllib.request"])
    else:
        _sys.meta_path.insert(0, _UrllibHook())
    _install_claude_child()


def _chain():
    """Run the sitecustomize this one shadows, if any."""
    rest = [p for p in _sys.path if _os.path.abspath(p or ".") != _HERE]
    spec = _machinery.PathFinder.find_spec("sitecustomize", rest)
    if spec is None or spec.loader is None or _os.path.dirname(_os.path.abspath(spec.origin or "")) == _HERE:
        return
    try:
        import importlib.util
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    except Exception:              # as site.py does: a broken sitecustomize never stops start-up
        pass


def load_real_folders():
    """a4sx_real_folders.py, by its path: the folders of an a4sx on this computer stay as they are. Loaded once: an xdist
    worker comes here twice, at its start and from tests/conftest.py."""
    name = "_a4sx_real_folders"
    if name in _sys.modules:
        return _sys.modules[name]
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, _os.path.join(_HERE, "a4sx_real_folders.py"))
    mod = _sys.modules[name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# only as the real sitecustomize: tests/conftest.py also loads this file under another name, for its helpers
PYTEST_NET_GUARD_CHILD = __name__ == "sitecustomize" and _os.environ.get(GUARD_ENV) == "1"
if __name__ == "sitecustomize" and "PYTEST_A4SX_KEEP" in _os.environ:
    load_real_folders().install_from_env()
if PYTEST_NET_GUARD_CHILD:
    _install_child()
elif __name__ == "sitecustomize" and _os.environ.get("PYTEST_CLAUDE_ISOLATED") == "1":
    _install_claude_child()
if __name__ == "sitecustomize":
    _chain()
