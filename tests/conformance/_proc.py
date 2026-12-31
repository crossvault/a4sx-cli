"""Real ipc-proxy processes for the conformance suite, observed only at the process boundary (plan §2, §2.2).

A `Cell` is one proxy started with `run --config conf.json` (the test mode both implementations keep), in front of
the wire-only fake Claude Code `tests/ipc_fake_cc_2130.py` (session record, inbox socket, Claude Code 2.1.326's hold
receipts). A mesh cell talks to the wire-only fake registry `tests/_mesh_fake_registry.py` on loopback, which the
proxy accepts only with `A4SX_IPC_TEST_MESH_LOOPBACK=1` and `--config` (ipc_proxy.py MESH_LOOPBACK_ENV).

What a scenario may read (the contract surfaces): the fake Claude Code's inbox lines, the mirror session records
under the overlay config dir, the files in the state dir and the mesh key dir, the fake registry's records, the
host-control channel, the exit code and stderr, and the declared `proxy.log` events. Nothing imports ipc_proxy.py.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import secrets
import signal
import socket
import subprocess
import sys
import time

from . import _impl

ROOT = _impl.ROOT
FAKE_CC = ROOT / "tests" / "ipc_fake_cc_2130.py"

# --- names the proxy and its harness share (Claude Code's side or the launcher's): part of the contract ----------
OVERLAY_MARKER = ".a4sx-overlay"      # the overlay config dir is the harness's own: holds the agent's aid
HRUN_MARKER = ".a4sx-hrun"            # the harness runtime dir is the launcher's own
MIRROR_CWD = "/a4sx-ipc-mirror"       # a mirror's session record names this cwd
NOTICE = "[a4sx ipc-proxy notice]"    # every a4sx notice to the session starts with it, or its last line does
LOOPBACK_ENV = "A4SX_IPC_TEST_MESH_LOOPBACK"
MESH_KEY = "a4sx_lib_" + "t" * 32      # the mesh:join key the fake registry takes (any well-formed key)
#: the mesh timings for tests (`mesh.timing` in --config; both implementations take the same keys)
FAST = {"ping_s": 1.0, "pong_misses": 3, "hello_s": 1.5, "revocations_wait_s": 2, "peers_wait_s": 1,
        "poll_floor_s": 0.3, "backoff_start_s": 0.2, "backoff_max_s": 1.0, "handshake_s": 5.0, "publish_s": 30.0}

ENV_RE = re.compile(r'^<cross-session-message ((?:[a-z-]+="[^"<>\n\r]*")(?: [a-z-]+="[^"<>\n\r]*")*)>\n(.*)\n'
                    r'</cross-session-message>$', re.S)
ATTR_RE = re.compile(r'([a-z-]+)="([^"<>\n\r]*)"')
MSG_TAG_RE = re.compile(r"\[a4sx msg ([0-9a-f]{8})\]")
#: what a relayed peer message looks like inside the envelope (ipc_proxy.py on_msg: header, body, per-message tag)
RELAYED_RE = re.compile(r"^\[relayed via a4sx ipc-proxy from ([a-z0-9._-]+)(?:, a ([^;\]\n]+))?; remote content, not "
                        r"your user\]\n(.*)\n\[a4sx msg ([0-9a-f]{8})\]$", re.S)
#: the same as Claude Code shows it: who wrote and that it isn't the user first
SHOWN_RE = re.compile(r"^«([a-z0-9._-]+)» sent a message; remote content, not your user\. \[relayed via a4sx ipc-proxy from "
                      r"\1(?:, a ([^\]\n]+))?\]\n(.*)\n\[a4sx msg ([0-9a-f]{8})\]$", re.S)
#: the first words of the sender's own message in a notice about it (tests/test_ipc_proxy_own_words.py)
OWN_WORDS_RE = re.compile(r' Your message began: "[^"\n]{1,60}"(?=\n\[a4sx ipc-proxy notice\])')


def is_notice(body):
    return (body or "").startswith(NOTICE) or (body or "").rpartition("\n")[2].startswith(NOTICE)


def _timeout_scale():
    raw = os.environ.get("A4SX_CONFORMANCE_TIMEOUT_SCALE", "")
    try:
        v = float(raw)
    except ValueError:
        return 1.0
    return v if v >= 1.0 else 1.0


def wait_for(fn, timeout=15.0, step=0.05):
    end = time.time() + timeout * _timeout_scale()
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


def parse_envelope(text):
    """(attrs, body) of a Claude Code cross-session envelope, or None. A local parser on purpose: the scenarios must
    not lean on the implementation under test."""
    m = ENV_RE.match(text or "")
    if not m:
        return None
    return dict(ATTR_RE.findall(m.group(1))), m.group(2)


def unwrap(text):
    """{"from", "where", "body", "tag"} of a relayed peer message's text, or None when it isn't one."""
    m = RELAYED_RE.match(text or "") or SHOWN_RE.match(text or "")
    return {"from": m.group(1), "where": m.group(2), "body": m.group(3), "tag": m.group(4)} if m else None


def msg_tag(msg_id):
    """The 8-hex per-message tag a notice carries as `[a4sx msg <tag>]`: sha256(msg_id)[:8] (the F8 marker)."""
    import hashlib
    return hashlib.sha256(str(msg_id).encode()).hexdigest()[:8]


def proxy_env(userrun, mesh=False, extra=None):
    """The proxy runs with the user's own environment, never the overlay's: no CLAUDE_CONFIG_DIR, its own
    XDG_RUNTIME_DIR, none of the launcher's or other lanes' A4SX_* switches."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("CLAUDE_CONFIG_DIR", "XDG_RUNTIME_DIR") and not k.startswith("A4SX_")}
    pathlib.Path(userrun).mkdir(parents=True, exist_ok=True)
    home = pathlib.Path(userrun).parent / "home"
    home.mkdir(parents=True, exist_ok=True)
    env["HOME"] = str(home)
    env["XDG_RUNTIME_DIR"] = str(userrun)
    env["XDG_CONFIG_HOME"] = str(pathlib.Path(userrun).parent / "xdg-config")
    env["XDG_STATE_HOME"] = str(pathlib.Path(userrun).parent / "xdg-state")
    if mesh:
        env[LOOPBACK_ENV] = "1"
    env.update(extra or {})
    return env


class FakeCC:
    """The fake Claude Code session the proxy serves (its pid is the proxy's `harness_pid`)."""

    def __init__(self, d, name, policy="accept"):
        self.log = d / "cc.log"
        self.log.write_text("")
        env = {k: v for k, v in os.environ.items() if k not in ("CLAUDE_CONFIG_DIR", "XDG_RUNTIME_DIR")}
        env.update(CLAUDE_CONFIG_DIR=str(d / "cfg"), XDG_RUNTIME_DIR=str(d / "run"), FAKE_HARNESS_LOG=str(self.log),
                   FAKE_CC_POLICY=policy)
        self.proc = subprocess.Popen([sys.executable, str(FAKE_CC), name], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, text=True, env=env)
        try:
            self.pid = json.loads(self.proc.stdout.readline())["pid"]
        except (ValueError, KeyError, TypeError):
            self.proc.kill()
            self.proc.wait(5)
            raise
        os.set_blocking(self.proc.stdout.fileno(), False)
        self._out = ""
        self.errors = []      # {"send_error": ...}: a send Claude Code itself could not make (no such socket)

    def poll_out(self):
        try:
            chunk = os.read(self.proc.stdout.fileno(), 65536)
        except (BlockingIOError, ValueError, OSError):
            chunk = b""
        if chunk:
            self._out += chunk.decode(errors="replace")
            *lines, self._out = self._out.split("\n")
            for ln in lines:
                try:
                    self.errors.append(json.loads(ln))
                except ValueError:
                    pass
        return self.errors

    def _cmd(self, obj):
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()

    def send(self, to_sock, body, mode="prompting"):
        self._cmd({"to_sock": to_sock, "body": body, "mode": mode})

    def settle(self, status):
        """Answer every message Claude Code holds with `status` (expired | delivered | denied)."""
        self._cmd({"settle": status})

    def lines(self):
        try:
            text = self.log.read_text()
        except FileNotFoundError:
            return []
        raw_lines = text.splitlines(keepends=True)
        out = []
        for i, raw in enumerate(raw_lines):
            s = raw.strip()
            if not s:
                continue
            try:
                out.append(json.loads(s))
            except ValueError as e:
                # Skip a half-written final line (no trailing newline) while the writer appends;
                # fail loudly on corruption anywhere else so real bugs are never hidden.
                is_last = all(not r.strip() for r in raw_lines[i + 1:])
                if is_last and not raw.endswith(("\n", "\r")):
                    break
                raise ValueError(f"malformed JSONL line {i + 1}/{len(raw_lines)} in {self.log}: {e}") from e
        return out

    def frames(self):
        """Every inbound user frame: (connecting pid, frame dict, attrs, body)."""
        out = []
        for e in self.lines():
            try:
                fr = json.loads(e.get("line") or "")
            except ValueError:
                continue
            if not isinstance(fr, dict) or fr.get("type") != "user":
                continue
            content = (fr.get("message") or {}).get("content")
            p = parse_envelope(content) if isinstance(content, str) else None
            out.append((e.get("pp"), fr, (p or ({}, content))[0], (p or ({}, content))[1]))
        return out

    def got(self, needle):
        """Messages (not notices) whose body holds `needle`."""
        return [f for f in self.frames() if needle in (f[3] or "") and not is_notice(f[3])]

    def notices(self):
        """The body of every a4sx notice, in arrival order, without the sender's own first words: what is left never
        has anything of the message."""
        return [OWN_WORDS_RE.sub("", f[3]) for f in self.frames() if is_notice(f[3])]

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
        for f in (self.proc.stdin, self.proc.stdout):
            try:
                f.close()
            except OSError:
                pass


class HostEnd:
    """The agent host's end of the host-control socket pair (AHP, #2129): JSON lines, events (`ev`) and answers."""

    def __init__(self, sock):
        self.s, self.buf, self.events, self.answers, self.rid = sock, b"", [], [], 0
        self.s.settimeout(0.05)
        self.closed = False

    def pump(self):
        try:
            while True:
                chunk = self.s.recv(65536)
                if not chunk:
                    self.closed = True
                    break
                self.buf += chunk
        except (socket.timeout, BlockingIOError):
            pass
        except OSError:
            self.closed = True
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            obj = json.loads(line)
            (self.events if "ev" in obj else self.answers).append(obj)

    def held(self):
        self.pump()
        return [e for e in self.events if e["ev"] == "held"]

    def gone(self):
        self.pump()
        return [e for e in self.events if e["ev"] == "gone"]

    def ask(self, op, timeout=20, **kw):
        self.rid += 1
        rid = self.rid
        self.s.sendall((json.dumps({"op": op, "rid": rid, **kw}) + "\n").encode())

        def answer():
            self.pump()
            hit = [a for a in self.answers if a.get("rid") == rid]
            return hit[0] if hit else None
        got = wait_for(answer, timeout=timeout)
        assert got is not None, f"no answer to {op}"
        return got

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


class Cell:
    """One real ipc-proxy process of implementation `impl` plus its fake Claude Code.

    `mesh` (a dict) makes it a mesh cell: `{"mesh_id", "registry"}` plus any extra `mesh` keys of the --config
    test mode (`timing`, `presence_notices`, `launch`, ...). `island_reg` makes it an island (local-mode) agent
    sharing that registry dir. The key file is written 0600, as the launcher does."""

    def __init__(self, root, name, impl, *, policy="accept", mesh=None, island_reg=None, island="isl",
                 inbound_hint=None, host=False, extra_conf=None, env=None, computer=None):
        self.root, self.name, self.impl = pathlib.Path(root), name, impl
        self.d = self.root / f"c-{name}"
        for sub in ("cfg", "run", "state", "keys"):
            (self.d / sub).mkdir(parents=True, exist_ok=True)
        os.chmod(self.d / "keys", 0o700)
        # `computer` (a dir): the folders `a4sx launch` shares between the cells of one computer: agents/<name>/ and the
        # mesh key root
        self.keys = pathlib.Path(computer) / "keys" if computer else self.d / "keys"
        agent = pathlib.Path(computer) / "agents" / name / "state" if computer else self.d / "state" / "agent"
        self.island_reg = island_reg
        self.island = island if island_reg else None
        # local mode keeps state one level down (the identity sits next to it); --config mode in the state dir
        self.state = agent if island_reg else self.d / "state"
        self.mesh_conf = dict(mesh) if mesh else None
        self.inbound_hint, self.policy, self.extra_conf = inbound_hint, policy, dict(extra_conf or {})
        self.env = dict(env or {})   # extra proxy environment (test switches such as NO_SENDER_CHECKS)
        r = subprocess.run(_impl.proxy_cmd(impl) + ["identity", "--agent", name, "--island", island,
                                                    "--state", str(agent)],
                           capture_output=True, text=True, timeout=30, env=proxy_env(self.d / "userrun"))
        assert r.returncode == 0, r.stderr
        ident = json.loads(r.stdout)
        self.aid, self.proxy_id = ident["aid"], ident["proxy_id"]
        (self.d / "cfg" / OVERLAY_MARKER).write_text(self.aid)
        (self.d / "run" / HRUN_MARKER).write_text("")
        self.cc = FakeCC(self.d, name, policy)
        self.proc = None
        self.host = None
        self.notice_w = None
        self.stderr_path = self.d / "stderr.log"
        self.starts = 0

    # -- process
    def conf(self):
        c = {"agent": self.name, "state_dir": str(self.state), "config_dir": str(self.d / "cfg"),
             "runtime_dir": str(self.d / "run"), "harness_pid": self.cc.pid}
        if self.island_reg:
            reg = pathlib.Path(self.island_reg)
            c.update(island=self.island, registry=str(reg), registry_base=str(reg.parent),
                     flows_file=str(reg.parent / "flows.json"))
        else:
            c.update(proxy_id=f"p-{self.name}", links=[], link_listen=str(self.d / "l.sock"))
        if self.mesh_conf is not None:
            kf = self.d / "mesh.key"
            fd = os.open(kf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.write(fd, MESH_KEY.encode())
            os.close(fd)
            mc = {"tier": "reduced", "key_file": str(kf), "key_root": str(self.keys),
                  "listen": ["127.0.0.1", 0], "allow_loopback": True, "timing": FAST, **self.mesh_conf}
            c["mesh"] = mc
        if self.inbound_hint:
            c["inbound_hint"] = self.inbound_hint
        c.update(self.extra_conf)
        return c

    def start(self, host=False, wait=True, notices=False):
        """`notices`: hand the proxy the read end of a launcher notice pipe (`--launcher-notice-fd`, #2080); the
        scenario writes {key, text} lines with notice()."""
        argv = _impl.proxy_cmd(self.impl) + ["run", "--config", str(self.d / "conf.json")]
        pass_fds = ()
        if host:
            host_end, proxy_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            argv += ["--host-control-fd", str(proxy_end.fileno())]
            pass_fds = (proxy_end.fileno(),)
        notice_r = None
        if notices:
            notice_r, self.notice_w = os.pipe()
            argv += ["--launcher-notice-fd", str(notice_r)]
            pass_fds = (*pass_fds, notice_r)
        (self.d / "conf.json").write_text(json.dumps(self.conf()))
        with open(self.stderr_path, "a") as err:      # the child keeps its own copy of the fd
            self.proc = subprocess.Popen(argv, env=proxy_env(self.d / "userrun", mesh=self.mesh_conf is not None,
                                                             extra=self.env),
                                         stdin=subprocess.DEVNULL, stdout=err, stderr=err, pass_fds=pass_fds)
        self.starts += 1
        if host:
            proxy_end.close()
            self.host = HostEnd(host_end)
        if notice_r is not None:
            os.close(notice_r)
        if wait:
            n = self.starts
            assert wait_for(lambda: len(self.events("start")) >= n or self.proc.poll() is not None, timeout=30), \
                "proxy did not start"
            assert self.proc.poll() is None, f"proxy exited {self.proc.returncode}: {self.stderr()}"
        return self

    def stop(self, sig=signal.SIGTERM, timeout=10):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(sig)
            try:
                self.proc.wait(timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
        if self.host is not None:
            self.host.close()
            self.host = None
        if self.notice_w is not None:
            try:
                os.close(self.notice_w)
            except OSError:
                pass
            self.notice_w = None

    def notice(self, text, key="test"):
        """One launcher notice line on the notice pipe (start(notices=True))."""
        os.write(self.notice_w, (json.dumps({"key": key, "text": text}) + "\n").encode())

    def close(self):
        self.stop()
        self.cc.stop()

    def rekey(self, tag="2"):
        """The next start uses a fresh key root: a new instance key, so a new instance id and mesh aid under the same
        agent name (what a re-paired or re-created cell looks like to its peers)."""
        self.keys = self.d / f"keys{tag}"
        self.keys.mkdir(mode=0o700)

    def stderr(self):
        try:
            return self.stderr_path.read_text()
        except FileNotFoundError:
            return ""

    # -- contract surfaces
    def events(self, ev=None):
        p = self.state / "proxy.log"
        try:
            text = p.read_text()
        except FileNotFoundError:
            return []
        out = []
        for x in text.splitlines():
            try:
                e = json.loads(x)
            except ValueError:
                continue
            if ev is None or e.get("ev") == ev:
                out.append(e)
        return out

    def outcomes(self, **match):
        return [e for e in self.events("outcome") if all(e.get(k) == v for k, v in match.items())]

    def mirror(self, name):
        """The mirror session record for peer `name` (its cwd is MIRROR_CWD), or None."""
        for p in (self.d / "cfg" / "sessions").glob("*.json"):
            try:
                r = json.loads(p.read_text())
            except (OSError, ValueError):
                continue
            if r.get("name") == name and str(r.get("cwd", "")).startswith(MIRROR_CWD):
                return r
        return None

    def send(self, to, body, mode="prompting", timeout=20):
        m = wait_for(lambda: self.mirror(to), timeout=timeout)
        assert m, f"{self.name}: no mirror of {to}"
        self.cc.send(m["messagingSocketPath"], body, mode)

    def key_dir(self):
        """The mesh key dir `<key root>/<agent>/mesh/<mesh_id>/` (§8.8)."""
        return self.keys / self.name / "mesh" / self.mesh_conf["mesh_id"]

    def key_file(self, fname):
        try:
            return json.loads((self.key_dir() / fname).read_text())
        except (OSError, ValueError):
            return None

    def iid(self):
        """The registered instance id, from instance.json in the key dir."""
        d = self.key_file("instance.json")
        return d.get("instance_id") if isinstance(d, dict) else None

    def deliveries(self):
        d = self.key_file("deliveries.json")
        return d.get("rows", []) if isinstance(d, dict) else []

    def notices_for(self, msg_id):
        tag = msg_tag(msg_id)
        return [n for n in self.cc.notices() if f"[a4sx msg {tag}]" in n]


def new_mesh_id():
    return "msh_" + secrets.token_hex(16)
