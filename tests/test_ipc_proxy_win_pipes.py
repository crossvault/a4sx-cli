"""CLI 0.24.1: on Windows the proxy's mirrors (and the harness's inbox) are named pipes \\\\.\\pipe\\LOCAL\\cc-msg-<hex>.

Claude Code on Windows vets a send target with lstat unless it is a pipe name, and its lstat can't read an AF_UNIX
socket file (a reparse point): every send to an AF_UNIX mirror failed with "Refusing to send: cannot vet reply
target". A mirror now serves a private pipe and publishes a session record and a .key the way Claude Code 2.1.318
does. CI has no Windows runner: sys.platform is switched to "win32" and the kernel32 pipe calls are fakes, as in
tests/test_windows_native.py."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import sys
import threading
import time
import types

import pytest
from tests._builders import load_python_module

ROOT = pathlib.Path(__file__).resolve().parents[1]
ME = "S-1-5-21-1111-2222-3333-1001"


def _load(name, rel):
    return load_python_module(ROOT / rel, name, cache=False)


ipc = _load("ipc_proxy_win_pipes", "cli/ipc_proxy.py")
amdx = _load("amdx_cli_win_pipes", "cli/amdx.py")

# Claude Code 2.1.318's own rules (from its bundle): what a pipe name is (i0e), which pipe a pipe harness takes as
# a reply target (Qn), and the zod schema of a .key file (peerToken 32 hex; procStart/procStartFt/pidDomain strings).
CC_PIPE = re.compile(r"^[\\/]{2}[.?][\\/]pipe[\\/](?:(LOCAL)[\\/])?([^\\/]+)$", re.I)
CC_REPLY_PIPE = re.compile(r"^(?:LOCAL\\)?cc-msg-[0-9a-f]{32}$", re.I)


def cc_pipe_name(path):
    m = CC_PIPE.match(path)
    if not m or m.group(2) in (".", "..") or re.search(r"[. ]$", m.group(2)):
        return None
    return m.group(2) if m.group(1) is None else "LOCAL\\" + m.group(2)


def cc_key_ok(d):
    return (isinstance(d, dict) and isinstance(d.get("peerToken"), str)
            and re.fullmatch(r"[0-9a-f]{32}", d["peerToken"]) is not None
            and all(isinstance(d[k], str) for k in ("procStart", "procStartFt", "pidDomain") if k in d))


# A session record as Claude Code 2.1.318 writes it on Windows (values made up, the shape copied from a real one).
CC_2_1_318_WIN_RECORD = {
    "pid": 59004, "sessionId": "0b5f0f3e-3c39-4c51-9a55-3f0f1f9c2f11", "cwd": "C:\\Users\\someone\\src\\x",
    "startedAt": 1762300000000, "procStart": "134068123456789012", "version": "2.1.318", "peerProtocol": 1,
    "peerFeatures": ["notify_idle", "artifact_yield"], "kind": "interactive", "entrypoint": "cli",
    "hostSessionId": "h-1", "pidDomain": "win32:devlaptop", "asksForConvertedSkills": False,
    "messagingSocketPath": "\\\\.\\pipe\\LOCAL\\cc-msg-" + "0123456789abcdef" * 2, "name": "devlaptop-cell01",
    "nameSince": 1762300000000, "updatedAt": 1762300000500, "status": "idle", "statusUpdatedAt": 1762300000500}
CC_2_1_318_WIN_KEY = {"peerToken": "f" * 32, "procStartFt": "134068123456789012", "pidDomain": "win32:devlaptop"}


@pytest.fixture
def win(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ipc, "_pf_win_user_sid", lambda: ME)
    monkeypatch.setattr(ipc, "_pf_win_create_file",
                        lambda p: os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    monkeypatch.setattr(ipc.socket, "gethostname", lambda: "DEVLAPTOP")


# --- names, hashes, the DACL, the CreateNamedPipeW flags ---------------------------------------------------------

def test_a_mirror_pipe_is_named_like_claude_codes_own_and_is_a_valid_reply_target():
    names = {ipc.win_pipe_name() for _ in range(50)}
    assert len(names) == 50
    for n in names:
        assert re.fullmatch(r"\\\\\.\\pipe\\LOCAL\\cc-msg-[0-9a-f]{32}", n)
        assert CC_REPLY_PIPE.match(cc_pipe_name(n))
        assert ipc.pf_is_pipe_path(n)
    # what the old mirror published is no pipe at all: Claude Code lstat'ed it and failed
    assert cc_pipe_name("C:\\Users\\x\\AppData\\Local\\a4sx\\h\\AAAA\\cc-socks\\65028.sock") is None


@pytest.mark.parametrize("path,canon", [
    ("\\\\.\\pipe\\LOCAL\\cc-msg-" + "AB" * 16, "\\\\.\\pipe\\local\\cc-msg-" + "ab" * 16),
    ("\\\\.\\pipe\\local\\cc-msg-" + "ab" * 16, "\\\\.\\pipe\\local\\cc-msg-" + "ab" * 16),
    ("//./pipe/cc-msg-" + "ab" * 16, "\\\\.\\pipe\\cc-msg-" + "ab" * 16),
    ("C:\\x\\cc-socks\\1.sock", "C:\\x\\cc-socks\\1.sock")])
def test_key_file_hash_is_claude_codes_canonical_form(path, canon):
    assert ipc.cc_socket_key_hash(path) == hashlib.sha256(canon.encode()).hexdigest()


def test_the_pipe_dacl_is_protected_and_only_me_and_system(win):
    assert ipc.win_pipe_sddl() == f"D:P(A;;GA;;;{ME})(A;;GA;;;SY)"


class FakeK32:
    def __init__(self, fail=()):
        self.calls, self.fail, self.next = [], list(fail), 100

    def create(self, *a):
        self.calls.append(a)
        if self.fail:
            self.err = self.fail.pop(0)
            return -1
        self.next += 1
        return self.next


@pytest.fixture
def k32(win, monkeypatch):
    k = FakeK32()
    api = {"CreateNamedPipeW": lambda *a: k.create(*a), "last_error": lambda: k.err,
           "w": types.SimpleNamespace(HANDLE=lambda v: types.SimpleNamespace(value=v))}
    monkeypatch.setattr(ipc, "_win_pipe_api", lambda: api)
    sas = []
    monkeypatch.setattr(ipc, "_pf_win_with_sa", lambda sddl, fn: (sas.append(sddl), fn("SA"))[1])
    k.sas = sas
    return k


def test_the_first_instance_refuses_a_squatted_name_and_rejects_remote_clients(k32):
    srv = ipc.WinPipeServer("\\\\.\\pipe\\LOCAL\\cc-msg-" + "1" * 32)
    assert ipc._WP_LISTEN_BACKLOG >= 2
    assert len(k32.calls) == ipc._WP_LISTEN_BACKLOG
    path, open_mode, pipe_mode, instances, _, _, _, sa = k32.calls[0]
    assert path == srv.path and sa == "SA" and k32.sas == [f"D:P(A;;GA;;;{ME})(A;;GA;;;SY)"] * ipc._WP_LISTEN_BACKLOG
    assert open_mode == 0x3 | 0x00080000          # PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
    assert pipe_mode == 0x8                        # PIPE_REJECT_REMOTE_CLIENTS, byte mode, blocking
    assert instances == 255
    for c in k32.calls[1:]:                        # standby instances: identical ACL/mode, no FIRST flag
        assert c[0] == srv.path and c[1] == 0x3 and c[2] == 0x8 and c[3] == 255 and c[7] == "SA"
    h = ipc._wp_create(srv.path, first=False)      # later instances of our own name: no FIRST flag
    assert h and k32.calls[-1][1] == 0x3


def test_a_taken_name_is_retried_with_a_fresh_one(k32):
    k32.fail = [5, 231]                            # ACCESS_DENIED, PIPE_BUSY: someone made the name first
    srv = ipc.WinPipeServer()
    assert len(k32.calls) == 2 + ipc._WP_LISTEN_BACKLOG
    assert len({c[0] for c in k32.calls}) == 3 and srv.path == k32.calls[2][0]
    k32.fail = [5]
    with pytest.raises(FileExistsError):           # a given name is never silently replaced
        ipc.WinPipeServer("\\\\.\\pipe\\LOCAL\\cc-msg-" + "2" * 32)


def test_win_pipe_server_creates_next_instance_before_closing_failed_connect(monkeypatch):
    """#3400: on a failed connect, WinPipeServer.accept must create the next pipe instance before closing the failed
    handle so the pipe name is never without a listening instance."""
    events, next_h = [], [0]

    def fake_create(path, first=False):
        next_h[0] += 1
        h = next_h[0]
        events.append(("create", h, first))
        return h

    def fake_connect(h):
        events.append(("connect", h))
        if h == 1:
            raise OSError("client disconnected")

    def fake_close(h, connected=True, flush=False):
        events.append(("close", h))

    monkeypatch.setattr(ipc, "_wp_create", fake_create)
    monkeypatch.setattr(ipc, "_wp_connect", fake_connect)
    monkeypatch.setattr(ipc, "_wp_close", fake_close)

    srv = ipc.WinPipeServer("\\\\.\\pipe\\LOCAL\\cc-msg-" + "3" * 32, backlog=2)
    conn = srv.accept()
    assert conn.h == 2 and srv.pending == 3 and srv._spares == [4]
    idx_create3 = events.index(("create", 3, False))
    idx_close1 = events.index(("close", 1))
    assert idx_create3 < idx_close1, f"failed handle closed before next instance created: {events}"


@pytest.mark.parametrize("connect_ok", [False, True])
def test_win_pipe_server_next_create_failure_handling(monkeypatch, connect_ok):
    """#3400 / #4475: when creating the next instance fails after a failed connect, accept() clears srv.pending and
    closes the failed handle + standby spares so no handle leaks; after a successful connect, the held handle stays
    in srv.pending."""
    closed, calls = [], [0]

    def fake_create(path, first=False):
        calls[0] += 1
        if calls[0] <= 2:
            return 9 + calls[0]
        raise OSError("no instance")

    def fake_connect(h):
        if not connect_ok:
            raise OSError("client gone")

    monkeypatch.setattr(ipc, "_wp_create", fake_create)
    monkeypatch.setattr(ipc, "_wp_connect", fake_connect)
    monkeypatch.setattr(ipc, "_wp_close", lambda h, connected=True, flush=False: closed.append((h, connected)))

    srv = ipc.WinPipeServer("\\\\.\\pipe\\LOCAL\\cc-msg-" + "4" * 32, backlog=2)
    with pytest.raises(OSError, match="no instance"):
        srv.accept()
    if connect_ok:
        assert srv.pending == 10 and srv._spares == [11] and closed == []
    else:
        assert srv.pending is None and srv._spares == [] and closed == [(10, False), (11, False)]


def test_win_pipe_server_standby_pool_fifo_burst_and_close(monkeypatch):
    """WinPipeServer pre-creates multiple waiting instances, replenishes before handing over each connected
    handle in FIFO order across a 20-sender burst, and closes every listening handle cleanly on close()."""
    next_h, open_handles, closed = [0], set(), []

    def fake_create(path, first=False):
        next_h[0] += 1
        open_handles.add(next_h[0])
        return next_h[0]

    def fake_connect(h):
        assert h in open_handles

    def fake_close(h, connected=True, flush=False):
        open_handles.discard(h)
        closed.append((h, connected))

    monkeypatch.setattr(ipc, "_wp_create", fake_create)
    monkeypatch.setattr(ipc, "_wp_connect", fake_connect)
    monkeypatch.setattr(ipc, "_wp_close", fake_close)

    srv = ipc.WinPipeServer("\\\\.\\pipe\\LOCAL\\cc-msg-" + "5" * 32)
    assert len(open_handles) == ipc._WP_LISTEN_BACKLOG
    assert len(srv._spares) == ipc._WP_LISTEN_BACKLOG - 1

    accepted = []
    for i in range(1, 21):
        conn = srv.accept()
        accepted.append(conn.h)
        # Replacement was already created before handover, so open listening count never drops below backlog.
        assert 1 + len(srv._spares) == ipc._WP_LISTEN_BACKLOG
        conn.close()
    assert accepted == list(range(1, 21))

    srv.close()
    srv.close()  # idempotent
    assert srv.pending is None and srv._spares == []
    assert open_handles == set(), f"leaked handles: {open_handles}"


def test_win_pipe_server_init_standby_failure_closes_all_created(monkeypatch):
    """If creating standby listening instances fails during __init__, all already-created handles are closed."""
    created, closed = [], []

    def fake_create(path, first=False):
        if len(created) == 3:
            raise OSError("out of handles")
        h = 100 + len(created)
        created.append(h)
        return h

    monkeypatch.setattr(ipc, "_wp_create", fake_create)
    monkeypatch.setattr(ipc, "_wp_close", lambda h, connected=True, flush=False: closed.append((h, connected)))

    with pytest.raises(OSError, match="out of handles"):
        ipc.WinPipeServer("\\\\.\\pipe\\LOCAL\\cc-msg-" + "6" * 32, backlog=5)
    assert sorted(h for h, _ in closed) == [100, 101, 102]
    assert all(not conn for _, conn in closed)


# --- the mirror: its record, its .key, the token on the auth line ------------------------------------------------

class FakePipes:
    """Handles and clients of the fake kernel32: each connect takes the next queued client (its bytes, its pid)."""

    def __init__(self, clients):
        self.clients, self.h, self.data, self.pid, self.closed = list(clients), 0, {}, {}, []

    def create(self, path, first):
        self.h += 1
        return self.h

    def connect(self, h):
        if not self.clients:
            raise _Stop()
        make, pid = self.clients.pop(0)
        self.data[h], self.pid[h] = make(), pid

    def available(self, h):
        if not self.data.get(h):
            raise BrokenPipeError()
        return len(self.data[h])

    def read(self, h, n):
        d, self.data[h] = self.data[h][:n], self.data[h][n:]
        return d

    def close(self, h, connected=True, flush=False):
        self.closed.append(h)


class _Stop(Exception):
    pass


def _run_mirror(monkeypatch, tmp_path, clients):
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    fp = FakePipes(clients)
    for n, f in (("_wp_create", fp.create), ("_wp_connect", fp.connect), ("_wp_available", fp.available),
                 ("_wp_read", fp.read), ("_wp_close", fp.close), ("_wp_client_pid", lambda h: fp.pid[h])):
        monkeypatch.setattr(ipc, n, f)
    monkeypatch.setattr(ipc, "proc_start", lambda pid: "134068123456789012")
    monkeypatch.setattr(ipc, "signal", types.SimpleNamespace(signal=lambda *a: None, SIGTERM=15, SIGBREAK=21))
    out, block = [], threading.Event()
    with pytest.raises(_Stop):
        ipc.mirror_serve("cell01", str(sessions), str(tmp_path / "cc-socks"), None, block.wait,
                         lambda line: out.append(json.loads(line)))
    return sessions, out, fp


def _token(sessions):
    return json.loads(next(sessions.glob("*.key")).read_text())["peerToken"]


def test_the_windows_mirror_publishes_what_claude_code_publishes(win, monkeypatch, tmp_path):
    sessions, out, _ = _run_mirror(monkeypatch, tmp_path, [])
    pid = os.getpid()
    rec = json.loads((sessions / f"{pid}.json").read_text())
    pipe = rec["messagingSocketPath"]
    assert out == [{"ready": True, "pid": pid, "sock": pipe}]
    assert CC_REPLY_PIPE.match(cc_pipe_name(pipe)) and not (tmp_path / "cc-socks").exists()
    # the record: no field a real 2.1.318 Windows record lacks, each of the same type; procStart (never
    # procStartFt), its pidDomain and version
    assert set(rec) <= set(CC_2_1_318_WIN_RECORD)
    assert all(type(rec[k]) is type(CC_2_1_318_WIN_RECORD[k]) for k in rec)
    assert {k for k in CC_2_1_318_WIN_RECORD if k not in rec} == {"hostSessionId", "asksForConvertedSkills"}
    assert rec["procStart"] == "134068123456789012" and "procStartFt" not in rec
    assert rec["pidDomain"] == "win32:devlaptop" and rec["version"] == "2.1.318" and rec["peerProtocol"] == 1
    assert rec["cwd"].startswith(ipc.MIRROR_CWD) and rec["peerFeatures"] == []
    # the .key: <pid>.<sha256 of the canonical pipe path>.key, Claude Code's schema, the same fields as its own
    keys = list(sessions.glob("*.key"))
    canon = "\\\\.\\pipe\\local\\" + cc_pipe_name(pipe).split("\\", 1)[1].lower()
    assert [k.name for k in keys] == [f"{pid}.{hashlib.sha256(canon.encode()).hexdigest()}.key"]
    key = json.loads(keys[0].read_text())
    assert cc_key_ok(key) and set(key) == set(CC_2_1_318_WIN_KEY)
    assert key["procStartFt"] == rec["procStart"] and key["pidDomain"] == rec["pidDomain"]


def test_the_windows_mirror_takes_only_messages_with_its_token(win, monkeypatch, tmp_path):
    msg = b'{"type":"user","message":{"role":"user","content":"hi"}}'
    holder = {}

    def authed(tok):
        return lambda: b'{"type":"auth","token":"' + (tok or holder["tok"]).encode() + b'"}\n' + msg + b"\n"

    real_connect = FakePipes.connect

    def connect(self, h):   # the token exists once the mirror published its .key, before its first connect
        holder.setdefault("tok", _token(tmp_path / "sessions"))
        real_connect(self, h)
    monkeypatch.setattr(FakePipes, "connect", connect)
    clients = [(authed(None), 501), (lambda: msg + b"\n", 502), (authed("0" * 32), 503), (lambda: b"", 504),
               (lambda: b'{"type":"auth","token":"x"}', 505)]
    sessions, out, fp = _run_mirror(monkeypatch, tmp_path, clients)
    end = time.monotonic() + 5
    while len(out) < 4 and time.monotonic() < end:
        time.sleep(0.01)
    time.sleep(0.1)
    got = sorted((o for o in out[1:]), key=lambda o: o["peer_pid"])
    assert got == [{"peer_pid": 501, "data": msg.decode()}, {"peer_pid": 502, "refused": "bad_token"},
                   {"peer_pid": 503, "refused": "bad_token"}]          # probes (504, 505) report nothing
    assert sorted(fp.closed) == [1, 2, 3, 4, 5]                        # every served instance is closed


def test_a_refused_sender_is_logged_not_forwarded(win):
    events, fwd, rows = [], [], []
    m = {"proc": types.SimpleNamespace(rfile=[json.dumps({"peer_pid": 7, "refused": "bad_token"}) + "\n"],
                                       dead=threading.Event()), "pid": 1}
    p = types.SimpleNamespace(event=lambda k, **kw: events.append((k, kw)), lock=threading.Lock(), mirrors={},
                              from_harness=lambda *a: fwd.append(a), outcome=lambda *a: rows.append(a),
                              _mirror_gone=lambda m: None)
    ipc.Proxy._mirror_reader(p, "cell01", m)
    assert events == [("drop", {"reason": "mirror_bad_token", "name": "cell01", "pid": 7})] and not fwd
    assert rows == [("out", "cell01", None, None, "refused", "bad_token")]   # a result of the pair, never silence


def test_the_proxys_notice_socket_is_a_pipe_on_windows(win, monkeypatch):
    class Srv:
        path = "\\\\.\\pipe\\LOCAL\\cc-msg-" + "3" * 32

        def accept(self):
            raise OSError("closed")
    monkeypatch.setattr(ipc, "WinPipeServer", Srv)
    p = types.SimpleNamespace(sockdir="/nonexistent")
    ipc.Proxy._bind_note_sock(p)
    assert p.note_sock == Srv.path and p.note_ino is None


# --- delivery to a pipe harness ---------------------------------------------------------------------------------

def test_a_local_pipe_harness_gets_the_token_of_its_own_key(win, tmp_path):
    rec = dict(CC_2_1_318_WIN_RECORD, messagingSocketPath="\\\\.\\pipe\\LOCAL\\cc-msg-" + "AB" * 16)
    canon = "\\\\.\\pipe\\local\\cc-msg-" + "ab" * 16
    (tmp_path / f"59004.{'0' * 64}.key").write_text(json.dumps(dict(CC_2_1_318_WIN_KEY, peerToken="b" * 32)))
    (tmp_path / f"59004.{hashlib.sha256(canon.encode()).hexdigest()}.key").write_text(json.dumps(CC_2_1_318_WIN_KEY))
    p = types.SimpleNamespace(sessions=str(tmp_path))
    assert ipc.Proxy._win_harness_token(p, rec) == "f" * 32


def test_delivery_to_a_local_pipe_harness_goes_through_the_pipe_path(win):
    rec = dict(CC_2_1_318_WIN_RECORD)
    seen = []
    p = types.SimpleNamespace(harness=lambda: rec, _deliver_pipe=lambda *a, **kw: seen.append((a, kw)) or True)
    mirror = ipc.win_pipe_name()
    assert ipc.Proxy.deliver(p, "cell01", mirror, "prompting", "hi", "m1")
    assert len(seen) == 1 and seen[0][0] == (rec["messagingSocketPath"], "cell01", mirror, "prompting", "hi", "m1", None) and seen[0][1].get("target") == rec
    fr = ipc.native_frame(mirror, "cell01", "prompting", "hi")   # the reply target the harness then vets
    assert fr["from"] == "uds:" + mirror and CC_REPLY_PIPE.match(cc_pipe_name(fr["from"][4:]))


@pytest.mark.parametrize("server,to,got", [(None, 200, [200]), (None, 100, [100]), (None, None, [100]),
                                           (None, "all", [100, 200]), (100, 200, [])])
def test_a_cell_with_two_sessions_checks_the_one_a_message_is_for(win, monkeypatch, tmp_path, server, to, got):
    """The pipe's server and the key are those of the session it goes to, not of the launch's own (100)."""
    recs = {pid: {"pid": pid, "messagingSocketPath": str(tmp_path / str(pid))} for pid in (100, 200)}
    for pid in recs:
        (tmp_path / str(pid)).write_bytes(b"")
    monkeypatch.setattr(ipc, "pf_is_pipe_path", lambda p: True)
    monkeypatch.setattr(ipc, "pf_uid", lambda: ME)
    monkeypatch.setattr(ipc, "pf_win_pipe_server", lambda f: (server or int(os.path.basename(f.name)), ME))
    monkeypatch.setattr(ipc, "is_self_or_descendant", lambda pid, root: False)
    events = []
    p = types.SimpleNamespace(harness=lambda pid=None: recs[pid or 100], harnesses=lambda: list(recs.values()),
                              attached={200: "1"}, event=lambda k, **kw: events.append((k, kw.get("reason"))),
                              _win_harness_token=lambda h: f"{h['pid']:032d}")
    for name in ("deliver", "_deliver_pipe", "_pipe_server_ok"):
        setattr(p, name, types.MethodType(getattr(ipc.Proxy, name), p))
    assert p.deliver("cell01", ipc.win_pipe_name(), "prompting", "hi", "m1", to=to) is bool(got)
    for pid in recs:
        lines = (tmp_path / str(pid)).read_bytes().splitlines()
        assert len(lines) == (2 if pid in got else 0)
        assert not lines or json.loads(lines[0]) == {"type": "auth", "token": f"{pid:032d}"}
    assert events == ([("delivered", None)] * len(got) or [("drop", "pipe_not_harness")])


def test_the_proxy_reads_a_real_2_1_318_record_as_live(win, monkeypatch):
    monkeypatch.setattr(ipc, "pf_win_proc_start", lambda pid: "134068123456789012")
    assert ipc.Proxy._live(None, CC_2_1_318_WIN_RECORD)


# --- the CLI starts the harness on a pipe -----------------------------------------------------------------------

def test_the_windows_harness_is_started_with_a_pipe_inbox(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    a = amdx._ipc_win_messaging_args(["claude", "-p", "x"])
    assert a[0] == "--messaging-socket-path" and CC_REPLY_PIPE.match(cc_pipe_name(a[1]))
    assert a[1].startswith("\\\\.\\pipe\\LOCAL\\cc-msg-")
    assert amdx._ipc_win_messaging_args(["claude", "--messaging-socket-path", "\\\\.\\pipe\\mine"]) == []
    assert amdx._ipc_win_messaging_args(["claude", "--messaging-socket-path=\\\\.\\pipe\\mine"]) == []


def test_off_windows_the_harness_keeps_its_default_inbox():
    assert amdx._ipc_win_messaging_args(["claude"]) == []


def test_a_pipe_harness_hold_receipt_matches_the_message_it_names(win, monkeypatch, tmp_path):
    """#2153: the frame written to a pipe harness carries the native id the proxy tracks, so Claude Code's hold
    receipt (orig_msg_id = that frame's msg_id) finds the message and goes back to its sender."""
    pipe = tmp_path / "pipe"   # stands in for \\.\pipe\LOCAL\cc-msg-...: a plain file the proxy opens r+b
    pipe.write_bytes(b"")
    monkeypatch.setattr(ipc, "pf_is_pipe_path", lambda p: True)
    monkeypatch.setattr(ipc, "pf_win_pipe_server", lambda f: (59004, ME))
    monkeypatch.setattr(ipc, "pf_uid", lambda: ME)
    rec = dict(CC_2_1_318_WIN_RECORD, messagingSocketPath=str(pipe))
    events, sent = [], []
    p = types.SimpleNamespace(harness=lambda: rec, event=lambda k, **kw: events.append((k, kw)),
                              _win_harness_token=lambda h: "f" * 32, lock=threading.Lock(), native_in={},
                              send_rcpt=lambda ent, status, detail=None: sent.append((ent["mid"], status)))
    p._pipe_server_ok = lambda f, h: ipc.Proxy._pipe_server_ok(p, f, h)
    p._deliver_pipe = lambda *a, **kw: ipc.Proxy._deliver_pipe(p, *a, **kw)
    nid = "6f1d2c3b-0000-4000-8000-000000000001"
    p.native_in[nid] = {"mid": "mesh-m1", "link": None, "name": "cell01", "t": 0.0, "said": set()}
    mirror = ipc.win_pipe_name()
    assert ipc.Proxy.deliver(p, "cell01", mirror, "prompting", "hi", "mesh-m1", native_id=nid)
    auth, line = (json.loads(x) for x in pipe.read_bytes().decode().splitlines())
    assert auth == {"type": "auth", "token": "f" * 32} and line["msg_id"] == nid
    ipc.Proxy.on_harness_control(p, "cell01", {"type": "control", "action": "peer_message_status",
                                               "status": "held", "orig_msg_id": line["msg_id"]})
    assert sent == [("mesh-m1", "held")]
    assert not [e for e in events if e[1].get("reason") == "harness_receipt_unmatched"]


# --- the control pipe's reply reaches the client ("the cell's runner closed the connection") ---------
class Win32PipePair:
    """kernel32 for one pipe instance, both ends, with Win32's semantics where they matter here: a server's
    DisconnectNamedPipe DISCARDS what the client hasn't read yet and makes the client's PeekNamedPipe/ReadFile fail
    with 233 (ERROR_PIPE_NOT_CONNECTED -> libuv/Bun EPIPE on read); CloseHandle without DisconnectNamedPipe keeps
    buffered bytes intact and fails PeekNamedPipe/ReadFile with 109 (ERROR_BROKEN_PIPE -> clean UV_EOF) once drained;
    FlushFileBuffers returns once the client has read everything (or its blocked call is cancelled); WriteFile
    blocks while the pipe's buffer (64 KiB) is full. The client sees what was written only once the server reached
    its flush, close or disconnect, or filled the buffer: no timing decides a test."""
    S, C, CAP = 7001, 7002, 65536

    def __init__(self):
        import ctypes
        import ctypes.wintypes as w
        self.ctypes, self.w = ctypes, w
        self.c2s, self.s2c = bytearray(), bytearray()
        self.cv = threading.Condition()
        self.disconnected = self.server_closed = self.client_closed = False
        self.settled = False
        self.calls, self.cancelled, self.err = [], set(), threading.local()

    def api(self):
        return {"ctypes": self.ctypes, "w": self.w, "PeekNamedPipe": self.peek, "ReadFile": self.read,
                "WriteFile": self.write, "FlushFileBuffers": self.flush, "DisconnectNamedPipe": self.disconnect,
                "CloseHandle": self.close_handle,
                "last_error": lambda: getattr(self.err, "v", 0)}

    def _fail(self, code):
        self.err.v = code
        return False

    def peek(self, h, _b, _n, _r, avail, _x):
        with self.cv:
            if h == self.S:
                if not self.c2s and self.client_closed:
                    return self._fail(109)
                avail._obj.value = len(self.c2s)
                return True
            if self.disconnected:
                return self._fail(233)
            visible = self.settled or len(self.s2c) >= self.CAP
            if not self.s2c and self.server_closed:
                return self._fail(109)
            avail._obj.value = len(self.s2c) if visible else 0
            return True

    def read(self, h, buf, n, got, _x):
        with self.cv:
            src = self.c2s if h == self.S else self.s2c
            data = bytes(src[:n])
            del src[:len(data)]
            self.ctypes.memmove(buf, data, len(data))
            got._obj.value = len(data)
            self.cv.notify_all()
            return True

    def write(self, h, buf, n, done, _x):
        assert h == self.S
        with self.cv:
            while len(self.s2c) >= self.CAP and not self.disconnected and not self.server_closed:
                self.cv.wait(1)
            k = min(n, self.CAP - len(self.s2c))
            self.s2c += buf.raw[:k]
            done._obj.value = k
            self.cv.notify_all()
            return True

    def flush(self, h):
        me = threading.get_ident()
        with self.cv:
            self.calls.append(("FlushFileBuffers", h))
            self.settled = True
            self.cv.notify_all()
            while self.s2c and me not in self.cancelled:
                self.cv.wait(0.05)
            if me in self.cancelled:
                return self._fail(995)   # ERROR_OPERATION_ABORTED
            return True

    def disconnect(self, h):
        with self.cv:
            self.calls.append(("DisconnectNamedPipe", h))
            self.s2c.clear()   # what the client hasn't read is gone
            self.disconnected = self.settled = True
            self.cv.notify_all()
            return True

    def close_handle(self, h):
        with self.cv:
            self.calls.append(("CloseHandle", h))
            if h == self.S:
                self.server_closed = self.settled = True
            self.cv.notify_all()
            return True

    def client(self):
        """An AcpPipeClient on the client end (its open, which checks the pipe's server SID, is the real one's)."""
        pair = self

        class F:
            abandoned = False

            def write(self, data):
                with pair.cv:
                    pair.c2s += bytes(data)
                    pair.cv.notify_all()
                return len(data)

            def close(self):
                with pair.cv:
                    pair.client_closed = True
                    pair.cv.notify_all()
        c = object.__new__(ipc.AcpPipeClient)
        c.f, c.h, c.timeout = F(), self.C, None
        return c


@pytest.fixture
def pair(win, monkeypatch):
    pp = Win32PipePair()
    monkeypatch.setattr(ipc, "_win_pipe_api", pp.api)
    monkeypatch.setattr(ipc, "pf_own_thread_handle", lambda: threading.get_ident())
    monkeypatch.setattr(ipc, "pf_close_handle", lambda h: None)

    def cancel(h):
        with pp.cv:
            pp.cancelled.add(h)
            pp.cv.notify_all()
    monkeypatch.setattr(ipc, "pf_cancel_io", cancel)
    return pp


class _Drv:
    stopping = False
    answered_at = 0

    def __init__(self):
        self.turns = []

    def status(self):
        return {"sessionId": "sess-1", "runId": "r", "busy": False, "state": "idle", "resetAt": None}

    def log(self, *a, **k):
        pass

    def turns_open(self):
        return True

    def submit_turn(self, text):
        self.turns.append(text)


def _serve_one(pair, drv, key):
    t = threading.Thread(target=amdx._cstream_control_one, args=(drv, ipc.WinPipeConn(pair.S), key), daemon=True)
    t.start()
    return t


@pytest.mark.parametrize("method", ["a4sx/status", "a4sx/turn"])
def test_the_control_pipes_reply_reaches_the_client_whole(pair, monkeypatch, method):
    """The runner answers, then closes: the reply is flushed before CloseHandle (and DisconnectNamedPipe is never
    called), so acp_cell_call gets the result and a clean EOF instead of ERROR_PIPE_NOT_CONNECTED (233)."""
    key = "k" * 64
    monkeypatch.setattr(ipc, "_acp_open", lambda path, timeout: pair.client())
    drv = _Drv()
    t = _serve_one(pair, drv, key)
    if method == "a4sx/status":
        got = ipc.acp_cell_call("\\\\.\\pipe\\LOCAL\\a4sx-acp-" + "0" * 32, method, {}, timeout=5, key=key)
        assert got["sessionId"] == "sess-1" and got["state"] == "idle"
    else:
        info = {}
        assert ipc.acp_cell_inject("\\\\.\\pipe\\LOCAL\\a4sx-acp-" + "0" * 32, "hello", info=info, timeout=5,
                                   key=key) == "turn"
        assert not info.get("uncertain") and drv.turns == ["hello"]
    t.join(5)
    names = [c[0] for c in pair.calls]
    assert "DisconnectNamedPipe" not in names
    assert names.index("FlushFileBuffers") < names.index("CloseHandle")


def test_mirror_close_uses_closehandle_not_disconnect_3340(pair):
    """#3340: a mirror pipe that read a message and closes without writing must NOT call DisconnectNamedPipe
    (which causes a reading client like Claude Code/Bun to get ERROR_PIPE_NOT_CONNECTED=233 -> EPIPE on read);
    CloseHandle alone delivers ERROR_BROKEN_PIPE=109 (clean UV_EOF)."""
    conn = ipc.WinPipeConn(pair.S)
    conn.close()
    assert [c[0] for c in pair.calls] == ["CloseHandle"]
    avail = pair.w.DWORD()
    assert pair.peek(pair.C, None, 0, None, pair.ctypes.byref(avail), None) is False
    assert pair.err.v == 109


def test_a_reply_larger_than_the_pipes_buffer_arrives_whole(pair):
    big = (b"x" * 199999) + b"\n"
    conn = ipc.WinPipeConn(pair.S)

    def server():
        conn.sendall(big)
        conn.close()
    t = threading.Thread(target=server, daemon=True)
    t.start()
    c, got = pair.client(), b""
    c.settimeout(5)
    while True:
        d = c.recv(65536)
        if not d:
            break
        got += d
    t.join(5)
    assert got == big and not t.is_alive()


def test_a_client_that_never_reads_doesnt_pin_the_thread(pair, monkeypatch):
    monkeypatch.setattr(ipc, "WP_FLUSH_DEADLINE_S", 0.3)
    conn = ipc.WinPipeConn(pair.S)
    conn.sendall(b"an answer nobody reads\n")
    t0 = time.monotonic()
    conn.close()
    assert time.monotonic() - t0 < 3
    assert [c[0] for c in pair.calls][:2] == ["FlushFileBuffers", "CloseHandle"]   # closed anyway, no DisconnectNamedPipe


@pytest.mark.skipif(sys.platform != "win32", reason="real Windows named-pipe kernel32 semantics")
def test_real_win_pipe_mirror_close_gives_clean_eof_not_epipe_3340():
    """#3340 native Windows regression: after Claude Code sends auth + message to a mirror WinPipeServer and the
    mirror closes the connection, the client's ReadFile must get ERROR_BROKEN_PIPE (109, clean EOF in libuv/Bun),
    never ERROR_PIPE_NOT_CONNECTED (233, EPIPE: broken pipe, read). Same after a server reply + flush + close."""
    import ctypes
    import ctypes.wintypes as w

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = w.HANDLE
    k32.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
    k32.WriteFile.restype = w.BOOL
    k32.WriteFile.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.c_void_p]
    k32.ReadFile.restype = w.BOOL
    k32.ReadFile.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.c_void_p]
    k32.CloseHandle.restype = w.BOOL
    k32.CloseHandle.argtypes = [w.HANDLE]

    srv = ipc.WinPipeServer()
    token = "a" * 32
    try:
        # 1. Mirror path (no reply written): auth + message -> server closes -> client ReadFile sees 109 (EOF), not 233
        received = []

        def serve_mirror():
            c = srv.accept()
            try:
                received.append(ipc._win_authed_line(c, token))
            finally:
                c.close()

        t = threading.Thread(target=serve_mirror, daemon=True)
        t.start()
        ch = k32.CreateFileW(srv.path, 0xC0000000, 0, None, 3, 0, None)
        assert ch not in (None, w.HANDLE(-1).value)
        try:
            payload = (json.dumps({"type": "auth", "token": token}) + "\n"
                       + json.dumps({"type": "message", "text": "hello peer"}) + "\n").encode()
            wr = w.DWORD()
            assert k32.WriteFile(ch, payload, len(payload), ctypes.byref(wr), None)
            buf = ctypes.create_string_buffer(1024)
            got = w.DWORD()
            ok = k32.ReadFile(ch, buf, 1024, ctypes.byref(got), None)
            err = ctypes.get_last_error()
            assert not ok and got.value == 0
            assert err == 109, f"expected ERROR_BROKEN_PIPE (109), got {err}"
        finally:
            k32.CloseHandle(ch)
        t.join(5)
        assert received == [b'{"type": "message", "text": "hello peer"}']

        # 2. Reply path (sendall + flush + close): client reads full reply, then sees 109 (EOF), not 233
        def serve_reply():
            c = srv.accept()
            try:
                _ = ipc._win_authed_line(c, token)
                c.sendall(b'{"ok":true}\n')
            finally:
                c.close()

        t2 = threading.Thread(target=serve_reply, daemon=True)
        t2.start()
        ch2 = k32.CreateFileW(srv.path, 0xC0000000, 0, None, 3, 0, None)
        assert ch2 not in (None, w.HANDLE(-1).value)
        try:
            payload = (json.dumps({"type": "auth", "token": token}) + "\n"
                       + json.dumps({"type": "ping"}) + "\n").encode()
            wr = w.DWORD()
            assert k32.WriteFile(ch2, payload, len(payload), ctypes.byref(wr), None)
            buf = ctypes.create_string_buffer(1024)
            got = w.DWORD()
            assert k32.ReadFile(ch2, buf, 1024, ctypes.byref(got), None)
            assert buf.raw[:got.value] == b'{"ok":true}\n'
            ok = k32.ReadFile(ch2, buf, 1024, ctypes.byref(got), None)
            err = ctypes.get_last_error()
            assert not ok and got.value == 0
            assert err == 109, f"expected ERROR_BROKEN_PIPE (109), got {err}"
        finally:
            k32.CloseHandle(ch2)
        t2.join(5)
    finally:
        ipc._wp_close(srv.pending, connected=False)

