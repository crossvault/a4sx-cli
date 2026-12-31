#!/usr/bin/env python3
"""Fake Claude Code inbox for the #2130 delivery-receipt tests: what tests/ipc_poc_fake_harness.py does (a session
record, an inbox socket, sends on command), plus Claude Code 2.1.326's cross-session hold as measured in the #2130
spike: a held message gets a `peer_message_status` control frame sent to its `from` address, and only when the
process listening there is the one that connected to deliver it (Claude Code's `expectPeerPid`); otherwise it
refuses ("connected endpoint is pid X, expected Y — refusing to write").

FAKE_CC_POLICY: accept (default) | hold (crossSessionInbound: hold) | bypass (this session bypasses permissions:
a message stamped from-mode="prompting" is held, mode mismatch). Every inbound line is logged to $FAKE_HARNESS_LOG
as {"pp": connecting pid, "line": the frame}; a receipt refused for the pid as {"receipt_refused": pid, "want": pp}.
Commands on stdin, one JSON line each: {"to_sock", "body", "mode"} sends a message from this pid;
{"settle": "expired" | "delivered" | "denied"} answers every held message with that status.
Sender notices: each send is logged as {"sent_id": its msg_id}, and a `peer_message_status` control frame for one of
this session's own outstanding sends as {"native_status", "status_detail", "drop_reason", "orig"} (Claude Code 2.1.327:
matched by orig_msg_id, one final status per send, `held` before it; never subject to the inbound hold). An inbound
user frame's log entry says whether it was held ("held": true).
"""
import json, os, re, selectors, signal, socket, struct, subprocess, sys, time, uuid

_MAC_SOL_LOCAL, _MAC_LOCAL_PEERPID = 0, 0x002   # <sys/un.h>, matching cli/ipc_proxy.py _pf_mac_peer_cred


def proc_start(pid):
    """Match Claude Code's session-record procStart: /proc/<pid>/stat field 22 on Linux,
    `ps -o lstart= -p <pid>` (LC_ALL=C, TZ=UTC) on macOS (matching cli/ipc_proxy.py
    pf_mac_proc_start and ipcproxy-go/internal/pf/pf_darwin.go ProcStart)."""
    if sys.platform == "darwin":
        r = subprocess.run(
            ["/bin/ps", "-o", "lstart=", "-p", str(pid)],
            capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL,
            env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
        )
        out = r.stdout.strip()
        if r.returncode != 0 or not out:
            raise RuntimeError(f"ps lstart failed for pid {pid}: rc={r.returncode} stderr={r.stderr!r}")
        return out
    stat = open(f"/proc/{pid}/stat").read()
    return stat[stat.rindex(")") + 2:].split(" ")[19]


def peer_pid(c):
    if sys.platform == "darwin":
        return struct.unpack("i", c.getsockopt(_MAC_SOL_LOCAL, _MAC_LOCAL_PEERPID, struct.calcsize("i")))[0]
    return struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))[0]


def main():
    name = sys.argv[1]
    cfg, rt, log = os.environ["CLAUDE_CONFIG_DIR"], os.environ["XDG_RUNTIME_DIR"], os.environ["FAKE_HARNESS_LOG"]
    policy = os.environ.get("FAKE_CC_POLICY", "accept")
    pid = os.getpid()
    sdir, kdir = os.path.join(cfg, "sessions"), os.path.join(rt, "cc-socks")
    os.makedirs(sdir, exist_ok=True)
    os.makedirs(kdir, mode=0o700, exist_ok=True)
    sock_path, rec_path = os.path.join(kdir, f"{pid}.sock"), os.path.join(sdir, f"{pid}.json")
    pstart = proc_start(pid)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(16)
    now = int(time.time() * 1000)
    rec = {"pid": pid, "sessionId": str(uuid.uuid4()), "cwd": f"/work/{name}", "startedAt": now,
           "procStart": pstart, "version": "2.1.326", "peerProtocol": 1,
           "peerFeatures": [], "kind": "interactive", "entrypoint": "cli", "messagingSocketPath": sock_path,
           "name": name, "nameSource": "user", "nameSince": now, "updatedAt": now, "status": "idle", "statusUpdatedAt": now}
    with open(rec_path + ".tmp", "w") as f:
        json.dump(rec, f)
    os.replace(rec_path + ".tmp", rec_path)
    held = []   # (frame, connecting pid)
    outstanding = {}   # msg_id of a send of ours -> "sent" | "held"

    def bye(*_):
        for p in (rec_path, sock_path):
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass
        os._exit(0)

    def note(obj):
        with open(log, "a") as f:
            f.write(json.dumps({**obj, "t": time.time()}) + "\n")

    def receipt(fr, pp, status):
        """Claude Code's hold receipt, to the message's `from`, refused unless that socket's listener is `pp`."""
        target = (fr.get("from") or "")[4:]
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            c.settimeout(3)
            c.connect(target)
            got = peer_pid(c)
            if got != pp:
                note({"receipt_refused": got, "want": pp})
                return
            out = {"type": "control", "action": "peer_message_status", "status": status, "reason": "fixed text",
                   "from": f"uds:{sock_path}", "orig_msg_id": fr["msg_id"], "msgV": 1, "msg_id": str(uuid.uuid4())}
            c.sendall((json.dumps(out) + "\n").encode())
            note({"receipt_sent": status, "orig": fr["msg_id"]})
        except OSError as e:
            note({"receipt_failed": e.__class__.__name__})
        finally:
            c.close()

    def inbound(line, pp):
        try:
            fr = json.loads(line)
        except ValueError:
            fr = None
        if isinstance(fr, dict) and fr.get("type") == "control" and fr.get("action") == "peer_message_status":
            note({"pp": pp, "line": line})
            orig, status = fr.get("orig_msg_id"), fr.get("status")
            if orig in outstanding and status in ("held", "denied", "expired", "delivered", "refused", "dropped"):
                if status == "held":
                    outstanding[orig] = "held"
                else:
                    del outstanding[orig]
                note({"native_status": status, "status_detail": fr.get("status_detail"),
                      "drop_reason": fr.get("drop_reason"), "orig": orig})
            return
        if not isinstance(fr, dict) or fr.get("type") != "user":
            note({"pp": pp, "line": line})
            return
        m = re.search(r'from-mode="([a-z]+)"', fr["message"]["content"])
        mode = m.group(1) if m else None
        hold = policy == "hold" or (policy == "bypass" and mode != "bypass")
        note({"pp": pp, "line": line, "held": hold})
        if hold:
            held.append((fr, pp))
            receipt(fr, pp, "held")

    signal.signal(signal.SIGTERM, bye)
    print(json.dumps({"ready": True, "pid": pid, "sock": sock_path}), flush=True)
    pending = b""

    def commands():
        nonlocal pending
        d = os.read(0, 65536)
        if not d:
            bye()
        pending += d
        lines = pending.split(b"\n")
        pending = lines.pop()
        return [l.decode() for l in lines if l.strip()]

    _sel = selectors.PollSelector()   # poll, not select(): select refuses fds >= 1024 (poll also takes any fd kind, as select does)
    _sel.register(srv, selectors.EVENT_READ)
    _sel.register(0, selectors.EVENT_READ)
    while True:
        r = [k.fileobj for k, _ev in _sel.select()]
        if srv in r:
            c, _ = srv.accept()
            c.settimeout(2)
            pp = peer_pid(c)
            buf = b""
            try:
                while not buf.endswith(b"\n"):
                    d = c.recv(65536)
                    if not d:
                        break
                    buf += d
            except socket.timeout:
                pass
            c.close()
            if buf.strip():
                for ln in buf.decode(errors="replace").strip().splitlines():
                    inbound(ln, pp)
        if 0 not in r:
            continue
        for line in commands():
            cmd = json.loads(line)
            if "settle" in cmd:
                for fr, pp in held:
                    receipt(fr, pp, cmd["settle"])
                held.clear()
                continue
            attrs = f'from="uds:{sock_path}" from-name="{name}" from-mode="{cmd.get("mode", "prompting")}"'
            env = f"<cross-session-message {attrs}>\n{cmd['body']}\n</cross-session-message>"
            fr = {"msgV": 1, "msg_id": str(uuid.uuid4()), "type": "user", "message": {"role": "user", "content": env},
                  "priority": "next", "from": f"uds:{sock_path}"}
            outstanding[fr["msg_id"]] = "sent"
            note({"sent_id": fr["msg_id"]})
            try:   # as Claude Code 2.1.327's send: write, end, and only resolve once the other side has closed
                c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                c.settimeout(5)
                c.connect(cmd["to_sock"])
                c.sendall((json.dumps(fr) + "\n").encode())
                c.shutdown(socket.SHUT_WR)
                try:
                    while c.recv(4096):
                        pass
                except socket.timeout:
                    pass
                c.close()
            except OSError as e:
                print(json.dumps({"send_error": str(e)}), flush=True)


if __name__ == "__main__":
    main()
