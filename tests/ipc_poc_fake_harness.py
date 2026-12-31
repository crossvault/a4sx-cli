#!/usr/bin/env python3
"""Fake Claude Code harness for the ipc-proxy PoC tests.

Writes a native session record and binds a socket in CLAUDE_CONFIG_DIR / XDG_RUNTIME_DIR, logs every
inbound line to $FAKE_HARNESS_LOG, and sends native frames on command (JSON lines on stdin:
{"to_sock": path, "body": text, "mode": "prompting", "msg_id": optional}), so every send comes from the harness pid itself.
"""
import json, os, selectors, signal, socket, subprocess, sys, time, uuid


def proc_start(pid):
    """Match Claude Code's session-record procStart: /proc/<pid>/stat field 22 on Linux,
    `ps -o lstart= -p <pid>` (LC_ALL=C, TZ=UTC) on macOS."""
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


def main():
    name = sys.argv[1]
    cfg, rt, log = os.environ["CLAUDE_CONFIG_DIR"], os.environ["XDG_RUNTIME_DIR"], os.environ["FAKE_HARNESS_LOG"]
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
           "procStart": pstart, "version": "2.1.302", "peerProtocol": 1,
           "peerFeatures": [], "kind": "interactive", "entrypoint": "cli", "messagingSocketPath": sock_path,
           "name": name, "nameSource": "user", "nameSince": now, "updatedAt": now, "status": "idle", "statusUpdatedAt": now}
    with open(rec_path + ".tmp", "w") as f:
        json.dump(rec, f)
    os.replace(rec_path + ".tmp", rec_path)

    def bye(*_):
        for p in (rec_path, sock_path):
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass
        os._exit(0)

    signal.signal(signal.SIGTERM, bye)
    print(json.dumps({"ready": True, "pid": pid, "sock": sock_path}), flush=True)
    pending = b""

    def commands():
        """Read stdin without Python's line buffer, so a second queued command is never stranded."""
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
                with open(log, "a") as f:
                    f.write(buf.decode(errors="replace").strip() + "\n")
        if 0 not in r:
            continue
        for line in commands():
            cmd = json.loads(line)
            attrs = f'from="uds:{sock_path}" from-name="{name}" from-mode="{cmd.get("mode", "prompting")}"'
            env = f"<cross-session-message {attrs}>\n{cmd['body']}\n</cross-session-message>"
            fr = {"msgV": 1, "msg_id": cmd.get("msg_id") or str(uuid.uuid4()), "type": "user", "message": {"role": "user", "content": env},
                  "priority": "next", "from": f"uds:{sock_path}"}
            try:
                c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                c.connect(cmd["to_sock"])
                c.sendall((json.dumps(fr) + "\n").encode())
                c.close()
            except OSError as e:
                print(json.dumps({"send_error": str(e)}), flush=True)


if __name__ == "__main__":
    main()
