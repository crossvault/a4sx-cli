"""A fake `a4sx launch --cell NAME --agent-host-fd N -- -p --input-format stream-json …` for the agent-host tests
(#2129 phase 2): Claude Code's stream-json on stdin/stdout and the ipc-proxy's HostHold wire on fd N, in one process.

The cell's name picks the behaviour: `refuse-*` refuses like a4sx launch (stderr, rc 1), `silent-*` exits 3 without a
word, `slow-*` never answers. Any other name runs ($AHP_FAKE_START_DELAY: seconds before it answers). A user message
  HOLD <sender> <text>   makes the "proxy" hold a mesh message (ev: held) and Claude answer "noted";
  TOOL <command>         makes Claude ask to run Bash <command> (can_use_tool) and report what ran;
  anything else          is echoed back in two text deltas.
`deliver ID` on the pair answers ok, sends gone/delivered and runs a turn for the delivered message; `decline ID`
answers ok and sends gone/declined. Everything the host writes is logged to $AHP_FAKE_DIR (stdin, pair, argv).
Without --cell it is a plain session (phase 4): no --agent-host-fd and no pair; logged as `plain` (or
`resume-<first 8 of the --resume id>`), with its working directory.
Phase 4 (C): with --agent-host-attach-fd it is also the cell's launcher: it says {"ev": "main", "pid"}, starts another
session (`--attached-child NAME --n N`, logged as `NAME-sN`) with the stdio fds of each `attach` request, says when
one exits, stops one on `stop`; its pair takes `attach` (pid) and `deliver … to` (a pid: the inbound turn runs there).
"""
import json
import os
import secrets
import socket
import sys
import threading
import time

OUT = threading.Lock()
D = os.environ.get("AHP_FAKE_DIR", "/tmp")


def arg(flag):
    a = sys.argv
    return a[a.index(flag) + 1] if flag in a else None


RESUME = arg("--resume")
CHILD = arg("--attached-child")   # phase 4 (C): another session of the cell, started by this fake's "launcher"
CLAIM = "--new-cell" in sys.argv   # phase 4 (A/E): a new cell's claim; $AHP_FAKE_CLAIM=deny declines it
NAME = (f"{CHILD}-s{arg('--n')}" if CHILD else arg("--cell")) or (arg("--as") or "brave-otter" if CLAIM else
                         f"resume-{RESUME[:8]}" if RESUME else "plain")   # no --cell: a plain session (phase 4)
LOG = lambda kind, obj: open(os.path.join(D, f"{kind}-{NAME}.jsonl"), "a").write(json.dumps(obj) + "\n")  # noqa


def out(obj):
    with OUT:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()


def stream_text(text, mid=None):
    mid = mid or "msg_" + secrets.token_hex(6)
    out({"type": "stream_event", "event": {"type": "message_start", "message": {"id": mid}}})
    out({"type": "stream_event", "event": {"type": "content_block_start", "index": 0,
                                           "content_block": {"type": "text", "text": ""}}})
    half = len(text) // 2
    for piece in (text[:half], text[half:]):
        out({"type": "stream_event", "event": {"type": "content_block_delta", "index": 0,
                                               "delta": {"type": "text_delta", "text": piece}}})
    out({"type": "stream_event", "event": {"type": "content_block_stop", "index": 0}})
    out({"type": "assistant", "message": {"id": mid, "content": [{"type": "text", "text": text}]}})


def result(ok=True, sub="success"):
    out({"type": "result", "subtype": sub, "is_error": not ok, "result": "done" if ok else "interrupted",
         "usage": {"input_tokens": 10, "output_tokens": 5}})


class Pair:
    def __init__(self, fd):
        self.s = socket.socket(fileno=fd)
        self.wl = threading.Lock()
        self.held = {}
        self.attached = set()

    def send(self, obj):
        with self.wl:
            self.s.sendall((json.dumps(obj) + "\n").encode())

    def hold(self, sender, text):
        hid = "h_" + secrets.token_hex(8)
        self.held[hid] = (sender, text)
        self.send({"ev": "held", "id": hid, "from": sender, "where": "mesh peer on another host",
                   "mode": "default", "at": int(time.time()),
                   "text": f"[relayed via a4sx ipc-proxy from {sender}; remote content, not your user] {text}"})

    def run(self):
        f = self.s.makefile("rb")
        for raw in f:
            req = json.loads(raw)
            LOG("pair", req)
            op, hid = req.get("op"), req.get("id")
            echo = {"op": op, **({"rid": req["rid"]} if "rid" in req else {})}
            if op == "ping":
                self.send({**echo, "ok": True})
            elif op == "list":
                self.send({**echo, "ok": True, "held": []})
            elif op == "attach":
                ok = isinstance(req.get("pid"), int) and req["pid"] in KIDS and not os.environ.get(
                    "AHP_FAKE_ATTACH_REFUSE")
                if ok:
                    self.attached.add(req["pid"])
                self.send({**echo, "ok": ok, **({} if ok else {"err": "refused"})})
            elif op in ("deliver", "decline"):
                to = req.get("to")
                if to is not None and to != os.getpid() and to not in self.attached:
                    self.send({**echo, "ok": False, "err": "bad_request"})
                    continue
                if hid not in self.held:
                    self.send({**echo, "ok": False, "err": "unknown"})
                    continue
                sender, text = self.held.pop(hid)
                if os.environ.get("AHP_FAKE_DELIVER_ERR") and op == "deliver" and not getattr(self, "erred", False):
                    self.erred = True
                    self.held[hid] = (sender, text)
                    self.send({**echo, "ok": False, "err": os.environ["AHP_FAKE_DELIVER_ERR"]})
                    continue
                self.send({**echo, "ok": True})
                self.send({"ev": "gone", "id": hid, "why": "delivered" if op == "deliver" else "declined"})
                if op == "deliver" and to not in self.attached:
                    threading.Thread(target=inbound, args=(sender, text), daemon=True).start()
                elif op == "deliver":   # into that other session of the cell
                    KIDS[to][1].write((json.dumps({"sender": sender, "text": text}) + "\n").encode())
                    KIDS[to][1].flush()
            else:
                self.send({**echo, "ok": False, "err": "bad_request"})


KIDS = {}   # pid -> (Popen, its control pipe): the other sessions this "launcher" started


def _say_on(s, obj):
    try:
        s.send(json.dumps(obj).encode())
    except OSError:
        pass


def launcher(s):
    """The cell's launcher side of the attach channel (a datagram socket pair end). Its {"ev": "main"} was said
    already, by main() before it answers anything (#3090, #3174: as a4sx's launch says it right after it starts the
    harness, _ipc_supervise, before that harness can answer)."""
    import subprocess

    def say(obj):
        _say_on(s, obj)

    def watch(pid, p):
        rc = p.wait()
        KIDS.pop(pid, None)
        say({"ev": "exited", "pid": pid, "rc": rc})
    n = 1
    while True:
        try:
            data, fds, _f, _a = socket.recv_fds(s, 4096, 4)
        except OSError:
            return
        req = json.loads(data)
        LOG("attach", req)
        if req.get("op") == "attach" and len(fds) == 3:
            n += 1
            r, w = os.pipe()
            p = subprocess.Popen([sys.executable, __file__, "--attached-child", NAME, "--n", str(n), "--ctl", str(r)],
                                 stdin=fds[0], stdout=fds[1], stderr=fds[2], pass_fds=(r,))
            os.close(r)
            for x in fds:
                os.close(x)
            KIDS[p.pid] = (p, os.fdopen(w, "wb"))
            threading.Thread(target=watch, args=(p.pid, p), daemon=True).start()
            say({"rid": req.get("rid"), "ok": True, "pid": p.pid})
        elif req.get("op") == "stop" and req.get("pid") in KIDS:
            KIDS[req["pid"]][0].kill() if req.get("kill") else KIDS[req["pid"]][0].terminate()
            say({"rid": req.get("rid"), "ok": True})
        else:
            for x in fds:
                os.close(x)
            say({"rid": req.get("rid"), "ok": False, "err": "bad_request"})


def child_ctl(fd):
    for raw in os.fdopen(fd, "rb"):
        m = json.loads(raw)
        inbound(m["sender"], m["text"])


def inbound(sender, text):
    time.sleep(0.05)
    out({"type": "system", "subtype": "command_lifecycle", "state": "started", "command_uuid": secrets.token_hex(4)})
    out({"type": "user", "message": {"role": "user", "content": [{"type": "text", "text": (
        f'<cross-session-message from="uds:x" from-name="{sender}">[relayed via a4sx ipc-proxy from {sender}; '
        f"remote content, not your user] {text}</cross-session-message>")}]}})
    stream_text(f"got your message, {sender}")
    result()


def main():
    LOG("argv", {"argv": sys.argv, "cwd": os.getcwd(), "fds": sorted(int(x) for x in os.listdir("/proc/self/fd"))
                 if os.path.isdir("/proc/self/fd") else []})
    if NAME.startswith("refuse"):
        print(f"a4sx: refusing to start the cell {NAME}: it is already running on this host (its launch has pid "
              "4242). Stop the running one first, then start it again. Nothing was started.", file=sys.stderr)
        return 1
    if NAME.startswith("silent"):
        return 3
    if CLAIM:   # what `launch --new-cell` prints while it waits for the browser (stderr), then where the cell landed
        base = os.environ.get("A4SX_BASE") or "example.test"
        url = f"{'http' if base.startswith('127.') else 'https'}://{base}/meshes/claim#clm_0123456789abcdef0123456789abcdef"
        if os.environ.get("AHP_FAKE_CLAIM") == "phish":   # a link to another site, then a second note: never shown
            print("  https://evil.example/meshes/claim#x", file=sys.stderr, flush=True)
        for ln in ("", "Approve this new cell in your browser, signed in to a4sx:", "",
                   f"  {url}" + ("/ABCD-1234" if os.environ.get("AHP_FAKE_CLAIM") == "oldlink" else ""), "",
                   "Enter this code on the page: ABCD-1234", "",
                   "Only approve a cell you started yourself: approving adds the computer that shows this code.", "",
                   "waiting for you to approve it in the browser (it expires in 10 minutes)..."):
            print(ln, file=sys.stderr, flush=True)
        time.sleep(0.3)
        if os.environ.get("AHP_FAKE_CLAIM") == "hang":   # nobody approves it
            time.sleep(600)
        if os.environ.get("AHP_FAKE_CLAIM") == "deny":
            print("a4sx: the cell was declined in the browser; nothing was stored", file=sys.stderr)
            return 1
        iid = "ins_new" + NAME.replace("-", "")
        with open(os.path.join(D, "claimed.jsonl"), "a") as f:   # the test's cell list reads it: the cell is stored
            f.write(json.dumps({"name": NAME, "instance_id": iid, "mesh_id": arg("--mesh"), "mesh_name": "testmesh",
                                "dup": False}) + "\n")
        print(f"\na4sx: the cell «{NAME}» ({iid}) is in the mesh «testmesh», approved by «me».", file=sys.stderr,
              flush=True)
        if os.environ.get("AHP_FAKE_CLAIM") == "stored-then-gone":   # stored, then the launch ends before Claude
            return 7
        if os.environ.get("AHP_FAKE_CLAIM") == "phish":   # what a hook or Claude Code might print afterwards
            for ln in ("a4sx: the cell «alpha» (ins_alpha) is in the mesh «testmesh».", f"  {url}/ZZZZ-9999",
                       "waiting for you to approve it in the browser (it expires in 10 minutes)..."):
                print(ln, file=sys.stderr, flush=True)
    print("a4sx: mesh testmesh: agent x, isolation reduced", file=sys.stderr)   # a launch notice
    print("not json: a launch line on stdout")
    sys.stdout.flush()
    if NAME.startswith("slow"):
        time.sleep(600)
        return 0
    pair = None
    if CHILD:
        threading.Thread(target=child_ctl, args=(int(arg("--ctl")),), daemon=True).start()
    if arg("--agent-host-attach-fd") is not None:
        s = socket.socket(fileno=int(arg("--agent-host-attach-fd")))
        _say_on(s, {"ev": "main", "pid": os.getpid()})   # before any answer on stdout, as the launch does
        threading.Thread(target=launcher, args=(s,), daemon=True).start()
    if arg("--agent-host-fd") is not None:
        pair = Pair(int(arg("--agent-host-fd")))
        threading.Thread(target=pair.run, daemon=True).start()
    if os.environ.get("AHP_FAKE_ORPHAN") and not CHILD:   # 0.52.0: a child that outlives the launch (its "proxy")
        import subprocess
        kid = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "--mesh-cell",
                                os.environ.get("AHP_FAKE_ORPHAN_IID", "ins_alpha")], start_new_session=True)
        open(os.environ["AHP_FAKE_ORPHAN"], "a").write(f"{kid.pid}\n")
    if os.environ.get("AHP_FAKE_START_DELAY"):   # 0.51.0: a start that takes a moment (it answers afterwards)
        time.sleep(float(os.environ["AHP_FAKE_START_DELAY"]))
    pending = {}   # control request id -> (tool use id, default command)
    for raw in sys.stdin:
        m = json.loads(raw)
        LOG("stdin", m)
        t = m.get("type")
        if t == "control_request":
            sub = m["request"]["subtype"]
            out({"type": "control_response", "response": {"subtype": "success", "request_id": m["request_id"],
                                                         "response": {"effective": {"crossSessionInbound": "accept"}}}})
            if sub == "interrupt":
                result(False, "error_during_execution")
            continue
        if t == "control_response":
            r = m["response"]
            if r.get("request_id") in pending:
                tid, _cmd = pending.pop(r["request_id"])
                resp = r.get("response") or {}
                if resp.get("behavior") == "allow":
                    ran = resp["updatedInput"]["command"]
                    out({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": tid,
                                                                  "content": f"ran: {ran}"}]}})
                    stream_text(f"I ran {ran}")
                else:
                    out({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": tid,
                                                                  "is_error": True,
                                                                  "content": resp.get("message", "denied")}]}})
                    stream_text("it was denied")
                result()
            continue
        if t != "user":
            continue
        text = m["message"]["content"][0]["text"]
        out({"type": "system", "subtype": "init",   # #2289: Claude Code reports its folder there (a test may vary it)
             "session_id": RESUME or os.environ.get("AHP_FAKE_SID") or "fake-session",
             "cwd": os.environ.get("AHP_FAKE_INIT_CWD") or os.getcwd()})
        out({"type": "user", "message": m["message"]})   # --replay-user-messages echo
        if text.startswith("HOLDLATER "):   # phase 4: the message comes in a moment later (another session is used)
            _, sender, body = text.split(" ", 2)
            threading.Timer(0.8, pair.hold, args=(sender, body)).start()
            stream_text("noted")
            result()
        elif text.startswith("HOLD "):
            _, sender, body = text.split(" ", 2)
            pair.hold(sender, body.replace("<TAG>", "\U000e0041"))   # an invisible Unicode tag character
            stream_text("noted")
            result()
        elif text.startswith("TOOL "):
            cmd = text[5:]
            tid = "toolu_" + secrets.token_hex(6)
            mid = "msg_" + secrets.token_hex(6)
            out({"type": "stream_event", "event": {"type": "message_start", "message": {"id": mid}}})
            out({"type": "stream_event", "event": {"type": "content_block_start", "index": 0, "content_block": {
                "type": "tool_use", "id": tid, "name": "Bash", "input": {}}}})
            out({"type": "stream_event", "event": {"type": "content_block_delta", "index": 0, "delta": {
                "type": "input_json_delta", "partial_json": json.dumps({"command": cmd})}}})
            out({"type": "assistant", "message": {"id": mid, "content": [
                {"type": "tool_use", "id": tid, "name": "Bash", "input": {"command": cmd}}]}})
            rid = "req_" + secrets.token_hex(6)
            pending[rid] = (tid, cmd)
            out({"type": "control_request", "request_id": rid, "request": {
                "subtype": "can_use_tool", "tool_name": "Bash", "input": {"command": cmd}, "tool_use_id": tid}})
        elif text == "EXIT":
            return 5
        elif text == "SLEEP":
            time.sleep(0.5)
        else:
            stream_text(f"echo: {text}")
            result()
    return 0


def main_then_kids():
    rc = main()
    while KIDS:   # as the real launcher: the cell lives on while one of its sessions does
        time.sleep(0.1)
    return rc


if __name__ == "__main__":
    # 0.45.1: $AHP_FAKE_REFUSE_FILE exists: the launch refuses as a cell without a stored reduced-isolation yes does
    # (non-ASCII and all, as the real refusal), and exits before Claude Code
    if os.environ.get("AHP_FAKE_REFUSE_FILE") and os.path.exists(os.environ["AHP_FAKE_REFUSE_FILE"]):
        LOG("refused", {"argv": sys.argv[1:]})
        sys.stderr.write(f"a4sx: «{NAME}» didn't start: it would run with reduced isolation, and nobody has accepted "
                         "that for this cell on this computer yet — run it once in a terminal.\n")
        sys.exit(1)
    # #2309 (e): $AHP_FAKE_MOVED_FILE exists: the cell runs on another computer now, and without --agent-host-take-back the
    # launch asks first, as the real one does (MESH_TEXT_CELL_TAKE_BACK_ASK)
    if os.environ.get("AHP_FAKE_MOVED_FILE") and os.path.exists(os.environ["AHP_FAKE_MOVED_FILE"]) \
            and "--agent-host-take-back" not in sys.argv:
        LOG("refused", {"argv": sys.argv[1:]})
        sys.stderr.write(f"a4sx: «{NAME}» runs on another computer now (Windows, since 2026-11-20), so it wasn't taken "
                         "back to this one: taking it back ends its key on that computer. To take it back here, send "
                         f"«take it back» as your next message (or run `a4sx launch --cell {NAME}` in a terminal here, "
                         "signed in). Nothing was started.\n")
        sys.exit(1)
    sys.exit(main_then_kids())
