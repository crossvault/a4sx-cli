"""A fake `claude` for the stream-cell driver's tests (never the real binary). It speaks Claude Code's stream-json as
the review measured it (2.1.337, 12-09): one user message per stdin line; per turn a `system`/`init` line, `assistant`
lines and a `result` line; closing stdin ends it with 0. It records every start (argv, env, cwd) and every turn in
FAKE_CLAUDE_DIR, keeps a session's history across `--resume`, and acts on words in the turn's text:
  !crash          init, then exit 3 mid-turn          !slow=SECONDS  wait before the result
  !deny           a permission_denied line, a refused tool_result, the result's permission_denials
  !weird          an unknown event type and a line that isn't JSON
  !say TEXT       answer exactly TEXT (a successful result)     !partial  an assistant line before a limit
  !talk=SECONDS   an assistant line, then exit 3 after SECONDS, no result
  !crash-before-once   exit 3 before any stdout line, the first time only   !crashafter=S  init, then exit 3 after S
A file `script.json` gives a turn exact lines ({"before": [...], "result": {...}, "exit": N}) and `init.json` extra
init fields. A file `limited` in FAKE_CLAUDE_DIR makes every turn a usage-limit result (its content: the text; default the
print-mode form), then exit 1. A `control_request` line is never a turn: `mcp_status` is answered (mcp_status()), unless
a file `mcp_silent` exists; any other request with an error response. `--version` prints FAKE_CLAUDE_VERSION (default 2.1.340). A file `die_starts` holding N makes the next N starts exit 5 at once.
A file `strict`: each session has a transcript (<CLAUDE_CONFIG_DIR>/projects/<cwd>/<sid>.jsonl), and a `--resume`
without one is refused. A file `refuse_resume` refuses every `--resume`: its content `stderr` (the line and exit 1),
`result` (an error result under a new session id, then exit 1) or `exit` (exit 1, no word)."""
import json
import os
import re
import sys
import time
import uuid

D = os.environ["FAKE_CLAUDE_DIR"]
LIMIT_TEXT = "You've hit your weekly limit · resets 3pm (UTC)"


def out(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def record(name, obj):
    data = (json.dumps(obj) + "\n").encode("utf-8")
    fd = os.open(os.path.join(D, name), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]
    finally:
        os.close(fd)


def mcp_status():
    """The servers' status as 2.1.340 answers mcp_status: `mcp_status.json` (a list of lists: the
    answer for each request in turn, the last one repeated), else init.json's mcp_servers; each entry gets the measured
    fields (a `config` echoing a command line, `transport`, its tools when connected, an `error` when failed)."""
    p = os.path.join(D, "mcp_status.json")
    if os.path.exists(p):
        seq = json.load(open(p))
        n_path = os.path.join(D, "mcp_asked")
        n = int(open(n_path).read()) if os.path.exists(n_path) else 0
        with open(n_path, "w") as f:
            f.write(str(n + 1))
        servers = seq[min(n, len(seq) - 1)]
    else:
        init = json.load(open(os.path.join(D, "init.json"))) if os.path.exists(os.path.join(D, "init.json")) else {}
        servers = init.get("mcp_servers") or []
    out_ = []
    for x in servers:
        e = {"transport": "stdio", "config": {"command": "SECRET-CMDLINE", "args": ["--token", "SECRET-ARG"]},
             "serverInfo": {"name": x["name"], "version": "1"}, **x}
        if x.get("status") == "connected" and "tools" not in x:
            e["tools"] = [{"name": "ping"}]
        if x.get("status") == "failed" and "error" not in x:
            e["error"] = "Connection closed"
        out_.append(e)
    return out_


def transcript(sid):
    enc = re.sub(r"[^A-Za-z0-9]", "-", os.getcwd())
    return os.path.join(os.environ["CLAUDE_CONFIG_DIR"], "projects", enc, sid + ".jsonl")


def refuse(sid, how):
    text = f"No conversation found with session ID: {sid}"
    if how == "result":
        out({"type": "result", "subtype": "error_during_execution", "is_error": True, "num_turns": 0,
             "session_id": str(uuid.uuid4()), "errors": [text]})
    elif how != "exit":
        sys.stderr.write(text + "\n")
        sys.stderr.flush()
    sys.exit(1)


def main():
    argv = sys.argv[1:]
    if argv == ["--version"]:   # not a start: never recorded
        print(os.environ.get("FAKE_CLAUDE_VERSION", "2.1.340") + " (Claude Code)")
        sys.exit(0)
    record("spawns.jsonl", {"argv": argv, "env": dict(os.environ), "cwd": os.getcwd(), "pid": os.getpid()})
    die = os.path.join(D, "die_starts")
    if os.path.exists(die):
        n = int(open(die).read() or 0)
        if n > 0:
            with open(die, "w") as f:
                f.write(str(n - 1))
            sys.exit(5)
    sid = argv[argv.index("--resume") + 1] if "--resume" in argv else str(uuid.uuid4())
    strict = os.path.exists(os.path.join(D, "strict"))
    if "--resume" in argv:
        rf = os.path.join(D, "refuse_resume")
        if os.path.exists(rf):
            refuse(sid, open(rf).read())
        if strict and not os.path.exists(transcript(sid)):
            refuse(sid, "stderr")
    mode = argv[argv.index("--permission-mode") + 1] if "--permission-mode" in argv else None
    hist_path = os.path.join(D, f"session-{sid}.json")
    history = json.load(open(hist_path)) if os.path.exists(hist_path) else []
    for line in sys.stdin:
        msg = json.loads(line)
        if msg.get("type") == "control_request":   # never a turn, never an init, no model call
            record("controls.jsonl", msg)
            rid = msg.get("request_id")
            if msg.get("request", {}).get("subtype") != "mcp_status":
                out({"type": "control_response", "response": {"subtype": "error", "request_id": rid,
                                                              "error": "Unknown request subtype"}})
                continue
            if os.path.exists(os.path.join(D, "mcp_silent")):   # no answer at all
                continue
            out({"type": "control_response", "response": {"subtype": "success", "request_id": rid,
                                                          "response": {"mcpServers": mcp_status()}}})
            continue
        assert msg["type"] == "user" and msg["message"]["role"] == "user"
        text = msg["message"]["content"][0]["text"]
        record("turns.jsonl", {"pid": os.getpid(), "sid": sid, "text": text, "t": time.time()})
        if "!crash-before-always" in text:   # a message that ends Claude Code every time, before any output
            sys.exit(3)
        once = os.path.join(D, "crashed_once")
        if "!crash-before-once" in text and not os.path.exists(once):   # gone before any stdout line
            open(once, "w").close()
            sys.exit(3)
        init = {"type": "system", "subtype": "init", "session_id": sid, "permissionMode": mode, "cwd": os.getcwd(),
                "tools": ["Read", "Edit", "Write", "Glob", "Grep", "ToolSearch"], "mcp_servers": [], "model": "fake"}
        if os.path.exists(os.path.join(D, "init.json")):   # extra init fields (claude_code_version, mcp_servers, ...)
            init.update(json.load(open(os.path.join(D, "init.json"))))
        if strict:
            os.makedirs(os.path.dirname(transcript(sid)), exist_ok=True)
            with open(transcript(sid), "a", encoding="utf-8") as f:
                f.write(json.dumps({"type": "user", "sessionId": sid}) + "\n")
        out(init)
        script = os.path.join(D, "script.json")
        if os.path.exists(script):   # exact line shapes: {"before": [lines], "result": {...}, "exit": N}
            sc = json.load(open(script))
            for ln in sc.get("before", []):
                out({**ln, "session_id": sid})
            out({"type": "result", "session_id": sid, **sc["result"]})
            if sc.get("exit") is not None:
                time.sleep(0.05)
                sys.exit(sc["exit"])
            history.append(text)
            json.dump(history, open(hist_path, "w"))
            continue
        if os.path.exists(os.path.join(D, "limited")):
            lt = open(os.path.join(D, "limited"), encoding="utf-8").read() or LIMIT_TEXT
            if "!partial" in text:   # the model already answered something before the limit
                out({"type": "assistant", "session_id": sid, "message": {"role": "assistant", "model": "fake",
                                                                         "content": [{"type": "text", "text": "ok"}]}})
            out({"type": "result", "subtype": "success", "is_error": True, "result": lt, "session_id": sid,
                 "num_turns": 1, "permission_denials": [], "usage": {}})
            time.sleep(0.05)
            sys.exit(1)
        if "!crashafter=" in text:   # init out, then gone a while later
            time.sleep(float(text.split("!crashafter=", 1)[1].split()[0]))
            sys.exit(3)
        if "!talk=" in text:   # the model said something, then gone without a result
            out({"type": "assistant", "session_id": sid, "message": {"role": "assistant", "model": "fake",
                                                                     "content": [{"type": "text", "text": "ok"}]}})
            time.sleep(float(text.split("!talk=", 1)[1].split()[0]))
            sys.exit(3)
        if "!crash" in text and "!crash-before" not in text:
            sys.exit(3)
        if "!slow=" in text:
            time.sleep(float(text.split("!slow=", 1)[1].split()[0]))
        denials = []
        if "!deny" in text:
            out({"type": "system", "subtype": "permission_denied", "tool_name": "Write", "session_id": sid})
            out({"type": "assistant", "session_id": sid, "message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": "tu1", "name": "Write", "input": {"file_path": "/etc/x"}}]}})
            out({"type": "user", "session_id": sid, "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "tu1", "is_error": True,
                 "content": "Permission to use Write has been denied because Claude Code is running in don't ask mode."}]}})
            denials = [{"tool_name": "Write", "tool_use_id": "tu1", "tool_input": {}},
                       {"tool_name": "Bash", "tool_use_id": "tu2", "tool_input": {}}]
        if "!weird" in text:
            out({"type": "mystery_event", "session_id": sid})
            sys.stdout.write("not json at all\n")
            sys.stdout.flush()
        history.append(text)
        json.dump(history, open(hist_path, "w"))
        answer = text[len("!say "):] if text.startswith("!say ") else f"echo #{len(history)} pid={os.getpid()}: {text}"
        out({"type": "assistant", "session_id": sid, "message": {"role": "assistant", "content": [
            {"type": "text", "text": answer}]}})
        out({"type": "result", "subtype": "success", "is_error": False, "result": answer, "session_id": sid,
             "num_turns": 1, "duration_ms": 1, "permission_denials": denials,
             "usage": {"input_tokens": 3, "output_tokens": 5}})
    sys.exit(0)


if __name__ == "__main__":
    main()
