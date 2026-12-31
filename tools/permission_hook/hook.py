#!/usr/bin/env python3
"""Logs a Claude Code hook call; for PermissionRequest it then does what plan.json says. No environment is logged.
Whatever the case didn't ask for is refused at once, before the plan: nobody watches the nightly run."""
import json, os, signal, sys, time
case = sys.argv[1]
raw = sys.stdin.read()
def log(ev, **k):
    with open(os.path.join(case, "log.jsonl"), "a") as f:
        f.write(json.dumps({"t": time.time(), "ev": ev, "pid": os.getpid(), **k}) + "\n")
d = json.loads(raw)
name = d.get("hook_event_name")
log("hook:" + str(name), input=d)
plan = json.load(open(os.path.join(case, "plan.json")))
def expected(tool, x):
    if tool == "Bash": return x.get("command") in plan["commands"]
    if tool == "Write": return [x.get("file_path"), str(x.get("content")).strip()] == plan["write"]
    return tool in plan["tools"]
if name in ("PreToolUse", "PermissionRequest") and not expected(d.get("tool_name"), d.get("tool_input") or {}):
    log("hook-unexpected", tool=d.get("tool_name"), on=name)
    why = "Not what this test asked for"
    no = {"permissionDecision": "deny", "permissionDecisionReason": why} if name == "PreToolUse" else {"decision": {"behavior": "deny", "message": why}}
    print(json.dumps({"hookSpecificOutput": {"hookEventName": name, **no}}), flush=True)
    sys.exit(0)
if name != "PermissionRequest":
    sys.exit(0)
def on(sig, _f):
    log("hook-signal", sig=signal.Signals(sig).name); 
    if not plan.get("ignore_term"): sys.exit(143)
for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP): signal.signal(s, on)
if plan.get("first_only"):
    try: os.close(os.open(os.path.join(case, "first"), os.O_CREAT | os.O_EXCL))
    except FileExistsError: plan = {"delay": 15}
if "after_key" in plan:               # says yes this long after the person's key, whenever that came
    while not os.path.exists(os.path.join(case, "key-sent")): time.sleep(0.01)
    plan["delay"] = plan["after_key"]
end = time.time() + plan.get("delay", 0)
while time.time() < end: time.sleep(0.05)
if plan.get("exit") is not None:
    print(plan.get("stderr", "stopped by the test"), file=sys.stderr); log("hook-exit", rc=plan["exit"]); sys.exit(plan["exit"])
dec = plan.get("decision")
if dec and dec.pop("answer_first", None):
    q = d["tool_input"]["questions"]
    dec["updatedInput"] = {**d["tool_input"], "answers": {x["question"]: x["options"][1]["label"] for x in q}}
if dec:
    out = json.dumps({"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": dec}})
    try: print(out, flush=True); log("hook-answer", out=out)
    except OSError as e: log("hook-answer-failed", err=str(e))
else: log("hook-no-answer")
