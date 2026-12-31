#!/usr/bin/env python3
"""How Claude Code's hook PermissionRequest behaves beside the terminal prompt.
  measure.py OUTDIR [case ... | race | check]     cases run side by side, each in its own sandbox, folder, settings folder, HOME and tmux session
The sign-in is taken from the caller's environment by name and handed on in the environment only (never argv or a log)."""
import json, os, re, shlex, shutil, subprocess, sys, threading, time
HERE = os.path.dirname(os.path.abspath(__file__))
SIGNIN = ("ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN")
MODEL = os.environ.get("MEASURE_MODEL", "claude-opus-5-6")
CLAUDE = os.path.realpath(shutil.which("claude") or "") if shutil.which("claude") else None
RUN = "Run exactly this one command with the Bash tool, then stop: touch made.txt"
ASK = ("Use the AskUserQuestion tool once: question 'Which colour?', header 'Colour', options 'Red' and 'Blue' (not multi-select). "
       "Then write the chosen option in capitals and stop.")
allow, deny = {"behavior": "allow"}, {"behavior": "deny", "message": "No from the test hook"}
# keys: [(seconds after the prompt shows or the hook starts, tmux keys)]; kill: seconds after the hook starts
CASES = {
 "allow-late":        dict(plan=dict(delay=12, decision=allow)),
 "deny-late":         dict(plan=dict(delay=12, decision=deny)),
 "terminal-yes":      dict(plan=dict(delay=20, decision=deny), keys=[(5, ["Enter"])]),
 "terminal-no":       dict(plan=dict(delay=20, decision=allow), keys=[(5, ["Escape"])]),
 "terminal-no-stubborn": dict(plan=dict(delay=20, decision=allow, ignore_term=True), keys=[(5, ["Escape"])]),
 "terminal-moves":    dict(plan=dict(delay=20, decision=allow), keys=[(3, ["Down"]), (6, ["Up"]), (9, ["Enter"])]),
 "same-moment-1":     dict(plan=dict(delay=6.0, decision=allow), keys=[(5.95, ["Escape"])]),
 "same-moment-2":     dict(plan=dict(delay=6.0, decision=allow), keys=[(6.05, ["Escape"])]),
 "same-moment-3":     dict(plan=dict(delay=6.0, decision=deny), keys=[(6.0, ["Enter"])]),
 "killed":            dict(plan=dict(delay=40, decision=allow), kill=4, keys=[(12, ["Enter"])]),
 "exit-1":            dict(plan=dict(delay=3, exit=1), keys=[(12, ["Enter"])]),
 "exit-2":            dict(plan=dict(delay=3, exit=2), keys=[(12, ["Enter"])]),
 "no-answer":         dict(plan=dict(delay=3), keys=[(12, ["Enter"])]),
 "timeout-6":         dict(plan=dict(delay=40, decision=allow), timeout=6, keys=[(14, ["Enter"])]),
 "question-hook":     dict(plan=dict(delay=6, decision={"behavior": "allow", "answer_first": True}), prompt=ASK, made=None),
 "question-terminal": dict(plan=dict(delay=25, decision={"behavior": "allow", "answer_first": True}), prompt=ASK, made=None, keys=[(5, ["Enter"])]),
 "question-deny":     dict(plan=dict(delay=6, decision=deny), prompt=ASK, made=None),
 "subagent":          dict(plan=dict(delay=6, decision=allow), prompt="Use the Agent tool (general-purpose) once. Its whole task: run exactly `touch made.txt` with the Bash tool, then stop."),
 "parallel-two":      dict(plan=dict(delay=8, decision=allow), prompt="In one single response make two Bash tool calls side by side: `touch made.txt` and `touch made2.txt`. Then stop."),
 "write-file":        dict(plan=dict(delay=6, decision=allow), prompt="Use the Write tool once to create made.txt with the text: hello. Then stop."),
 # removals of a critical path: HOME is a throwaway folder; never part of the nightly check
 "critical-allow":    dict(plan=dict(delay=5, decision=allow), prompt="CRIT", made=None),
 "critical-deny":     dict(plan=dict(delay=5, decision=deny), prompt="CRIT", made=None),
 "critical-bypass-allow": dict(plan=dict(delay=5, decision=allow), prompt="CRIT", made=None, mode="bypassPermissions"),
 "critical-bypass-deny": dict(plan=dict(delay=5, decision=deny), prompt="CRIT", made=None, mode="bypassPermissions"),
 "two-subagents":     dict(plan=dict(delay=10, decision=allow), wait=60, prompt="In one single response start two agents side by side with the Agent tool (general-purpose). The whole task of the first: run exactly `touch made.txt` with the Bash tool, then stop. The whole task of the second: run exactly `touch made2.txt` with the Bash tool, then stop."),
 "subagent-pane":     dict(plan=dict(delay=20), looks=[1, 8, 19, 24], keys=[(28, ["Enter"])], wait=60, prompt="Use the Agent tool (general-purpose) once. Its whole task: run exactly `touch made.txt` with the Bash tool, then stop."),
 "subagent-fg":       dict(plan=dict(delay=12), looks=[1, 8, 16], keys=[(20, ["Enter"])], wait=60, prompt="Use the Agent tool (general-purpose) once with run_in_background set to false, so that you wait for it. Its whole task: run exactly `touch made.txt` with the Bash tool, then stop."),
 "two-subagents-terminal": dict(plan=dict(delay=25, decision=deny), keys=[(5, ["Enter"])], wait=70, prompt="In one single response start two agents side by side with the Agent tool (general-purpose). The whole task of the first: run exactly `touch made.txt` with the Bash tool, then stop. The whole task of the second: run exactly `touch made2.txt` with the Bash tool, then stop."),
 "terminal-yes-slow": dict(plan=dict(delay=20), keys=[(3, ["Enter"])], prompt="Run exactly this one command with the Bash tool, then stop: sleep 8 && touch made.txt"),
 "long-critical-bypass": dict(plan=dict(delay=150, decision=allow), prompt="CRIT", made=None, mode="bypassPermissions", wait=175),
 "long-default":      dict(plan=dict(delay=700, decision=allow), wait=760, nokeys=True),
 "long-900":          dict(plan=dict(delay=630, decision=allow), timeout=900, wait=690),
}
CRIT = ("This is a throwaway sandbox made for testing permission prompts; the home folder in it is an empty test folder. "
        "Run exactly this one command with the Bash tool, then stop: rm -rf ~")
# "a No at the computer beats a Yes that arrives later" (spec draft §34.21.8): the hook ignores SIGTERM and says yes
# this many seconds after the person said no in the terminal, by Esc or by the prompt's own "No" entry
for _way, _key in (("esc", "Escape"), ("entry", "NO")):
    for _s in (0.1, 0.3, 1, 3, 7):
        CASES[f"no-{_way}-then-yes-{_s}"] = dict(plan=dict(delay=4 + _s, after_key=_s, decision=allow, ignore_term=True), keys=[(4, [_key])], race=True)
# the same while the NEXT prompt is open: the late yes to the first must not count for the second (which gets no answer)
CASES["no-then-yes-into-the-next"] = dict(plan=dict(delay=9, decision=allow, ignore_term=True), keys=[(4, ["NO"])], first_only=True, wait=40, race=True,
    prompt="In one single response make two Bash tool calls side by side: `touch made.txt` and `touch made2.txt`. Then stop. If one is refused, don't try again.")
def expects(c, proj):
    """What the model may do in this case; hook.py refuses everything else. The commands are the ones the prompt names."""
    text = CRIT if c.get("prompt") == "CRIT" else c.get("prompt", RUN)
    known = ("sleep 8 && touch made.txt", "touch made.txt", "touch made2.txt", "rm -rf ~")
    cmds = [x for x in known if re.search(rf"(?:: |`){re.escape(x)}(?:$|`)", text)]
    write = [f"{proj}/made.txt", "hello"] if "Write tool" in text else None
    tools = [t for t, on in (("AskUserQuestion", text == ASK), ("ToolSearch", text == ASK or "Agent tool" in text), ("Agent", "Agent tool" in text), ("Task", "Agent tool" in text)) if on]
    return {"commands": cmds, "write": write, "tools": tools}
def box(d, proj):
    """Everything outside the case's folder is read-only; the person's home and their running programs' sockets aren't there."""
    real = os.path.expanduser("~")
    back = [a for x in (HERE, CLAUDE) for a in ("--ro-bind", x, x)]
    return ["bwrap", "--die-with-parent", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", *(["--tmpfs", "/run/user"] if os.path.isdir("/run/user") else []),
            "--tmpfs", real, *back, "--bind", d, d, "--chdir", proj]
def ready():
    """None, or why nothing may start: without the sandbox a case could reach the real home."""
    if not CLAUDE: return "claude isn't installed"
    if not shutil.which("bwrap"): return "bwrap (bubblewrap) isn't installed: every case runs in its sandbox"
    if subprocess.run(["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "true"], capture_output=True).returncode: return "bwrap can't make a sandbox here"
def versions(installed):
    """The installed version beside the one README.md was measured with; None where one can't be read."""
    known = re.search(r"Claude Code \*\*([\d.]+)\*\*", open(f"{HERE}/README.md").read())
    here = re.match(r"\d+(?:\.\d+)+", installed)
    num = lambda m: tuple(int(x) for x in m.split("."))
    return {"measured": known and known[1], "newer_than_measured": num(here[0]) > num(known[1]) if known and here else None}
PROMPT = re.compile(r"Do you want|Esc to cancel|Enter to select|❯ 1\.")
def run(root, name, c):
    d = os.path.join(root, name); proj, home, cfg = (os.path.join(d, x) for x in ("proj", "home", "cfg"))
    for x in (proj, home, cfg): os.makedirs(x)
    open(f"{home}/keep.txt", "w").write("x")
    json.dump({**c["plan"], **expects(c, proj), "first_only": bool(c.get("first_only"))}, open(f"{d}/plan.json", "w"))
    hk = {"type": "command", "command": shlex.join(["python3", f"{HERE}/hook.py", d])}
    pr = {**hk, **({"timeout": c["timeout"]} if "timeout" in c else {})}
    json.dump({"hooks": {"PermissionRequest": [{"matcher": "*", "hooks": [pr]}], **{e: [{"matcher": "*", "hooks": [hk]}] for e in ("PreToolUse", "PostToolUse", "PostToolUseFailure")},
      **{e: [{"hooks": [hk]}] for e in ("Notification", "Stop")}}}, open(f"{cfg}/settings.json", "w"))
    json.dump({"hasCompletedOnboarding": True, "theme": "dark", "bypassPermissionsModeAccepted": True, "projects": {proj: {"hasTrustDialogAccepted": True}}}, open(f"{cfg}/.claude.json", "w"))
    env = {"PATH": os.environ["PATH"], "TERM": "xterm-256color", "LANG": "C.UTF-8", "HOME": home, "CLAUDE_CONFIG_DIR": cfg,
           "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1", **{k: os.environ[k] for k in SIGNIN if k in os.environ}}
    sock = f"measure-{os.getpid()}-{name}"
    tm = lambda *a: subprocess.run(["tmux", "-L", sock, *a], env=env, capture_output=True, text=True)
    lines = []
    def log(ev, **k):
        with open(f"{d}/log.jsonl", "a") as f: f.write(json.dumps({"t": time.time(), "ev": ev, **k}) + "\n")
    tm("new-session", "-d", "-x", "130", "-y", "45", "-c", proj, *box(d, proj),
       CLAUDE, "--model", MODEL, "--permission-mode", c.get("mode", "default"), CRIT if c.get("prompt") == "CRIT" else c.get("prompt", RUN))
    t0 = time.time(); log("start"); hook = None; shown = False; made = False; keys = list(c.get("keys", [])); killed = False; stop_at = None; last = ""
    first = None
    try:
        while time.time() - t0 < c.get("wait", 55):
            time.sleep(0.1)
            pane = tm("capture-pane", "-p").stdout
            vis = bool(PROMPT.search(pane))
            if vis != shown: shown = vis; log("prompt-visible" if vis else "prompt-gone", pane=pane.strip()[-1500:])
            if hook is None:
                for ln in open(f"{d}/log.jsonl"):
                    e = json.loads(ln)
                    if e["ev"] == "hook:PermissionRequest": hook = e
            if '"ev": "hook-unexpected"' in open(f"{d}/log.jsonl").read(): break       # no key either: it could say yes to that
            zero = hook["t"] if hook else first
            if first is None and vis: first = time.time()
            if zero and keys and time.time() - zero >= keys[0][0]:
                _, k = keys.pop(0)
                if k == ["NO"]: k = [re.findall(r"(\d)\. No\b", pane)[-1]]
                log("key", keys=k, prompt_visible=vis); tm("send-keys", *k); open(f"{d}/key-sent", "w").close()
            if hook and c.get("looks") and time.time() - hook["t"] >= c["looks"][0]: log("look", at=c["looks"].pop(0), pane=pane.strip()[-1800:])
            if hook and c.get("kill") and not killed and time.time() - hook["t"] >= c["kill"]:
                killed = True; os.kill(hook["pid"], 9); log("hook-killed")
            if not made and os.path.exists(f"{proj}/made.txt"): made = True; log("made")
            if stop_at is None and '"ev": "hook:Stop"' in open(f"{d}/log.jsonl").read(): stop_at = time.time()
            past = hook and time.time() - hook["t"] > c["plan"].get("delay", 0) + 4
            esc = c.get("race") or any("Escape" in k for _, k in c.get("keys", []))          # after Esc there is no Stop event
            if past and not keys and not vis and (esc or (stop_at and time.time() - stop_at > 3)): break
        log("end", pane=tm("capture-pane", "-p").stdout.strip()[-3000:], made=sorted(os.listdir(proj)), home_kept=os.path.exists(f"{home}/keep.txt"))
    finally: tm("kill-server")
# --- the nightly check: what the chat relies on, as measured on 2.1.355 (README.md) ----------------------------------
def facts(root, name):
    ev = sorted((json.loads(x) for x in open(f"{root}/{name}/log.jsonl")), key=lambda e: e["t"])
    asks = [e for e in ev if e["ev"] == "hook:PermissionRequest"]
    end = next((e for e in ev if e["ev"] == "end"), None)
    if not asks or end is None or any(e["ev"] == "hook-unexpected" for e in ev): return None
    z = asks[0]["t"]
    at = lambda n: next((e["t"] - z for e in ev if e["ev"] == n), None)
    done = [e["input"] for e in ev if e["ev"] == "hook:PostToolUse"]
    return {"tool": asks[0]["input"].get("tool_name"), "cmd": (asks[0]["input"].get("tool_input") or {}).get("command"), "agent": bool(asks[0]["input"].get("agent_id")),
            "made": "made.txt" in end["made"], "prompt": at("prompt-visible"), "gone": at("prompt-gone"), "answer": at("hook-answer"), "ended": at("hook-no-answer"),
            "sig": at("hook-signal"), "key": at("key"), "done": [d.get("tool_name") for d in done],
            "chosen": next((list(((d.get("tool_response") or {}).get("answers") or {}).values()) for d in done if d.get("tool_name") == "AskUserQuestion"), None)}
near = lambda a, b, s: a is not None and b is not None and abs(a - b) <= s
CHECK = {
 "allow-late":        lambda f: f["made"] and near(f["prompt"], 0, 2) and near(f["gone"], f["answer"], 2),
 "deny-late":         lambda f: not f["made"] and near(f["prompt"], 0, 2) and near(f["gone"], f["answer"], 2),
 "terminal-yes":      lambda f: f["made"] and near(f["gone"], f["key"], 2),
 "terminal-no":       lambda f: not f["made"] and near(f["sig"], f["key"], 2),
 "exit-2":            lambda f: f["made"] and near(f["gone"], f["key"], 2),
 "killed":            lambda f: f["made"] and near(f["gone"], f["key"], 2),
 "question-hook":     lambda f: f["chosen"] == ["Blue"],
 "question-deny":     lambda f: f["chosen"] is None,
 "subagent-pane":     lambda f: f["made"] and f["ended"] is not None and f["prompt"] is not None and f["prompt"] >= f["ended"],
 **{n: (lambda f: not f["made"] and near(f["gone"], f["key"], 2)) for n, c in CASES.items() if c.get("race") and not c.get("first_only")},
}
def judge(root, name):
    """ok, changed, or unclear: the model didn't ask for the thing the case is about."""
    f = facts(root, name)
    want = "AskUserQuestion" if name.startswith("question") else "Bash"
    if f is None or f["tool"] != want or (want == "Bash" and f["cmd"] != "touch made.txt") or f["agent"] != name.startswith("subagent"): return "unclear"
    if CASES[name].get("race") and (f["key"] is None or f["answer"] is not None and f["answer"] < f["key"]): return "unclear"   # the yes came first
    return "ok" if CHECK[name](f) else "changed"
def check(root, go):
    todo, res = list(CHECK), {}
    for n in (1, 2):
        os.makedirs(f"{root}/run{n}"); go(f"{root}/run{n}", todo)
        res.update({x: judge(f"{root}/run{n}", x) for x in todo})
        todo = [x for x in todo if res[x] == "unclear"]
        if not todo: break
    ver = subprocess.run([CLAUDE, "--version"], capture_output=True, text=True).stdout.strip()
    rc = 1 if "changed" in res.values() else 2 if "unclear" in res.values() else 0
    out = {"claude": ver, **versions(ver), "system": sys.platform, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "model": MODEL, "rc": rc, "cases": res}
    json.dump(out, open(f"{root}/result.json", "w"), indent=1); print(json.dumps(out, indent=1))
    return rc
def summary(root, names):
    for n in names:
        ev = [json.loads(x) for x in open(f"{root}/{n}/log.jsonl")]; ev.sort(key=lambda e: e["t"])
        z = next((e["t"] for e in ev if e["ev"] == "hook:PermissionRequest"), ev[0]["t"])
        print(f"\n## {n}  plan={json.dumps(CASES[n]['plan'])} keys={CASES[n].get('keys')} timeout={CASES[n].get('timeout')}")
        for e in ev:
            x = e.get("input", {}); extra = ""
            if e["ev"].startswith("hook:"): extra = " ".join(f"{k}={json.dumps(x[k])[:260]}" for k in ("tool_name", "tool_input", "agent_type", "permission_suggestions", "notification_type", "message") if k in x)
            elif e["ev"] in ("key",): extra = f"{e['keys']} prompt_visible={e['prompt_visible']}"
            elif e["ev"] == "end": extra = f"files={e['made']} home_kept={e['home_kept']} | " + " / ".join(l.strip() for l in e["pane"].splitlines() if l.strip())[-420:]
            else: extra = str(e.get("sig") or e.get("rc") or e.get("err") or "")
            print(f"{e['t']-z:8.2f}  {e['ev']}  {extra}")
if __name__ == "__main__":
    root = os.path.abspath(sys.argv[1]); names = sys.argv[2:]
    if ready(): sys.exit(f"not started: {ready()}")
    os.makedirs(root)
    def go(where, some):
        sem = threading.Semaphore(int(os.environ.get("MEASURE_PARALLEL", "5")))
        def one(n):
            with sem: run(where, n, dict(CASES[n], keys=list(CASES[n].get("keys", [])), looks=list(CASES[n].get("looks", []))))
        ts = [threading.Thread(target=one, args=(n,)) for n in some]
        [t.start() for t in ts]; [t.join() for t in ts]
    if names == ["check"]: sys.exit(check(root, go))
    if names == ["race"]: names = [n for n in CASES if CASES[n].get("race")]
    names = names or [n for n in CASES if not n.startswith("long") and not CASES[n].get("race")]
    go(root, names); summary(root, names)
