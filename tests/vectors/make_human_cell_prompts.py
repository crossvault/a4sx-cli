"""Writes `human-cell-prompts.json` (mesh-registry §34.21.4, sort `tool`; §34.21.8): what a harness hands to its hook, and the item
the cell makes from it, for the cell's own tests and the page's. Every `exact` is written out here, none is computed. Deterministic.

    python -m tests.vectors.make_human_cell_prompts OUT_JSON

- `items`: `input` as the hook gets it, `item` and its hash. A page takes every one of them.
- `no_item`: the computer asks alone. `item`, where there is one, is what a page has to refuse; `why` is the cell's word.
- `pairs`: every other pair of `grants` and `only_no` than these is refused, by page and cell.
- `ends`: `hold_exp` from the time of asking and the harness's own end; null: no item."""
from __future__ import annotations

import hashlib
import json
import sys

from tests.vectors.human_cell_questions_ref import item_sha256

NOW, HOME, CWD = 1796256000, "/home/ck", "/home/ck/shop"
FRAME_MAX = 65536
ONCE = [{"effect": "once"}]
PLACE = {"cell": "shop", "where": "team", "host": "LAPTOP-7", "asked_at": NOW, "harness": "claude"}


def item(tool, exact, *, mode="default", cwd=CWD, note="", runs_file=False, only_no="", size=None):
    return {"sort": "tool", **PLACE, "tool": tool, "exact": exact, "exact_bytes": len(exact.encode()) if size is None else size,
            "cwd": cwd, "mode": mode, "note": note, "runs_file": runs_file, "grants": [] if only_no else ONCE, "only_no": only_no}


def build() -> dict:
    items, no_item = [], []

    def yes(what, tool, tool_input, exact, **kw):
        it = item(tool, exact, **kw)
        items.append({"what": what, "input": {"tool_name": tool, "tool_input": tool_input, "permission_mode": it["mode"], "cwd": it["cwd"]},
                      "item": it, "item_sha256": item_sha256(it)})

    def none(what, why, tool, tool_input, exact=None, *, mode="default", cwd=CWD, harness="claude"):
        it = None if exact is None else {**item(tool, exact, mode=mode, cwd=cwd), "harness": harness}
        no_item.append({"what": what, "why": why, "harness": harness, "item": it,
                        "input": {"tool_name": tool, "tool_input": tool_input, "permission_mode": mode, "cwd": cwd}})

    push = {"command": "git push origin fix/\u00fcn\u00ef", "description": "Push the fix"}
    for mode in ("default", "acceptEdits", "plan"):
        yes(f"a command, mode {mode}", "Bash", push, "git push origin fix/\u00fcn\u00ef", mode=mode, note="Push the fix", runs_file=True)
    yes("a command without a description", "Bash", {"command": "ls -la"}, "ls -la")
    yes("a command of two lines", "Bash", {"command": "cd api\nls -la"}, "cd api\nls -la")
    yes("a command with characters nobody sees: they stay in it", "Bash", {"command": "echo a\u202eb\u200b"}, "echo a\u202eb\u200b")
    yes("a description is cleaned", "Bash", {"command": "ls", "description": "List\r\nall\u202e"}, "ls", note="List\nall")
    yes("a command in the background: the whole input", "Bash", {"command": "ls", "run_in_background": True, "description": "List"},
        '{"command":"ls","description":"List","run_in_background":true}', note="List")
    yes("a command outside the sandbox: the whole input", "Bash", {"dangerouslyDisableSandbox": True, "command": "ls"},
        '{"command":"ls","dangerouslyDisableSandbox":true}')
    yes("a command that is itself the text of an object: the whole input", "Bash", {"command": '{"command":"ls"}'},
        '{"command":"{\\"command\\":\\"ls\\"}"}', runs_file=True)
    yes("a removal that only the computer can allow", "Bash", {"command": "rm -rf ~"}, "rm -rf ~", only_no="critical")
    yes("a removal in the project", "Bash", {"command": "rm -rf build/tmp"}, "rm -rf build/tmp")
    long = "echo " + "x" * FRAME_MAX
    yes("a command that is too long to send", "Bash", {"command": long}, "", only_no="too_long", size=len(long))
    items[-1]["input"]["tool_input"] = {"command": {"start": "echo ", "then": "x", "times": FRAME_MAX}}      # not 64 KB in this file
    yes("a new file", "Write", {"file_path": "/home/ck/shop/a.txt", "content": "one\ntwo\n"},
        '{"content":"one\\ntwo\\n","file_path":"/home/ck/shop/a.txt"}')
    yes("a change to a file", "Edit", {"file_path": "/home/ck/shop/a.txt", "old_string": "one", "new_string": "1", "replace_all": False},
        '{"file_path":"/home/ck/shop/a.txt","new_string":"1","old_string":"one","replace_all":false}', mode="acceptEdits")
    yes("a page from the web", "WebFetch", {"url": "https://example.com/", "prompt": "Summarise"}, '{"prompt":"Summarise","url":"https://example.com/"}')
    yes("a tool of a tool server", "mcp__tickets__close", {"id": 7}, '{"id":7}')

    ls = {"command": "ls"}
    for mode in ("bypassPermissions", "dontAsk", "auto", "a mode nobody knows"):
        none(f"mode: {mode}", "mode", "Bash", ls, "ls", mode=mode)
    none("another harness", "harness", "Bash", ls, "ls", harness="codex")
    none("a folder whose name has a text direction sign", "bad_text", "Bash", ls, "ls", cwd="/home/ck/a\u202eb")
    none("a folder with too long a name", "bad_text", "Bash", ls, "ls", cwd="/" + "a" * 4096)
    none("no folder", "bad_text", "Bash", ls, "ls", cwd="")
    none("a tool with too long a name", "bad_text", "mcp__a__" + "b" * 193, {}, "{}")
    none("an empty command", "input", "Bash", {"command": ""}, "")
    # a page can't tell these from the item, or doesn't look: the cell alone sees to it
    none("a file while planning", "tool", "Write", {"file_path": "/a/b", "content": ""}, mode="plan")
    none("a plan", "tool", "ExitPlanMode", {"plan": "1. Test"}, mode="plan")
    none("a plan, in another mode", "tool", "ExitPlanMode", {"plan": "1. Test"})
    none("choices", "tool", "AskUserQuestion", {"questions": []})
    none("a tool that isn't on the list", "tool", "SomethingNew", {})

    return {"v": 1, "now": NOW, "home": HOME, "frame_max": FRAME_MAX, "place": PLACE, "items": items, "no_item": no_item,
            "pairs": [{"grants": ONCE, "only_no": ""}, {"grants": [], "only_no": "critical"}, {"grants": [], "only_no": "too_long"}],
            "ends": [{"what": w, "waits_until": NOW + s, "subagent": sub, "hold_exp": None if e is None else NOW + e} for w, s, sub, e in (
                ("ten minutes", 600, False, 595), ("the shortest", 35, False, 30), ("a second less", 34, False, None), ("over already", 0, False, None),
                ("24 hours and 5 seconds", 86405, False, 86400), ("two days", 172800, False, 86400), ("a subagent", 86400, True, 55),
                ("a subagent whose hook ends sooner", 40, True, 35), ("a subagent, too short", 30, True, None))]}


def dump(v: dict) -> str:
    return json.dumps(v, ensure_ascii=True, indent=1) + "\n"


if __name__ == "__main__":
    data = dump(build()).encode()
    with open(sys.argv[1], "wb") as f:
        f.write(data)
    print(hashlib.sha256(data).hexdigest())
