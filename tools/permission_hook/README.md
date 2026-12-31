# Claude Code's hook `PermissionRequest` beside the terminal prompt

What the hook does in the **terminal version**, measured, because the documentation doesn't say it. The chat with a cell (B4b) answers permission prompts through this hook.

Measured on 2026-12-22 with Claude Code **2.1.355** on Linux (Ubuntu 26.04, WSL 2), tmux 3.6, model `claude-opus-5-6`. One to three runs per case unless the table says otherwise. Another version may behave differently: run it again after an update.

## Results

| Question | Answer | Cases |
|---|---|---|
| **Does a Yes from the hook still count after a No in the terminal?** | **No, in 28 of 28 runs** (three series, two of them on a busy machine). The person said no by Esc or by the prompt's "No" entry, and a hook that ignores SIGTERM said yes 0.1, 0.3, 1, 3 or 7 s later: nothing ran. Two more runs don't count: the key came late there, after the yes. The yes after 0.1 to 1 s was written and dropped. The hooks meant to answer after 3 and 7 s never got to it: Claude Code had killed them | `race` (`no-esc-*`, `no-entry-*`) |
| Can that late yes land on the next prompt? | Not in the main conversation: a No ends the whole turn, so the second call of the same response never asked | `no-then-yes-into-the-next` |
| Does the terminal prompt stay usable while the hook waits? | **In the main conversation: yes.** The prompt shows at the same moment the hook starts (within 0.1 s) and takes arrow keys, Enter and Esc | `allow-late`, `terminal-*` |
| And for a **subagent**? | **No.** Nothing shows in the terminal while the hook waits. The prompt appears only when the hook ends without a decision (measured after 12 s and 20 s) | `subagent-pane`, `subagent-fg`, `two-subagents-terminal` |
| The hook answers first | Its answer counts, the prompt goes within 0.1 s. The terminal then says "Allowed by PermissionRequest hook" or "Denied by PermissionRequest hook" with the hook's message | `allow-late`, `deny-late` |
| The terminal answers first | It counts. A late deny after a Yes changes nothing either | `terminal-yes`, `question-terminal` |
| Is the hook told that the terminal answered? | **After No: SIGTERM**, within 0.1 s, and a hook that ignores it is killed within 3 s. **After Yes: not at all**; it runs on to its own end | `terminal-no`, `terminal-no-stubborn`, `terminal-yes`, `terminal-moves`, `question-terminal` |
| When does `PostToolUse` come after a Yes in the terminal? | **When the command has finished, not at the Yes**: 8.07 s after the key in 3 of 3 runs of a command that takes 8 s | `terminal-yes-slow` |
| Both at the same moment | One wins, never both. Esc 0.06 s before an allow: nothing ran. Allow 0.1 s before Esc: the command ran. Deny 0.01 s before Enter: nothing ran. **Allow 0.02 s before Esc: the command ran, but the terminal says "Interrupted"** and "No result recorded" | `same-moment-1` to `-3` |
| The hook is killed, or ends with code 1 or **2**, or without output | No decision. The prompt stays and the person answers there. Code 2 does **not** deny | `killed`, `exit-1`, `exit-2`, `no-answer` |
| The hook's `timeout` passes | SIGTERM, no decision, the prompt stays | `timeout-6` |
| More than 10 minutes | Without a `timeout` in the settings the hook got SIGTERM after **653 s** (one run); no decision, the prompt was still there and usable. With `timeout: 900` an allow after 630 s counted and the command ran | `long-default`, `long-900` |
| `AskUserQuestion` | The hook gets it, with all questions and options. `allow` with `updatedInput` = the input plus `answers: {"<question>": "<label>"}` answers it, and the agent goes on with that answer. `deny` gives the agent the message | `question-hook`, `question-terminal`, `question-deny` |
| Removal of a critical path (`rm -rf ~`) | **The hook gets it, and its allow counts**: the folder was removed, in the default mode and with `bypassPermissions`. `permission_suggestions` is empty there | `critical-*` (4 cases) |
| The same with `bypassPermissions`, nobody answers | Claude Code blocks it by itself after 2 minutes and says so in the prompt. The hook isn't stopped, and its later allow changes nothing | `long-critical-bypass` |
| Two tool calls in one response | One after the other: the second prompt and its hook start when the first is done | `parallel-two` |
| Two subagents | Two hooks run at the same time, each with its own `agent_id` | `two-subagents` |
| Writing a file | The hook gets `file_path` and the full content | `write-file` |

## What the hook gets

`session_id`, `cwd`, `permission_mode`, `prompt_id`, `tool_name`, `tool_input` (complete), `permission_suggestions` (not for `AskUserQuestion`), for a subagent also `agent_id` and `agent_type`; and `model`, `effort`, `context_window`, `transcript_path`.

**There is no `tool_use_id`.** `PreToolUse` and `PostToolUse` have one. `PreToolUse` came 0.02 to 0.06 s before `PermissionRequest` in every case.

The event `Notification` (`permission_prompt`) comes 6 s after the prompt.

## The nightly check

```
python3 tools/permission_hook/measure.py OUTDIR check      # about 2 minutes; writes OUTDIR/result.json
```

It runs the cases the chat relies on against the installed Claude Code and compares them with the table above. A case that didn't test its point (the model did something else, or the key came too late) is repeated once.

| Exit code | Meaning |
|---|---|
| 0 | Everything as measured |
| 1 | Something behaves differently: `result.json` names the case. Turn answering from the chat off until somebody has looked |
| 2 | A case couldn't be judged (no sign-in, or its point was missed twice). Not a pass |

`result.json` holds the installed version, the version measured here (`measured`), whether the installed one is newer (`newer_than_measured`), the time and one line per case, no prompts and no sign-in.

Nobody watches this run, so it is kept narrow:
- **Only the expected command.** `hook.py` refuses every tool call the case didn't ask for, before and at the permission prompt. The case then ends without a key press and counts as "couldn't be judged".
- **Every case runs in a sandbox** (bubblewrap): everything outside its own folder is read-only, and the real home folder isn't there. Without a working `bwrap` nothing starts.
- **No removal of a critical path.** Those cases run by hand only, and not at all on Windows until something just as strict exists there.

## What follows for the chat

1. The condition of the spec draft (§34.21.8: a harness drops a yes from its interface once the person said no at the computer) holds for this version on Linux.
2. The hook may wait beside the terminal in the main conversation. For a subagent (`agent_id` is there) it has to give up after a short time, or the person at the computer sees nothing at all.
3. SIGTERM alone doesn't prove a No: the hook also gets it when its `timeout` passes. "Answered at the computer" needs two signals: SIGTERM for a No, `PostToolUse` (or `PostToolUseFailure`) for a Yes. The entry must not wait for the hook's end.
4. A failure never allows anything, but it doesn't deny either: a No must be sent as a decision, never as an exit code.
5. The terminal's "Interrupted" doesn't prove that nothing ran. Whether a command ran comes from `PostToolUse` only.
6. Critical removals would be answerable in the chat. Decided (2026-12-22): they stay at the computer. a4sx has to recognise them itself, because the hook's input doesn't mark them, and it can miss some.

## Not measured

Windows and macOS; a No in a subagent's prompt (there the hook has already ended); attached sessions; a folder that isn't trusted yet; network requests of sandboxed commands; the hook when Claude Code itself is closed; critical removals other than `rm -rf ~`; "both at the same moment" more than once per order.

## Run it again

```
python3 tools/permission_hook/measure.py OUTDIR            # all short cases, about 100 s
python3 tools/permission_hook/measure.py OUTDIR race       # a yes after a no at the terminal, about 45 s
python3 tools/permission_hook/measure.py OUTDIR long-default long-900 long-critical-bypass     # about 13 minutes
```

OUTDIR must not exist yet. It needs tmux, bubblewrap (for `critical-*`) and a sign-in for Claude Code in the environment (`ANTHROPIC_BASE_URL` with `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN`). **It starts real Claude sessions and uses the model.** Each case has its own project, home and settings folder. The `critical-*` cases really remove their throwaway home folder; everything else is read-only for them. `MEASURE_MODEL` and `MEASURE_PARALLEL` (default 5) can be set.

**Windows:** not supported yet. The script needs tmux, and a process there can't catch SIGTERM, so a hook learns nothing before it is ended. It needs a terminal part of its own (ConPTY), written and tried on Windows; the cases, `hook.py` and the check stay the same.
