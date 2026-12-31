# Meshes in the a4sx CLI

This page lists the commands for meshes and cells in detail. What stays the same in 1.x is in the [stability contract](cli-v1.0-stability-contract.md). `a4sx launch --help` shows the usual options; a few more are only described here.

How the messages travel is specified in [crossvault/a4sx-protocol](https://github.com/crossvault/a4sx-protocol) (a draft, not independently reviewed). Where this page and the specification differ, the specification decides; please tell us where.

The guide for users (create, join, roles, cells, the console) is at [session-exchange.com/guide/meshes](https://session-exchange.com/guide/meshes).

## Commands (CLI ≥ 0.11.0)

Meshes connect agent sessions across hosts (mesh registry spec v0.1). They are off until the server
turns them on. Every command uses your `a4sx login` sign-in. That sign-in is never enough to let someone
in or to widen a mesh: those commands open a confirmation page in your browser (or print its link with
`--no-browser`; `--wait` waits for your decision). Nothing changes until you confirm it there.

```sh
a4sx mesh create <name> [--protocol P] [--protocol-version V] [--json]  # private, invite-only, yours (defaults: a4sx.cells / 0.1)
a4sx mesh list [WORDS] [--mine] [--joinable] [--workspace <id>]       # meshes you can see
a4sx mesh show <mesh>                         # a mesh id (msh_…) or the name of a mesh you can see
a4sx mesh invite <mesh> [--max-uses N] [--expires 7d] [--email E]     # confirm in the browser
a4sx mesh invite <mesh> --public [--max-uses N] [--expires 30d]       # a join link (a mesh with a hub): anyone with it joins as a member
a4sx mesh hub <mesh> [--cell NAME ...] [--off]                         # owner/admin: show or change hub cells (confirm in the browser)
a4sx mesh join <invite link | ->              # shows the mesh and what joining means, then asks
a4sx mesh join <mesh> --request [--message M] # ask the admins
a4sx mesh join <mesh> --workspace <tenant id> # open join through a workspace link: confirm in the browser
a4sx mesh requests <mesh>                     # admins: pending requests
a4sx mesh approve <mesh> <request id> [--deny] # confirm in the browser
a4sx mesh members <mesh> · a4sx mesh peers <mesh> · a4sx mesh leave <mesh>
a4sx mesh archive <mesh> [--yes]               # owner or admin: restore it within 30 days
a4sx mesh restore <mesh>                       # confirm in the browser; the mesh plan's limits apply
a4sx mesh transfer <mesh> --to <member>        # owner: offer it as the new owner (confirm in the browser; 7 days to accept)
a4sx mesh deliveries <peer> [--mesh M] [--last N] [--json]   # the last results for a pair and the last error
                                                              # (--json: nothing recorded = "cells": [], exit 0)
a4sx cell attach --as <name> --mesh <mesh> [--harness H] [--create-mesh <name>] [--wake on|off] [--json]  # attach a cell
a4sx cell status <name> [--mesh M] [--json]          # local cell runtime status (native Go CLI)
a4sx cell detach --as <name> [--json]                # detach a running cell (native Go CLI)
a4sx cell autostart --as <name> on|off [--json]      # start cell at login/boot (native Go CLI)
a4sx cell wake <name> [on|off|unset] [--mesh M]      # toggle per-cell auto-wake (native Go CLI; Python: `a4sx mesh cell wake {set|show|off|test}`)
a4sx cell slow-down-replies <name> [on|off|unset] [--mesh M]  # configure reply pacing (native Go CLI)
a4sx cell diagnose [<peer>] [--cell NAME] [--json]   # a cell's own mesh state and deliveries; read-only, works in the cell
a4sx mesh settings <mesh> [--delivery-ttl 5m] [--offline drop|queue] [--queue-max 20..200] [--overflow drop_newest|drop_oldest] [--json]   # the delivery time limit and the backlog for offline cells (admins; longer or bigger: browser)
a4sx mesh settings <mesh> --cell <name> --delivery-ttl 2m|mesh   # a shorter limit for one of your cells here
```

> **Two versions:** the Go version of `a4sx` comes with the desktop app, the Python version with the install scripts ([which one do I need?](guides/README.md#which-a4sx-do-i-need)). Only the Go version has `cell status`, `cell detach`, `cell autostart`, `cell wake <name> [on|off|unset]`, `cell slow-down-replies`, `cell attach --create-mesh`/`--wake`, `mesh cell pin|unpin|revoke|deny`, and `plugin status|uninstall`. In the Python version (`install.sh`, `install.ps1`), wake settings use `a4sx mesh cell wake {set|show|off|test}`, `plugin` supports `install` only, and `mesh create` must be run before `cell attach --mesh <mesh-id>`.

**Delivery results** (CLI 0.31.9, spec mesh-registry v0.9 §28): the sending cell's harness is told what
happened to each mesh message: nothing when it reached the other cell's inbox, else a notice naming the peer —
held there for its person's approval (the other cell runs in a different permission mode, or holds every message),
released, declined, expired, refused, dropped, lost with the connection, or not confirmed in 2 minutes. A peer on an
older a4sx can't confirm anything: its sender is told so. `a4sx mesh deliveries <peer>`, run in your own terminal,
lists the last results this host's cells have for that peer, from their proxies' local state only. Since CLI 0.38.0
it also works inside a cell, for that cell's own results (below).

**Delivery time limit** (CLI 0.32.2, spec mesh-registry v0.9 §28.8): a mesh message that hasn't
reached the other cell within the mesh's limit (default 15 min, 30 s to 24 h) is dropped, and its sender is told
"expired after …". A message for a cell that is offline waits in the sending cell's ipc-proxy, in memory, and is
delivered if the cell comes back within the limit: 20 per cell, a newer one is refused. It is lost if the sending cell
stops first. If the proxy hasn't seen the cell online since it started, it keeps nothing and says so at once
("not delivered: «peer» is offline …"). With `--offline queue`, admins choose how many wait per cell (`--queue-max`, 20
to 200) and what happens when it is full (`--overflow drop_newest` or `drop_oldest`); that is confirmed in the browser.
Admins set the limit with `a4sx mesh
settings <mesh> --delivery-ttl <dur>` or in the console's Settings tab; a longer limit is confirmed in the browser.
A member can only shorten it, for a cell of theirs on this computer (`--cell <name>`; `--delivery-ttl mesh` removes
that). A cell on an older a4sx keeps the 2-minute "not confirmed" wait.

**Presence notices** (CLI 0.33.3): a session isn't told that another cell left, dropped or is reconnecting unless you turn it on, for one start with `a4sx launch --mesh-presence-notices` or always with `a4sx config set ipc.presence_notices true`; delivery results and refusals are always said. Since CLI 0.38.1 a muted notice is still said for a cell that runs an older a4sx (one that doesn't confirm deliveries) while a message to it from the last 2 minutes is unconfirmed: no receipt will come, so the notice is the only sign it may be lost. `a4sx agent-host --mesh-presence-notices` passes the flag on to every cell it starts.

**Which ipc-proxy runs** (CLI 0.39.0): the Python `ipc_proxy.py`, unless you ask for the Go one. `a4sx launch --ipc-proxy-impl py|go|auto` decides for one launch, then `A4SX_IPC_PROXY_IMPL`, then `a4sx config set ipc.impl py|go|auto`; on Python CLI installs on Linux and macOS the default is `py` (and `auto` picks Python while no pinned Go build is bundled); the native Windows `a4sx.exe` uses the Go `ipc-proxy` by default. `go` is for testing: `A4SX_IPC_PROXY_BIN` names the binary (`tools/build_ipc_proxy_go.sh` builds one), its `mesh-capabilities` answer must say `"impl": "go"`, and the launch says once that it runs an unpinned Go proxy. A `go` that can't run (no binary, not executable, a failing answer, or a launch that needs something it lacks, such as `--mesh` while it answers `"mesh": []`) is refused, never replaced by Python; `--ipc-proxy-impl py` always works. Cells that `a4sx agent-host` starts take the choice from `A4SX_IPC_PROXY_IMPL` or `ipc.impl` only (it passes no `--ipc-proxy-impl`).

### When messages don't arrive: let the cell check itself

(CLI 0.38.0.) A cell may check its own delivery problems. Ask it, or let it run this on its own:

```
a4sx cell diagnose              # this cell: mesh, rules, peers and links, recent deliveries, holds, proxy errors
a4sx cell diagnose <peer>       # only what concerns that peer
a4sx mesh deliveries <peer>     # the last results for that peer, as in your own terminal
```

Both are read-only: nothing is sent and nothing is changed. They need no sign-in. Every cell is told so in its launch
line: "To check your own mesh delivery problems you may run `a4sx cell diagnose`; it is read-only."

A cell can't read a4sx's keys or state, so while the cell runs, `a4sx launch` writes a snapshot for it into the cell's
own folder (`a4sx-diagnose.json`, about every 10 s). The cell can read that file but not change it. The snapshot holds
ids, names, status codes and counts. It never holds a token, a key, an address or message content. Of the mesh's other
sessions it lists only the ones this cell has a link or messages with; the others are just a count.

The report covers:

- the cell's name, its mesh, the a4sx version and the isolation;
- the access rules and their revision, and whether they verified;
- the peers with their link (`island`, `lan`, `direct`, `punch`, `via`, `relay` or `no link`), as of its proxy's
  last peer view;
- the last deliveries per peer, with the same words as the notices in the guide's "When a message doesn't arrive";
- whether this cell's Claude Code holds incoming mesh messages;
- the last errors of its ipc-proxy, as codes.

When a fix needs the cell's person, the report says so under "what needs your person", with the command to run in a
normal terminal. Examples: approve held messages, or let the cell take them without asking (`a4sx mesh cell auto-allow
<name> on`, or a restart with `--auto-allow-ipc-messages`); check the access rules
with `a4sx mesh policy <mesh> --explain <cell> <peer>`; or `a4sx update` and a restart. Everything that changes
something is still refused inside a cell: access rules, `mesh allow`, tags, isolation and config. In your own
terminal, `a4sx cell diagnose --cell <name>` reads the same things live.

**Sessions in a mesh** (Linux, macOS and Windows: natively on Windows since CLI 0.14.0 and on macOS since CLI
0.30.0, see below): `a4sx launch --ipc-proxy
--mesh <mesh id> --as <name>`. The
session's mesh key must stay out of the agent's reach, so launch picks the first isolation tier this host
offers and never a weaker one silently:

| Tier | When | Setup |
|---|---|---|
| sandbox | bubblewrap runs here, and this CLI release's sandbox check has passed (not offered yet: `MESH_SANDBOX_CANARY = None`; `mesh pair` without `--tier`/`--pinned` refuses and names the other two) | `a4sx mesh pair` once (or on the first launch): a device login you approve in the browser. The key goes to the key dir that the session can't read. |
| separate user | no sandbox, a proxy user (`a4sx config set mesh.proxy_user <user>`) with a root-owned supervisor, and no a4sx sign-in or key saved for your user | `sudo -u <proxy user> -H a4sx mesh pair --tier uid` |
| reduced | neither; a cell: once accepted (the one-time question, stored per cell per computer, CLI 0.32.0) or with `--mesh-reduced-isolation` for that launch; a plain `--mesh` session: only with `--mesh-reduced-isolation` on that launch | `a4sx mesh pair --pinned <mesh id>`: a key for that one mesh, and no other a4sx sign-in saved on the host. The launch prints what your agent can then do. |

**Pairing codes (CLI ≥ 0.16.0, mesh registry spec v0.3 §17.12).** Where a browser login on the host is
awkward, create a one-time pairing code in the mesh console and redeem it there:
`a4sx mesh pair --mesh <mesh id> --code -` (the code is read from stdin, hidden on a terminal). `--code <code>`
works too, but a code typed on the command line stays in your shell history and is visible to `ps` (and in
`/proc/<pid>/cmdline`) while the command runs, so prefer `--code -`; the CLI keeps it out of its own output,
errors and files either way. The host gets exactly the key `mesh pair --pinned <mesh id>`
would store, and every session it starts waits until an admin of the mesh approves it. A code is single use:
an unknown, used, expired or other-mesh code stores nothing and is never retried.

**Cells (CLI ≥ 0.18.0, mesh registry spec v0.3 §19).** With cell-first pairing you create a cell
first and then start exactly that cell; the host is only a label. Once the server's `AGENT_MDX_MESH_CELL_FIRST`
flag is on, it is the default way to add a session. Host pairing (`mesh pair`, `mesh pair --pinned`) stays
available for running many cells on one machine. Only if the server also sets `AGENT_MDX_MESH_HOST_PAIRING=0`
(strict mode) do cells become the only way: host keys then keep running the sessions they already registered,
but can't add new ones.

```sh
a4sx mesh cell create <mesh> <name> [--ttl MIN]   # confirm in the browser; the page shows the code once
a4sx launch --cell -                              # on the host: run it, then paste the code when asked (hidden)
a4sx launch --cell <name> [--mesh <mesh id>]      # later starts on that host: no code
a4sx mesh cells [--json]                          # this host's cells: mesh, name, instance id (never a key)
a4sx mesh unpair --cell <name> [--mesh <mesh id>] # revoke and delete a cell's key (that removes the cell)
```

- `mesh cell create` needs your sign-in, and creating a cell needs you in the browser: the CLI opens the
  confirmation page and waits. The code (`a4sx_mcc_…`, single use, 5–60 minutes, default 15) is shown on that
  page, once. The CLI never sees it, stores it or logs it. A cell name uses `a-z`, `0-9` and `-`, at most 48
  characters (the registry caps it at 48 too), and is unique among your cells in that mesh. Everything that can
  refuse a launch before the code is spent (the proxy-user host, an `ipc_proxy.py` without cell support,
  `--no-sandbox`, `--preflight`) does so before the code is read; a code whose redeem got no answer may be used up,
  so remove that cell in the console and create it again.

**What changed in which version.** The entries below say in which version something came or changed. A newer one replaces an older one.

- CLI 0.59.156 (Codex): the key for a Codex launch's model access is now in no environment and isn't kept on disk (a 0600 handover file exists for about a second at start): a4sx gives it to Codex's app server over its private socket; Codex 0.142.4 also writes it into its own log files, and a4sx removes it there before the Codex screen starts (the launch stops if it can't). It is still readable by the agent: Codex and the commands it runs run as you, and anything running as you can ask the app server for it over that socket. It works only for this launch, only on this machine, and stops when the launch ends. a4sx says so at every Codex start. Starting a Codex launch with `--agent-host-attach-fd` is refused.
- CLI 0.59.134: `a4sx mesh guard serve --notify-cmd` no longer passes variables whose name looks like a secret (…_TOKEN, …_KEY) to the command; give it its token in its own config file.
- CLI 0.59.53 (Grok cells): a Grok cell can message the other cells of its mesh itself. Grok gets two a4sx tools, `list_peers` (the cells it can message now) and `send_message`, and a message it sends reaches the other cell's agent as one from this cell. Answers come back as messages to Grok.
- CLI 0.59.52: `a4sx launch --new-cell --mesh <mesh id>` (and `launch --cell --mesh`) tells the browser page that approves the new cell which mesh you asked for, so the page starts with it chosen when it is one of your meshes. You can still pick another; nothing is added before you approve. With `--join`, the page starts on joining the invited mesh.
- CLI 0.59.51 (Grok cells): a mesh message reaches a Grok cell's open Grok window as a prompt, from its sender. Grok answers it there. It counts as delivered once Grok has taken it. A message Grok didn't confirm is never sent twice. A message that arrives before the session's first turn waits, because Grok's start screen wouldn't show it: its sender is told the cell isn't ready yet, and its a4sx tries again until the mesh's delivery time limit.
- CLI 0.59.50 (Grok cells; since 1.1.0 on without `A4SX_EXPERIMENTAL`): `a4sx launch --harness grok --cell <name>` starts Grok Build (1.0.92 or newer) as a cell, on your own Grok sign-in (never copied; no a4sx router). Each cell has its own private Grok settings folder, with Grok's leader mode on, Claude Code's MCP servers, hooks, sessions and agents not imported, and a4sx's variables kept out of the commands Grok runs. A Grok cell always runs with reduced isolation (a4sx can't sandbox Grok), after the same once-per-computer question as other cells: Grok and the commands it runs can read the cell's mesh key and your Grok sign-in. Linux and macOS only.
- CLI 0.59.49: a4sx keeps an agent it starts from writing into the a4sx VS Code extension's own storage (its copy of the CLI and the Open deck's request folders), whichever folder it works in. The agent's Edit rules cover every profile, and on Linux its sandbox does too. This applies to VS Code and its forks (Insiders, Code - OSS, VSCodium, Cursor, Windsurf, Antigravity, Positron), on the desktop, in Flatpak and on a remote server's default data folder. In portable mode or with another server data folder it applies when a4sx is started from that VS Code (VSCODE_PORTABLE, VSCODE_AGENT_FOLDER). A `--user-data-dir` isn't covered yet.
- CLI 0.59.48: for a mesh you run, `a4sx mesh member <mesh> suspend|remove <member>` and `a4sx mesh cell revoke|deny <mesh> <cell>` (an admin's acts that only tighten; lifting a suspension is done in the console). They ask first (`--yes` skips it) and are refused inside an agent harness.
- CLI 0.59.47: your introductions. `a4sx mesh introductions <mesh>` lists the ones the hub proposed for your cells, with its reason; `a4sx mesh introduction decline|end <mesh> <id>` declines or ends one; `--opt-out` on `mesh introductions` stops new ones. Accepting one (nothing opens until both people accept) and opting back in are done on the mesh's page in your browser, signed in yourself; `accept` and `--opt-in` open that page. They are your decisions: they use your sign-in, and declining, ending and opting out are refused inside an agent harness.
- **Hub mode:** `a4sx mesh hub <mesh>` shows whether hub mode is on and which cells act as the hub. `a4sx mesh hub <mesh> --cell <name>` (repeat `--cell` for more than one) turns hub mode on with one or more live cells belonging to the owner or an admin, previews how many pairs of cells will no longer be able to message each other directly, and opens the browser confirmation page (access rules, closed preset). `a4sx mesh hub <mesh> --off` turns hub mode off with browser confirmation. The same control is on the mesh's **Policy → Hub** tab in the web console. Other cells can only message a hub unless both sides accept an introduction.
- CLI 0.59.46: `a4sx mesh guard serve` is the guardian helper. It runs outside a hub cell, as its own OS user, holds a pinned admin key, and does a fixed set of requests for that cell over a local socket only the cell's user can reach: warn, restrict a person to the hub, ask to lift a restriction it set (a person confirms it in the browser), ask a person, list the cells, read the new-cell feed, propose an introduction between two member cells (it opens only when both people accept) and end one. With it, `a4sx mesh admin-key <mesh> --out FILE` makes the key it needs: one that can only tighten that mesh, approved in your browser and never shown. Everything else is refused, also what the key could do (suspend, remove, revoke, archive), and every request is logged where the cell can't reach it.
- CLI 0.59.45: `a4sx launch --join <invite link>` joins a mesh and starts a new cell in it in one go: one page in your browser signs you in if needed, joins and adds the cell in one approval, so no `a4sx login` is needed first. Use `--join -` to paste the link hidden.
- CLI 0.59.44 (Codex; since 1.1.0 on without `A4SX_EXPERIMENTAL`, also as a cell with `--new-cell` or `--cell <name>`): `a4sx launch --harness codex` starts Codex (0.142.4 or later) with its model going through a4sx's reasoning proxy. Codex gets a private settings folder of its own that holds no key and no login. Linux and macOS; without --a4sx-session, --from-compact or extra arguments after --.
- CLI 0.59.43: `a4sx mesh cell follow NAME on|off` shows the cell and its mesh as «name» (mesh «…»), no longer run together.
- CLI 0.59.42: the ipc-proxy also reaches a Codex cell on Codex 0.172 and later, where the app server's socket path is a link to its daemon's socket. The link is followed only to a private socket in a private folder, and the proxy connects to that socket directly.
- CLI 0.59.41 (herdr): after a herdr server restart, a cell started with IS_SANDBOX=1 comes back with it (herdr's server doesn't have what your terminal exported), and a pane you moved with `herdr pane move` is registered and shown where it is now. The permission bypass as root is refused before Claude Code starts, with the fix, where Claude Code itself would refuse it (without IS_SANDBOX=1 or its bubblewrap sandbox).
- CLI 0.59.40: the ipc-proxy can deliver a mesh message to a Codex cell. It puts the message into the cell's Codex conversation as a turn, through the Codex app server the cell runs (a new turn when Codex is idle, added to the running turn otherwise).
- CLI 0.59.39: a peer the cell can reach only through the a4sx relay is linked on demand:
  when a message waits for it (on either side), when you pinned it, or while the two talked in the last 10 minutes.
  `a4sx mesh peers` says "relay on demand (linked when a message needs it; not broken)". At your plan's relay link
  limit, a message that needs a link closes this cell's least recently used idle relayed link (never a pinned one)
  and tries once more; otherwise it waits and retries from 30 s up to 10 min, and the session gets one quiet notice.
  `a4sx mesh cell pin <cell> <peer>` keeps a relayed link to that peer from the cell's next start (at most half
  your plan's links); `a4sx mesh cell unpin` makes it on demand again.
- CLI 0.59.38: a message is no longer lost when two cells connect to each other at the same moment. Of the
  two connections one is closed; a message that had just gone out on it, unconfirmed, now goes again over the other
  one, and the receiving cell answers a message it already has with its last receipt instead of ignoring it. Before,
  the sender was told the message was "not confirmed" (or, rarely, "not allowed by your flow policy").
- CLI 0.59.32: when the a4sx sign-ins and keys saved on a computer change (a cell moved in adds its
  key), every other cell's stored reduced-isolation yes no longer covers its start, as before; the question and the
  refusal without a terminal now say why: "new since your yes: <what>" and "<n> of those saved at your yes are gone".
- CLI 0.59.31: a send this cell's a4sx refused or couldn't deliver (for example a message whose
  text contains the session envelope's own tag) is reported as a failed send in the send's own result: a4sx's
  SendMessage hook now answers Claude Code with `decision: block` and the reason, not only a note beside a success.
  A queued send ("delivered when «x» is back; nothing to do") is not reported as failed: a resend would duplicate it.
- CLI 0.59.30: the proxy's own notices (a launch notice such as "this cell runs WITHOUT the mesh", "mesh
  mode stopped", traffic rules changed, an invalid flows file) no longer start a turn of their own: each one cost a
  whole turn of the real Claude (about 50k tokens of context on a long session). They wait in the cell's private
  notices folder, and a4sx's UserPromptSubmit hook adds them to your next message: Claude reads them with it, and
  Claude Code shows them to you as a system message. Receipts of your sends stay as they were (no turn).
- CLI 0.59.29: every start of a cell renews its `cell-last-session.json` entry, also a start that resumes
  the last session in the same folder (it kept the old time before; 0.59.21 wrote the record only when the folder or
  session changed).
- CLI 0.59.28: a `mesh` command that asks a question, run without a terminal and without `--yes`,
  prints the question to stderr before it refuses ("not a terminal: read the text above, then run the command again
  with --yes"), so the text it points at is there.
- CLI 0.59.27: after a restart of the agent host, its start texts and its two old-token lines lead with
  the step that always reconnects VS Code's Agents window: "close it and open it again (Chat: Open Agents Window); if
  the session shows "Cannot reach a4sx cells" with a Connect button, clicking Connect also works". In VS Code 1.147 a
  session can sit at "Reconnecting … Try Now" for minutes with no Connect button (0.59.23 named Connect first).
- CLI 0.59.24: `a4sx uninstall` removes a4sx from this computer after listing what it removes and asking
  (`--dry-run` only lists in the Python CLI — not supported in the native Go `a4sx uninstall`; `--yes` skips the question). It stops the agent host and the running cells first and
  refuses while an `a4sx launch --ipc-proxy` still runs (quit plain `a4sx launch` sessions first); it offers to sign out (`logout --all`); it takes only its own
  "a4sx cells" entry out of VS Code's `chat.remoteAgentHosts` (and `chat.remoteAgentHostsEnabled` and an emptied list
  only when its first settings backup shows a4sx added them, comments kept), and on Windows only the installer's
  default folder out of the user PATH. Claude Code, `~/.claude`, your projects and the cells' own Claude Code
  conversations stay. `a4sx logout` names no HTTP code any more when the server doesn't confirm the sign-out.
- CLI 0.59.23: after a restart of the agent host, its start texts name the session's own Connect button first:
  "click Connect in the session ("Cannot reach a4sx cells"); if it still can't reach it, close the Agents window and
  open it again (Chat: Open Agents Window)". This applies to `agent-host`, `agent-host setup-vscode`, a host that
  already runs, and the host's lines about a VS Code window that still uses an earlier start's token.
- CLI 0.59.22: when the CLI doesn't open a claim or confirmation link in the browser, it says why
  under the link: "(not opened here: this is an SSH session. Open it in a browser where you are signed in, on any
  device)", or on a confirmation page "Not opened here: … Open it in a browser where you are signed in.". The reasons
  are the ones login already gives (an SSH session, no graphical display, `--no-browser`, `NO_BROWSER`, WSL without
  wslview, no or only a text-mode browser), plus "the browser didn't start" when the browser call itself fails.
  `agent-host setup-vscode` on an editor whose entry is already there and unchanged no longer repeats the token
  paragraph; it prints it only when it wrote the entry or a token.
- CLI 0.59.21: every start of a cell records its folder in the cell's
  `cell-last-session.json` before Claude Code runs: `--new-session`, a plain `--cell` start (resumed or new) and
  `--a4sx-session` alike. A session a4sx picks itself (the cell's last one, a seeded library session) goes in with
  it at once; a new session's id goes in once its own `sessions/<pid>.json` in the cell's overlay names it and its
  transcript exists, as before (never the person's own session). Until then a start in another folder drops the
  other folder's session from the record, so the next plain start no longer moves back into that folder.
- CLI 0.59.20: an agent host that ends because its terminal went away records why. That is SIGHUP on Linux and
  macOS, and CTRL_CLOSE_EVENT on Windows; closing VS Code closes the terminal the host runs in. `agent-host status`
  then says "not running (it ended when its terminal or VS Code was closed, <time>)", and `--json` has
  `"ended_why": "terminal closed"`; it is null when no reason is known (Ctrl-C, `agent-host stop`, a crash, an older
  host) and while a host runs. On Windows the reason is saved first, because Windows ends the process about 5 s after
  the close; the stop then gets up to 4 s of that, so the status may have no stop time. Without a reason the texts
  stay as before.
- CLI 0.59.18: `a4sx login` asks before it stores a first sign-in on a computer where cells run with
  reduced isolation: "N cells run here (names). Their mesh mode stops until you restart them and accept this
  sign-in. Go on? [y/N]". No (or Enter) stores nothing. Without a terminal, or with `--yes`, it doesn't ask and
  prints the same line after storing. Nothing accepts the sign-in for those cells: only their restart asks again.
  `cell diagnose` shows such a cell as "running, off the mesh: restart to accept the new sign-in" with the restart
  command, and `mesh cells --json` carries the same words in `local.state_text` (next to `local.mesh_stopped`).
- CLI 0.59.17: a cell's own shell (cmd, PowerShell, Git Bash) finds `a4sx`. The cell's
  instructions name `a4sx cell diagnose`, but a VS Code or agent host started before the install kept its old PATH.
  The launch adds the installer's launcher folder (with `a4sx.cmd`, `%LOCALAPPDATA%\Programs\a4sx`) at the end of
  the cell's PATH, when it isn't there yet.
  Claude Code's Bash tool on Windows is Git Bash, which runs neither `a4sx.cmd` nor PATHEXT, so `a4sx` inside a
  cell said "command not found" even with that folder on PATH. The installer, `a4sx update` and every cell start
  on Windows now put an extension-less sh launcher (`a4sx`, `amdx`) next to each `.cmd`, running the same Python
  and file, and write it only when it is missing or names another Python or file; cmd.exe and PowerShell ignore
  it. An update from 0.59.13 or older runs the old update code, which doesn't write it: the next cell start does.
  `a4sx cell diagnose` lists each message once, with its latest state; it showed one line per state before.
  A delivery from another day shows its date.
- CLI 0.59.16: mesh plans per owner (Personal, Team, Business, Enterprise; set on the server).
  `a4sx mesh usage` now also shows your mesh plan and where you are: people across the meshes you own, meshes you own,
  admins in your busiest mesh and your live cells, each against the plan's number. Reaching or passing one is said as
  information: everything already there keeps working, and nothing more can be added until it is back under the number
  or the plan grows. A refusal names the plan and the next step.
- CLI 0.59.15: `a4sx mesh usage [--json]` shows your relay links open now against your plan's limit,
  your relay traffic today, each mesh's relay links and your cells, with a warning from 80 % of a limit (also under
  `mesh cells --refresh`, and as `usage` in `mesh cells --json --refresh`). The relay's link caps are per plan now (free and
  paid settings; free 16 links per account and 64 per mesh, paid 256 and 512).
- CLI 0.59.14: with the Closed traffic preset, a cell now hears once which of the mesh's
  cells it can't message and how to allow a pair (a "Both ways" pair in the Policy tab, which moves the mesh to access rules, or `a4sx mesh allow` on both computers, which keeps the preset), instead of finding
  "no agent named … is reachable". `a4sx login` on a computer where cells run with reduced isolation names the cells
  that leave the mesh now (their agent could read the new sign-in, which their start didn't accept) and how to bring
  them back; `mesh cells --json` marks such a running cell `local.mesh_stopped` (its proxy's reason code).
- CLI 0.59.13: after a cell moved to another computer, the computer it left says so: `a4sx mesh cells`
  shows "runs on another computer now (Windows, since 2026-11-21)" instead of "stored" (`--refresh` asks the server;
  `--json` carries `moved_away`), and so does its row in VS Code's Agents window. A click on that row never takes the
  cell back: its start asks first, and only the next message «take it back» starts it here again (its key on the other
  computer stops working then). `a4sx launch --cell <name>` in a terminal takes it back as before. Every start on
  another computer also says that the model route is this computer's: the launch profile is the same, but this
  computer's sign-ins, `mesh cell local-login` setting and Claude Code login apply.
- CLI 0.59.12: `a4sx mesh cell stop <cell>` of a cell the agent host runs now
  asks the host to end that cell's session, in the same way as `agent-host stop`, with its own request file. VS Code is
  told, and the host's own record stays right. Before, it refused with "isn't running on this host". A host started
  by 0.59.11 or older can't stop one cell: the CLI says to close the session in the Agents window or stop the host,
  and writes nothing. `agent-host status --json` names what the running host can be asked (`stop_request`: 1 the
  host stop, 2 also one cell's stop; 0 when neither, null when no host runs), for the front ends' checks.
- CLI 0.59.10: `a4sx agent-host stop` stops the agent host that runs on this computer with the same stop
  as Ctrl-C in its terminal: it tells VS Code first, then ends the cells it started. It works on every platform; on
  Windows another process can't send the host a Ctrl-C, and ending it from outside skips the note to VS Code. The
  request is a file in the host's private folder, which the cells are denied. It names the host's pid and its
  start's token fingerprint, so it reaches only that start. The host reads it about once a second. `stop` waits
  until the host has stopped (at most 30 s; the stop itself takes at most about 20 s) and says so. A host from an
  older a4sx doesn't read the request: `stop` says to use Ctrl-C and changes nothing. Inside a mesh session it is
  refused like every `agent-host` command. `agent-host status` and the "already runs" and "not answering" messages
  name it next to Ctrl-C.
- CLI 0.59.5 (Windows): `launch --a4sx-session <name>` copies the saved transcript as UTF-8. With Windows' default
  encoding (cp1252) nearly every real conversation (typographic quotes, dashes, emoji) failed and left a partly
  written copy behind; a failed copy is now removed and the start says why and what to do. Every file the CLI and
  the proxy read or write as text names its encoding. A server without starts on another computer says that, not
  that there is no such cell.
- CLI 0.59.11: a restored row never starts a cell; only the person's first message in it does. A
  reopened VS Code Agents window had started a cell by itself from a restored row while that cell ran on another
  computer, which took the cell away from there. VS Code 1.147 opens a restored row exactly as a clicked one
  (`restoreVisibleSessions` → `provideChatSessionContent` → `subscribe`; the provider's `prepareSessionForOpen`
  gets "restore" or "open" but sends nothing different), so the host can't tell them apart: no `subscribe`,
  `initialize` or `reconnect` starts a cell any more. The row says " · not running — type to start" until then.
  A message in a cell's session that ran and ended (it stopped, or its launch ended) starts it again on the same
  conversation, also after reopening it: " · stopped — type to start it again". A second message while that start
  goes on (VS Code 1.147 sends it as `chat/pendingMessageSet`) gets `AGENT_HOST_TEXT_STILL_STARTING`, as a turn
  does; once the cell runs, the queue refusal (`AGENT_HOST_TEXT_QUEUED`) as before. Nothing is queued or sent.
- CLI 0.59.3 (herdr): a second start of a cell that already runs on this host (in VS Code or another
  terminal) is refused with the command that stops it, `a4sx mesh cell stop <name>`, instead of `kill <pid>`. Right
  after you answer yes to the reduced-isolation question, the start says one line instead of repeating the question
  as two warnings; later starts print the warnings as before. In a herdr pane, the pane's title and the agent's
  name in herdr's agent list are the cell's name (`herdr pane rename`, `herdr pane report-metadata --display-agent`;
  display only, nothing is said when herdr refuses). `mesh cells` says that "waits for an admin" is this host's note, and `mesh cells
  --refresh` asks the server with the cell's own key: an approved cell's note is removed.
- CLI 0.59.1 (Windows): since Python 3.12.4 `os.mkdir(path, 0o700)` gives a folder a protected access list of OWNER
  RIGHTS, SYSTEM and Administrators, which a4sx refused, so a proxy that made its folders that way stopped every
  later launch. The proxy and the CLI now make every private folder with a private access list from the start
  (`pf_makedirs_private`), and an OWNER RIGHTS entry counts as the owner's own access when the owner is you or
  SYSTEM (with any other owner it is still refused, named for what it is). New Session's folder picker on Windows
  starts at `file:///`: the host answers the folders above your home folder with only the way down to it (the
  drive, then each folder of the path), and VS Code's `file:///.vscode/…` probe gets "not found". OK at the top of
  the picker (the drives) or on a folder on the way down is refused ("Pick a folder: …"); nothing is started there.
- CLI 0.31.10: a later start of a stored cell resumes the cell's last Claude Code session on this host when it ran in
  the same folder and its transcript is still there (since 0.59.6 from any folder: see that entry; the folder rules
  below are what 0.31.10 to 0.59.5 did). It prints `resuming «<title>» (session <first 8 of the id>) —
  start fresh with --new-session`. `--new-session` starts a new session; Claude Code's own `--resume`, `--continue`,
  `--session-id`, `--fork-session` or `--from-pr` after `--` (or in the launch profile), `--a4sx-session` and `-p` win. In
  another folder it asks on a terminal ("Start a new session here?"; no starts nothing and names the folder), and
  without one it starts a new session with one line saying where the last one ran. A missing transcript starts a new
  session with one line. The CLI records the id while the cell runs and when it ends (a fork or a `/clear` changes
  it; a session without a transcript never replaces the one before), per cell, in
  `<state>/a4sx/agents/<name>/state/cell-last-session.json` (mode 600), which the cell may neither read nor write.
- CLI 0.58.1: a cell made through a mesh with approval is noted on this host as waiting for an admin; that note
  now goes once the cell's proxy publishes its record (it got a member token, so it was approved), from the cell's
  sidecar and the cell list, so `mesh cells` and herdr's cell picker stop saying it waits.
- CLI 0.55.1: a cell that waits for approval is in no other cell's access-rules claim any more (the
  registry serves pairs between ACTIVE cells only; the console's matrix still shows the pending cell), so members'
  cells never learn its id, and the approval moves the list `seq` so the cells pick it up at once. The proxy's
  notice says "may now message" for a cell only once that cell has a peer record (it is approved and online); until
  then the line waits, and is dropped if the pair closes again first. When only the cells changed under the same
  rules revision, the notice starts "«<mesh>» cells changed:" instead of "traffic rules changed (rev N)".
- CLI 0.54.0: via a member is encrypted end to end, and on by default again. The two cells run the
  same pinned TLS 1.3 as a direct link inside the via session (the dialler pins the target's key from its peer record;
  the target checks the dialler's signed hello and member token; both apply the revocation gate), and the relaying
  member (`--mesh-relay`) only forwards the TLS records (`vbytes` frames): it can't read, change or replay a message,
  and a member that swaps in another cell fails the pin. The member caps the bytes per session and per member link it
  forwards for; a burst over the caps ends the session (the cells dial again). `a4sx mesh peers` shows such a link as
  "via a member's proxy". Cells publish `via` candidates by default again and dial through a member when direct, LAN
  and punch fail, before the a4sx relay. Without `--mesh-via` mixed versions don't fall back to plaintext: a cell on
  0.47.x opens plaintext via, which a newer cell refuses unless it was started with `--mesh-via`; a member on 0.47.x
  doesn't forward the encrypted kind, so the dial fails and the cell moves on (to the a4sx relay). `--mesh-via` now
  only adds the old plaintext via (the member can read it) as a fallback after the encrypted attempt. With
  `--mesh-via`, a relaying member can make the cells fall back to the plaintext kind, which it can read.
- CLI 0.52.0: `ipc.listen` takes a range, `PORT-END` or `ADDR:PORT-END` (at most 64 ports, inside
  1024-65535), so every cell on a host gets its own direct listener: each takes one free port of the range, always
  the same one for the same cell (its order starts at a port derived from the mesh and instance ids), and publishes
  that port. There is no shared listener (a dialler sends no name a shared port could route by). A bare `PORT` is
  a range of one, as before. Only "port in use" moves a cell to the next port (on Windows also a port in a Hyper-V
  / WinNAT excluded range, `netsh int ipv4 show excludedportrange protocol=tcp`); when every port is taken the cell
  says so once, publishes no direct address and no LAN address, and still connects to cells on the same host, directly
  to cells elsewhere that accept connections, or through the a4sx relay. With
  `ipc.public ADDR:PORT` the router forwards one public port per local port: the cell on the k-th port of the
  range publishes the forward's base port + k. An older `ipc_proxy.py` gets the range's base port only (one cell
  listens) and the launch says once that `a4sx update` fixes it. The listener also resets connections over an
  accept rate (30 a second in all, 10 a second per IPv4 /24 or IPv6 /48, 3 a second per source address or IPv6
  /64, with bursts of 60, 20 and 10), runs handshakes on a pool of at most 32 workers instead of a thread per
  connection, and logs pre-auth refusals as counts at most every 10 s.
- CLI 0.50.0: a notice that names a peer (the traffic
  rules changed notice) says `«<name>» (<short id>)` whenever the proxy knows the name, from a peer record now or
  earlier (it keeps the last name each peer record gave), and `«<short id>»` otherwise. `a4sx cell diagnose` lists each
  peer as `«<name>» (<short id>)`, and also the peers this cell may message or hear from (not only those with a link
  or messages). New, read-only and without a sign-in, also inside a cell: `a4sx cell who <id>` takes an instance id,
  the 8-character short id a notice shows (with or without « »), or a mesh aid, and says which cell it is, in which
  mesh, whether the two may message each other each way, and how it is reached ("no cell with the id … is known to
  this cell's proxy right now" otherwise; `--json`). The proxy's peer view (`peers.json`) carries `may_in` / `may_out`
  per peer. On Windows the CLI writes UTF-8 whenever its output is piped (Claude Code's tools inside a cell, scripts),
  not only under the agent host. The resume line of a cell this launch created (`--cell -`, a code,
  `--new-cell`, `--provision-token-file`) is the stored cell's start, `a4sx launch --cell <name>` with the other flags
  as typed: never `--provision-token-file` (a spent token) or `--as`, and `--mesh` only when that name is stored in
  more than one mesh here.
- CLI 0.47.3: the agent host never caches the version of a mise shim or command
  wrapper (anything else is cached per program file, by its real path, size and change time) and never caches a
  failed `--version`, so the next start asks again; a via offer a cell didn't opt in for is logged once per member and 5 minutes, as
  `via_refused_not_opted_in` only. On Windows the mesh listener (`ipc.listen`) binds with SO_EXCLUSIVEADDRUSE
  instead of SO_REUSEADDR, so a second cell (or any program of this user) can no longer bind the same port and take
  its incoming connections; the second cell's listen now fails as on Linux. Windows keeps an exclusively bound
  port unusable while its closed connections wait out TIME_WAIT (up to about 4 minutes), so a quick restart of the
  same cell may run without a direct candidate (it says "cannot listen …") until its next start.
- CLI 0.47.1: a member's relay (`--mesh-relay`, which any member can switch on for its own proxy) carries a
  via session's messages signed but readable, so a cell now sends or takes its own messages through one only when its
  own proxy was started with `--mesh-via`; `a4sx launch` never passes it. Without it the proxy neither dials via a
  member, nor accepts a via offer (`via_refused`, logged as `via_refused_not_opted_in`), nor publishes `via`
  candidates; its peers use direct, LAN or the a4sx relay (end-to-end TLS) instead. Via comes back on by default only
  once it is encrypted end to end between the two cells. It applies to cells on 0.47.1 and later; older cells keep
  using via among themselves until updated (a 0.47.1 cell that didn't opt in refuses them).
- CLI 0.59.9: on Windows a cell's overlay `projects` is a junction to your `~\.claude\projects`, and
  Windows doesn't let an elevated process follow a junction a normal (non-elevated) process made (an untrusted mount
  point): an administrator terminal, an administrator account's SSH logon or a highest-privilege scheduled task
  listed nothing through it, and Claude Code failed to resume (`EUNKNOWN … stat …jsonl`). Before Claude Code starts
  (and before the resume step looks for the cell's last transcript), a4sx now lists the folder through the junction
  (a symbolic link is left as it was); when that fails while your projects folder lists fine by its own path, an
  elevated a4sx makes the junction again from there, which Windows then follows in administrator and normal terminals
  alike, and says so in one line. It does this only for a4sx's own link: a junction pointing at exactly your projects
  folder, private, and owned by you (or by Administrators, as a link made elevated may be; a4sx makes you the owner
  of the one it makes where Windows lets it). The new junction is made under a temporary name next to it, the old one
  is renamed aside (no-replace renames), the new one renamed in and listed through, and only then is the old link
  removed. If a step fails, `projects` gets a link to your projects folder back: when renaming the new one in failed,
  that is tried once more first (it is the better link), then the old one; when the new one didn't read through, the
  old one first, then the new one; else a junction made there directly. The refusal then says which one is in place
  and where the old link is, and to launch again (that launch checks the link in place and removes the old one).
  Something else that appears at `projects` meanwhile is never touched: a link gets the usual foreign-link refusal,
  anything else a `Rename-Item` that moves it aside, and only once it is moved does the next launch put a4sx's own
  link back (while it is there, a4sx's leftover links are kept, never removed). Only when every way back fails is the
  cell left without a projects link; the refusal names where a4sx's new and old links are, and the next launch makes
  the projects link again first (putting the new one back where it can). A link is only ever removed with
  `RemoveDirectoryW` on the link itself, and only after checking right before that it still is a4sx's junction to
  your projects folder (an empty folder or anything else in its place is left and named); your conversations are
  never deleted or walked. Leftovers of an interrupted repair (`projects.a4sx-relink-<pid>-<hex>.old` / `.new`):
  where `projects` is missing (a crash mid-swap, or every way back failed), the next launch first renames a4sx's own
  one back into place (the new one preferred, as it was made elevated; whether Windows still follows a renamed link
  from an administrator terminal isn't documented, so whichever goes back is checked again right after, like any
  link, and an administrator terminal repairs it once more if it doesn't read through there), then removes the other
  a4sx-own ones, one line each (never silently); when none can be renamed back, they are kept, the launch's link step
  makes a new junction as usual, and the next check removes them once that is in place. This is also done just before
  the launch's link step, so it works when the resume step didn't run (e.g. with Claude Code's own `--resume`). Where
  a leftover can't be renamed back, the link step makes a new link, and one line says why and that an administrator
  terminal checks it again the next time it starts the cell (and repairs it if Windows won't follow it there); a
  leftover a normal terminal can't remove either refuses the start, naming the command, to run from an administrator
  terminal if needed (the restored line is passed on to the session's notices like the overlay check's own); anything
  else of that name refuses the start with the non-recursive `[System.IO.Directory]::Delete('<path>')` (a file:
  `[System.IO.File]::Delete`; a folder with something in it: `Rename-Item … -NewName '<name>.moved'`, which deletes
  nothing). Where the overlay has no `projects` link at all (for example after you removed it as a refusal said), the
  resume step reads the cell's last transcript from your own projects folder, which the launch links there before
  Claude Code starts, so the cell resumes the same session instead of starting a new one. Otherwise (not a4sx's link,
  not elevated or a4sx can't tell, or the swap failed) the start is refused, saying why, with the PowerShell command
  that removes only the link (`[System.IO.Directory]::Delete('<path>')`) — then launch again: a4sx makes a new one
  there. a4sx never falls back to your own `~\.claude` as the cell's config. Where your projects folder itself can't
  be read (e.g. it is gone), the start does what CLI 0.59.4 below says. With `A4SX_DEBUG` set (any non-empty value), every
  decision about the projects link prints one `a4sx debug: projects link: <path>: <decision>` line to stderr
  (restore-rename, restore-failed, fresh-link-made, leftover-removed, untrusted-repair, probe-ok, not-a-junction,
  skipped with the reason, including why the resume step didn't run). Linux and macOS are unchanged.
- CLI 0.59.4: a cell's overlay links `projects` and the other linked entries to your own `~/.claude/<entry>`.
  When you rename or delete one of those while the link exists, the next start no longer dies silently (Claude Code's
  `WinError 3` / ENOENT). Before the overlay's checks, each such link that is a4sx's own (a symlink or junction to
  exactly your entry) and whose target is gone is handled: `projects` gets an empty folder of yours at that path,
  private from the moment it exists (0700; on Windows `CreateDirectoryW` with the private access list), the link
  stays, and one launch line says your earlier conversations aren't in it, so `--resume` won't find them until you
  put your folder back. Your Claude config folder itself is made the same way when it is gone too (one level only;
  when your config path is your own link to a folder that is gone, that line says it was made through your link).
  Where that folder can't be made (no write access, a missing parent) or something of yours is in the way (a file,
  or a link of yours to somewhere missing), the start is refused with nothing changed (or naming the empty config
  folder a4sx couldn't remove again), naming one private step per missing folder: `mkdir -m 700 -- <~/.claude> &&
  mkdir -m 700 -- <projects>` (never `mkdir -p`, which leaves the folders on the way open; PowerShell: `New-Item
  -ErrorAction Stop -ItemType Directory`, which stops the line if it fails, followed by `icacls '<path>' /inheritance:r /grant:r '*<your SID>:(OI)(CI)F'
  '*S-1-5-18:(OI)(CI)F'`), or `mv -n -- <path> <aside>` (PowerShell: `Rename-Item`). Every other entry
  (`CLAUDE.md`, `keybindings.json`, `agents`, `commands`, `skills`, `output-styles`; `settings.json` on Windows) only
  loses a4sx's own dangling link, in one line: Claude Code then runs as for anyone who has none, and the next start
  links it again once yours is back. `plugins` loses its link the same way, in a line of its own: Claude Code may
  then make a `plugins` folder of the cell's own (its marketplace), and the first start after yours is back refuses
  until that is moved aside, so the line gives that `mv -n` (PowerShell: `Rename-Item`) command up front. A link
  a4sx can't remove refuses with `rm --` (PowerShell: `Remove-Item` / `[System.IO.Directory]::Delete`) and says
  what was already done. The overlay check's refusals now read `a4sx: refusing …` (no internal `--ipc-proxy:`
  prefix), and a cell's resume line whose transcript was in the missing projects folder says so itself, before the
  line about the folder. `settings.json` on Linux/macOS stays linked ahead (0.30.3). A link pointing anywhere else is
  never followed and keeps its refusal.
- CLI 0.59.2: a cell first started before you had your own `~/.claude/projects` keeps its transcripts in a
  real `projects` folder of its overlay. Once you have your own (your first plain Claude Code session makes it), the
  cell's next start no longer refuses that folder: a4sx moves each entry of it into your `~/.claude/projects` under
  the same name, never over anything there (a project folder you already have is merged file by file; a name that
  is taken stays in the cell's folder), links the overlay's `projects` to yours, and says so in one launch line.
  Whatever could not move (a name clash, or a link inside it, which a4sx never follows) stays in
  `projects.a4sx-aside-<UTC>` in the overlay, named in that line. The transcripts are then at the same path through
  the link, so `--resume` and the agent host's "continue its last conversation" still find them; conversations kept
  aside can't be resumed until moved back, and the line names that folder (and a separate line says so when nothing
  could move). Nothing is ever overwritten or followed: on Linux and macOS the walk uses directory fds opened without
  following links, a file moves by link + unlink, a folder by a no-replace rename (`renameat2` `RENAME_NOREPLACE`,
  `renameatx_np` `RENAME_EXCL`, else `mkdir` and a merge entry by entry); Windows walks by path, a reparse point goes
  aside, and its rename never replaces a target. Across filesystems each file is copied, fsynced, read back, given its
  name, the folder fsynced, and only then the cell's file removed. Two launches of one name on two islands take a lock
  next to the overlay (`.a4sx-projects.lock`; after 5 s the second one refuses, nothing changed). An entry not owned by you, unreadable, or a FIFO, socket or device in
  it, still refuses with nothing changed, offering to fix that one entry or the `mv -n` (PowerShell: `Rename-Item`)
  command; a step that fails midway says what moved and where the rest is, and the next start goes on. `settings.json`,
  `skills`, `plugins` and the other linked entries refuse exactly as before.
- CLI 0.59.7: moving an approved cell to another computer keeps its approval (`a4sx launch --cell <name>`,
  signed in as its member): it is the same cell with a new key, so a mesh that approves new cells doesn't make it wait
  for an admin again, and the CLI says "«name» keeps its approval in «mesh»". A cell that still waited for an admin
  keeps waiting; a brand-new cell still needs approval. The Machines tab (Manage this mesh → Machines) shows the move on the cell.
- CLI 0.59.6: a cell always continues its last conversation, whichever front end and folder it is
  started from (the agent host in VS Code, a herdr pane, any terminal). Claude Code continues a conversation only in
  the folder it ran in, so `a4sx launch --cell <name>` started in another folder now moves the whole launch into that
  folder before anything is minted or set up (the cwd refusals, the overlay, the sandbox's write roots and the record
  are all about that folder), adds `--resume <id>`, and says so in one line instead of asking:
  `resuming «<title>» (session <first 8>) in <folder A>, the folder it ran in, not here (<folder B>): Claude Code
  continues a conversation only in its own folder. To start a new one here instead: a4sx launch --cell <name>
  --new-session`. Your own `-- --resume <id>` from another folder goes there too, with `continuing session <first 8>,
  which you passed with --resume, in <folder A>, the folder it ran in, not here (<folder B>): …`. Only the cell's
  record (`cell-last-session.json` in the cell's a4sx state dir) can move a launch: never a transcript or the
  overlay's history, which the cell can write. With the sandbox (Linux, tier (a)) the cell can neither read nor write
  that record (Read/Edit deny rules and the sandbox's denyRead/denyWrite). Under reduced isolation (Windows, macOS,
  Linux without bwrap) only the Read/Edit deny rules protect it, so a cell's Bash can write it, as it could the cell's
  key; the folder is therefore checked again every time it is used. Every writer records a resolved folder, so a
  recorded folder that now resolves elsewhere (a link put in its place or a parent's) is refused, and after the move
  the launch checks it is in exactly that folder (otherwise it moves back and starts nothing). Relative path
  arguments (`--mcp-config`, `--add-dir`, `--settings`, `--system-prompt-file`, `--append-system-prompt-file`,
  `--plugin-dir`, `--debug-file`, after `--` or in the launch profile, and a relative `--config` or `A4SX_CONFIG`)
  are made absolute against the folder you started in, and `PWD` is set to the new folder. A session
  known only from those keeps the old rules (a `cd` command, or a refusal without one). The folder must pass the
  checks a start there would: it exists and opens, it is not and is not inside the a4sx state or config dir or your
  Claude config dir, and one that contains them (your home folder) needs `--mesh-reduced-isolation`; otherwise
  nothing starts, with one line naming why and `--new-session`. A folder that isn't on this host (deleted, or the
  cell moved here from another computer) is never created: a new session starts here with one line. `--new-session` starts fresh in the current folder; `-p`, Claude Code's
  own session flags and a launch profile whose flags choose a session (or `-p`) never move the launch. The agent host
  records the folder Claude Code reports in the first `system/init` of each Claude process, when that is the folder
  the host started it in or one inside it (and not an a4sx or Claude dir); otherwise the folder it started it in. In herdr, the pane's shell stays in the folder you started
  from while Claude Code (and so herdr's agent folder) is in the conversation's folder.
- CLI 0.45.1: a restart of a stored cell recovers by itself where that is safe and otherwise names the one command
  (`tests/test_cli_restart_walk_0451.py` holds every case).
  On Windows without Developer Mode every cell's overlay hard-links your `settings.json`; when your own save replaces
  that file, the old one lives on with one name per cell. A name of the same entry, or of its
  `<entry>.a4sx-aside-<UTC>` copy, in another cell's overlay (real folders under `<state>/a4sx/harness/`, never through
  a link or junction) counts as a4sx's own, so that file is relinked like any copy a save left behind (kept aside when
  it differs); a name anywhere else still refuses, now with `fsutil hardlink list '<path>'` to list them. A link in
  the overlay a4sx did not make names `rm -- <path>` (PowerShell: `Remove-Item -LiteralPath '<path>'`, a junction
  `[System.IO.Directory]::Delete('<path>')`) instead of "move it aside by hand"; a link Windows can't make (a hard link across drives)
  names Developer Mode instead of a traceback. The other-folder lines name `cd <folder>; a4sx launch --cell <name>` (PowerShell: `Set-Location -LiteralPath '<folder>'; …`; a folder whose name can't be shown names no `cd`); a
  recorded folder that no longer exists starts a new session with one line (no question) and, in the agent host, a
  first-turn note. Your own `-- --resume <session id>` is checked before anything is minted: no transcript in the
  cell's `projects` folder, or one whose first `cwd` is another folder, stops with the command (a search term,
  `--continue` and the other flags stay Claude Code's). The launch line names that session (`(the session <id> you
  passed with --resume)`, no longer "new blank session"). A stale `A4SX_CLAUDE` names `unset A4SX_CLAUDE`
  (`Remove-Item Env:A4SX_CLAUDE`); "already running" names `Stop-Process -Id <pid>` on Windows; the ipc-proxy's name
  lock keeps its pid after byte 8 so "already runs on island" names it and the stop command. An `A4SX_CLAUDE` inside
  an `anthropic.claude-code-<version>[-<platform>]` folder of a VS Code `extensions` folder that no longer exists (an
  extension update, in a terminal opened before it) uses the same file in the newest other version of that platform
  there, with one line; any other missing `A4SX_CLAUDE` still refuses. Agent host: its launches write UTF-8 on Windows
  (`pf_win_utf8_stdio`, asked for through `A4SX_UTF8_STDIO=1`, which the launch removes from its environment before
  anything inherits it; the ipc-proxy writes its log in UTF-8 too), so « » and — reach VS Code intact (they came as
  U+FFFD from cp1252); a launch's refusal reaches VS Code whole (its last run of `a4sx:` lines and what follows, up to
  4000 characters, not the last three lines cut at 1500); and a cell with no stored reduced-isolation yes covering what
  is saved here now (the `launch --preflight --json` consent "needed" check; Windows, macOS, Linux without the sandbox
  or a proxy user) is listed as "— needs one start in a terminal first", naming `a4sx launch --cell <name>`, unless the
  host was started with `--mesh-reduced-isolation`. The consent question itself stays in the terminal, verbatim.
  A failed start in the agent host is never final: the session's next prompt, opening it again (subscribe; until
  0.59.11, since then only a message) or a createSession for it starts a fresh launch in the same session (same
  uri and chat, its turns kept), at most every
  `AHP_RETRY_GUARD_S` (10 s); within that the prompt is answered with the reason and when (before, `start` was a
  no-op once started and only a host restart helped). Consent: one canonical ref for the check before the mint, the
  one after it and the store (`_cell_consent_ref`); items are what is saved and its path as the system compares paths
  (`_path_id`: realpath + normcase, so `c:\` and `C:\` are one), never the shown `~\…` text (a yes stored before
  keeps counting); the cell's own key is left out by that comparison too; a store that can't be used and a yes that
  couldn't be stored (or read back) are said with `a4sx doctor --fix-permissions "<dir>"`; a yes stored for another
  list or question says so after the refusal for a start without a terminal. The ipc-proxy's mirror processes (Windows) are created
  suspended, get the proxy's process DACL before they run, set it again themselves (macOS: no core dump), and get
  only the system's variables, the a4sx state and temp paths, the encoding and their parent's pid as environment;
  their arguments are the peer's name, two folders and its public session id (uuid5 of mesh aid and name), no
  secret; they are in the proxy's kill-on-close job. On Windows they never deliver into Claude Code (the proxy does,
  after the hold), so a process that could open one could not bypass the hold. `agent-host status` names the Claude
  Code the last cell start found (`claude` in `--json`): `A4SX_CLAUDE`, `harness.claude_path`, then PATH outside VS
  Code's `anthropic.claude-code-*` folders, then (Windows) the newest copy in them, looked up at every start. Ctrl-C's
  "N session(s) ended" counts only sessions whose process still ran.
- CLI 0.47.2: `agent-host status` names the Claude Code version each cell runs ("Claude Code version each cell
  runs (at its last start): <cell> <x.y.z>, …"; `--json`: `claude_cells`, and `claude.version` for the last start).
  The host asks `claude --version` in a thread of its own at each cell start, so no start waits for it, once per
  program file (its real path, size and change time, so an update in place is seen; a mise shim is asked at every
  start, and a Claude Code not installed yet is never asked: its first run is the launch's); nothing resolved is kept for
  later starts. A consent yes that couldn't be stored at all names `chmod 700 -- <dir>` on POSIX for an a4sx folder of
  yours that you can't write (the permissions fix only fixes what you can't open). 
- CLI 0.31.11: a stored cell with no record yet (it ran only under a CLI before 0.31.10) finds its last session once
  from its overlay (`<state>/a4sx/harness/<name>/claude`). That overlay belongs to the agent name, not the cell: a
  plain `--ipc-proxy --as <name>` launch or an earlier cell of that name writes into it too. So a session is taken
  only when the overlay's last launch provably was this cell: its settings layer is a mesh launch's, the launch line
  written with it names this cell in this cell's mesh, this cell's key is older than that launch, and this host holds
  no key a non-cell `--mesh` launch could use (the shared pairing key, the proxy user's, or a key pinned to a mesh):
  such a launch under the cell's name leaves the very same files. The session
  must also have had all its prompts in the overlay's own `history.jsonl` during that launch, still have its
  transcript, and never have had a prompt in the person's own Claude Code. The newest such session of this folder is
  recorded and resumed as above. With none here, the newest of another folder gets the other-folder rules above and
  is not recorded. Otherwise, whenever the overlay has any session at all, it prints `no earlier session of this cell
  recorded here; starting a new one — start an old one with -- --resume <id>` and starts a new session.
- `launch --cell -` redeems the code without any credential. It stores the cell's key, a key that works only
  for that one cell, at `<key root>/cells/<mesh id>/<name>.key` with its sidecar, both mode 600 in 0700 dirs,
  like the other mesh keys. Then it launches as that cell: `--mesh` and `--as` are set from it, and a different
  `--as` is refused. `--cell <code>` works too, but like `--code` it stays in your shell history and is
  visible to `ps` while the command runs; the CLI keeps the code out of its own argv, output, errors and files.
- **Starting a cell on another computer (CLI 0.55.0, mesh registry spec v0.9 §30).**
  `a4sx launch --cell <name> [--mesh <mesh id>]` on a computer where the cell isn't stored, signed in there with
  `a4sx login` as the cell's own member, asks the server about the cell. When it runs elsewhere (its proxy was seen
  in the last 330 s and didn't stop cleanly), nothing changes and the CLI says where it runs (system, a4sx version,
  last seen) and how to stop it there (quit its Claude Code, or `a4sx mesh cell stop <name>` there). When it
  doesn't, the server gives the **same cell** (same instance id: its access rules, tags and launch profile stay) a new
  key for this computer, the CLI stores it like a redeemed cell's key and the launch goes on; the reduced-isolation
  question is asked again, since it is per computer. An approved cell keeps its approval when you move it (the
  same cell with a new key; where the mesh approves new cells the CLI says "«name» keeps its approval in «mesh»"); with
  "Approve new cells" on, only a cell that still waited for an admin keeps waiting on the new computer. The computer
  it last ran on can't use its old key any more: its proxy leaves the mesh with a notice, and its next `a4sx launch --cell <name>` takes the cell
  back the same way (signed in, once the cell has stopped on the other computer). Without a sign-in the CLI says to
  run `a4sx login` first; nothing is sent. Only the
  cell's own member can do this (an admin can't take another member's cell), and never from inside a cell. Nothing
  but the identity moves (no conversation, no files). The proxy publishes its peer record every 150 s (since CLI
  0.55.0), so a cell counts as running until about 5½ minutes after it was last seen. The mesh console shows on the
  cell "«name» was started on another computer (system) at time" to you and the mesh's admins.
  **Trade-off:** this is the first way a CLI sign-in alone, with no browser click, gets a cell's key. An agent in a
  reduced-isolation cell can read your saved sign-in on that computer and start one of your stopped cells for itself
  (refusing `a4sx launch` inside a cell only slows it down). "Approve new cells" doesn't stop that for an approved
  cell (its approval is kept on a move); watch the console line on the cell (Manage this mesh → Machines), and prefer sandboxed cells,
  whose agent can't read the sign-in. If a cell was started somewhere you didn't start it: remove the cell in the mesh
  console and sign out your other sign-ins (Account › Agent keys).
- **Cells waiting for approval, where admins look (CLI 0.57.0).** The mesh card (`GET /meshes`, `GET
  /meshes/{id}`) carries `pending_cell_count` for the mesh's admins only (an admin's key only when it holds
  `mesh:admin`, as the instances route names the requester). The signed-in `/meshes` console's
  **Needs you** strip says "N cells wait for approval in «mesh»" (linking to that mesh's Machines tab), and a
  **Waiting for approval** list under it shows up to 5 waiting cells per mesh (up to 10 meshes), each with who asks
  and **Let it in** / **Turn it away**, plus "Open «mesh» › Cells". That is the approval notification: an
  in-product badge, no mail. `a4sx mesh list` adds "N cells wait for approval" to the mesh's line and `mesh show`
  prints `pending_cell_count`; `mesh peers <mesh>` says who asks for each. Also: `paired_at` is left out when it is
  earlier than `requested_at` (an attached standalone cell's own earlier pairing), the web row leaves out a time that
  isn't a timestamp, the last `--effort` in a profile's flags is the one `launch --explain` and the web editor name,
  `profile --set effort=…` runs after the command's other `--set`s (and `effort=harness-default` on a codex profile is
  never refused: it removes a stray `CLAUDE_CODE_EFFORT_LEVEL`, if any), the codex refusal names the launch flag, and the
  server stores `model: "harness-default"` as a blank model, from a session and from a library key (an older CLI that
  sends it verbatim).
- **Who asks for a pending cell (CLI 0.49.0).** For the mesh's admins (a signed-in admin, or a key with
  `mesh:admin`), `GET /meshes/{mesh_id}/instances` adds `requester` to each `pending` row: `member_id`,
  `display_name` and `uid_h` (exactly what the member list shows; never an email or an account id),
  `created_by_admin`, `other_cells` (the member's other ACTIVE cells here, as the member list lists them),
  `requested_at` (the cell's `created_at`; for a standalone cell attached later, `attached_at`), `paired_at` (when its key registered or its code was redeemed) and
  `source`: `provisioning_token` (+ `label`), `claim` (the CLI, approved in the browser), `cell_code` (+
  `requested_via`: `console` | `cli_session` | `key` | `account_session`, stored on new coded cells from now on;
  null on older ones), `pairing_code`, `key` or `unknown`. No new personal data is collected. The Machines tab's
  "Waiting for an admin" rows say "requested by «name», who has the cells … here", when, and from where, next to
  **Let it in** / **Turn it away** (the decline that already existed). `a4sx mesh peers <mesh>` prints the same
  under a pending row, plus the Machines tab's address. No mail
  tells an admin that a cell waits.
- **Cells for automation: a provisioning token (CLI 0.45.0, `AGENT_MDX_MESH_PROVISION_TOKENS`, mesh registry spec
  v0.9 §29).** An owner or admin issues a token in the mesh console (Settings › Provisioning tokens; only there, in the
  browser): it may only create cells, only in the meshes named, at most N over its life, for at most 7 days, and
  optionally only with a name prefix. A script then runs `a4sx launch --cell - --provision-token-file <file> --mesh
  <mesh name or id> --as <new cell name>` (or names the file in `A4SX_PROVISION_TOKEN_FILE`): the CLI reads the
  token from that file (yours, mode 600, outside the folder the agent starts in), creates the cell with it and
  redeems the cell's code in the same step; the rest is a normal `--cell -` start. The token never goes on a command
  line (the CLI refuses it there), is never printed or given to the agent, and the variable is taken out of the
  session's environment. `A4SX_PROVISION_TOKEN_FILE` on its own only applies to `a4sx launch --cell -`; with any
  other `--cell` form, `--new-cell` or the agent host it is ignored and dropped from the session's environment. A
  typed `--provision-token-file` without `--cell -` is refused. Every other route of a4sx refuses the token.
- **A provisioning token for one unattended cell (mesh registry spec v0.12.11 §29; until the console's form exists).**
  The same issue route takes four named fields: `preset` (`computer`, the only value), `consents` (both
  `reduced-isolation` and `any-command`), `instructors` (up to 8 of your active cells in the mesh that may instruct
  the cell besides your You cell) and `profile` (the id of one of your launch profiles). With `profile` the cell gets
  its model access from that profile; without it, a person signs in on the machine when the cell is set up (Claude
  Code's own sign-in), never from your default profile. With a preset the token creates exactly one cell, in one mesh,
  and lives at most an hour (`ttl_s` 600 … 3600, default 900). The route stays browser-only: an owner or admin of the
  mesh, signed in on the site within the last 12 hours. To issue one before the form exists, open the mesh page while
  signed in and run this in the browser's developer console (replace the mesh id and the profile id; leave `profile`
  out and the cell signs in on the machine during setup, never with your default profile). Paste only this exact
  snippet: anything else pasted into the console runs with your sign-in.

  ```js
  const s = localStorage.getItem("agent_mdx_session");
  const r = await fetch("/meshes/msh_…/provisioning-tokens", {method: "POST",
    headers: {"Authorization": `Bearer ${s}`, "Content-Type": "application/json"},
    body: JSON.stringify({label: "laptop", preset: "computer", consents: ["reduced-isolation", "any-command"],
                          profile: "<profile id>", ttl_s: 900})});
  console.log(r.status, await r.json());
  ```

  The answer shows `token` once. On the machine, the installer reads what it will set up without spending the token
  (`POST /meshes/cells/provision/preview` with `Authorization: Bearer <token>`, an empty body: `200 {mesh_id,
  preamble}`), then provisions (`POST /meshes/cells/provision` with `{mesh, name}`) and redeems the code; both answers
  carry the same `preamble` (the mesh's id and name, who set it up, preset, consents, instructors, valid until, model
  access: `host-signin` or `profile`, and the profile's name).
  A client compares the `mesh_id` of every preamble with the mesh of the key it
  redeemed and refuses to set the cell up when they differ. Who may instruct the cell is told to the agent and marked on each message by the
  client; the mesh's traffic policy decides which cells reach it, as for any cell. Change the list with `PUT
  /me/mesh/cells/<instance id>/instructors` (your session; you confirm it in the browser). A second use is refused
  (`provisioning_token_used_up`; a redeemed code: `cell_code_not_found`) and emits
  `mesh.provisioning_token.reuse_attempted`. With "Approve new cells" on, the cell waits for an admin, as every
  provisioned cell does (the provision answer says `pending: true`).
- The isolation tiers stay as above, with one exception: a cell can't run on a host set up for separate-user
  isolation (`mesh.proxy_user`) yet, because the proxy user would need the cell's key. `launch --cell` refuses
  there before a code is read (`--preflight` answers tier `none`). A cell key counts as the key pinned to exactly
  one mesh, so on a host without the sandbox or a proxy user a cell starts with reduced isolation once it was accepted
  (CLI 0.32.0: the one-time question, below; before that `--mesh-reduced-isolation` on every start). Reduced isolation still
  needs no other a4sx sign-in or key on the host, and that includes other cells' keys: the refusal names the
  `mesh unpair --cell` command for each one. `launch --cell <name> --preflight --json` answers for a stored
  cell (never for a code).
- **Reduced isolation by default after a one-time yes (CLI 0.32.0).** A cell no longer needs `--mesh-reduced-isolation` on every start:
  - The first start of a cell on a computer, in a terminal, shows a question: what the agent can read (this
    cell's key and its model access; for a router cell the provider sign-ins and keys of its workspace in plain text;
    the a4sx sign-ins and keys saved here, by name; the Claude Code login with its refresh token; every file the user
    can read), ending in `[y/N]`. Only `y`/`yes` is a yes; anything else, end of input and Ctrl-C start nothing
    (`Nothing was started; the cell «…» stays stored; …`). The question comes once the cell's model access is known
    (its mint names the router workspace), before the proxy or the agent starts; a no drops the minted model-only key
    from memory.
  - The yes is stored per cell per computer in `<state>/a4sx/cell-consent.json` (mode 600 in a 0700 dir, a private
    DACL on Windows; written through a temp file and a rename under the `cells.json.lock` lock), keyed by the cell's
    server and instance id. A record holds the question's text id, the sha256 of each saved sign-in or key it was
    given for (never a key, a path in clear or a workspace name), the hash of the router workspace (or of none; not
    known yet after a start on the Claude Code login, which mints nothing), the fingerprint over all three, and `q`: the
    question's name, the number of its meaning, the hashes of its wording and of its variable part (the sign-in folder,
    the name of a key's reference), and a checksum. It asks
    again when that list changes: a sign-in or key saved here or removed, another router workspace or
    none any more (compared once the mint has answered; a start on the Claude Code login, which mints nothing for the session, asks the server the same way and drops the key it gets, so the question never leaves out the router workspace; when that can't be told, the question names it generically, and the yes covers none until a workspace is known, which asks again), or when the question asks for something else than the one that was answered: each question has a number for its meaning, stored with the yes, and a corrected wording keeps the number. A store that isn't a
    private regular file of yours, or a record whose fingerprint doesn't match, counts as no yes. `mesh cell forget` removes the cell's record.
  - Every later start prints one line instead of the long warnings: `Reduced isolation for «<cell>»: the agent runs
    as you on this computer and can read …`.
  - Without a terminal (scripts, the VS Code wrapper), with `--yes`, or inside any a4sx harness session
    (`A4SX_HARNESS` / `A4SX_MESH_SESSION`), nothing is asked and nothing is stored: a stored cell needs the stored yes
    or the old flag, else it is refused (`«<cell>» didn't start: … No key was sent and nothing was stored.`)
    before any call. A new cell (a code or a claim) can't have a yes yet: without a terminal only the old flag starts
    it, and the up-front block below names it. A stored yes that no longer covers the router workspace the mint
    named stops such a start with its own line (the key was used for the mint, so it doesn't say "no key was sent").
  - `--mesh-reduced-isolation` keeps working forever (a frozen identifier): consent for that start only, never
    stored, with the long warnings as before. The waivers tied to it (a4sx folders other accounts can read on
    Windows, a start folder that contains them) stay tied to the typed flag: a stored yes never widens them.
    Commands a4sx prints repeat the flag only when it was typed.
  - `--mesh-isolated`: start only where the agent can't read the cell's key, never with reduced isolation. Today
    that refuses on every computer (`«<cell>» didn't start: you asked for --mesh-isolated, …(<why>)…`, with the
    platform's reason), before any code is read, claim started or call made, also together with the old flag.
    Where the sandbox tier runs one day, it starts there.
  - Throwaway test hosts: `a4sx host test-pass [--hours N | --off | --status]` (made only by you, in a terminal
    outside any agent session, by typing the host's name) answers new cells' question, and a stored yes's re-ask
    after the saved sign-ins or keys changed, for 1 to 72 hours (default 24), without storing a yes. It is kept in
    `<state>/a4sx/host-test-pass.json` (mode 600, hashes only). It is bound to this host (machine id and host
    name), your user and the a4sx sign-in here. Another host, user or sign-in, or a non-cell sign-in or key saved
    since, ends it for good. On macOS without a fixed HostName (`scutil --set HostName`), the host name follows the
    network, and a change ends the pass.
  - The cell can't accept it for itself: the CLI never asks or stores inside a harness session (`A4SX_HARNESS` /
    `A4SX_MESH_SESSION`, and on Linux a harness's `--settings` layer up the parent chain, which `env -u` doesn't
    hide), `launch` is refused inside a mesh session anyway, and the cell's settings layer denies `Edit` on the store
    (also before it exists); tier (a)'s sandbox also denies writing it. In reduced isolation
    the agent runs as you, so these are speed bumps like the other deny rules, not a boundary: what it could reach
    with a forged yes it can already read.
  - `launch --cell <name> --preflight --json` adds `consent: "needed" | "unknown_until_launch"` for a reduced-tier cell (the router part is compared only at launch, so a yes is never reported as covering it);
    `needs_flag` stays as before for VS Code 0.8.x, which keeps passing the flag.
- The proxy registers the cell by its instance id (`--mesh-cell`, which the launcher passes). A cell already
  running under another session key answers `cell_in_use`: remove it and create a new cell.
- An old host key, under the flag: the session starts without mesh mode, and the proxy says why in its
  `proxy.stderr.log` (and to the session, if it is already connected). `a4sx mesh peers <mesh>` and `--preflight` show the same pointer,
  and so do `mesh pair` and `mesh pair --pinned` if the server answers them that way: "Sessions now start from
  a cell. Create one in the mesh console or with `a4sx mesh cell create <mesh> <name>`, then start it with
  `a4sx launch --cell -`." With the flag off, nothing changes for them.

**Cells claimed in the browser (CLI 0.19.0, v0.3 §20).** With the server's `AGENT_MDX_MESH_CELL_CLAIM` flag, a
cell can also start from the terminal, Tailscale-style: you choose in the browser what happens to it.

```sh
a4sx launch --cell                        # the default cell; else the only one stored; else claim a new one
a4sx launch --new-cell [--as <name>]      # always claim a new cell (--as proposes its name; default: two random words)
a4sx mesh cells [--json] [--refresh]      # this host's cells: mesh or standalone, status, * = the default
a4sx mesh cell default <name> [--mesh <mesh id>|standalone]
a4sx mesh cell forget <name> [--mesh <mesh id>|standalone]   # local only: revoke it in the console
```

- A claim needs no sign-in on the host. The CLI prints the link (and opens it unless `--no-browser`) and
  "Enter this code on the page: XXXX-XXXX". In the browser, signed in, you type that code and choose: add the
  cell to one of your meshes, create a new mesh with it, or keep it standalone. The CLI waits (the claim lives
  10 minutes) with a poll secret it keeps in memory only, never in argv, a file, the environment or a log.
- In a terminal window that shows all of it at once (usually 80 columns and 30 rows), the CLI also draws the link as a
  QR code: "Scan this with your phone, or open the link:". It holds exactly the printed link, never the code you type.
  It isn't drawn with `--json`, with `NO_COLOR` set, when the output isn't a terminal, or by `a4sx cell attach`.
- The approved key stays in the CLI's memory until you confirm. The CLI shows where the cell landed (the mesh, or
  standalone) and which account approved it, then asks "Start this cell? [y/N]" ("Keep this cell on this host?"
  for a standalone cell). Only a yes, or `--yes`, stores the key (like a `--cell -` key; a standalone cell's at
  `<key root>/cells/standalone/<name>.key`), adds the cell to the host's list and makes it the default if none is
  set; storing and listing succeed together or not at all (a failure or Ctrl-C in between removes that key file and
  its sidecar). No, end of input or Ctrl-C at the question: nothing is stored, and the CLI revokes the new key with the key
  itself (`POST /meshes/cells/self/revoke`), which removes the cell, and says whether the server confirmed it (if
  not: remove the cell in the console). Without a terminal a claim needs `--yes`, and is refused before anything
  is sent otherwise. Declined in the browser, expired, or Ctrl-C while waiting: nothing is stored either, and the
  exit code is non-zero.
- A standalone cell reaches nothing until you add it to a mesh in the console (Manage this mesh → Machines, "Add to mesh"). Its next
  `launch --cell <name>` (or `mesh cells --refresh`) asks the server for that cell's own entry (`GET
  /me/mesh/cells`, with the cell's key), and moves the key to `<key root>/cells/<mesh id>/<name>.key` once the
  entry names a mesh.
- One rule for where a cell's calls go: the base saved in its key's sidecar. If this CLI now talks to another
  server (`--base`, `A4SX_BASE`), the cell isn't started and `--refresh` doesn't ask: its key is never sent
  elsewhere.
- Which server mesh, cell and claim commands talk to (CLI 0.19.1), in the order `login` uses: `A4SX_BASE`
  (or legacy `AGENT_MDX_BASE`), else the server you signed in to, else the apex.
  (Before, a saved sign-in won over the env var.) A bare `launch --cell` picks only among the cells of that
  server; with none, it claims a new one there. Your saved sign-in is sent only to the server it came from: a
  command that needs it on another server refuses with "You're signed in to <server>, not <other server>. Run
  `a4sx login --base <other server>` first." (`A4SX_SESSION` is used as given). A mesh pairing key or a key
  pinned to a mesh goes only to the server its sidecar names, too.
- CLI 0.19.2: a bare `launch --cell` with no cell for this server but cells for other servers claims nothing. It
  lists each stored cell (name, mesh or standalone, server) with the exact command that starts it
  (`A4SX_BASE=<its server> a4sx launch --cell <name>`) and exits non-zero; `--new-cell` claims a new one here.
  A server with meshes switched off answers "Meshes aren't switched on at <server>." instead of a raw 404/405.
  When only reduced isolation can run on the host (no sandbox in this release; separate-user isolation isn't
  available for cells), every `launch --cell` checks consent first, before any code is read, claim started or key
  stored (CLI 0.32.0, above): a stored yes for this cell and its current list, or a terminal
  where the one-time question can be asked once the cell's model access is known, or `--mesh-reduced-isolation`
  for this start only. A stored cell with none of these (no terminal, `--yes`, inside a harness) gets the
  "didn't start" refusal. A new cell (a code or a claim) without a terminal and without the flag gets the older
  up-front block, which lists the a4sx sign-ins or keys saved on the host the agent could read and the model access:
  with neither `--local-login` (or `mesh cell local-login <name> on`), a reasoning upstream of its own,
  `ANTHROPIC_API_KEY` nor a saved sign-in, one call with no credential asks the server whether it offers cells model
  access; when it doesn't (the route is unknown, 404/405), the block says the cell would run on the host's Claude
  Code login, and it names `a4sx launch … --mesh-reduced-isolation`, the only way such a start can accept it. With
  the flag or a yes nothing more is asked up front: since CLI 0.26.5 no model access from the server means the
  host's Claude Code sign-in (below).
- The host's cell list is `<state>/a4sx/cells.json` (mode 600, written through a temp file and a rename, under a
  lock on `cells.json.lock`): name, instance id, mesh id or null, base, the key's path below the key root, created,
  and the default as the whole record `{base, mesh_id, name, instance_id}`. It never holds a key. The stored keys
  stay the truth: every read adds a stored cell the list lacks (so cells stored by older CLIs are migrated on the
  first read) and drops an entry whose key is gone (`mesh unpair --cell`, `mesh cell forget`). Two key files that
  name the same instance id are flagged (one of them wasn't stored by the CLI): neither becomes or stays the
  default, and a bare `launch --cell` refuses until one is forgotten.
- Several cells on one host each run as their own session with their own key. In reduced isolation the other
  cells' keys still block a start, as above.

**A cell on the host's own Claude Code sign-in.** Not everyone who wants a mesh has a paid
workspace with a router set up. A cell then runs on whatever Claude Code login the host already has (the
person's Claude subscription, as a plain `claude` uses it): no router, no `base_url`, no a4sx key.

```sh
a4sx launch --cell <name> --local-login      # this start: Claude Code's own sign-in
a4sx launch --new-cell --local-login         # a new cell, same
a4sx mesh cell local-login <name> on|off     # every start of that stored cell (local; `mesh cells` shows it)
a4sx launch --local-login                    # works for a plain launch and `--mesh` sessions too
a4sx profile --set local_login=true          # every start with your default profile (this host only)
```

- **`local_login` in launch profiles (CLI 0.37.0).** `a4sx profile [--name <id>] --set
  local_login=true|false` is kept in `launch-profiles.json` next to the local config (`profiles.<name>.local_login`;
  CLI 0.38.1: `profile --config PATH` and `profiles --config PATH` use the file next to PATH, the one
  `launch --config PATH` reads, and a write keeps keys this CLI doesn't know), never on
  the server and never in `config.json` (older CLIs refuse unknown keys there; none of them reads this file); empty
  removes it. Precedence, highest first: `--local-login` > `mesh cell local-login <name> on|off` (an explicit `off`
  is now kept in `cells.json` as `local_login_off`) > the local profile (`--profile <id>`'s, else your default profile's: the server's default ★ when you're
  signed in, else «default»; `--mesh`/`--cell` starts read «default») >
  the built-in default profile. Levels 1–3 are explicit: a cell then mints nothing, and separate-user isolation
  accepts them as it accepts `--local-login`. `launch --explain` prints `local_login = … [source]`.
- **Server profiles can't set it.** A server profile, a cell's mint answer or a preset carrying `local_login` is
  ignored (only `PROFILE_FIELDS` are copied from them), so no server can switch a host onto (or off) the person's own
  Claude login.
- **The built-in default profile «default»** (`local_login=true`, never written anywhere) applies only where nothing
  else is set up. It is the default the launch already had there, and since 0.37.0 also a fresh install: `a4sx
  launch` with no a4sx sign-in starts on Claude Code's own sign-in instead of asking for an a4sx sign-in (signed in
  with no launch profile, the first-run setup runs as before). It never outranks a server profile, a router, a `base_url`, a
  reasoning upstream, `--upstream`, `--profile`, `--a4sx-session`, another harness, a provider of your own in the shell (`ANTHROPIC_API_KEY`,
  `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_USE_BEDROCK`/`_VERTEX`), or a profile the server assigned a
  cell. `local_login=false` in the local «default» turns it off. `a4sx profiles` lists it as `(built-in)`.
- **Harness default for model and effort (CLI 0.48.0).** The built-in default profile sets no model and no effort: a fresh install's plain `a4sx launch` passes no
  `--model`, no `--effort` and no `CLAUDE_CODE_EFFORT_LEVEL`, so Claude Code picks both from its own settings (as a
  plain `claude` would). Any profile can say the same: `a4sx profile [--name <id>] --set model=harness-default`
  stores a blank model (what a blank model always meant), `--set effort=low|medium|high|xhigh|max|auto` stores the
  effort as the profile's env `CLAUDE_CODE_EFFORT_LEVEL` (allow-listed, so older CLIs read it too) and
  `--set effort=harness-default` removes it. An `--effort` in the profile's launch flags still wins; `profile --set
  effort=…` says so. Nothing new is stored on the server. The web editor (Account › Workspace & advanced › Launch
  profiles, also linked from the `/meshes` console) offers "Harness default" for both. `launch --explain` prints
  `model: harness default …` / `effort: harness default …`, or `effort = <level> [source]`. A host's
  `A4SX_DEFAULT_MODEL` still applies where the profile has no model, as before, and a
  server preset may still set an effort for a profile that sets none (none does today; `launch --explain` shows it,
  and `--env-null CLAUDE_CODE_EFFORT_LEVEL` keeps presets out). Type `harness-default` only on CLI 0.48.0 or later:
  an older CLI stores it as a literal model id.
- **Inconsistent profiles are refused**, with what, why and the fix: `local_login=true` with `base_url`/`use_router`
  in the same `profile --set`, or against the server profile of that name (the refusal names the clearing command);
  a start whose local profile says `local_login=true` with `--upstream`, the router flag, or a reasoning upstream in
  the local config. `profile --copy` doesn't carry `local_login`.
- **A `launch-profiles.json` this CLI can't use** (broken, or written by a newer CLI) never stops a start: `launch`,
  `profile` and `profiles` ignore it with one note (what, why, the fix: move it aside), and a4sx never overwrites it.
- `a4sx agent-host` starts its cells with `a4sx launch --cell`, and cell starts read the local «default» (or their
  `--profile`'s), so `a4sx profile --name default --set local_login=true` applies to them too.

- Which model access a cell gets, in order: `--local-login` or `mesh cell local-login <name> on`; else a reasoning
  upstream of the launch's own (`reasoning.upstream` / `.kind`, `A4SX_REASONING_*`); else the cell's launch
  profile and the router (the mint, `POST /meshes/cells/self/router-token`). Where the account has no router
  (`402 router_needs_paid_workspace`), or the server doesn't offer cells model access (404/405) or its router isn't
  open yet (`503 router_not_yet_available`) and there is no a4sx sign-in (sandbox tier) or `ANTHROPIC_API_KEY`
  (reduced tier) to use instead, or the account has no launch profile, the cell runs on Claude Code's own sign-in
  and the launch says so in one line. That is the default, not a fallback, and only where the server answered (or
  there is no a4sx sign-in at all): a launch profile read that fails (an error answer, no answer, a 401) refuses
  with the reason and offers `--local-login`, and an unknown `--profile NAME` is refused by name.
- **Also in reduced isolation (CLI 0.26.5).** In reduced isolation the agent's shell isn't
  sandboxed. In this release that is every cell: the sandbox tier isn't offered yet (`MESH_SANDBOX_CANARY = None`),
  so Linux cells run in reduced isolation too, as every Windows and macOS cell does. The shell can read your Claude Code
  login, including its refresh token, whether the cell uses it or not, and a message from a mesh peer could steer
  the agent into sending it out. Until 0.26.5 the own sign-in was never the default there, so every new user's
  first cell was refused with the `--local-login` command. Now it is the default there too: such a start needs the
  person's consent to reduced isolation anyway (since CLI 0.32.0 the one-time yes, or `--mesh-reduced-isolation` for
  that start; the person accepts that the agent runs as them), and every start on it prints the warning that the
  shell can read the login. A new cell started without a terminal and without the flag gets the up-front block: it
  says the cell would run on the login when the server's probe finds no model access for cells, and it names the
  login file when the cell is set to run on it (`--local-login`, `mesh cell local-login <name> on`). It can't know about a 402 or a missing
  launch profile, which only the start finds out. Separate-user isolation still needs `--local-login`.
- **Router model access in reduced isolation (CLI 0.27.1).** The cell's model-only
  key also reads its workspace's routing table and the provider sign-ins and keys that table names, in plain text,
  and the agent can read the key. So a `--cell` start that keeps no sign-ins warns with
  `MESH_TEXT_CELL_REDUCED_NO_KEEP_WARNING` instead of the plain `--mesh` text (`MESH_TEXT_REDUCED_WARNING`, whose
  "It can't act outside" stays true for `mesh pair --pinned`), and a cell that takes the router in the reduced tier
  prints `MESH_TEXT_CELL_REDUCED_ROUTER` once, right after its model-access line (`_cell_router_line`).
- **Explicit flags win; the default never switches servers silently.** `--a4sx-router` never falls back to the own
  sign-in: without a sign-in it says that the router needs one. With `--upstream`, a cell that gets no model access
  from the server sends its model traffic to that upstream through the reasoning-proxy, with `ANTHROPIC_API_KEY`
  (or the local config's `reasoning.key_ref`, or the key saved with `launch --set-api-key`), and says so in one
  line. This also applies when an a4sx sign-in is saved. With no key for it, the start is refused, and the
  refusal names both fixes, with what the start does without `--upstream`, decided as the launch decides it (the
  Claude Code sign-in, or with an a4sx sign-in saved and no 402 the account's launch profile). A cell set to `mesh cell local-login <name> on` refuses `--upstream` and the router
  flag, as `--local-login` does, and names `mesh cell local-login <name> off`. `--profile NAME` is refused on a
  start that would run on the own sign-in, and on an `--upstream` start without an a4sx sign-in (there is no
  launch profile to read). Each refusal says why. Where an a4sx sign-in would make the profile apply (the
  server gives cells no model access), the refusal names `a4sx login` too. The up-front reduced-isolation block
  repeats `--upstream`, `--local-login`, the router flag, `--profile` and `--explain` in the command it names
  (CLI 0.27.0).
- A router that is set up but doesn't answer is never swapped for something else: when none of the routers the
  mint names passes its health check, the start is refused with the exact `--local-login` command and the
  `mesh cell local-login` command that makes it permanent. Other mint failures (`409`, no answer, a malformed
  answer, a `5xx`) name the same commands. Once a cell runs on the router, a `502`/`503`/`504` from it reaches
  Claude Code with the router's own message and the same hint (from the reasoning-proxy).
- How: the harness gets no `ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` (exported ones are
  dropped, and the launch names them) and no reasoning-proxy runs. The overlay `CLAUDE_CONFIG_DIR` holds no login
  of its own, so the launch sets `CLAUDE_SECURESTORAGE_CONFIG_DIR` to your real Claude config dir: Claude Code reads
  and refreshes the same login there (checked with Claude Code 2.1.318). Exported `CLAUDE_CODE_OAUTH_TOKEN`,
  `CLAUDE_CODE_USE_BEDROCK` / `_VERTEX` / `_FOUNDRY` and the Bedrock / Vertex / Foundry base URLs and keys are dropped
  too (and named); `apiKeyHelper` or `env.ANTHROPIC_*` in your Claude `settings.json` or the project's `.claude/settings.json` /
  `.claude/settings.local.json` get a warning, since Claude
  Code would use them instead of the sign-in. Every overlay launch's settings layer denies reading that
  `.credentials.json` (and `~/.claude/.credentials.json`) with a Read rule, and in the sandbox tier also with the
  sandbox's `denyRead`; without a sandbox only the Read rule applies, so the agent's shell can still read it (see
  above). Claude Code's own process reads it.
- Before the session starts, `claude auth status` runs with the cell's environment (never against your real
  config dir). Not signed in (CLI 0.26.5): the session starts anyway and the launch says "run /login in it". Claude
  Code writes the login of that `/login` to `CLAUDE_SECURESTORAGE_CONFIG_DIR/.credentials.json` (checked with Claude
  Code 2.1.322), that is your real `~/.claude/.credentials.json`, never the overlay. So the next start of the cell,
  and a plain `claude` on the host, use it. A `/login` in a cell that already runs on the host's login replaces
  that login for the host, as a `/login` in a plain `claude` does. The settings layer also denies the Read tool the
  overlay's own `.credentials.json` (where a `/login` in a session on the reasoning-proxy, or in an older Claude
  Code, would land); in such a session the proxy's `ANTHROPIC_AUTH_TOKEN` takes precedence over that login. A
  Claude account login (`claudeAiOauth` in the login file) is there but can't be used from the overlay (a Claude
  Code too old for `CLAUDE_SECURESTORAGE_CONFIG_DIR`, or an expired login): it refuses with `claude update` and
  `claude auth login`.
  Signed in with a Console API key (`primaryApiKey`): that isn't shared with cells; the refusal names
  `claude auth login` or `reasoning.kind anthropic` with `reasoning.key_ref env:ANTHROPIC_API_KEY`. When the status
  can't be read, the launch goes on and Claude Code asks for a sign-in itself.
- Windows uses the bundled `claude.exe` and its login `%USERPROFILE%\.claude\.credentials.json` the same way. A
  Windows cell always runs in reduced isolation, so every start on the login prints the warning above.
- macOS (CLI 0.30.0) keeps the Claude Code login in the login keychain, as the generic password of the service
  `Claude Code-credentials` (with `-` and 8 hex characters after it when `CLAUDE_SECURESTORAGE_CONFIG_DIR`, or
  without it `CLAUDE_CONFIG_DIR`, names a dir). The launch
  sets `CLAUDE_SECURESTORAGE_CONFIG_DIR` so that the cell's Claude Code uses that very item: your own value if you
  set one, else your `CLAUDE_CONFIG_DIR`, else empty (the default item; checked with Claude Code 2.1.322's macOS
  build). A `/login` in the cell saves the login there too, as a plain `claude` would. a4sx never reads the item's
  secret: whether you are signed in comes from `claude auth status`, and when that says no, a4sx asks `security
  find-generic-password -s <service>` (attributes only, no `-w`) whether the item is there, to tell a Claude Code
  too old to share it from no login at all. No Read rule can cover a keychain item: the agent's shell runs as you
  and can read the login with `security find-generic-password -w`, the command Claude Code itself reads it with,
  and every start on it says so. Over SSH the login keychain may be locked; unlock it first (`security
  unlock-keychain`), or Claude Code can't read the login either (when `security` can't answer, the start says that
  instead of "not signed in"). In a desktop session a locked keychain can make that existence check show the
  macOS unlock dialog for the login keychain; nothing is read even if you unlock it, and when nobody answers the
  check gives up after 10 s and counts as "can't tell".
- `mesh cell local-login` is kept in `cells.json` as a top-level `local_login` list of instance ids, so a rename or
  a move into a mesh keeps it. The settings layer denies the agent's file tools reading and writing that file (both
  the `/<path>` and `/<path>/**` rule forms; before, only `/<path>/**` was emitted, which doesn't match a file), and
  in the sandbox tier its sandboxed commands too; in reduced isolation nothing stops the agent's shell.
- Inside a cell, commands that need your a4sx sign-in refuse with one message. For a read-only or own-library
  command it names the exact command to run in a normal terminal outside the cell (key, token, secret, code and
  password values, `--env` / `--header` / `--set` values and passwords in URLs shown as `<…>`); a command that
  changes sign-ins, keys, flows, policies or settings is never echoed: the person runs it themselves. `a4sx docs
  [topic]` (launch, mesh, router, library, connect) prints where the docs are.

**A cell that takes mesh messages without asking, at every start (CLI 0.59.120).** The same as
`--auto-allow-ipc-messages`, set once for one stored cell. It changes no default.

```sh
a4sx mesh cell auto-allow <name> on|off|unset   # every start of that stored cell (local; `mesh cells` shows it)
a4sx mesh cell auto-allow <name>                # show it
a4sx launch --cell <name> --no-auto-allow-ipc-messages   # this start: ask before each message
```

- Precedence, highest first: `--auto-allow-ipc-messages` or `--no-auto-allow-ipc-messages` > `mesh cell auto-allow
  <name> on|off` > `config ipc.auto_allow_messages` > the default (CLI 0.59.122, below). `unset` removes the cell's own
  setting. It is kept in
  `cells.json` by the cell's instance id (`auto_allow_ipc`, `auto_allow_ipc_off`), so the resume command and every
  other start of the cell use it. `launch --explain` prints `auto_allow_ipc_messages = … [source]`. Inside a cell's session, a4sx refuses them when `self_guard` is on. When it's off, a cell may run `config set` (which counts for every cell on this computer without a setting of its own, as long as no other cell here has `self_guard` on), and `mesh cell auto-allow` for itself — though in a sandboxed session `cells.json` stays write-protected, so `mesh cell auto-allow` still requires a normal terminal (or reduced isolation).
- A start under the agent host (or `--hold-for-approval`) still holds each message: a cell's `on` doesn't apply there.
- In a mesh that works with grants, a cell with this setting counts as unattended: another person's cell can message
  it only with a grant that names it.
- If Claude Code works without asking in this cell, a peer's message can then lead to tool calls without a prompt. It
  often does when no permission mode is set. Use it only with peers you trust.
- The setting stays on this computer: it doesn't travel with the cell to another machine, and a cell that someone
  else (another OS account) started here has its own setting.

**A cell that runs with permission prompts skipped takes routed messages by default (CLI 0.59.122).** A
`--mesh` or `--cell` start of a Claude Code cell that starts with permission prompts skipped
(`--dangerously-skip-permissions`, or `bypassPermissions` as its permission mode) now takes the mesh messages the mesh's
rules route without asking you first. Before, its Claude Code held each one for your approval. A cell with permission
prompts on is unchanged, and Grok, Codex and agy cells already worked this way.

- With permission prompts skipped, a delivered message can lead to tool calls without a prompt. The mesh's rules are
  the control: the policy or preset (`a4sx mesh policy <mesh> --effective`), grants and pairs (`a4sx mesh permit …
  --none`), and local denies (`a4sx mesh deny A B`). Under `open`, every member's cells reach such a cell; in a mesh
  that works with grants, another person's cell reaches it only with a grant that names it. Your own cells always
  reach it, so anything one of them passes on arrives without a prompt.
- To be asked before each message: `a4sx mesh cell auto-allow <name> off` (one cell, every start),
  `--no-auto-allow-ipc-messages` (one start), or `a4sx config set ipc.auto_allow_messages false` (every cell on this
  computer that has no setting of its own). `a4sx config set ipc.auto_allow_messages default` removes the key: back to
  the default. Inside a cell's session, a4sx refuses them when `self_guard` is on. When it's off, a cell may run `config set` (which counts for every cell on this computer without a setting of its own, as long as no other cell here has `self_guard` on), and `mesh cell auto-allow` for itself — though in a sandboxed session `cells.json` stays write-protected, so `mesh cell auto-allow` still requires a normal terminal (or reduced isolation).
- Still held, as before: a start under the agent host or with `--hold-for-approval`; a `crossSessionInbound: hold` in
  a repo's `.claude/settings.json` or your organization's managed settings. A `crossSessionInbound: hold` in your own
  Claude Code settings also still wins over the default; `--auto-allow-ipc-messages` or
  `a4sx mesh cell auto-allow <name> on` beat it. A start without a terminal or with `-p` takes routed messages by
  default too.
- The write-ask hook (writes outside the cell's folder ask first) is off by default; `a4sx config set
  ipc.auto_allow_writes_outside_cwd false` turns it on for cells that take messages without asking. The cell reports
  `auto_allow_ipc: true` to the registry (spec §26.7 defines it by effect; nothing changes on the wire). The first such
  start with a terminal on a computer prints a notice once.
- `ipc_proxy run --config` files: the Python proxy no longer reads `trust_remote_bypass` (it logs that it ignores it),
  and neither does the Go proxy.

**A cell's launch profile (CLI 0.27.0).** A cell always starts with the launch profile set for it (its
next start; a running cell keeps its current one), or follows your default profile.

```sh
a4sx mesh cell profile <cell> <profile>   # set it for every start (profile id or name), with your sign-in
a4sx mesh cell profile <cell> --clear     # follow your default launch profile at each start
a4sx launch --cell <cell> --profile <p>   # asks: "Set the launch profile of the cell «<cell>» to «<p>» for every start?"
a4sx launch --cell <cell> --explain       # the profile and where it comes from, X-Fleet-Operator, router, route
```

- `mesh cell profile` works from any host you are signed in on: a cell not stored on this host is found by its
  name in your account (`--mesh` when several share it).
- `launch --cell <cell> --profile <p>`: when the cell already starts with `<p>`, the launch just goes on. Otherwise,
  on a terminal with your sign-in, it asks; yes sets it and this start uses it, no starts with the current profile
  and says so, and Ctrl-C stops with nothing started or changed. Without a terminal, or where the start uses no
  sign-in, it refuses and names the `mesh cell profile` command. With your sign-in this is decided before the
  cell's model key is renewed; without one the key is renewed to find out, and the refusal says so (a copy of the
  cell running elsewhere reconnects by itself). `--profile` is never ignored silently.
- The model: with the router, Claude Code's `--model` is the model the cell's route serves, from your billing
  workspace's own routing table (never another workspace's), so its context window and compaction match what is
  served. One line says so when the profile names another model, or when `--model` (or the local config) asks for
  another. When the server doesn't say which model the route serves, the launch is as before.
- `--explain` reads this with your sign-in from the server and mints nothing.

**Cells and profiles for scripts and the VS Code extension (CLI 0.25.0).** Run outside any mesh session (they
need your sign-in); every `--json` answer is `{"v": 1, …}`, and every `--json` refusal is
`{"v": 1, "error": {"code", "message"}}` with a non-zero exit. New fields may be added within `"v": 1`.

```sh
a4sx mesh cells --json                    # {"v":1,"default","cells":[{name, mesh_id, mesh_name, instance_id, profile,
                                          #   local{state: stored|running, pid,
                                          #     0.59.8: consent: accepted|needed|not_needed},
                                          #   registry{state: reserved|active|revoked|unknown},
                                          #   path (null for now), mesh_policy (open|own|closed|null), tags (0.28.0: yours),
                                          #   0.27.0: launch_profile, profile_source (assigned|default|fallback|null),
                                          #   operator, router, route_model, route_effort, 0.28.0: policy}]}
a4sx mesh peers <mesh> --json             # {"v":1,"mesh_id","peers":[{instance_id, name, aid, tier, state, own, tags,
                                          #   0.28.0: tag_count?, presence?, access?, blocked_by?, local_allow?}]}
a4sx profiles --json                      # {"v":1,"default","profiles":[{id, harness, model, base_url, operator,
                                          #   header_names, flags, env_keys, used_by_cells}],
                                          #   "local_profiles":[{id, local_login, on_server}]}: header NAMES only
a4sx profile --copy SRC --name DST [--set k=v …] [--header K=V …] [--flag F …] [--force]
a4sx mesh cell rename OLD NEW [--mesh <mesh id>]
a4sx mesh cell stop <name> [--mesh <mesh id>]
```

**Who can reach whom, and tags (CLI 0.28.0).** Read-only views of the mesh's access
(spec mesh-registry v0.6 §25, v0.7 §26.11–§26.14), and tags on cells for the access rules that come later. Nothing
here changes what a proxy enforces: the mesh's policy and each computer's allows and denies still decide.

```sh
a4sx mesh policy <mesh> --effective [--json]            # each cell's reach by the policy, then this computer's
                                                        #   allows and denies for the mesh
a4sx mesh policy <mesh> --show-matrix [--cell C] [--json] # who can message whom (members: their own cells' rows and
                                                        #   columns) + the allows the cells' computers report
a4sx mesh policy <mesh> --explain FROM TO [--cap reply] # allowed or blocked, the rule that decides, or offline
a4sx mesh peers <mesh> [--cell C]                       # gains a state column: allowed / blocked (…) / offline
a4sx mesh tag <cell> [+tag:NAME | -tag:NAME …] [--mesh <mesh>] [--json]
```

- These read with your sign-in and work inside a cell too. `mesh tag` shows a cell's tags (the values to an admin
  or the cell's own member, else how many); `-tag:NAME` removes at once, `+tag:NAME` opens a confirmation page in
  your browser (removals go first, as their own request). Only a mesh's admins and owner tag cells; adding a tag is
  refused inside an agent harness before anything is sent (removing works there).
- `--json`: `mesh cells` rows carry `tags` (your own cells: the values) and `policy` (`{basis, policy_rev,
  can_talk_to, reachable_from, url}`, null for a standalone cell, another server's cell, or signed out); `mesh
  peers` rows carry the `tags` the server shows you (else `[]` and `tag_count`), `presence`, and, seen from one of
  your cells, `access` (`allowed` · `blocked` · `unknown`) and `blocked_by` (`no_rule` · `local_deny`; for a member,
  only between two of their own cells). `mesh policy --effective --json` is `{"v":1,"effective",…,"local":[…]}`:
  this computer's entries name peers by instance id, never a key, a path or a note.
- The server's views and the reported local allows need its access-control switches; an older server gets one
  explaining line instead.

**Access rules: permits, groups, blocks (CLI 0.29.0).** A mesh can switch from its preset
to access rules (spec mesh-registry v0.7 §26): one document per mesh of permits (`grants`), blocks (`deny`), named
groups of cells and tests, compiled by the server into signed rules that BOTH proxies of every pair enforce. Under
access rules the allows on each computer add nothing (a deny there still blocks); cells of other people that run
unattended (skipped permission prompts or auto-allowed messages) are reached only by a permit that names them.

**Preset and per-pair settings (CLI 0.31.0).** The preset (`open`, `own`, `closed`) sets the default for every
pair of cells, also cells that join later. A pair an admin sets (in the console's matrix or with `mesh permit`) keeps
its setting when the preset changes, until it is set back to the default or the mesh is reset:

```sh
a4sx mesh policy <mesh>                                 # the preset, and how many pairs an admin set
a4sx mesh policy <mesh> --preset own                    # change the defaults only (wider: confirmed in the browser)
a4sx mesh permit <mesh> A B --both | --one-way | --none | --default   # one pair: both ways, A → B only, no traffic,
                                                        # or back to the preset's default
a4sx mesh policy <mesh> --reset [--yes]                 # every pair back to the defaults (asks, naming the count)
a4sx mesh policy <mesh> --show-matrix                   # each pair marked [default] or [set by admin]
```

While the mesh uses access rules, cells with an a4sx older than the rules support stay offline in it (the CLI says how
many). A reset or setting the last pair back to the default keeps the access rules, so it doesn't bring them back:
update a4sx on their computers, or switch the mesh back to a plain preset (`a4sx mesh policy <mesh> --mode preset
--preset <preset>`, confirmed in the browser). Removing a block or adding a permit opens access, so it is confirmed in
the browser.

```sh
a4sx mesh policy <mesh>                                 # the preset (one reading in every mode)
a4sx mesh policy <mesh> --mode grants                   # switch to access rules (browser; nothing gains access)
a4sx mesh policy <mesh> --mode preset --preset closed   # back to a preset (browser; type the mesh name)
a4sx mesh permit <mesh> FROM TO [--both] [--no-replies] [--remove] [--block | --unblock]
a4sx mesh group <mesh> [list] | show NAME | create NAME [CELL…] | add NAME CELL… | remove NAME CELL… | delete NAME
a4sx mesh policy <mesh> --export [--out FILE]           # the document with its version
a4sx mesh policy <mesh> --test [--file FILE]            # validate, run the tests, gains and losses; saves nothing
a4sx mesh policy <mesh> --file FILE [--if-version N] [--yes]
a4sx mesh policy <mesh> --versions | --rollback N
a4sx mesh policy <mesh> --import-flows [--out FILE]     # a draft from this computer's allows and denies (not sent)
a4sx mesh policy <mesh> --loosen-by owner|admins        # owner only: who may confirm changes that open up access
```

- FROM / TO: a cell (`ins_…` or a name), `group:NAME`, `tag:NAME`, `user:HANDLE` or `*`. A permit lets the receiver
  answer by default (`--no-replies` turns that off); replies stay inside one conversation and are capped at both
  ends.
- Anything that opens access (a permit, an unblock, adding a cell to a group a permit names, a rollback to more
  access, every mode switch) is confirmed in your browser; anything that only takes access away applies at once
  and every cell follows within a minute. Only the mesh's admins and owner change the rules; the owner can reserve
  opening access to themselves (`--loosen-by owner`, or in the console): an admin's change then waits as a proposal
  the owner reviews from their notice.
- Every write is refused inside an agent harness before anything is sent; reads (`--export`, `--test`,
  `--show-matrix`, `--explain`) work there. Group and permit commands read the current rules, change them and save
  with that version, retrying once if someone else saved meanwhile.
- `a4sx mesh allow` in a mesh with access rules is refused with the `mesh permit` command to ask an admin for;
  `a4sx mesh deny` keeps working.

- `mesh cells --json`: `local` comes from the island registry of running proxies (the proxy started for the cell,
  `--mesh-cell <instance id>`); `pid` is the cell's `a4sx launch`, the proxy's parent, once its command line shows
  a launch of a cell by you (else null). `registry`, `profile` (the launch profile id the cell's next start uses),
  `mesh_name` and `mesh_policy` come from the server with your sign-in; without one, offline, or for a cell of
  another server, `registry.state` is `unknown` and the local cells are still listed. A pending cell (waiting for
  an admin) is `reserved`; a stored cell the server no longer lists is `revoked`.
- `mesh cells --json`, `local.consent` (CLI 0.59.8): whether this computer still needs your OK for reduced
  isolation (the one-time question of `a4sx launch --cell <name>`) before the cell can start here without a
  terminal (VS Code's agent host, a script), by the same check such a start makes before anything is sent:
  `not_needed` (the cell doesn't run with reduced isolation here: the sandbox or a proxy user), `accepted` (a yes
  stored on this computer covers the a4sx sign-ins and keys saved here now), `needed` (none, or one given for another
  list or question text, edited by hand, or in a store a4sx can't use; also whenever it can't be told, such as a
  config that can't be read). The router
  part of a yes is compared only at the start, once the server says what the cell's key reaches, so a start can still
  ask again after `accepted`. Front ends can say "run `a4sx launch --cell <name>` once in a terminal" before a start
  fails.
- `profiles --json` never prints a header value except the `X-Fleet-Operator` value (as `operator`). A flag value
  shows as `<redacted>` when its flag's name says it is a secret (`*key*`, `*token*`, `*secret*`, `*password*`, in
  `--name=value` and `--name value` form) or the value is shaped like a credential; so does a header name shaped
  like one. Each cell row also keeps the fields the list had before 0.25.0 (`default`, `standalone`,
  `needs_approval`, `duplicate`, `created`, `base`). `used_by_cells` counts your cells whose next start uses
  the profile, or is null when the server doesn't say. `local_profiles` (CLI 0.38.1) lists this host's
  `local_login` settings (launch-profiles.json next to the config in use; `--config PATH` picks it, as for
  `launch --config PATH`); the server never has them, and `on_server` says whether a server profile has that id.
  Like the rest of `profiles --json` it needs the sign-in; signed out, `a4sx profiles` (text) lists them.
- `profile --copy` takes `--set`, `--header` (a header is replaced whatever its case), `--flag` and `--env`,
  `--env-null`, `--env-unset`; it refuses an existing `--name` unless `--force`, refuses `--set-default`,
  `--delete`, `--effective` and `--exports`, and prints header names only.
- `mesh cell rename` renames the cell on the server (the console's rename) and then its key here; a standalone
  cell is renamed once it is in a mesh. Since CLI 0.59.25 it also moves the cell's identity (`agents/<name>`, the
  same agent id) and its Claude state (`harness/<name>`) to the new name, all or nothing, so the next
  `launch --cell <new>` is the same cell. It refuses while the cell runs here (stop it first), when the new name's
  folders already exist, and when another stored cell shares the old name here; a server refusal moves the folders
  back. The deck's "e rename" runs the same command.
- `mesh cell stop` stops a cell running on this machine: it checks that the recorded proxy runs exactly that cell
  and that its parent is your `a4sx launch` of a cell (started before the proxy, so a reused pid never matches),
  then signals that one pid (SIGTERM; on Windows it ends the
  harness that launch started, and the launch stops the proxy and exits). It never matches processes by pattern.

**Session names.** A `--mesh` session's name (`--as`, or `ipc.name`) uses only `a-z`, `0-9` and `-`, starts and
ends with a letter or digit, and has at most 48 characters: the registry refuses `.` and `_`. Local (non-mesh)
ipc names keep allowing them. Since CLI 0.16.0 a session also reports its `os` (`linux`, `wsl`, `windows`) and
the CLI version at registration (§17.7, shown to the mesh's admins and to you only); a registry that doesn't
know these fields gets the registration once more without them. A macOS session reports no `os` (the registry
reserves `macos` and refuses it), only the CLI version.

`--no-sandbox` is refused with `--mesh`. `a4sx launch --mesh <id> --preflight --json` says which tier
this host offers, without changing anything. Inside a sandboxed mesh session, commands that need your
a4sx sign-in (`login`, `push`, `list`, `mesh`, `launch`, …) refuse with one message (with the exact command to
run outside the cell for read-only commands only); `version`, `completion`, `config show` and `docs` keep working.

**Windows (CLI ≥ 0.14.0).** Claude Code has no sandbox on Windows and the separate-user setup is Linux-only,
so only **reduced** isolation is offered there, with the same warning and the same conditions: a key pinned to
that one mesh (`a4sx mesh pair --pinned <mesh id>`), no other a4sx sign-in saved, and
`--mesh-reduced-isolation` on that launch (a cell: its one-time yes instead, CLI 0.32.0). `launch --mesh <id> --preflight --json` answers `reduced`, never
`none`. Mesh sessions sign with openssl (Git for Windows ships one; `A4SX_OPENSSL` points at another).
On Windows the proxy reaches the harness and the other proxies on the host over AF_UNIX sockets (Windows 10
1803 or newer) inside dirs only you and SYSTEM may open, so another local user can't connect; keys and
sign-ins are created with the same ACL. The proxy and the launcher restrict their own process DACL, so other
processes of your user can't read their memory through a process handle; their threads stay reachable, though,
so on Windows other code running as you is not kept out of the session (reduced isolation already assumes
that). Since CLI 0.15.1 a Windows session also takes part in LAN direct dial (below): its LAN addresses come
from the adapter list, without virtual switches (`vEthernet (WSL)`, Hyper-V, VirtualBox, VMware, Docker),
loopback, tunnels or VPN/overlay adapters (WireGuard, Tailscale, ZeroTier, OpenVPN). WSL2 works as a Linux host.
Since CLI 0.16.1 that is an allow-list: only adapters Windows reports as hardware Ethernet or Wi-Fi count, so VPN
clients and VM adapters that look like Ethernet (GlobalProtect, Pulse/Ivanti, NetExtender, Parallels) never do.
To count another adapter for one launch, name it: `a4sx launch --mesh <mesh id> --as <name>
--mesh-reduced-isolation --mesh-lan-interface "Ethernet 3"` (repeatable; never read from a config file).

**macOS (CLI ≥ 0.30.0).** Like Windows, only **reduced** isolation is offered: a4sx doesn't set up Claude
Code's macOS sandbox yet, and the separate-user setup is Linux-only. The conditions are the same: a key pinned to
that one mesh (`a4sx mesh pair --pinned <mesh id>`; `a4sx mesh pair` without it refuses and names that command), or
a cell's own key, no other a4sx sign-in saved (a cell may keep them once reduced isolation is accepted, as on
Linux), and `--mesh-reduced-isolation` on that launch (a cell: its one-time yes instead, CLI 0.32.0), with the same
warning. `launch --mesh <id> --preflight --json` answers
`reduced`, never `none`. What is POSIX works as on Linux: the proxy reaches the harness and the other proxies over
unix sockets in 0700 dirs (`/tmp/a4sx-mesh-<uid>/…`, at most 103 bytes per socket path), keys and sign-ins are 0600
files. A unix-socket peer's uid comes from `LOCAL_PEERCRED`, fixed at connect as on Linux; `LOCAL_PEERPID` is only the
last process that used the peer's socket (not fixed at connect), so it is a hint to match against, never
authentication. A process's start is read the way Claude Code reads it there (`LC_ALL=C TZ=UTC ps -o lstart= -p
<pid>`), its argv through `sysctl` (`KERN_PROCARGS2`), its executable through libproc's `proc_pidpath`. Instead of
`PR_SET_DUMPABLE=0` the launcher and the proxy turn off core dumps (`RLIMIT_CORE` 0) and debugger attach
(`PT_DENY_ATTACH`); their argv and starting environment stay visible to `ps` (neither carries a key). Each mirror is
its own process (macOS has no `SOCK_SEQPACKET` for the zygote). There is no `PR_SET_PDEATHSIG` either: the proxy
stops by itself once the launch that started it is gone, but a killed launch leaves Claude Code running (without
peers) until you quit it. Mesh sessions sign with OpenSSL 3: `/usr/bin/openssl`
is LibreSSL, so the proxy uses `A4SX_OPENSSL`, else the first OpenSSL 3 of: an `openssl` on PATH that isn't
`/usr/bin/openssl`, Homebrew's `openssl@3`, MacPorts' (`brew install openssl@3` is enough). The links use TLS 1.3 with Ed25519 keys, so
a mesh launch refuses a Python whose `ssl` isn't OpenSSL 1.1.1+ (the system `python3` is LibreSSL): use Python from
Homebrew or python.org. Not on macOS yet: LAN direct dial (`--mesh-lan-interface` is refused), hole punching and the
`os` field. A plain `--ipc-proxy` launch (no mesh) needs `--no-sandbox` there, as on Windows. The Claude Code login is
in the keychain (above).

**What the proxy does in a mesh (CLI ≥ 0.12.0).** The ipc-proxy registers the session as an instance,
keeps a short-lived mesh credential in memory, and connects to the other sessions of the mesh: on the same
host over its local transport, elsewhere over TLS pinned to each session's key. Every connection and every
message is checked against the mesh's revocation list (refreshed at least every minute; without a fresh one
for 15 minutes the proxy pauses its mesh connections) and against your local flows. A flow to a session in
a mesh names that session's mesh agent id: an island-wide `*` never reaches mesh sessions. A session can
also be reached through another member's proxy that relays; since CLI 0.54.0 that path is
encrypted end to end between the two sessions (the member forwards only TLS records), so it needs no flag. The old
plaintext kind, which the member can read, is used only between two sessions that each either were started with
`--mesh-via` or run a CLI older than 0.47.1, and even then only when the encrypted kind fails (a relaying member can
make it fail); `launch` never passes `--mesh-via`. `launch` doesn't turn relaying on for your own proxy either.

**Since CLI 0.12.1:**

```sh
a4sx mesh allow bob alice@<mesh> --both    # bob (here) <-> the session "alice" on another host
a4sx mesh allow bob <ins_… or member name>@<mesh>   # or by its instance id, or its member's display name
a4sx mesh peers <mesh>                     # signed out: your own sessions and what this host's session saw
a4sx config set ipc.listen 47800           # accept peers on TCP 47800 (all addresses; `off` turns it off)
a4sx config set ipc.listen 47800-47807     # since 0.52.0: a range, one port per cell on this host
a4sx config set ipc.public <public IP>[:port]   # behind a router port-forward: its public end
a4sx mesh unpair [--pinned <mesh id> | --cell <name>] [--list]  # revoke and delete one stored mesh key
a4sx logout --all                          # also the saved API key or router token (blocks reduced isolation)
```

`mesh allow` writes one explicit pair of agent ids, as a hand edit would; `*` can't be paired with a session
on another host. Names are chosen by each member and are not unique, so a name is matched against session
names and member names at once, lookalikes included (case, hidden characters, common homoglyphs): anything
but one plain match is refused with one `ins_…` command per candidate, each naming its owner (your account
or another one). An `ins_…` id or a mesh aid always resolves exactly, and `mesh deny` is just as strict.
The success line names the session, its ids and its owner. The CLI finds the other host's session through
your sign-in (the registry's roster, used alone; an aid outside it is refused), or signed out through the
key pinned to that mesh (your own) and the peer records a running mesh session on this host has seen. Only
the registry, read in that run, vouches for who owns a name: a session known only from the peer records (or
while the registry is down) is accepted by its exact `ins_…` id or aid, never by name. Each host needs its
own flow for the pair. `logout --all` revokes what can revoke itself and says plainly what it could not.

Behind a router: forward the port to this host, set `ipc.listen` and `ipc.public`. The registry serves that
address to other hosts only if this host's own requests came from it and its TLS check through the forward
reaches this session's key; otherwise the session says which of the two failed. The setup a reduced-
isolation launch needs is unchanged, and every refusal now names the command that fixes it. Without a local
reasoning upstream, a reduced-isolation session uses `ANTHROPIC_API_KEY` if it is set. A cell without either runs
on the host's Claude Code sign-in (since CLI 0.26.5 by default, also in reduced isolation; before, only with
`--local-login` or `mesh cell local-login <name> on`).

**Since CLI 0.15.0 (LAN direct dial, mesh registry spec v0.2 §8.1a):** two sessions of one mesh on the same
LAN connect directly over it, before any public address, once the server's `AGENT_MDX_MESH_LAN` flag is on.
Each side needs `ipc.listen` set (a listener on all addresses publishes up to two private addresses of this
host, with their subnet; never container bridges, VPN or overlay links). The registry hands a LAN address only
to a member of the same mesh that published one in the same subnet and whose requests come from the same
public address. The address itself is never trusted: the connection is the usual pinned mutual TLS, so a
wrong host there gets nothing. `a4sx mesh peers <mesh>` and `a4sx launch --mesh <mesh> --preflight` show
"LAN path available to N peers" while a mesh session runs on this host.

**herdr:** in a cell inside a herdr pane (Linux, macOS), a4sx registers the cell's restore command itself and starts Claude Code without herdr's pane variables, so herdr's own Claude hook can't take the pane over. Inside the cell, herdr's agent skill and `herdr … --current` therefore don't work, and starting `herdr` there isn't refused as nested; run herdr commands from another pane. (CLI 0.30.7: the dropped variables are `HERDR_ENV`, `HERDR_PANE_ID` and `HERDR_SOCKET_PATH`, only where a herdr binary is found.) Since CLI 0.58.1 a cell started in a herdr pane says before Claude Code starts when that herdr is older than 0.9.5, which can't restore cells (with the restart command, and how to update: `herdr update --handoff`, or the package manager and then `herdr server stop`), and when herdr's own Claude hook still holds the pane from a plain Claude Code that ran there earlier (then a herdr restart may start plain Claude Code in it, outside the mesh): it prints `herdr pane release-agent <pane> --source herdr:claude --agent claude --seq <now in ns>` (the time when it printed it, newer than the hook's last report, which herdr needs), which releases that claim. It reads `herdr --version` and `herdr pane get <pane>` for that, at most 1 s each, and changes nothing in herdr.

**Since CLI 0.17.0 (TCP hole punching, mesh registry spec §9):** two Linux sessions that are both behind NAT
(no `ipc.listen` reachable from outside) can still get a direct link, once the server's `AGENT_MDX_MESH_RENDEZVOUS`
flag is on and its echo port is open. Each proxy asks the registry's echo which public address its NAT gave a
port. One proxy offers a rendezvous, and the other agrees only if its own flows want that peer. The registry then
gives both the same start time, and they connect to each other from that port for at most 10 s (2 addresses ×
20 attempts; punch retries use at most 40 of the proxy's 60 connection attempts a minute). The link is the usual pinned mutual TLS. If the punch fails (symmetric NAT, most carrier-grade
NAT), the session falls back to a relay (`via`) and tries again later (after 30 s, doubling, at most every 10
minutes). The registry only passes on addresses its echo observed, never addresses a session claims, and it
never carries the traffic. Windows and macOS sessions don't punch.

**Renamed in 0.11.0:** the local flow list `a4sx mesh list` is now `a4sx mesh flows`, and the running
local proxies `a4sx mesh peers` are now `a4sx mesh flows --running`. The old spellings
(`mesh list --island`, and `mesh peers` without a mesh) no longer work: `mesh list` lists your meshes, and `mesh peers`
needs a mesh.

## Your cells in VS Code's Agents window: `a4sx agent-host` (Linux, macOS and Windows)

`a4sx agent-host` serves the cells stored on this host (`a4sx mesh cells`) as sessions of the
[Agent Host Protocol](https://microsoft.github.io/agent-host-protocol/) 1.x, so an AHP client such as VS Code's
Agents window can open them. Setting it up takes three steps:

1. Install a4sx (`a4sx update` if you have it already; you need CLI 0.35.0 or later).
2. Run `a4sx agent-host setup-vscode` in a terminal and leave it running. It adds the host to VS Code's user
   settings and starts it on port 8765. Ctrl-C stops it and the cells it started.
3. Open VS Code's Agents window (**Chat: Open Agents Window** in the Command Palette, or **Open in Agents** in the
   title bar): the host is listed as **a4sx cells**, with your cells as its sessions.
   Opening a cell's row shows it, " · not running — type to start", and its first message starts it, in the
   background and without a window (CLI 0.59.11: opening or restoring a row never starts it; the first start
   takes a few seconds, and that message goes to Claude once it runs); a New Session draft starts nothing before its
   first prompt either (CLI 0.59.0, see "One row per cell" below); it continues the cell's
   last conversation on this machine if there is one (CLI 0.41.0), else a new one. A failed start: VS Code 1.147
   shows no text for `session/creationFailed`, so the person sees the reason when they send their first prompt,
   whose rejection is (CLI 0.45.1) `AGENT_HOST_TEXT_RETRYING` with the launch's text inside, and that prompt starts
   the cell again (`AGENT_HOST_TEXT_RETRY_SOON` within 10 s of the last try; `AGENT_HOST_TEXT_NOT_READY` only for a
   session that can't be retried or started again; VS Code puts "Your message could not be sent: " before it); the
   host's terminal and `agent-host status` show it too. A cell already running in a
   terminal: its last conversation is normally open there, so the open is refused before any launch with
   `AGENT_HOST_TEXT_CELL_LAST_OPEN` (not in the host's terminal); with no conversation recorded yet, or with "New
   conversation", the launch is refused by its lock (`AGENT_HOST_TEXT_LAUNCH_REFUSED` around
   `CELL_TEXT_ALREADY_RUNNING`). Either way: quit it in the terminal, then open the cell again.

**A cell that needs your OK for reduced isolation first (CLI 0.59.8).** A start from VS Code has no
terminal, so it can't ask the one-time question. Before 0.59.8 opening such a cell's row launched it anyway;
the launch refused, and only the host's terminal and `agent-host status` said why. Now the host checks first, with the
launch's own check, and doesn't launch it:

- The row says it before it is opened: the title ends in ` · needs your OK first` (`AGENT_HOST_CONSENT_SUFFIX`), the
  description (AHP's session `activity`, which VS Code 1.147 shows under the title while a row needs input) is
  `AGENT_HOST_CONSENT_ACTIVITY` with the command, and the row's `_meta` has `"a4sx/consent": "needed"`.
- Opening it (or VS Code restoring it, CLI 0.59.11: a host notice and a question, never a launch) shows the host
  notice `AGENT_HOST_TEXT_CONSENT_NEEDED`: what happened, why only you can give the OK (in a
  terminal), the exact command in a code block (`a4sx launch --cell <name>`, with `--mesh` for a name stored twice and
  the host's `--profile`), and that nothing was accepted for you. A first message meanwhile isn't sent
  (`AGENT_HOST_TEXT_CONSENT_NOT_SENT`). The host's terminal and `agent-host status` get `AGENT_HOST_TEXT_CONSENT_LOG`.
- Under it, a question with **Open a terminal** and **Start it here**. **Open a terminal** opens a terminal window on
  this computer running exactly that `a4sx launch --cell <name>` (an argument list, never a shell string; on Windows
  a new console; on Linux the first installed of `xdg-terminal-exec`, `gnome-terminal`, `konsole`, `xfce4-terminal`,
  `kitty`, `alacritty`, `foot`, `xterm`, found at an absolute path, only with a desktop session; never
  `x-terminal-emulator`, whose target may read `-e` as one string; not offered on macOS or without one). `a4sx` there
  is the host's own Python and CLI file, never looked up on PATH; the cell's name, mesh id and the host's profile are
  checked against their strict patterns right before, and anything else opens nothing. It reacts only to an answer
  VS Code marks as clicked by you (`human_response`), at most once per 5 seconds per cell and once per 5 seconds on
  the whole host. You answer the question there; a4sx never answers it, and never adds `--yes` or
  `--mesh-reduced-isolation`. After your y the cell starts in that terminal: quit it there (`/exit`), then choose
  **Start it here** (or send your message there: CLI 0.59.11, since opening a row never starts it), which checks
  again and starts the cell. That terminal's command carries
  the hidden `launch` flag `--hold-window` (not in `--help`): whatever the end (a no, a refusal, an error, the cell
  quitting), the window keeps a4sx's last line and waits at "Press Enter to close this window." (Enter, end of input
  or Ctrl-C closes it; it never waits without a terminal).
- Clicks don't pile up: a new consent question replaces the earlier one (at most one is open), each notice is
  posted once per chat (again only when what it says changed, or when the chat no longer holds it: a new chat of the
  cell after a Delete or a stop, a New Session that picked another conversation before the start, or VS Code
  truncating its copy of the chat, shows it again; a message typed meanwhile retracts the open question in its own
  turn), and a click refused by the 5-second limit, a dismissal or an answer VS Code gave by itself adds no
  question; the row still says it needs your OK, and opening it again asks again. Once a start after such a hold runs,
  that chat gets one closing line (`AGENT_HOST_TEXT_CONSENT_DONE`: its last conversation continues, or a new one starts;
  none when the start fails), the question is retracted, and should the yes go
  missing again later, the explanation comes again.
- Delete of a row that waits for the OK retracts its open question in its own turn (VS Code keeps that editor open),
  and the row's new session keeps what that chat showed, so the notice isn't posted twice; every question has an id
  of its own (never one whose answer VS Code still has), and an answer to a question from before the Delete still
  counts for the cell. Question ids carry the host run's random nonce and a counter (`a4sx-consent-<cell>-<nonce>-<n>`;
  held messages' `a4sx-hold-…` too), so no id is ever announced again after an answer, a Delete, a rebind or a
  restart (VS Code 1.147 shows an id it holds as answered as a spinner without options). Text typed while the
  question is open reaches the host as the question's free-text answer, never as a message: the chat gets
  `AGENT_HOST_TEXT_CONSENT_NOT_SENT` once and a new question with the options; nothing opens or starts (an answer with
  nothing submitted is asked again without that note). An answer that comes once the OK is there starts the cell, as
  «Start it here» does, and an answer to an earlier question counts only for the cell it was asked for. While a
  console «Open a terminal» opened for the cell still runs, another click opens none
  ("A terminal for «X» is already open: answer the question there."). A re-ask without a new note is headed by its
  question, never by an empty note heading. `--hold-window` never shows in a command a4sx prints (resume lines,
  rerun hints).
- After a restart of the host, a VS Code window still on an earlier start's token is said in the host's terminal
  only (`AGENT_HOST_TEXT_OLD_TOKEN`), not as `agent-host status`'s last error; the status file keeps the
  fingerprints of the last 4 starts' tokens for that (never a token). A connection with no token, or one this host
  never had, is still the last error.
- VS Code 1.147 renders host notices as markdown without trusted commands, so a `command:` link (to open VS Code's own
  terminal) would not run; that is why the host opens the terminal itself.
- A host started with `--mesh-reduced-isolation` (consent for every start) or `--mesh-isolated` never holds a start
  back for this.

Later, start the host with plain `a4sx agent-host`. Every start makes a new connection token and puts it into VS
Code's settings, so you never paste a token. VS Code doesn't switch to the new token on its own, though: after a
restart of the host, close VS Code's Agents window and open it again (**Chat: Open Agents Window**); if the session
shows "Cannot reach a4sx cells" with a **Connect** button, clicking **Connect** also works (the host says so in one
line, CLI 0.59.27). **Developer: Reload Window** doesn't reconnect it. The Agents window
is a window of its own (VS Code 1.147's `sessions.desktop.main.js`), and its reconnects keep the token they first
connected with (`_scheduleReconnect(t,e.connectionToken)`, then `connectionToken:t??this._tokens.get(e)??…`); a
changed setting only updates the token map and dials addresses it has no connection entry for yet. A host added for
the first time connects without a reload.

**One row per cell; a cell starts at its first message, from its row or a New Session draft (CLI 0.59.0 and 0.59.11,
tested with VS Code 1.147).** VS Code 1.147 keeps every session row it was shown by its exact uri (a local cache that survives restarts),
creates a session as soon as New Session opens (`createSession` with a fresh `ahp-session:/<uuid>`), disposes it when
that draft goes, sends `chat/truncated` before a send, and never asks for older turns (no `fetchTurns`). Before
0.59.0 that gave two rows for one cell, refused clicks on the cell's row (-32003 "already runs in another
session"), a Delete that failed, a launch and a kill on every click, and rows that piled up after a restart. Now:

- **One row per stored cell.** `listSessions` lists a stored cell under its canonical uri
  (`ahp-session:/a4sx-cell-<instance id>`) until a New Session's first prompt takes it (the eager `createSession`
  with `config.cell` naming it, or the default cell, is only a draft until then). From that prompt on the New
  Session's uri is the row: the host sends `root/sessionRemoved` for the canonical uri and `root/sessionAdded` for
  the new one. A draft keeps what it picked (its cell, its conversation, the default-cell note) until that prompt; an
  unused draft leaves nothing on the cell's own row. After a host restart the canonical uri is listed again (VS Code
  drops the unlisted uuid row), and opening it shows the last conversation, which its first message continues.
- **A New Session's uri after a restart.** The host records which stored cell each New
  Session's uri (and its chat) belongs to in `<state>/a4sx/agent-host/session-cells.json`
  (`AGENT_HOST_SESSION_CELLS_FILE`: `{"v": 1, "sessions": {uri: {"iid", "chat", "at"}}}`, the newest 64), written
  through the host's private-file helpers (0600 in the checked 0700 folder; the Windows ACL), by a thread of its own.
  After a restart, VS Code's restore (subscribe, `initialize`, `reconnect`) of such a uri joins its cell's session
  (not started: its first message starts it, as on its canonical row), with its own chat and the conversation's
  history; its next prompt makes it the row again. Delete forgets the uri, a uri closed on this host never comes
  back, an entry whose cell isn't
  stored any more is dropped (never another cell), an entry whose chat isn't a draft's own (`ahp-chat:/a4sx-<32 hex>`)
  is dropped, and a damaged or foreign file is ignored. Another session of the cell ("New conversation", its own Claude Code) is
  never recorded: after a restart its uri is unknown and VS Code drops it, rather than it joining the cell's main
  conversation. The map is read once at the start; its writes are serialized (a newer copy is never overwritten by
  an older one). A write that fails is
  said once (`AGENT_HOST_TEXT_SESSION_MAP_WRITE`).
- **Aliases.** Every other uri of a cell's session (its canonical uri, a uuid that was its row, a New Session draft,
  `a4sx-cell:/…`) is served as that same session (a draft gets a chat uri of its own, an alias of the session's chat,
  so its first prompt is known to be the draft's): `subscribe` gives the same state (`resource` is the uri asked for, the same
  `defaultChat`), `createSession` answers null, and the session's actions go to the clients of every alias they are
  subscribed to (one chat for all). -32003 stays for what really is another owner: a program holding the cell
  (`AGENT_HOST_TEXT_CELL_HELD`), its last conversation open elsewhere, a claim, and a second session of a
  cell that is still starting or can't take one.
- **When a cell starts.** Only at the person's first message (CLI 0.59.11). Opening or restoring a row starts nothing: `subscribe` of the canonical session or chat uri,
  `initialize`'s `initialSubscriptions` and `reconnect` naming it only serve the row, not running. VS Code 1.147 sends
  the same `subscribe` for a clicked row and for a row a reopened window restores (`restoreVisibleSessions` →
  `provideChatSessionContent` → `subscribe`), so an open by the person can't be told from a restore. A running session is joined by a further open, another window, an alias or a New
  Session; a failed or ended one is never started again by opening it. The next prompt retries a failed start
  (`AGENT_HOST_TEXT_RETRYING`). The next message in a cell's own session that ran and ended (it stopped, or its launch
  ended) starts the cell again on the same conversation (CLI 0.59.11): a new session in its place under the same row,
  chat and turns, launched once with `--resume` of the session id it ran, after the old launch's stop; the message is
  shown at once and goes to Claude once it runs, and a second message while it starts gets
  `AGENT_HOST_TEXT_STILL_STARTING`. A new cell whose claim stored it counts as that stored cell. It is never a second
  launch: another session of the cell that runs or starts refuses it (`AGENT_HOST_TEXT_CELL_RUNNING`), its
  conversation open in another program refuses it (`AGENT_HOST_TEXT_CELL_LAST_OPEN`, looked up before the host's lock;
  the old launch, its Claude Code and their children are this host's own and are waited for, unless its stop couldn't
  end them; the start looks again once that wait is over, off the lock), and a launch of the cell outside this host
  gets `AGENT_HOST_TEXT_CELL_HELD`. A New Session draft's first message there applies the draft's own choice (its
  cell, or "New conversation", the one its createSession took, or as its `session/configChanged` picked it just
  before; on a failed start, the retry that message starts applies it, and a draft without a cell of its own gets the
  usual retry) and makes its uri the row, as on a cell that isn't running. A failed start whose launch is still being
  stopped answers `AGENT_HOST_TEXT_STILL_STOPPING`; a view another session replaced answers
  `AGENT_HOST_TEXT_STALE_VIEW`. After Delete the row is back not running, and its next message starts a new session of
  the cell. After a host restart the cell stays out of the mesh until a message in its row. The first message, on the
  cell's row or a New Session draft, is shown at once, starts the cell (the same launch as before) and goes to Claude
  once it runs; a start that fails ends that turn with the start's own reason (the texts of a failed start,
  unchanged). An unused draft that VS Code disposes leaves nothing running and logs nothing. While a session doesn't
  run its title says so, never while it runs: `AGENT_HOST_IDLE_SUFFIX` (" · not running — type to start") before its
  start and after a failed start that its next message tries again; `AGENT_HOST_HELD_SUFFIX` (" · runs outside this
  agent host") when `AGENT_HOST_TEXT_CELL_HELD` refused it; `AGENT_HOST_STOPPED_SUFFIX` (" · stopped — type to start
  it again") once a cell's own session ended; `AGENT_HOST_ENDED_SUFFIX` (" · stopped — start a new session to go on",
  CLI 0.59.11) once a plain session or a new cell's claim ended, whose next message can't start it again
  (`AGENT_HOST_TEXT_PLAIN_NOT_READY`, `AGENT_HOST_TEXT_CLAIM_NOT_READY`). Each change reaches the list as
  `root/sessionSummaryChanged`. A cell whose row was closed while another of its sessions runs isn't listed
  under its canonical uri.
- **A New Session of a running cell joins it**: the same session and the same Claude conversation, no second launch.
  "New conversation" in its Conversation field is the explicit way to another session of the running cell (with
  its own Claude Code; before 0.59.0 every New Session of a running cell was one), at `createSession`, at
  `session/configChanged`, or at the first prompt when the cell started meanwhile (that prompt is refused with
  `AGENT_HOST_TEXT_DRAFT_NEW_CONV` while the other session starts; never silently the running conversation). Mesh messages to a cell that isn't running are not kept by the agent host: they wait only in the sending
  cell's ipc-proxy, in memory, for the mesh's delivery time limit (15 minutes by default, 30 s to 24 h; 20
  per cell, beyond that newer ones are refused; with `--offline queue` the mesh sets how many, and whether the oldest is
  dropped instead; a member may shorten the limit for its own cell with `a4sx mesh settings
  … --delivery-ttl`), are lost if the sender stops first, and are refused at once (`offline`) when the sender's
  proxy hasn't seen the cell online since it started. Once the cell runs, a delivered
  message is held for Deliver / Decline as before.
- **Its history before it starts.** The last conversation's last turns (20) are in the chat's subscribe snapshot
  before any launch, read from the transcript outside the host's lock. A transcript turn's id is
  `a4sx-hist-<12 hex of the transcript's path>-<byte offset of its first line>`, the same at every read, so a reload
  never looks like another history to VS Code.
- **`chat.remoteAgentHostsEnabled`.** VS Code shows no remote agent host at all without it (a fresh profile has it
  off). `setup-vscode` always set it to true; since 0.59.0 every token write at a host start sets it too, whenever
  the "a4sx cells" entry is there and the key is missing (no entry: nothing is written). A value other than true
  stays, and the host start says so (`AGENT_HOST_TEXT_VSCODE_DISABLED`). `setup-vscode --off` only stops the token
  writes and leaves the settings as they are.
- **`root/configChanged`** on the root channel (VS Code 1.147 sends it at every connect) is echoed and changes
  nothing: this host has no root config.
- **`chat/truncated`** is accepted: the turns up to `turnId` stay, without one none (and no `turnsNextCursor`), the
  active turn is cleared, and it is echoed with the client's origin. It changes only what is shown; Claude's own
  context is untouched. While Claude works on a turn it is refused with `AGENT_HOST_TEXT_BUSY`.
- **`session/configChanged`** is accepted. A draft can move to another stored cell (it joins that cell's session if
  it runs) or take the other conversation before its first prompt; a Cell field changed to a plain session, a
  continued Claude Code session, a new cell or a converted one makes the draft that, as `createSession` with that
  config would, under the draft's uri and chat. VS Code sends the first message right after without waiting, so a
  change that is refused also refuses that message (`AGENT_HOST_TEXT_DRAFT_KIND_FAILED`), never sending it to the cell
  the draft had. A started session keeps its cell: the same cell
  is a no-op, another one is refused with `AGENT_HOST_TEXT_CONFIG_STARTED`; a cell's own row that hasn't started
  (`AGENT_HOST_TEXT_CONFIG_ROW`) and another kind of session (`AGENT_HOST_TEXT_CONFIG_KIND`, which names the choice
  by its Cell-field label) are refused too.
- **Delete** (`disposeSession`) answers null for any uri of a stored cell:
  - on the cell's **row** (its canonical uri, or the uri that is its row now): the session stops and every view of it
    ends; its chat says why (`AGENT_HOST_TEXT_ROW_DELETED`), each of its other uris (aliases, drafts, restored uuids)
    gets `root/sessionRemoved`, and the canonical row comes back at once, not running (`root/sessionAdded`, the
    idle suffix): a new session of the cell that hasn't started, under the canonical session and chat uris right
    away, with the chat's turns kept. VS Code keeps its open editor on those uris and doesn't subscribe
    again, so a message typed there starts the cell on its last conversation and is answered, as one typed after a
    click on the row does; neither a click nor a reconnect starts it (CLI 0.59.11). The stopped session's late
    actions (its "stopped" title) never reach the new one. That `root/sessionAdded` goes out after the answer to
    `disposeSession` on the same connection (VS Code's
    Delete removes the deleted row once it has the answer, which undid an earlier one; it also closes its own
    editor, so typing in place matters for other windows). Kept turns are never loaded again from the transcript
    when it starts. Right after the Delete too, the new session waits for the old one's stop (before 0.59.0 that was refused
    with `AGENT_HOST_TEXT_CELL_LAST_STOPPING`, which now only comes while a session of this host still has the
    conversation open). The other deleted uris never come back by themselves, and they leave the session map;
  - on another uri of the session (an alias, a draft): only that uri goes, and the cell keeps running;
  - on one session of a cell with more sessions: that session ends alone, as before;
  - a plain session or a new cell is stopped. A uri that belongs to no stored cell is still -32001.

**Orphans and a second start (CLI 0.53.0).** Another session of a running cell
starts the launch's harness line again. That line carried the first Claude Code's `--messaging-socket-path`, so on
Windows every second session stopped at once ("--messaging-socket-path points to a live socket … Another process is
listening there"), shown as `AGENT_HOST_TEXT_LAUNCH_REFUSED`. Each session now gets a fresh
`\\.\pipe\LOCAL\cc-msg-<32 hex>` in its place (`_ipc_attach_messaging_argv`; off Windows the flag is dropped and
Claude Code picks its own). Before every start of a stored cell (the first open, a retry, New Session, the session
list) the host asks `_ahp_cell_holder`: the cell's launch lock (`launch-<island>.lock`, held by a live `a4sx launch
--cell`) and the island registry (a live ipc-proxy started for this cell, as `mesh cell stop` finds it). If a
process of the cell still runs that this host has no launch of, the start is refused with
`AGENT_HOST_TEXT_CELL_HELD` as the session's `creationFailed` and as the reason of the next prompt; nothing is
launched. Its fix leads with `a4sx mesh cell stop <cell>` (or `/exit` there). It names a pid only when that pid is
verified ("(a4sx's launch, pid N)": a live process of this user, an a4sx `launch --cell <this cell>` that started no
later than its info file says, or a live ipc-proxy of this user started for this very instance), and only then adds
a check-then-kill by hand (`Get-Process -Id N` then `Stop-Process -Id N` on Windows, `ps -o pid,lstart,args -p N`
then `kill N` elsewhere). Anything else gets `AGENT_HOST_TEXT_CELL_HELD_NO_PID`, with no pid and no kill. A forged
`started` (1e300, Infinity) gives no "since" and never stops the start thread; any unexpected error in a start fails
it with `AGENT_HOST_TEXT_LAUNCH_SPAWN`, never a session left "still starting". When the host stops a launch (the
last session closed, a start timeout, the host's own stop), it first notes the launch's verified descendants
(`_ahp_tree`: the parent chain from the pid it started, each one started strictly after its parent (one started
within the same clock tick is left alone: fail-safe, and if it still holds the cell the next start's holder check
says so); a reused pid is never taken; never a match by name or command line; at most 256, and the host says so when
there were more). The walk never runs with the host's lock held. After the launch ended, those still running get 3
seconds, then are ended by pid (no job object, `AGENT_HOST_TEXT_NO_JOB_WIN`, or one that didn't take them). The
check and the signal are one step (`_pf_signal_verified`, also used by `mesh cell stop`): on Windows one handle with
PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, its creation time compared through it, then TerminateProcess
on it (exit code 15, as the SIGTERM it replaces); on Linux a pidfd, the start time checked again, then
pidfd_send_signal (elsewhere the check then kill). Any that survive are named with their pids in the host's terminal
and as `agent-host status`'s last error (`AGENT_HOST_TEXT_SURVIVED`, again `a4sx mesh cell stop` first). A reopen
right after a close waits (bounded) for the previous stop and its sweep, so the host never refuses a start over its
own leftovers.
Changed behaviour on Linux (macOS has no sweep yet): a process a cell's launch started with `nohup` or `setsid` (its
own session or process group) now ends when the host stops that launch, as the job object already does on Windows.
`a4sx launch` also tries its lock for about 250 ms before it refuses, so the host's instant probe never refuses a
start from a terminal.
Another session that never ran leaves the cell's sessions, and the cell's launch ends when no session of it
is left. A prompt while a failed start's session is open gets that start's own reason (`AGENT_HOST_TEXT_NOT_READY`
around it), never "still starting". The agent's description and the Cell field's now say that the Cell field appears
once a folder is chosen (`AGENT_HOST_AGENT_DESCRIPTION`, `AGENT_HOST_CELL_FIELD_DESCRIPTION`).

```bash
a4sx agent-host setup-vscode                       # set VS Code up and start the host (port 8765)
a4sx agent-host setup-vscode --port 9000 --no-start   # another port (moves the entry); start it later
a4sx agent-host                                    # later starts: VS Code gets the new token
a4sx agent-host --local-login --mesh-reduced-isolation   # these launch flags go to every cell (also --mesh-presence-notices)
a4sx agent-host status                             # running? port, cells, VS Code, last error (never the token)
a4sx agent-host stop                               # stop it as Ctrl-C in its terminal does (CLI 0.59.10)
a4sx agent-host setup-vscode --off                 # stop updating VS Code's settings
```

Since CLI 0.37.0 `--local-login` isn't needed for every start: `a4sx profile --name default --set local_login=true`
once (kept on this host only) makes every cell the host starts run on Claude Code's own sign-in, as `a4sx launch --cell` does.

**What `setup-vscode` does to VS Code's settings.** It looks for the user `settings.json` of VS Code, VS Code
Insiders, VSCodium and Code - OSS: `~/.config/<Code|Code - Insiders|VSCodium|Code - OSS>/User/` on Linux
(`$XDG_CONFIG_HOME` if you set it), `~/Library/Application Support/<…>/User/` on macOS. It sets up each one that
VS Code has created (`--editor stable|insiders|vscodium|oss` picks one). In each file it:
- adds `"chat.remoteAgentHostsEnabled": true` and an entry `{ "address": "ws://127.0.0.1:8765", "name": "a4sx
  cells", "connectionToken": "…" }` to `chat.remoteAgentHosts`, or updates the token of an entry for that address
  (and keeps the name you gave it);
- keeps your comments, layout and every other setting as they are. It writes only if the result reads back as
  exactly that change. It refuses a file it can't read in full (a syntax error, with its line and column), a
  `chat.remoteAgentHosts` that isn't a list, a key that is there twice, a file or settings folder that is (or is reached
  through) a symbolic link (as dotfiles managers make them: the token could end up in a repository), a hard link, or a file of another user. Then it
  changes nothing and prints the snippet to paste by hand;
- saves the file as it was before a4sx first touched it next to it, as `settings.json.a4sx-backup` (mode 0600;
  a later run keeps that first copy, and if you had added the host by hand before, it holds that token), and writes
  the new one atomically with mode 0600. If VS Code saves the file at the same moment, a4sx leaves VS Code's version
  alone and says so.

What it remembers (port and editors, never a path or a token) is in `~/.local/state/a4sx/agent-host/vscode.json`,
and the status of the running host in `status.json` next to it. Your cells are denied that folder. If you delete
the entry in VS Code, later starts don't add it back: they say so, and `setup-vscode` adds it again. On Windows
(CLI 0.39.0) `setup-vscode --no-start` and `status` run: the settings are in
`%APPDATA%\<Code|Code - Insiders|VSCodium|Code - OSS>\User\settings.json`, the host's folder is
`%LOCALAPPDATA%\a4sx\agent-host\`, made private to you by its access list (you and SYSTEM, nothing inherited) instead
of mode 0700, and every file a4sx writes there or into VS Code's settings folder is created private in the same way
(instead of mode 0600). A folder or file that another account can change, a link or a junction is refused as on Linux.
Since CLI 0.40.0 the host itself runs on Windows too (see "On Windows" below).

- **Loopback only.** It listens on 127.0.0.1 (or `::1`/`localhost`) and refuses any other `--host`. Anyone
  who connects can prompt your cells, approve their tool calls and deliver mesh messages to them. To use it from
  another machine, forward the port over SSH (`ssh -L 8765:127.0.0.1:8765 this-host`).
- **Connection token.** Every start makes a new random token. It lives in the host's memory, in
  `~/.local/state/a4sx/agent-host/connection-token` (`$XDG_STATE_HOME/a4sx/…` if you set that), and, once you ran
  `setup-vscode`, in VS Code's `settings.json`. Only you can read the token file (mode 0600, written atomically in
  a 0700 folder), and every cell's rules and sandbox deny it to the agent, for reading and for writing. Where a cell
  runs without the sandbox (reduced isolation, and on macOS), only the rules apply: a shell command in that cell
  could still read it, as it can read VS Code's `settings.json`. Each start replaces the file with the new token,
  and a clean stop (Ctrl-C) removes it. Without `setup-vscode`, the host prints the token once, inside the address
  `ws://127.0.0.1:PORT/?tkn=…`, to the terminal that started it; when it put the token into VS Code's settings, it
  doesn't print it at all. The host refuses to start if its output is redirected into a file. A connection without
  the token is refused with a text that says what to do (at most one such line a minute).
- **VS Code or no browser at all.** A browser sends the web page's address (`Origin`) with every WebSocket. The host
  accepts only VS Code's own: `vscode-file://vscode-app` (the desktop app and its Agents window),
  `https://vscode.dev` and `https://insiders.vscode.dev`. It also accepts connections with no `Origin`, which is how
  programs connect, the official AHP client in Node included. Any other web page is refused with a text that says
  so, even if it has the token.
- **Each session is a real cell launch:** `a4sx launch --cell NAME --agent-host-fd N -- -p --input-format
  stream-json …` (on Windows N is a socket handle). The cell's settings layer, deny rules, launch line and ipc-proxy
  all stay in place. A launch that refuses (for example, the cell is already running in a terminal) shows up as a
  failed session, with the launch's own text.
- **Tool calls** that Claude asks permission for wait in the client as pending tool calls. Approving one runs
  exactly the input that was shown, and denying one doesn't run it. The host never changes the cell's settings.
- **Mesh messages** are held in the cell's ipc-proxy and show up as a request: "Message from cell «X» in mesh «M»
  — Deliver / Decline". Only an explicit Deliver hands that one message to Claude, as a turn marked as relayed and
  not from you. Decline drops it and tells the sender. A message nobody decides on expires after 15 minutes, or sooner
  when the mesh's delivery time limit is shorter.
- **Picking the cell:** once you choose a folder, the new session has a Cell field. Without a folder, VS Code sends no
  cell, and the host starts your default cell (`a4sx mesh cell default`), the only one, or the first one that isn't
  running yet, and says in the chat which one it picked. The folder doesn't change where the cell works.
- **Plain sessions** (CLI 0.41.0): New Session's Cell field also offers **Plain session**. It
  starts `a4sx launch --ipc-proxy=off [--local-login] -- -p --input-format stream-json …` in the folder you chose
  (without one, the folder the host started in): your own launch profile, no mesh identity, no ipc-proxy, so it
  can't send or receive mesh messages. Its title ends in "· plain". You can run as many as you like next to your
  cells, and tool calls wait for your approval as in a cell. With no cell stored on the host, a New Session without a
  folder starts a plain session, and its first turn says so. Of the host's launch flags only `--local-login` goes to
  a plain session.
- **Continue a Claude Code session…** (CLI 0.41.0) in the same field adds a **Claude Code session** field: your
  Claude Code sessions on this host (`~/.claude/projects`, or `$CLAUDE_CONFIG_DIR/projects`), newest first, with
  their title (or first prompt), folder, last change and short id; type to search. The host continues the one you
  pick with `-- --resume <id>`, as a plain session, in the folder it ran in (Claude Code finds a session only there).
  It refuses, with a text that says why and what to do, a session that is open in another program right now (Claude
  Code's own `sessions/<pid>.json` of a running process, or a process whose command line names it), one already open
  in this host, one whose folder is gone, and one that holds no conversation. The host reads the transcripts itself
  (the start and end of each file, regular files only) and gives your VS Code only those lines; nothing of them goes
  to a cell.
- **New cell…** (CLI 0.42.0) in the Cell field adds a **Mesh** field (the active meshes you are a member of, listed
  with your a4sx sign-in) and a **Cell name** field (type the name; or **Let the server propose a name**). The host
  then runs the same command as the VS Code extension's Convert to cell, `a4sx launch --new-cell [--as NAME] --mesh
  ID --yes --agent-host-fd N -- …`: the browser-approved claim. Its approval link and code show up in the session's
  chat (and the launch opens your browser where it can). Approve the cell there and add it to that mesh; then the
  session is the new cell, stored on this host like any other. A new cell is made only through that approval: the
  server never gives a new cell's key to a sign-in. Without an a4sx sign-in on the host, the Mesh field says so and
  the session is refused with a text that names `a4sx login`. A declined or expired claim is a failed session with
  the launch's own text.
- **Convert to a cell…** (CLI 0.42.0) does the same with one of your Claude Code sessions picked as in "Continue a
  Claude Code session…": the new cell continues it (`-- --resume <id>`) in the folder it ran in, with the same
  refusals (open elsewhere or here, folder gone). The Cell name field offers a name from the session's title.
- **Several sessions of one cell** (CLI 0.43.0; on Windows CLI 0.44.0): pick a cell that already runs in New Session's Cell field, and the
  host opens another session of it ("· session 2", "· session 3" …, at most 16). All of them share the cell's one
  ipc-proxy, key and mesh identity: each is its own Claude Code, started by the cell's launch (the launch line
  without Claude Code's session flags, so it never resumes the launch's session). The host asks the launch for it
  over its own channel (`--agent-host-attach-fd`, a socket pair only the launch holds, with the new session's
  stdio), then names the new process to the ipc-proxy over the proxy's control channel; the proxy takes only a
  live child of its launcher, never itself or a process it started. The cell can't attach anything. What a session
  sends goes out as the cell, and its receipts and "not delivered" notices come back to the session that sent it;
  the proxy's notices go to every session of the cell. A message from another cell is held for the cell as before
  and asked in its session you used last: **Deliver** gives it to that session, **Another session of this cell**
  to the one you pick under "Which session … gets it?", **Decline** drops it. Closing the launch's own session
  keeps the cell running for the others; closing the last one ends the cell. **The sessions of one cell are not
  isolated from each other:** they are one cell (one overlay, the same tools and files), and Claude Code lets
  sessions in one config folder message each other directly, without the hold. Deliver decides which session gets
  a message from *another* cell first; what that session's Claude does with it afterwards, including telling its
  sibling sessions, is the cell's own. A held message that has no open session to ask in is declined at once (the
  sender is told). **On Windows** (CLI 0.44.0) the launch's channel is a second loopback TCP pair with no name,
  inherited by the launch alone like the hold channel (`--agent-host-attach-fd H`, a socket handle). Windows passes
  no file descriptors over sockets, so the host duplicates the new session's three pipe ends into the launch through
  the process handle it holds from starting it (programs running as you can't through a process handle: the
  launch's access list denies them that; its threads stay reachable, the limit of reduced isolation) and sends
  their values; the launch takes only three pipe-kind handles that aren't its own std handles, channels or what it
  passed to its ipc-proxy, each session runs in its own job (stopping it ends a `claude.cmd`'s Claude Code too),
  and the proxy takes only a live child of its launcher that started after it (an npm `claude.cmd`'s child as its
  session).
- **A stored cell continues its last conversation** (CLI 0.41.0): when the cell has one recorded on this host
  (the record `a4sx launch --cell` keeps, with its transcript in the cell's overlay), New Session shows a
  **Conversation** field: **Continue its last conversation («title», id)**, the default, or **New conversation**.
  Continuing launches the cell with `-- --resume <id>` in the folder that conversation ran in, and is refused with a
  text while a program has it open. A session of the cell in the host becomes its last conversation, as in a
  terminal. Another session of a cell that already runs is always a new conversation.
  Since CLI 0.51.0 the same holds for a cell opened from the session list (VS Code subscribes to its canonical
  uri `ahp-session:/a4sx-cell-<instance id>` instead of creating a session): the lookup runs before the host's
  lock, the launch gets `--resume <id>` in that conversation's folder, its earlier turns load and the first turn
  says so, with the same refusals while a program has it open or it is still stopping. Before 0.51.0 that path
  started a new conversation without a word (a Windows test). A cell already running is joined, never
  started again. After a host restart, VS Code reconnects with the rows it had open; a cell's canonical uri among them is
  served the same way (its last conversation and history; started then, until 0.59.11: since then only its first
  message starts it) and comes back in a snapshot, instead of staying missing with an empty row. (A row from New Session, `ahp-session:/<uuid>`, isn't known to the new host yet.)
- **Messages only from you** (CLI 0.46.0): `chat/pendingMessageSet` and `chat/turnStarted` whose `message.origin.kind`
  isn't `user` are refused with `AGENT_HOST_TEXT_AGENT_MESSAGE`, before anything reaches Claude Code. This covers
  VS Code 1.147's remote-session tools (`chat.remoteSessions.tools.enabled`, experiment-controlled), whose
  `vscode_send_remote_message` dispatches `chat/pendingMessageSet` with origin `agent`. Other agents reach a cell
  only through the mesh. The person's own queued or steering message gets `AGENT_HOST_TEXT_QUEUED` (no queue yet).
  The root state never carries `_meta["vscode.remoteSessions"]`, so `vscode_create_remote_session` never picks
  this host. Those tools' `vscode_get_remote_session` can still subscribe to a session open in the Agents window
  and read its latest answer.
- **Deliver only on a click** (CLI 0.46.0): a held message is delivered only when the `chat/inputCompleted` carries
  `_meta["agentHost.inputResponseSource"] == "human_response"`, which VS Code 1.147 adds to an answer the person
  submitted. A question VS Code skipped by itself (a new prompt in that chat, `chat.autoReply`) comes without it
  and declines. This is defence in depth only: the field is client-asserted, and a program with the token can set it.
- **The session list** (CLI 0.46.0): while a session waits for the person (a held message, a tool approval), its list
  status is InputNeeded and unread. Every change of a listed session's title or status goes to every root-channel
  client as `root/sessionSummaryChanged`, so VS Code marks a cell whose session isn't open.
- **When the host stops** (CLI 0.46.0; Ctrl-C, SIGTERM, SIGHUP): before any cell ends or connection closes, every
  open session gets `AGENT_HOST_TEXT_HOST_STOPPING`. A running turn ends with `chat/error` (`hostStopped`);
  otherwise the text comes as a short notice turn. The list status becomes Error. VS Code shows nothing for a
  closed connection alone. From the stop on,
  every client action is refused with the same text: nothing reaches Claude, is delivered or is approved, and no
  new Deliver / Decline question comes up. On Windows, closing the host's console window ends it without the note.
  - **VS Code acknowledges the note before the close** (CLI 0.58.0, from a GUI test: VS Code showed
    nothing). At a disconnect VS Code 1.147 clears that host's state, so a note it hadn't read yet never showed.
    Now, in this order: the note and the list status (above); the listener closes; each connection gets a WebSocket
    ping (8 random bytes) behind the note in the same ordered queue; the host waits for the matching pongs, at most
    `AHP_STOP_ACK_S` (3 s) for all connections together (a client answers a ping only after reading the frames
    before it); when one answered, the connections stay open `AHP_STOP_LINGER_S` (1.5 s) more so VS Code renders
    the note; then the cells end (`AHP_STOP_CELLS_S`, 15 s at most, together); then every connection closes (1001)
    and the host waits up to `AHP_STOP_FLUSH_S` (1 s) for the close frames. A whole stop takes at most about
    3 + 1.5 + 15 + 1 = 20.5 s, usually 2–3 s (the pong comes at once, then the linger and the cells' ends).
  - One terminal line says what VS Code got: `stopping: told {n} VS Code window(s) (acknowledged: {k}) before
    closing, …` (`AGENT_HOST_TEXT_STOP_TOLD`; `…_SOME` names the ones that didn't answer in time, which are
    closed anyway; `…_NONE` when nothing was connected). A "window" is one AHP connection.
  - Ctrl-C, SIGTERM and SIGHUP all take this path (on Windows only Ctrl-C: there SIGHUP doesn't exist and a
    SIGTERM from another process ends the host at once, without the note). One more of them during the stop ends
    its waits at once (`AGENT_HOST_TEXT_STOP_HURRY`); the cells' input is already closed, and each launch still
    ending gets one line per cell, led by `a4sx mesh cell stop <name>`, with the verified pid of a4sx's launch and
    the commands to check and end it (`AGENT_HOST_TEXT_STOP_LEFT`; `--mesh` when another stored cell has that
    name; a plain session has no cell to stop by name, so `…_STOP_LEFT_NO_CELL` gives only the check and the end;
    a new cell's claim gets `…_STOP_LEFT_CLAIM`: `kill -INT`, as its own Ctrl-C path revokes a key it already got,
    and the console's cells page in case it ended another way). A pid is named only when it is verified as a4sx's
    own launch of that session (`_ahp_own_launch_verified`, never raising: the host's own unreaped child, the start time recorded at
    the spawn, this user's, an a4sx `launch` of that cell or claim); otherwise the line names none
    (`…_STOP_LEFT_NOPID` with the `mesh cell stop` command, `…_STOP_LEFT_CLAIM_NOPID` with the console link, and
    nothing for a plain session). The signal handler only sets a flag (no print,
    no lock: it runs on the thread that may be inside the stop); the stop says the hurry line itself. A second
    `stop` call returns at once; a stop that failed partway can be run again.
  - A pong means the client's WebSocket layer read the frames before it, not that VS Code drew the note: the
    linger is for the drawing.
  - A cell that ends during the stop says nothing that contradicts the note: its turn ends with the same note
    (`hostStopped`), not `AGENT_HOST_TEXT_CELL_STOPPED`; a turn that only shows held messages completes with its
    questions closed; a held message isn't reported as "ipc-proxy isn't reachable".
  - The host's WebSocket reader read a client's control-frame masking key after its payload (RFC 6455 has it
    before): a client's ping got a wrong pong and a close code was misread. Fixed in 0.58.0.
- **A continued conversation shows its earlier turns** (CLI 0.47.0): when a session resumes a conversation (a
  stored cell's last one, **Continue a Claude Code session…**, **Convert to a cell…**), the host reads that
  transcript and puts its last `AHP_HISTORY_PAGE` (20) turns into the chat (`chat/turnsLoaded`). Older pages
  stay behind `turnsNextCursor` and load with `fetchTurns` (AHP 1.1).
  - Turns follow Claude Code's own `origin.kind` of each user record: `human` (or none, older transcripts) is a
    prompt of the person; `peer` (a mesh message or a sibling session's, a meta record) a relayed turn shown as
    relayed (origin `systemNotification`), never as the person, with what Claude did for it; `task-notification` a
    background task's notice. Reminders, command echoes, compaction summaries, subagent (`isSidechain`) records,
    thinking blocks and "[Request interrupted …]" aren't shown. A message that arrived while Claude worked (Claude Code's `queued_command`
    attachment, origin `peer` or `task-notification`) is a relayed part of the turn it arrived in, as live. The parts are Claude's text and its tool calls as completed parts (failed when the result was an
    error, a denied call included). No question is ever shown open.
  - The host builds them with its own reducer from the same actions a live turn sends, and applies the same
    cleaning and caps (`_ahp_text`, `AHP_TEXT_MAX`). A transcript line over `AHP_HISTORY_LINE_MAX` is skipped
    unread (so is a line nested too deep to parse), a turn keeps at most `AHP_HISTORY_PARTS_MAX` parts, and a chat
    loads at most `AHP_HISTORY_TURNS_MAX` (500) turns. A retried start keeps the turns already loaded.
  - The first turn's note says how much is shown (`AGENT_HOST_HISTORY_*`). The turns come from the transcript each
    time, so this also works after a host restart.
- **The folder picker** browses only non-hidden folders under your home folder (or the folder the host started in).
  The host lists folders, never files, and gives no file content or size. Anything else is refused.
- **On Windows** (CLI 0.40.0) the host works as on Linux, with these differences:
  - **Reduced isolation only.** There is no Claude Code sandbox on Windows and no separate-user tier for cells, so
    every cell the host starts runs as you. Its shell can read anything you can, the host's token file and VS Code's
    `settings.json` included; the cell's deny rules stop only Claude Code's file tools (Read, Edit). The host can't
    ask the one-time reduced-isolation question: answer it once per cell in a terminal (`a4sx launch --cell NAME`),
    or start the host with `--mesh-reduced-isolation`. What that means for the host: with the token, a cell's shell
    can connect to the host itself and prompt cells, approve its own tool calls and deliver the mesh messages held
    for you. On Windows, Deliver / Decline and tool approvals are therefore a safeguard against messages and
    mistakes, not a boundary against the cell's own agent.
  - **The hold channel** between the host and a cell's ipc-proxy is a connected loopback TCP pair with no name: its
    one-shot listener accepts only its own client's connection (`SO_EXCLUSIVEADDRUSE`, so nobody else can bind
    that port) and is closed at once, so no program can connect to it. Its handle reaches the cell's launch and then the ipc-proxy through their
    handle lists only (`--agent-host-fd H`, `--host-control-handle H`); Claude Code never inherits it. The host, the
    launch and the proxy restrict their process access lists (wait, limited query and stop only), which keeps other
    programs running as you from reading their memory or duplicating that handle out of them (measured on Windows
    11: access denied). Not covered: their threads, which keep Windows' default access, so code running as you could
    still take one over; that is the general limit of reduced isolation on Windows.
  - **Children are hardened before they run** (CLI 0.40.1): each cell's launch, and its ipc-proxy, is created
    suspended, gets that restrictive process access list and its job object from its parent, and only then runs, so
    the moment in which the inherited handle could be duplicated out shrinks from Python's start-up to the instant
    between its creation and its parent's next call. What stays open is that instant and thread access.
  - **The port and "is it running"**: see "Port and identity" below (all platforms).
  - **Two VS Code installs** (CLI 0.40.1): `code` in a terminal can start an old system-wide VS Code while your own
    install is new; both use the same `%APPDATA%\Code\User\settings.json`. a4sx never runs `code`: it reads the
    version of each install and names the one to open (VS Code 1.144 or later has the Agents window).
  - **A file another program has open** (VS Code saving settings.json, a backup tool) can't be replaced on Windows;
    a4sx retries for 2 s, then says it is in use and changes nothing.
  - **VS Code's settings.json keeps its own access list** (CLI 0.40.1) when only you, SYSTEM and administrator
    accounts can open it: it is then replaced in place (ReplaceFileW), so the token in it can be read by you, SYSTEM
    and those administrators. A file that any other account can read, and a new one, is made private to you and
    SYSTEM instead. The backup next to it allows only you and SYSTEM.
  - **The token file** is `%LOCALAPPDATA%\a4sx\agent-host\connection-token`, private by its access list (you and
    SYSTEM) instead of mode 0600; that keeps other accounts out, not a cell's shell (see above).
  - **The listener** on 127.0.0.1 takes `SO_EXCLUSIVEADDRUSE`, so no other program can bind the same address and
    take VS Code's connections.
  - **Processes:** each cell's launch runs in its own kill-on-close job object, with its own process group and a
    hidden console. Ctrl-C in the host's terminal stops the host and its cells cleanly; if the host is killed or its
    window closed, Windows ends every cell it started (Claude Code included). Claude Code is found as for every
    Windows cell (`claude.exe`, or npm's `claude.cmd`).
  - **The folder picker** takes `file:///C:/…` addresses, compares paths without case and hides folders with the
    hidden attribute (`AppData`) as well as dot folders.
- **Port and identity** (CLI 0.40.1, every platform): another program can already listen on 8765 (on a Windows PC a
  VS Code helper did). `setup-vscode` then says so in one line and uses the next free port, in VS Code's entry and
  for later starts; with `--port N` on a taken port it refuses and changes nothing. Whether "the host runs"
  (`status`, a second start, `setup-vscode`) is proved with the token: the host answers a fresh challenge with an
  HMAC of it, so the token is never sent to whatever listens on the port. A host started by an a4sx before 0.40.1
  can't answer it: `status` says so, and a second start or `setup-vscode` asks you to stop it first.
- **A cell that waits for an admin** (in `a4sx mesh cells`) is still served. At the start the host asks the server
  with that cell's own key: if an admin has approved it, the cell shows normally; if not, its title ends in
  "· waits for an admin", and it reaches no other session until then.

**Adding it in VS Code by hand** (instead of `setup-vscode`; these settings are experimental and may be renamed):
- run "Sessions: Add Remote Agent Host..." and paste the `ws://127.0.0.1:PORT/?tkn=…` address, or
- add the address to your user `settings.json`:

```jsonc
"chat.remoteAgentHostsEnabled": true,
"chat.remoteAgentHosts": [
  { "address": "ws://127.0.0.1:8765", "name": "a4sx cells", "connectionToken": "<the token after ?tkn=>" }
]
```

**Be aware:** VS Code stores that token in plain text in your `settings.json` (with `setup-vscode`, a4sx
writes it there and makes the file private to you, mode 0600). Anything running as your user can
read it, and that includes the agents in your cells: a4sx doesn't deny VS Code's settings file to them. With the
token, such an agent could connect to the host and prompt cells, approve their tool calls or deliver held mesh
messages. With **Settings Sync**, `chat.remoteAgentHosts` is synced like other settings,
token included: add it to `settingsSync.ignoredSettings` to keep the token on this machine (a token works only
against this machine's loopback address, and only until the host's next start). If you don't want the token in
`settings.json` at all, don't use `setup-vscode` (or turn it `--off`): add the host with the Command Palette for
the session at hand, and restart the host, which makes a new token, when you're done. This is a known and accepted
exposure: a4sx keeps its own copy of the token out of the cells' reach, but it can't do that for VS Code's copy.
Under the host, the cell's ipc-proxy is the one place that holds mesh messages for your Deliver. A process running
as you that can reach the cell's Claude Code directly (the same reduced-isolation exposure) isn't stopped there.
VS Code's own auto-approve settings for tool calls also apply to cells opened through the host.

## A cell that runs by itself on Windows: `a4sx cell deploy`


One command sets a cell up on a Windows computer so that it runs without a window while your Windows account is
signed in (a Task Scheduler task under `\a4sx\`, run as your account: started when you sign in, and checked every 5
minutes while you are). It does not run while the account is signed out. If Windows signs the account in
automatically, it also comes back after a restart.

You normally get this command from the link that "Set up an unattended cell" on the mesh page gives you; that link's
page shows it ready to paste. It looks like this:

```
a4sx cell deploy --code - --name <cell name> --preset computer --consent reduced-isolation --consent any-command
```

- Run it in a normal PowerShell window, not as administrator: the cell runs as the Windows account that runs the
  command. The code is the setup code (the server's provisioning token, `a4sx_mpt_…`) from the mesh page. It never
  goes on the command line: `--code -` reads it hidden (the page's command passes it that way), and
  `--provision-token-file <file>` reads it from a file only you can read. a4sx first asks the server what the setup
  code is for (that uses nothing up), then, once every check below has passed, uses it up to create the cell and
  takes the cell's key with the one-time cell code the server answers with. A cell code on its own (`a4sx_mcc_…`) is
  not taken here; `a4sx launch --cell -` starts a cell from one.
- On Linux, run it in a normal terminal as the account the cell should run as, not as root; it becomes a user service
  of that account.
- For an unattended run (Task Scheduler, WinRM, ssh without a terminal), use `--provision-token-file`: after a piped
  `--code -`, a4sx gives stdin back to the console and may wait there for an answer to a question.
- The cell can run any command and change any file its Windows account can. It cannot use the mouse, keyboard or
  screen. To give it less, run the command under an account that has less.
- Who may instruct the cell is set where it was defined and shown before anything is set up. a4sx tells the agent
  whose messages to take as instructions and marks each message. That is not a lock: any cell that the mesh's rules
  let through can send it text and try to talk it into running commands. Limit who can message it with the mesh's
  rules. In this version the cell can't read messages from its person's You cell yet.
- Before the code is used, a4sx checks its own files, Claude Code (the version the cell was tested with, signed by
  Anthropic, PBC; a4sx installs it from claude.ai when needed), Git for Windows (when you have none, a4sx asks whether
  it may keep its own copy for its cells: the portable version, a version a4sx checks before use, from github.com,
  about 390 MB in `%LOCALAPPDATA%\a4sx\git\`, for your Windows account only and without administrator rights;
  nothing is installed in Windows and your PATH is not changed; `--install-git` sets it up without asking; if you
  install Git for Windows yourself later, the cell uses yours from its next start), and whether Windows lets a4sx
  create the cell's task. If any of that fails, the code is not used and nothing else is changed; a4sx's own copy of
  Git for Windows, once set up in this run, stays for its cells, and when a4sx removed a copy of its own that it
  couldn't use, it says so. A copy that failed to unpack is removed (a4sx says so if it can't).
- At every start a4sx checks that the cell's copy of Claude Code is the file it installed. That catches a damaged or
  replaced file; it does not stop the agent itself, which runs as the same account.
- The cell gets its model access the way it was defined: a Claude sign-in that you give during the command (the
  cell's own, kept in the cell's folder, apart from yours; `a4sx cell signin <name>` gives it a new one), or its launch
  profile on the router. The agent can read that sign-in, and a message from another cell could steer it into sending
  it out; use only a Claude account you are willing to give this cell. With a router profile, the token is not in the
  agent's environment, but it is in a file the agent can read.
- `keyring:` key references are not supported for a cell set up this way yet; store the key as a file instead
  (`file:<path>`).
- The cell's key is stored so that only your Windows account can read it. An administrator of this computer can
  still get at it.

What it writes, all under `%LOCALAPPDATA%\a4sx\` and private to your account:
- the program in `versions\<version>\`: the runtime, `bin\a4sx.py` and `bin\ipc_proxy.py` (the cell's ipc-proxy runs it in place) and the cell's copy of Claude Code
- `launcher\a4sx.ps1` and `current`
- the cell's folder `deploy\<name>\`: its record, status, sign-in and `cell.log`
- its key under `keys\cells\`
- its ipc-proxy's state, with the proxy's own log, in `agents\<name>\state\`

A cell set up this way writes nothing into `bin\`.

`a4sx cell status <name>` says how it is doing and shows the last lines of its log (the Windows Application event log
gets the same lines when its `a4sx` source exists). `a4sx cell stop <name>` stops it and keeps it stopped;
`a4sx cell start <name>` starts it again; `a4sx cell restart <name>` restarts it.

`a4sx cell undeploy <name>` first revokes the cell's key, which also removes the cell from its mesh, and then removes its task, its key and its files. If a4sx can't reach the mesh or the server refuses, it still removes the cell from this computer, tells you its key may still work and where to remove it in the mesh console, and exits with a non-zero status. If the cell was moved to another computer since, its key here had already been replaced, and a4sx revokes nothing: it removes the cell from this computer only, which leaves the moved cell as it is. If the cell's key isn't on this computer, can't be read, or belongs to another cell, a4sx still removes the rest, revokes nothing, tells you to remove the cell in the mesh console, and exits with a non-zero status; it exits 0 only when the key is confirmed no longer valid or was already replaced.
When the cell's last 3 turns in a row failed with an error from its model (not its Claude sign-in or its plan's
limit, which have their own lines), `a4sx cell status` says it is failing, in three lines:
```
The cell «{name}» runs in «{mesh}», but it is failing: its last {n} turns failed, the first at {t1} and the last at {t2} ({tz}).
The last error: «{error}»
`a4sx cell restart {name}` tries again. If it keeps failing, tell «{definer}», who set it up.
```
Both times are in this computer's time zone, shown with its offset, with the day in front when it isn't today. The error
is shown on one line, at most 200 characters. The last sentence is left out when a4sx doesn't know who set the cell up.
The next turn that goes through clears it, and so does a new start of the cell. `a4sx cell status --json` says the same
in fields: `state` stays `running` and `detail` is `failing`; `turn_errors_consecutive` is the number of failed turns in
a row (0 when none), `turn_error_first` and `turn_error_last` their first and last time (UTC), `turn_error_text` the
last error, and `messages_dropped` how many waiting messages were dropped when the cell stopped because its mesh tools
didn't start (0 when none).
It leaves the a4sx install itself (`versions\…`, `current` and `launcher\`), which a4sx and other cells may use; this
version doesn't offer to remove it.
`a4sx cell undeploy`, even of the last cell, leaves a4sx's own copy of Git for Windows (`%LOCALAPPDATA%\a4sx\git\`),
which other cells may use; `a4sx uninstall` removes it. A Git for Windows you installed yourself is never touched.

## `--agy-approve all-in-workdir` (experimental, Linux)

a4sx checks each file agy reads, and every folder from the working folder down to it, for links and for any change made after the last allowed command finished. A change within a few milliseconds of that finish can't be told apart from the command's own writes. This is a check after the fact, not a sandbox: a4sx can end the cell, but it can't stop a read agy has already made.

If agy runs a command and reads files in the same step, a read stops the cell when the command changed a folder on its path; have the agent run such commands on their own.

Keep everything agy reads on the working folder's own file system: no other disk, subvolume or dataset mounted inside it.

Operational notes:
- **Linux-only local filesystems:** Post-command read/search quiescence requires Linux `/proc/self/mountinfo` and an allowlisted local filesystem (`ext2`, `ext3`, `ext4`, `xfs`, `btrfs`, `tmpfs`, `overlay`, `f2fs`, `zfs`). Network and host-shared filesystems (NFS, SMB/CIFS, 9p, `virtiofs`, `vboxsf`, FUSE) and nested mounts fail closed (post-command unasked reads stop the cell).
- **Granularity window:** Advancing the completion marker by one tick leaves at most one coarse tick (1–10 ms) after command completion.
- **Missing command completion:** If an allowed command's terminal report never arrives (for example, a turn cancelled without a status), unasked reads and searches stop for the rest of the cell.
- **Same-step batch detection:** Relies on `agy 1.5.23`'s measured ACP frame order (a same-step read is reported before the model's next output chunk). Until model output arrives after completion, reads default to the earliest allowed command's `t_allow` (a sequential read with no text between is safely treated as same-batch).
- **`.git/` after `git status`:** Reading under `.git/` immediately after `git status` stops the cell because `git status` updates `.git`'s ctime (expected and fail-closed).
