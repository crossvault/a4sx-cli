# Known issues


## OpenCode cells: what runs without OpenCode asking

Applies to: `a4sx launch --harness opencode --cell <name>` (Linux and Windows), tested with OpenCode 2.6.1.

An OpenCode cell runs OpenCode with your own OpenCode settings. a4sx adds its mesh tools and doesn't change what
OpenCode asks about. A message from another cell could get the agent to use anything below. OpenCode's questions are
a convenience, not a guard: the way out is letting the cell take messages only from cells you trust, or running it
in a container or under a separate computer account.

- **Most tools, with the settings OpenCode ships with.** Out of the box OpenCode 2.6.1 asks only before reading
  `.env` files. Shell commands, file reads, edits and writes, web fetches and web searches, subagents, Code Mode
  scripts (`execute`), skills and secret requests run without asking, unless your OpenCode settings say "ask" for
  them.
- **Tools that never ask, whatever your settings:** starting a new session in any folder and sending text into any
  session (`opencode_session_create`, `opencode_session_prompt`), renaming sessions, moving a session within the
  project, creating and listing worktrees, listing models, and stopping sessions; with some of OpenCode's
  experimental features on, also searching and reading past sessions, cancelling, and waiting.
- **Shell commands, even when your settings make them ask:** commands that only set or clear variables or change
  folders run without asking, and so does a folder change that sends its output to a file, such as `cd x 2>> file`.
  Such a write happens at once and can add text to any file your account can write.
- **Startup files.** Each shell command starts a new shell, so variables and folder changes don't carry over. But if
  your shell is zsh, every command reads `~/.zshenv` (a4sx passes neither `ZDOTDIR` nor `BASH_ENV`, so bash reads
  no startup file): a line written there runs in every later command of the cell, and in your own shells.
- **Windows shell.** On Windows, OpenCode's shell (PowerShell and cmd included) runs as OpenCode ships it, without
  extra restrictions from a4sx. Commands run under your Windows account, and this folder's OpenCode settings and
  plugins apply just as on Linux.
- **Web fetch redirects.** If your settings make web fetches ask, OpenCode asks about the first address only. It
  follows up to 10 redirects without asking again, to any http or https address, including ones on this computer or
  your local network, and the answer goes to the agent.
- **Plugins and skills** from your own OpenCode setup, and OpenCode's built-in ones, load and run as OpenCode loads
  them. Plugin code runs without any question.
- This folder's OpenCode settings apply to the cell, including its plugins, which run code without asking. Start
  cells only in folders you trust.
- **OpenCode's own port and password.** OpenCode starts its own server on 127.0.0.1 with a fresh password it makes
  at every start (`OPENCODE_PASSWORD`). Any program running as you can read that password from the server process
  (`/proc/<pid>/environ`) and use the port: answer OpenCode's questions, or start work in the cell that you never
  see in its window. If you turn on OpenCode's machine linking or browser tunnel in your settings, those parts of its
  server work as OpenCode documents them; a4sx doesn't change them.
- **OpenCode's terminal helper.** OpenCode's terminal helper listens on a socket in `/tmp/opencode-pty-<uid>/`
  (owner-only), with its token in OpenCode's state folder. Any program running as you can reach it.


## OpenCode cells: what a4sx keeps separate from your own OpenCode

An OpenCode cell uses your own OpenCode settings, providers, plugins, skills and AGENTS.md. a4sx keeps only this
separate, so the cell doesn't clash with an OpenCode you run yourself at the same time: OpenCode's database, which
holds its sessions, its saved approvals and its sign-ins (the cell's own file in a4sx's folder for the cell). The
cell's sessions therefore don't show in your own OpenCode's session list. Sign-ins you made in OpenCode 1.x (its
`auth.json`) are copied into the cell's database once, when the cell first starts; sign-ins you made in OpenCode 2.x
aren't in the cell's. Sign in inside the cell if it needs another provider. Anything the agent changes in your
OpenCode settings, plugins or skills also applies to your own OpenCode, and to the cell's next start.

---


## OpenCode cells: restart context is a quoted recap kept by a4sx

Applies to: `a4sx launch --harness opencode --cell <name>` (Linux and Windows), tested with OpenCode 2.6.1.

a4sx starts a new OpenCode session at every start of the cell. To keep basic conversation continuity across
restarts, a4sx saves a recap of the turns it relayed itself
(your messages, relayed peer messages, and the cell's final answers — no tool calls and no tool results) in a private
file (`0600`) inside a4sx's own cell folder (`opencode-recap.<scope>.json`, one for each mesh and cell name),
outside OpenCode's own folders. Anything you or other cells send to this cell, including any password or key you
type, is kept in that file in plain text until the cell is removed. On restart, a4sx feeds back the most recent whole
turns (capped at 8 KB, never cut mid-quote) as one quoted block inside the first user turn of the new session, never
as system text.

Because an OpenCode cell runs under your computer account in reduced isolation, OpenCode, the cell's own commands, and
any other program running as you can read or modify that recap file on disk. On reload, a4sx treats the recap as
untrusted input (applying the same line-quoting and neutral-line handling as live relayed peer text), so its lines
stay inside the quoted block; its words still reach the model as earlier messages and can still steer it, like any
message. Messages you declined and messages refused by the mesh's rules are never written to the recap (and senders
refused later are filtered out on reload). Removing the cell (`a4sx cell undeploy` or `a4sx mesh cell forget`) or
leaving its mesh (`a4sx mesh leave`) removes the recap file.

The recap knows senders by name. If another cell later joins the mesh under the name of one that left, earlier messages from the one that left come back under that name.


## Windows

Windows: a program that tries to start a child outside its job (breakaway), such as Codex's background server, gets an error under a harness a4sx started.

Windows: under the a4sx agent host (VS Code's "Run in Claude Code" and agent-hosted cells), programs a harness started still end when its launch ends, also after a normal exit.

On Windows, when more than 16 messages are sent from one computer to the same cell at the same moment, some of them can get lost, and the sender may not see an error. If an important message gets no answer, ask the cell whether it got it before you send it again. A repair is planned.

## Cells

`a4sx mesh cell forget` can leave a running cell connected. Stop it first with `a4sx mesh cell stop`. To shut a cell out for good, remove it in the mesh console.

This only concerns chats you've attached with `a4sx cell attach`. If you close such a chat, or move its cell to another chat, messages that arrive within about the next second can still go to the old chat. If that chat is closed, nobody sees them, although the sender is told that they arrived. If an important message gets no answer, ask the cell whether it got it before you send it again. A repair is planned.

In rare cases, a session started with `a4sx launch` can still show messages meant for another cell for a short time, until it says that it no longer gets messages for that cell. Then attach the other cell again in its own session with `a4sx cell attach --as <cell name>`.

`a4sx mesh cells` doesn't know which program a cell runs. For a cell that isn't Claude Code, the start command it shows is missing `--harness`, and `--json` can show the wrong answer to whether the cell still needs your yes. Start an OpenCode cell with `a4sx launch --harness opencode --cell <name>`.

If your OpenCode endpoint needs a key, a4sx suggests `a4sx config set harness.opencode_key_ref env:NAME`. That setting doesn't work yet. Set the environment variable `A4SX_OPENCODE_KEY_REF` to `env:NAME` instead.

## Damaged files

If a4sx's list of your cells on this computer is damaged, a4sx builds it again from the stored keys. Your cells stay, also in the mesh, but settings you made for them here are lost. Look at them with `a4sx mesh cells` and set them again. If a stored consent is damaged, a4sx asks for it again.

If `config.json` is damaged, `cell attach` in the Go version of a4sx ignores it and starts with the default settings. The Python version's `a4sx config show` tells you whether the file can be read.
