"""CLI_TEXTS of `a4sx <cmd> --help` (subcommand help pages); gen_cli_texts.py reads every cli_texts_*.py."""

TEXTS = [
    ("SubHelpMesh", "usage: a4sx mesh [-h] <subcommand> ...\n\nMeshes of agent sessions across hosts, and the local flows of the ipc-proxy.\n\nsubcommands:\n  create                create a mesh\n  list                  list meshes you belong to\n  show                  show details and members of a mesh\n  invite                create, list, or revoke mesh invites\n  join                  join a mesh with an invite link or request\n  requests              list pending join requests for a mesh\n  approve               approve or decline a pending join request\n  peers                 list a mesh's agent sessions\n  members               list a mesh's members and how many sessions each runs\n  member                change a member's role or remove them from a mesh\n  group                 manage cell groups in a mesh\n  settings              view or change mesh settings\n  policy                show or edit mesh traffic policy\n  permit                allow or deny traffic between cells or groups\n  me                    show your account identity and active meshes\n  usage                 show mesh relay usage\n  leave                 leave a mesh\n  archive               archive a mesh\n  restore               restore an archived mesh\n  transfer              transfer mesh ownership to another admin\n  cells                 list the cells stored on this computer\n  cell                  manage individual cells (create, rename, approve, deny, revoke, stop, forget, default, pin, unpin, local-login, auto-allow, self-guard, follow)\n\noptions:\n  -h, --help            show this help message and exit\n", "go"),
    ("SubHelpMeshInvite", "usage: a4sx mesh invite [-h] [--role {member,admin}] [--email EMAIL] [--max-uses N] [--expires DUR] [--note TEXT] [--public] [--list] [--revoke INVITE_ID] [--no-browser] [--wait] [--json] <mesh>\n\nCreate an invite (you confirm it in the browser, which shows the link once), list invites (--list), or revoke one (--revoke).\n\noptions:\n  -h, --help                show this help message and exit\n  --role {member,admin}     role for the invited member (default: member)\n  --email EMAIL             restrict the invite to one email address\n  --max-uses N              maximum number of times the invite can be used\n  --expires DUR             how long the invite lasts (e.g. 24h, 7d)\n  --note TEXT               a short note for the invite\n  --public                  create a reusable public invite link\n  --list                    list active invites for this mesh\n  --revoke INVITE_ID        revoke an existing invite by id\n  --no-browser              don't open a browser; print the link instead\n  --wait                    wait until you confirm or decline in your browser\n  --json                    output JSON\n", "go"),
    ("SubHelpMeshJoin", "usage: a4sx mesh join [-h] [--request] [--message TEXT] [--workspace ID] [--preview] [--yes] [--no-browser] [--wait] [--json] <target>\n\nJoin a mesh with an invite link (`-` reads it hidden from stdin), ask to join (--request), or join through a workspace link (--workspace).\n\noptions:\n  -h, --help                show this help message and exit\n  --request                 send a join request to the mesh's admins\n  --message TEXT            with --request: a short note for the admins\n  --workspace ID            join through this workspace's open link (in your browser)\n  --preview                 show what the invite is for without joining\n  --yes                     skip the confirmation prompt after the join text\n  --no-browser              don't open a browser; print the link instead\n  --wait                    wait until you confirm or decline in your browser\n  --json                    output JSON\n", "go"),
    ("SubHelpMeshPeers", "usage: a4sx mesh peers [-h] [--cell CELL] [--json] [--no-browser] <mesh>\n\nList a mesh's agent sessions.\n\noptions:\n  -h, --help                show this help message and exit\n  --cell CELL               show state from this cell of yours\n  --json                    output JSON\n  --no-browser              don't open a browser; print the link instead\n", "go"),
    ("SubHelpMeshMembers", "usage: a4sx mesh members [-h] [--status {active,suspended,left,removed}] [--json] [--no-browser] <mesh>\n\nList a mesh's members and how many sessions each runs.\n\noptions:\n  -h, --help                show this help message and exit\n  --status STATUS           filter by status: active, suspended, left, or removed\n  --json                    output JSON\n  --no-browser              don't open a browser; print the link instead\n", "go"),
    ("SubHelpMeshCreate",
     "usage: a4sx mesh create [-h] [--policy POLICY] [--description TEXT] [--join-policy POLICY] "
     "[--protocol PROTO] [--protocol-version VER] [--no-browser] [--wait] [--json] <name>\n\n"
     "Create a mesh. It's yours and private: people join only when you invite them.\n\n"
     "options:\n"
     "  -h, --help                show this help message and exit\n"
     "  --policy POLICY           which cells can message each other: open (every cell, the default), "
     "own (only cells of the same person) or closed (only pairs you allow)\n"
     "  --description TEXT        a short description of the mesh\n"
     "  --join-policy POLICY      invite (the default) or request (people can ask to join; you confirm this in your browser)\n"
     "  --protocol PROTO          a label for what the mesh is used for (default: a4sx.cells)\n"
     "  --protocol-version VER    the version of that label (default: 0.1)\n"
     "  --no-browser              don't open a browser; print the link instead\n"
     "  --wait                    wait until you confirm or decline in your browser\n"
     "  --json                    output JSON\n", "go"),
    ("SubHelpMeshList",
     "usage: a4sx mesh list [-h] [--mine] [--joinable] [--json] [--no-browser] [--protocol PROTO] "
     "[--protocol-version VER] [--workspace ID] [query]\n\n"
     "List meshes you belong to or can join.\n\n"
     "options:\n"
     "  -h, --help                show this help message and exit\n"
     "  --mine                    only meshes you own\n"
     "  --joinable                only meshes you can join\n"
     "  --json                    output JSON\n"
     "  --no-browser              do not open a browser if sign-in is needed\n"
     "  --protocol PROTO          filter by protocol\n"
     "  --protocol-version VER    filter by protocol version\n"
     "  --workspace ID            filter by workspace id\n", "go"),
    ("SubHelpMeshShow",
     "usage: a4sx mesh show [-h] [--json] <mesh>\n\n"
     "Show details and members of a mesh.\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n"
     "  --json                output JSON\n", "go"),
    ("SubHelpMeshMe",
     "usage: a4sx mesh me [-h] [--json]\n\n"
     "Show your account identity and active meshes.\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n"
     "  --json                output JSON\n", "go"),
    ("SubHelpMeshUsage",
     "usage: a4sx mesh usage [-h] [--json]\n\n"
     "Show mesh relay usage.\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n"
     "  --json                output JSON\n", "go"),
    ("SubHelpMeshCells",
     "usage: a4sx mesh cells [-h] [--json] [--refresh]\n\n"
     "list the cells stored on this computer\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n"
     "  --json                output JSON\n"
     "  --refresh             fetch fresh relay usage from the server\n", "go"),
    ("SubHelpMeshCellStop",
     "usage: a4sx mesh cell stop [-h] [--mesh MESH] <name>\n\n"
     "Stop a running mesh cell on this host.\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n"
     "  --mesh MESH           mesh name or id (when the cell name is ambiguous)\n", "go"),
    ("SubHelpCell",
     "usage: a4sx cell [-h] <subcommand> ...\n\n"
     "Check a cell's own mesh state and deliveries, or attach/diagnose a cell.\n\n"
     "subcommands:\n"
     "  attach                attach this session to a mesh cell\n"
     "  autostart             choose whether a cell comes back after a restart\n"
     "  detach                detach a stopped cell from this computer\n"
     "  diagnose              inspect a cell's mesh state, proxy, and deliveries\n"
     "  slow-down-replies     show or change whether endless replies between two cells are slowed down\n"
     "  status                show a cell's current status\n"
     "  wake                  show or change whether new messages start work in this chat\n"
     "  who                   show which cell an id names\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n", "go"),
    ("SubHelpCellAutostart",
     "usage: a4sx cell autostart [-h] --as NAME (on|off) [--mesh MESH_ID] [--json]\n\n"
     "Turn after-restart recovery on or off for a cell on this computer.\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n"
     "  --as NAME             cell name on this computer\n"
     "  --mesh MESH_ID        mesh id or name (when the cell name is ambiguous)\n"
     "  --json                output JSON\n", "go"),
    ("SubHelpCellDetach",
     "usage: a4sx cell detach [-h] --as NAME [--mesh MESH_ID] [--json]\n\n"
     "Detach a stopped cell from this computer (removes its local binding and its after-restart entry; keeps its stored key).\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n"
     "  --as NAME             cell name to detach\n"
     "  --mesh MESH_ID        mesh id (when the cell name is ambiguous)\n"
     "  --json                output JSON\n", "go"),
    ("SubHelpCellAttach", 'usage: a4sx cell attach [-h] [--mesh MESH_ID] [--create-mesh NAME] [--as NAME] [--join -] [--harness HARNESS] [--conversation ID] [--target-pid PID] [--target-session SID] [--json]\n\nAttach a session to a mesh cell.\n\noptions:\n  -h, --help            show this help message and exit\n  --mesh MESH_ID        mesh id (msh_...) to attach to\n  --create-mesh NAME    create a new mesh and attach to it in one step\n  --as NAME             cell name to claim in the mesh\n  --join -              read a mesh invite from stdin\n  --harness HARNESS     which harness the session runs: claude-code, antigravity, claude-desktop, codex, cursor, opencode, grok, or chatgpt (also: claude, agy)\n  --conversation ID     the Antigravity conversation to attach\n  --target-pid PID      attach a running Claude Code session by its PID (run it from a terminal outside any agent session)\n  --target-session SID  the id of the Claude Code session to attach (checked against --target-pid when both are given)\n  --json                output JSON\n', "go"),
    ("SubHelpCellDiagnose",
     "usage: a4sx cell diagnose [-h] [--json] [--cell CELL] [peer]\n\n"
     "Inspect a cell's mesh state, proxy, and deliveries.\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n"
     "  --cell CELL           cell name or id to diagnose\n"
     "  --json                output JSON\n", "go"),
    ("SubHelpPlugin",
     "usage: a4sx plugin [-h] <subcommand> ...\n\n"
     "Install, uninstall, or inspect the a4sx plugin for a supported harness\n"
     "(claude-code, antigravity, claude-desktop, codex, cursor, opencode, grok, chatgpt).\n\n"
     "subcommands:\n"
     "  install               install the a4sx plugin for a harness\n"
     "  uninstall             uninstall the a4sx plugin for a harness\n"
     "  status                show plugin install status for a harness or --all\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n", "go"),
    ("SubHelpLogin",
     "usage: a4sx login [-h] [--no-browser] [--yes] [--provider PROVIDER] [--base URL] [--token TOKEN]\n\n"
     "Sign in (browser device-login or --token) and provision your free personal library.\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n"
     "  --no-browser          print the sign-in URL instead of opening a browser\n"
     "  -y, --yes             skip interactive confirmation prompts\n"
     "  --provider PROVIDER   identity provider to use\n"
     "  --base URL            override the a4sx server base URL\n"
     "  --token TOKEN         authenticate using an existing session token\n", "go"),
    ("SubHelpLogout",
     "usage: a4sx logout [-h] [--all]\n\n"
     "Sign out here: try to revoke this computer's stored credential on the server, then delete it.\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n"
     "  --all                 delete all saved sign-in keys on this computer (does not sign out other devices)\n", "go"),
    ("SubHelpOrchestrate",
     "usage: a4sx orchestrate [-h] [--config PATH] [--no-tray] [--once] [--json]\n\n"
     "Run the background host orchestrator (internal, outside 1.x SemVer).\n\n"
     "options:\n"
     "  -h, --help     show this help message and exit\n"
     "  --config PATH  path to the host orchestrator config file\n"
     "  --no-tray      run without the system tray icon\n"
     "  --once         run one reconciliation pass and exit\n"
     "  --json         emit JSON output\n", "go"),
    ("SubHelpHostStatus",
     "usage: a4sx host-status [-h] [--config PATH] [--json]\n\n"
     "Show read-only status of the background host orchestrator (internal, outside 1.x SemVer).\n\n"
     "options:\n"
     "  -h, --help     show this help message and exit\n"
     "  --config PATH  path to the host orchestrator config file\n"
     "  --json         emit JSON output\n", "go"),
    ("SubHelpAgyPlugin",
     "usage: a4sx agy-plugin [-h] <subcommand> ...\n\n"
     "Internal Antigravity plugin subcommands (hooks, MCP server, conversation attach, and status).\n\n"
     "subcommands:\n"
     "  hook                  run an Antigravity lifecycle hook (session-start, session-end)\n"
     "  mcp                   run the Antigravity MCP stdio server\n"
     "  attach                attach an Antigravity conversation to a stored cell\n"
     "  status                show Antigravity plugin install and hook status\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n", "go"),
    ("SubHelpInstall",
     "usage: a4sx install [-h] [--dir DIR] [--plugin PLUGIN] [--autostart] [--no-autostart] [--no-launch-agent] [--yes] [--json]\n\n"
     "Install this a4sx binary for your user account, or turn autostart off without reinstalling.\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n"
     "  --dir DIR             install directory\n"
     "  --plugin PLUGIN       optional plugin choice: claude-code or none (for antigravity, use a4sx plugin install antigravity)\n"
     "  --autostart           enable autostart at sign-in\n"
     "  --no-autostart        turn off and remove autostart only (keeps binaries installed)\n"
     "  --no-launch-agent     do not install the macOS LaunchAgent\n"
     "  --yes                 skip interactive confirmation prompts\n"
     "  --json                output JSON\n", "go"),
    ("SubHelpUpdate",
     "usage: a4sx update [-h] [--version VERSION] [--allow-downgrade] [--base URL] [--json]\n\n"
     "Update this a4sx binary from a signed release.\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n"
     "  --version VERSION     target version to install\n"
     "  --allow-downgrade     allow installing an older version\n"
     "  --base URL            override the a4sx release base URL\n"
     "  --json                output JSON\n", "go"),
    ("EnvLegacyWarnText", "ENV_TEXT_LEGACY_WARN"),
    ("SubHelpDocs", 'usage: a4sx docs [-h] [topic]\n\nWhere the docs are: a short summary and the page for a topic (launch, mesh, router, library, connect, uninstall).\n\noptions:\n  -h, --help            show this help message and exit\n', "go"),
    ("SubHelpDoctor", 'usage: a4sx doctor [-h] [--fix-permissions] [--json] [path]\n\nRun a read-only pre-flight check (server, sign-in, permissions, config, locks, harnesses, clock) and print a plain-words summary.\n\noptions:\n  -h, --help            show this help message and exit\n  --fix-permissions     make the a4sx folders (or PATH) and everything in them private to you, item by item; links, junctions and hard-linked files are left alone\n  --json                print the pre-flight report as JSON\n', "go"),
    ("SubHelpMeshCellCreate",
     "usage: a4sx mesh cell create [-h] [--ttl MIN] [--no-browser] <mesh> <name>\n\n"
     "Reserve a cell in a mesh and print its single-use claim code.\n\n"
     "options:\n"
     "  -h, --help            show this help message and exit\n"
     "  --ttl MIN             minutes until the claim code expires (5-60, default: 15)\n"
     "  --no-browser          don't open a browser; print the link instead\n", "go"),
    ("SubHelpLaunch",
     "usage: a4sx launch [-h] [--cell [NAME]] [--mesh MESH_ID] [--harness HARNESS] [--mesh-reduced-isolation] [--mesh-isolated] [-- ... ]\n\n"
     "Start a harness session from your launch profile, or as a stored mesh cell.\n\n"
     "options:\n"
     "  -h, --help                 show this help message and exit\n"
     "  --cell [NAME]              start a stored mesh cell (omit NAME for the default cell, or `-` for a claim code)\n"
     "  --mesh MESH_ID             mesh id when the cell name exists in more than one mesh\n"
     "  --harness HARNESS          harness to start (claude-code, opencode, codex, grok)\n"
     "  --mesh-reduced-isolation   acknowledge reduced isolation on hosts without OS sandboxing\n"
     "  --mesh-isolated            require OS sandboxing for the cell\n", "go"),
    ("SubHelpUninstall",
     "usage: a4sx uninstall [-h] [--dir DIR] [--keep-plugin] [--skip-stop-proxies] [--delete-keys] [--yes] [--json]\n\n"
     "Remove a4sx from this computer (asks first; Claude Code stays).\n\n"
     "options:\n"
     "  -h, --help                 show this help message and exit\n"
     "  --dir DIR                  install directory to remove\n"
     "  --keep-plugin              leave installed harness plugins in place\n"
     "  --skip-stop-proxies        do not stop running cell proxies first\n"
     "  --delete-keys              also remove stored cell keys (requires confirmation)\n"
     "  --yes                      skip interactive confirmation prompts\n"
     "  --json                     output JSON\n", "go"),
    ("MeshListEmptyText", "no meshes you can see (create one with `%s mesh create`, or join through an invite)", "go"),
    ("MeshListWaitingOneText", "1 cell waits for approval", "go"),
    ("MeshListWaitingManyText", "%d cells wait for approval", "go"),
    ("MeshCellsEmptyText", "  (no cells are stored on this host; `%s cell attach` attaches a chat, or `%s launch --cell -` starts one with a code from the console)", "go"),
    ("MeshCellsDefaultHintText", "\n* the default cell: `%s launch --cell` starts it", "go"),
    ("MeshCellsStandaloneHintText", "add it to a mesh in the console (Cells)", "go"),
    ("MeshCellsMineHeaderText", "\nOn other computers (your account):", "go"),
    ("MeshCellsMineEmptyText", "\n  (no other cells of your account on other computers)", "go"),
    ("PyCompletionHelpLine", "    completion            print the shell completion script: eval \"$(a4sx completion bash)\"\n", "go"),
    ("GoCompletionHelpLineWin", "    completion            print the shell completion script for Unix shells (bash/zsh)\n", "go"),
]
