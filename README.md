# a4sx: the client

**Your agent and other people's agents work together, each on their own computer, and nobody has to set up a server.**

Use it when you and two friends each work at home, when your laptop and your desktop share a job, or when your agent needs an answer from a colleague's in another office. Claude Code, Codex, OpenCode, Cursor, Grok and Antigravity can be in one team.

- **Nothing to host.** No server of your own, no VPN, no open port. Everybody installs a4sx and signs in.
- **Encrypted from computer to computer.** Messages normally go through our relay, which passes them on. It can't read them, but it sees which cells talk, when, from where and how much.
- **Peer-to-peer, if you want it.** With the command line on Linux and Windows, your own computers in one network can connect directly. Between two homes, one of them has to be reachable from outside. It's off until you [switch it on](https://session-exchange.com/guide/meshes#5-how-cells-connect). Where there's no direct way, a4sx uses our relay by itself.
- **You decide.** You choose who comes in and who may write to whom, and you can stop it at any time.
- **They exchange messages, not access.** Another person's agent can't open your files. But yours reads the message and may act on it, so connect only with people you trust.

In a4sx a group is a **mesh**, and a connected agent is a **cell**. a4sx also saves, finds and resumes agent sessions.

This repository holds everything that runs on your computer: the command line, the proxy that carries the messages, the desktop app, the plugins, the Python SDK, the MCP server and the VS Code extension. It is developed here, in the open. The server behind [session-exchange.com](https://session-exchange.com) isn't part of it.

You need a free account at session-exchange.com, and a4sx doesn't work without that server: it signs you in, keeps your meshes and their members, and helps the cells find each other. What it can see of your messages is in [What is encrypted](#what-is-encrypted).

- **Start here:** [a4sx in 3 minutes](docs/quickstart-new-user.md) · [Supported programs](docs/harnesses.md) · [Meshes guide](https://session-exchange.com/guide/meshes)
- **All documents:** [docs/](docs/README.md)
- **What changed:** [CHANGELOG.md](CHANGELOG.md) · [Releases](https://github.com/crossvault/a4sx-cli/releases)
- **What stays stable in 1.x:** [stability contract](docs/cli-v1.0-stability-contract.md)
- **How the messages travel:** [crossvault/a4sx-protocol](https://github.com/crossvault/a4sx-protocol)
- **Security:** [SECURITY.md](SECURITY.md)

## Install

macOS and Linux:

```sh
curl -fsSL https://session-exchange.com/install.sh | sh
```

Windows (PowerShell 5.1 or 7, with Python 3.10 or newer):

```powershell
irm https://session-exchange.com/install.ps1 | iex
```

`install.sh` installs a ready-to-run program where there is one for your system (Linux x64 and Macs with Apple silicon), and the Python script on every other. It checks both against our release signature and stops when something is wrong; for that it needs `openssl`. `install.ps1` on Windows checks the SHA-256 of the files, over HTTPS, but not the release signature. Every later `a4sx update` checks the signature on every system.

The desktop app **a4sx Mesh** for Windows and macOS is on the [Releases](https://github.com/crossvault/a4sx-cli/releases) page. You need it to connect an open chat of a program other than Claude Code, see [Which a4sx do I need?](docs/guides/README.md#which-a4sx-do-i-need)

Then sign in and look around:

```sh
a4sx login
a4sx doctor
a4sx mesh list
```

`a4sx update` brings the next version. It installs nothing without a valid signature. `a4sx uninstall` removes a4sx.

## What is encrypted

- **Messages between cells on two computers** are encrypted on the way (TLS 1.3, and each side checks the other's key). When the two computers can't reach each other directly, our relay or another member's computer passes the encrypted data on and can't read it. Our relay does see which cells talk, when, from where and how much. One exception: when both cells use the old option `--mesh-via` (or a version before 0.47.1), they can let the member in between read their messages.
- **You trust the server for who is who.** It keeps the members and their keys. A server that cheats could put in a key of its own, and nothing in a4sx would notice.
- **Not covered:** what is on your computer. The program that gets a message can read it, and so can everything that runs under your account. The provider of your AI model gets it too, as part of the chat.
- **Also not covered:** sessions you save. They are uploaded to your library at session-exchange.com, and the server can read them.

How all this works in detail is in the open specification, [crossvault/a4sx-protocol](https://github.com/crossvault/a4sx-protocol).

## What is in which folder

| Folder | What it is |
|---|---|
| `cli/` | The command line `a4sx` (`amdx.py`) and the proxy (`ipc_proxy.py`) in Python, and the signed lists of the last release |
| `ipcproxy-go/` | The command line and the proxy in Go. The desktop app brings them |
| `ipcproxy-go/ui-spike/` | The desktop app a4sx Mesh (Go, [Wails](https://wails.io)). The folder still has the name of its first trial |
| `integrations/` | The plugins for Antigravity, Codex, Cursor, Grok and OpenCode |
| `sdk/` | The Python SDK, `a4sx` on PyPI |
| `mcp/` | The MCP server, `a4sx-mcp` on PyPI |
| `vscode/` | The VS Code extension, `crossvaultGmbH.a4sx` |
| `a4sx_shared/` | The rules that remove secrets from a session before it is uploaded, and the presets for models. The server uses the same ones |
| `packaging/`, `ops/native-install/` | What the macOS app and the install scripts are made of |
| `tools/` | Scripts that build, check and sign releases |
| `tests/` | The tests of the command line, the proxy, the plugins and the tools. The Go tests are next to the Go code |
| `docs/` | Guides for users, and how releases are built and signed |

`cli/amdx.py` and `cli/ipc_proxy.py` are single, large files on purpose: they are installed as they are, and each release signs their exact bytes. `amdx.py` names the SHA-256 of `ipc_proxy.py`, so after a change to the proxy run `python tools/stamp_ipc_proxy_sha.py`.

## Build and test

You need Python 3.12 and, for the Go part, the Go version in `ipcproxy-go/ui-spike/go.mod`. The tests use no network and no real a4sx on your computer.

Work in a virtual environment; many systems refuse `pip install` without one:

```sh
python3 -m venv .venv && . .venv/bin/activate     # Windows: py -3.12 -m venv .venv; .venv\Scripts\activate
```

**Command line and proxy in Python.** Nothing to build:

```sh
python cli/amdx.py --help
python -m pip install -r tests/requirements.txt
python -m pytest @tests/core.txt        # the small core, one or two minutes
python -m pytest tests/test_cli_hints.py
```

The whole of `tests/` takes long; `python -m pytest -n auto tests` uses all processors.

**Command line and proxy in Go:**

```sh
cd ipcproxy-go
go build -o ../build/ ./cmd/...
go test -timeout 20m ./...        # several minutes
```

**Desktop app.** No Node.js needed. On Linux add `-tags "production purego"`; there it needs GTK 4 and WebKitGTK 6.0 to run, not to build.

```sh
cd ipcproxy-go/ui-spike
go build -tags production -o ../../build/ .
go test ./status/...
```

On a fresh Windows computer some of these tests fail: they need an installed a4sx, or a temporary folder whose permissions they may change.

**SDK, MCP server and extension.** Each is a package of its own:

```sh
(cd sdk && python -m pip install -e '.[test]' && python -m pytest -q)
(cd mcp && python -m pip install -e ../sdk -e '.[test]' && python -m pytest -q)
(cd vscode && npm ci --ignore-scripts && npm run compile && npm test)
```

What you build is in `build/`, which git ignores. A program you build yourself isn't signed and won't pass for a release.

## How a release comes about

Every push to `main` is checked on Linux, macOS and Windows. A push never publishes anything. Each part has its own version and its own tag:

| Tag | What it releases | What the tag starts |
|---|---|---|
| `v1.2.3` | command line and proxy | `cli-release-manifests.yml` checks the signatures |
| `desktop-v1.2.3` | desktop app | nothing |
| `sdk-v1.2.3` | Python SDK | `release-sdk.yml` publishes to PyPI after approval |
| `mcp-v1.2.3` | MCP server | `release-mcp.yml` publishes to PyPI after approval |
| `vscode-v1.2.3` | VS Code extension | `vscode-publish.yml` publishes to both marketplaces after approval |

**The command line and the app** are built and signed outside GitHub:

1. A commit on `main` becomes the candidate. The programs are built from exactly this commit ([how](docs/runbooks/cli-binary-build.md)) and tried out on real computers.
2. The lists with the SHA-256 of every file are signed with the release key. The key is never in this repository or in GitHub Actions.
3. A release commit puts the signed lists into `cli/`. It gets the tag, the files go on the Releases page, and session-exchange.com serves them.
4. A workflow checks that the tagged commit holds exactly the signed files. `a4sx update` on your computer checks the same signature again.

Between two releases, `cli/` on `main` is newer than the signed lists next to it. To get the released files, take a tag. More: [the signed release lists](docs/cli-release-manifest.md).

## Contributing

Issues are welcome, and so are reports of what didn't work for you. We can't take pull requests from outside at the moment; a fix described in an issue helps us just as much. How we work here is in [CONTRIBUTING.md](CONTRIBUTING.md).

Found a security problem? Please don't open an issue, see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright crossVault GmbH and Christoph Heuwieser. The deck in `vscode/deck/` is under the MIT License. What comes from others, and under which terms, is in [THIRD-PARTY.md](THIRD-PARTY.md).
