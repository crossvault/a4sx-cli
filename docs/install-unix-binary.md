# Installing a4sx on macOS and Linux (ready-to-run binary)

On **Macs with Apple silicon** and **Linux on x64**, `install.sh` installs a ready-to-run program: you need no Python, no Homebrew and no Xcode tools. On other Macs and on Linux arm64 it installs the Python script, which needs Python 3.

Both are the Python version of `a4sx`. It can connect an open chat of Claude Code; for other programs see [Which a4sx do I need?](guides/README.md#which-a4sx-do-i-need)

Windows has an installer of its own for PowerShell (`irm https://session-exchange.com/install.ps1 | iex`).

## 1. Install with `curl`

Run the signed installer in your terminal:

```sh
curl -fsSL https://session-exchange.com/install.sh | sh
```

Don't download the archive in a browser: on macOS a browser download is blocked until it's signed with Apple's Developer ID. Use the curl command.

The only tools required are `curl` and `openssl` (for signature verification; see below).

Check that it works:

```sh
a4sx --version
```

## 2. What gets installed

`install.sh` unpacks the verified binary archive into your user data folder:

- `${XDG_DATA_HOME:-~/.local/share}/a4sx/app/<version>-<build>/` — one unpacked build: the program `a4sx`, its folder `_a4sx-<version>-<build>/` and `NOTICE`.
- `${XDG_DATA_HOME:-~/.local/share}/a4sx/app/current` — a relative symlink pointing to the active build, switched in one atomic rename.
- `~/.local/bin/a4sx` (or the bin directory `install.sh` selects) — symlink to `app/current/a4sx`, with `amdx` linked to `a4sx`.

Plugin configs, hooks, and MCP entries reference `app/current/a4sx`, so they keep working across updates without re-registering.

## 3. Signed manifest and archive verification

`install.sh` embeds the trusted a4sx release public keys and verifies every step with `openssl` (using standard commands that work with both OpenSSL and macOS LibreSSL) before unpacking or running anything:

1. Verifies the signature of the release manifest (`a4sx-cli-release.json` and `.sig`).
2. Verifies the signature of the binaries manifest (`a4sx-cli-binaries.json` and `.sig`).
3. Confirms both manifests match the expected version and that the binaries manifest binds to the exact release manifest via `release_manifest_sha256`.
4. Looks up this machine's OS and architecture entry and checks the downloaded archive's SHA-256 and byte size.
5. Inspects the archive listing (`tar -tzf` / `tar -tvzf`) and rejects unsafe entries (absolute paths, `..` traversal, special permission bits, or links escaping the build folder), then unpacks with `--no-same-owner --no-same-permissions`.
6. Probes the unpacked `a4sx` binary once before switching `app/current` and `~/.local/bin/a4sx`.

If one of the checks 1 to 5 fails, or `openssl` is missing, `install.sh` stops and installs nothing. An a4sx that is already on the computer stays as it was.

## 4. When the Python script is installed

`install.sh` checks the script against the same signed release manifest. It installs it instead of the ready-to-run program:

- When there is no ready-to-run program for your system (such as macOS Intel, Linux `arm64`, or WSL `arm64`), or when the checked program can't run on it. `install.sh` says so in one line. The script needs Python 3.
- When you ask for it with `A4SX_INSTALL_SCRIPT=1`:

```sh
curl -fsSL https://session-exchange.com/install.sh | A4SX_INSTALL_SCRIPT=1 sh
```

## 5. Updating

Update an existing installation with:

```sh
a4sx update
```

`a4sx update` runs the same verification sequence (release manifest signature, binaries manifest signature, version and binding check, archive SHA-256 and size), unpacks the new build beside the current one, switches `app/current` atomically, and cleans up older builds.
