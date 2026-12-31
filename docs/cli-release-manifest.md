# CLI release manifest

`crossvault/a4sx-cli` publishes signed CLI releases (`a4sx-cli-release/v1` and `a4sx-cli-binaries/v1`).

## Status

- **A release that isn't signed correctly is not installed.** Since CLI 1.0.0, `RELEASE_SIG_REQUIRED = True` in
  `cli/amdx.py`: when the signed manifest is missing or its check fails, `a4sx update` stops and the installed version
  stays as it is. The same holds for automatic updates. Older CLIs only printed a warning and went on. What 1.0
  promises: `docs/cli-v1.0-stability-contract.md`.
- **Two release keys are pinned** in `TRUSTED_RELEASE_KEYS`, a primary (`a4sx-cli-release-2026-12`) and a backup
  (`a4sx-cli-release-2026-12-backup`), created 2026-12-09, both RSA 3072. Their fingerprints (SHA-256 of the DER
  SubjectPublicKeyInfo): primary `74a207c6451bbcc008b344ef9bcc569452a327e051d59da1bffdba79cf25c960`, backup
  `ee6837a0d3aa41101a12fc8c379c0bac1fade5ea325e14966ca3558d80708fd4`. No test key is pinned; the tests bring their own.
- **No workflow of this repository can sign the CLI today.** `.github/workflows/cli-release-manifests.yml` only checks the
  signatures. Releases are signed by hand, and the release key is never stored on GitHub.

## Security boundary: read this first

**Whoever holds a release key can sign a malicious CLI.** Every CLI accepts what a pinned key has signed. So the key
is only used by a small, stdlib-only signer (`tools/cli_release_sign.py`) that reads the manifest as data and runs
nothing else from this repository. That narrows the risk; it doesn't remove it.

Signing protects against a compromised **update server, asset store, CDN or edge path**, a misissued TLS certificate,
and a hostile `A4SX_BASE`: none of those hold the key, so none of them can make a CLI accept other bytes. It does
**not** protect against a stolen release key, a compromised computer that signs or builds a release, or a malicious
commit that gets into a release. Those are covered, as far as they are covered, by who may push and sign and by reading
the changes, not by this signature.

## What it covers, and what it doesn't

The checks below are made by the CLI. They don't depend on what the server says about itself.

| Covered | Not covered |
|---|---|
| The manifest's signature, against a key pinned in the **running** CLI | The first hop to 0.59.114 itself, which is fetched by an older CLI that has no verifier (TLS only) |
| sha256 of the downloaded `amdx.py`, against the signed manifest | CLIs older than 1.0.0: they report a failed check and update anyway |
| The new CLI's `IPC_PROXY_SHA`, which must equal the signed `ipc_proxy_sha` and `files["ipc_proxy.py"]` | `install.ps1` (first install on Windows): it checks the SHA-256 of the files, not the signature |
| The downloaded `ipc_proxy.py`, which must hash to that signed value or is not written | `next_keys`: carried in the format, not acted on yet |
| No downgrade: the signed `version` is not lower than the running one, and equals the new file's `__version__` | `browser_host.py`: not served today, so not in the manifest |
| A window on `issued_at`: no more than 180 days old and no more than 24 h in the future. This bounds how old a replayed release can be; it is **not** freshness (see below) | Replay and freeze inside that window (see below) |

A signed release at the **same** version as the running CLI is accepted, so `a4sx update` stays idempotent. Only a
lower version counts as a downgrade.

### Replay and freeze (not covered)

Nothing in the manifest says it is the **latest** release. Inside the 180-day window a hostile server, CDN or
`A4SX_BASE` can:

- **replay** any genuinely signed release at or above the running version: an older-but-not-lower release with a
  bug fixed later, or a release that still pins a key revoked since (until the CLI has updated past the revocation);
- **freeze**: withhold updates, serve the running version again, or serve nothing, so a fix never arrives.

Both need only bytes that were signed once. Closing them needs a freshness signal the server can't fake (for example
a short-lived signed "latest" statement, or the version checked against a second, independent source). That is not
in this change.

## One exact version, a floor, and downgrades (CLI 0.59.162)

- **One version per update.** `a4sx update` asks `GET /cli/version` once, then fetches `amdx.py`, `release.json`,
  `release.json.sig` and `ipc_proxy.py` from the immutable `/cli/<X.Y.Z>/` routes and checks every file against that
  version and against each other. A release landing between two requests can't pair one version's CLI with another's
  manifest any more. When the server has moved on meanwhile and no longer serves `<X.Y.Z>` (returning 404), `update`
  stops with "run `a4sx update` again"; nothing is changed. Previously published versions may still be served under
  `/cli/<X.Y.Z>/` with their signed manifests while retained on the server (subject to the release floor and manifest
  age limit), though older downloads are not guaranteed to stay available indefinitely.
- **Old servers.** A 404 on `/cli/<X.Y.Z>/` while `/cli/version` still names that version (or no `/cli/version` at
  all) means a server without the versioned routes: `update` falls back to `/cli/<name>.py` and `/cli/release.json`,
  with the same checks (the CLI must be the named version; floor, downgrade, signature). The fallback can only bring
  the race back as a refusal; it can't get other bytes accepted.
- **`RELEASE_FLOOR`** (pinned in `cli/amdx.py`): `update` never installs a version older than it, with or
  without `--version` / `--allow-downgrade`. Nothing a server sends moves it.
- **v1 stays floor-free.** v1 parsers refuse unknown fields, so a `floor` in `release.json` would make every installed
  CLI read the manifest as "not in the expected format". A signed floor that can raise `RELEASE_FLOOR` waits for
  manifest v2, a separate signed file.
- **`--version X.Y.Z`** installs that version; **`--allow-downgrade`** is needed to go below the installed version
  (never below the floor). Without it, an older version is refused before anything is downloaded; from an old server
  without `/cli/version`, only after the download, before anything is written.

## Not part of the a4sx protocol

`/cli/release.json[.sig]` is how this implementation distributes its own client, not mesh wire behaviour, so it is
documented here in `docs/` and not in the public a4sx-protocol spec.

## Files

| In the release / active CLI dir | Served at | Content |
|---|---|---|
| `a4sx-cli-release.json` | `GET /cli/release.json` | the manifest, canonical JSON |
| `a4sx-cli-release.json.sig` | `GET /cli/release.json.sig` | the detached signature |
| `amdx.py` (versioned) | `GET /cli/<X.Y.Z>/amdx.py`, `GET /cli/<X.Y.Z>/a4sx.py` | immutable CLI bytes for `<X.Y.Z>` when `<X.Y.Z>` is the current version or a previously published signed version still served by the server (404 otherwise) |
| `ipc_proxy.py` (versioned) | `GET /cli/<X.Y.Z>/ipc_proxy.py` | immutable ipc-proxy bytes for `<X.Y.Z>` when served (404 otherwise, or when `ipc_proxy.py` is missing or fails the `IPC_PROXY_SHA` pin) |
| `a4sx-cli-release.json` (versioned) | `GET /cli/<X.Y.Z>/release.json` | canonical JSON manifest for `<X.Y.Z>` (signed file verbatim when present and matching — required for previously published versions; otherwise a generated unsigned summary for the current version only; 404 when not served, or when `ipc_proxy.py` is missing or fails the `IPC_PROXY_SHA` pin) |
| `a4sx-cli-release.json.sig` (versioned) | `GET /cli/<X.Y.Z>/release.json.sig` | verbatim detached signature only when matching signed manifest + `.sig` exist and `ipc_proxy.py` matches `IPC_PROXY_SHA`, else 404 |

The server serves the signed manifest, `.sig`, and script files verbatim from the active CLI dir (while an unsigned `/cli/<X.Y.Z>/release.json` is a generated summary), either the asset
bundle's `cli/` or the image's. Previously published versions may also still be served under `/cli/<X.Y.Z>/` with their
signed manifests while present on the server, subject to the release floor and manifest age limit (older downloads are
not guaranteed to remain available indefinitely). When a version or file is absent it returns 404, and the CLI then
warns "no signed release manifest was served".

## Manifest format

The manifest is canonical JSON: `json.dumps(m, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`, with no
whitespace and no trailing newline. The CLI rejects any other byte form, any unknown field and any duplicate key.
The single implementation is `release_manifest_canonical` / `release_manifest_parse` in `cli/amdx.py`, and the tools
load that code.

| Field | Type | Meaning |
|---|---|---|
| `version` | `"X.Y.Z"` | the CLI version, which equals `__version__` in the signed `amdx.py` |
| `files` | object | exactly `{"amdx.py": sha256hex, "ipc_proxy.py": sha256hex}` |
| `ipc_proxy_sha` | sha256hex | equals `IPC_PROXY_SHA` in `amdx.py` and `files["ipc_proxy.py"]` |
| `issued_at` | `"YYYY-MM-DDTHH:MM:SSZ"` | UTC |
| `key_id` | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` | the key that signs; selects the pinned key |
| `alg` | string, **required** | the signature algorithm, today `"RS256"`. The CLI refuses a missing `alg`, an `alg` it doesn't implement, and an `alg` that isn't the pinned key's. A new algorithm (e.g. Ed25519) needs no format change |
| `next_keys` | list, optional | public keys announced for rotation (`key_id`, `kty`, `alg`, `n`, `e`). Not acted on in 0.59.114 |
| `runtime` | object, optional (CLI 0.59.192) | the macOS runtime's pins: `{"version": "3.12.16+20261201", "macos-arm64": sha256hex, "macos-x86_64": sha256hex}`, equal to `RUNTIME_VERSION` / `RUNTIME_SHA` in the signed `amdx.py` (else `file_mismatch`). Written only with `tools/cli_release_manifest.py --with-runtime`: a CLI before 0.59.192 refuses it as an unknown field (see "v1 stays floor-free"), so it stays off until it is turned on on purpose. The pins are signed either way, through `files["amdx.py"]` |

Example:

```
{"alg":"RS256","files":{"amdx.py":"<64 hex>","ipc_proxy.py":"<64 hex>"},"ipc_proxy_sha":"<64 hex>","issued_at":"2026-12-08T09:00:00Z","key_id":"a4sx-cli-release-2026-12","version":"0.59.114"}
```

## The binary route
macOS and Linux can install `a4sx` as a frozen program instead of the Python script: a onedir folder (the program
plus its own Python) packed as a tar.gz, one per OS and processor. Windows stays on the Python installer for now.
How the archives are built: `docs/runbooks/cli-binary-build.md` (`tools/build_binary.py`).

- **The release manifest is unchanged.** `a4sx-cli-release.json` keeps exactly the format above, byte for byte, so
  every CLI that reads it today keeps accepting it.
- **A separate signed binaries file.** `a4sx-cli-binaries.json` and `a4sx-cli-binaries.json.sig` sit next to it in
  the served CLI dir. Canonical JSON like the manifest (sorted keys, no whitespace, ASCII) with exactly these keys:
  `alg` (`"RS256"`), `key_id` (the manifest's rule), `version` (`X.Y.Z`), `issued_at` (`YYYY-MM-DDTHH:MM:SSZ`),
  `release_manifest_sha256` (the sha256 of the exact `a4sx-cli-release.json` bytes it belongs to) and `binaries`:
  1–12 entries `"<os>-<arch>"` (`<os>` linux/macos/windows, `<arch>` x64/arm64) →
  `{"sha256": sha256hex, "size": bytes (1–268435456), "url_path": "/cli/<version>/<name>"}`, where `<name>` is
  `a4sx-<os>-<arch>.tar.gz` (linux, macos) or `a4sx-<os>-<arch>.zip` (windows) and `url_path` must be exactly that.
- **Its signature.** Same keys (`TRUSTED_RELEASE_KEYS`) and the same `.sig` form (base64url without padding, one
  line). The signing input is `b"a4sx-cli-binaries/v1\n"` followed by the file's bytes; the manifest's is
  `b"a4sx-cli-release/v1\n"` followed by its bytes. The prefixes keep the two apart: a signature of one kind never
  verifies as the other.
- **The binding.** `release_manifest_sha256` ties the binaries file to one signed release manifest; a binaries file
  bound to any other manifest is not served and not accepted.
- **Versioned routes.** `/cli/<X.Y.Z>/binaries.json` and `/cli/<X.Y.Z>/binaries.json.sig`, served verbatim
  (`no-cache`, `x-a4sx-sha256`) while `<X.Y.Z>` is the current version or a previously published signed version still
  served by the server (subject to the release floor and manifest age limit; older downloads are not guaranteed to stay
  available indefinitely), the signed release manifest for `<X.Y.Z>` matches, and the binaries file is canonical,
  well-shaped, for `<X.Y.Z>` and bound to that manifest; the `.sig` only then and when it exists. Otherwise 404 with
  the reason. The server checks no signature, as for
  `release.json`.
- **The archives.** `/cli/<X.Y.Z>/a4sx-<os>-<arch>.tar.gz` (`.zip` on windows), served `no-cache` with its sha256
  as the etag (not immutable: a version re-signed with a rebuilt archive keeps its URL), only when that
  binaries file pins it and the bytes match both its sha256 and its size. The server reads them from
  `AGENT_MDX_CLI_BIN_DIR` when set, else `<asset store>/cli-bin`, else `<data dir>/cli-bin`; inside it
  `<bin dir>/<X.Y.Z>/<name>`.
- **The archive's layout.** Its top level is exactly: the program `a4sx` (executable), one contents folder
  `_a4sx-<X.Y.Z>-<8 hex>` (unique per build) and `NOTICE`. Anything else and the installer doesn't use it.
- **What install.sh checks.** The server bakes in only the version (when a qualifying binaries file pins a linux or
  macOS archive) and the release keys as PEM. With `openssl` (only `openssl base64 -d -A` and
  `openssl dgst -sha256 -verify`, so macOS's LibreSSL works too), in this order: the release manifest's signature,
  the binaries file's signature, both for that version, the binding, this machine's entry and its `url_path`, then
  the archive's sha256 and size. Before unpacking it lists the archive (`tar -tzf` and `tar -tvzf`) and refuses any
  entry that isn't a plain file, a folder or a link that stays inside, any setuid, setgid or sticky bit, an absolute
  name, a `..` part, or a name outside `[A-Za-z0-9._+@/-]`; it unpacks with `--no-same-owner --no-same-permissions`
  (GNU tar and bsdtar) into `${XDG_DATA_HOME:-~/.local/share}/a4sx/app/<X.Y.Z>-<8 hex>/` (an `XDG_DATA_HOME` that
  isn't absolute is ignored). A folder of that name already there is never reused: it is moved aside to
  `.old.<build>.<pid>` (the CLI removes those later) and the verified build takes its place. As root it takes the
  binary route only when every folder from that app folder up to `/` is owned by root and not writable by group or
  others. It runs the program once as a probe, then switches `app/current` (a link to that build) and `$BIN/a4sx` (a link to `app/current/a4sx`;
  `amdx` links to `a4sx`), each in one rename. Without `openssl`, or when a check fails, it stops and installs
  nothing. When the checked program can't be put in place or doesn't run, it says so and installs the Python script, checked
  against the same release manifest. `A4SX_INSTALL_SCRIPT=1` skips the program.
- **What `a4sx update` checks.** The same order: the release manifest's signature, the binaries file's signature,
  the version, the binding, then the archive's sha256 and size.
- **The tools.** `tools/cli_binaries_manifest.py` builds the binaries file (and `--check`, `--verify-sig`). Builds use
  pinned checksums: it needs each archive's build record beside it (`<archive>.build.json`, from
  `tools/build_binary.py`) and refuses a test build, an archive built from other pins than its checkout's, another
  version than the release manifest's, and archives that don't all come from one commit of a clean git checkout with
  the release manifest's a4sx files.
  `tools/cli_release_sign.py --kind binaries` signs it.

## Companion desktop release manifest (§43.3b)

Desktop application bundles (universal macOS `.app` tarball, macOS `.dmg`, Windows desktop zip) are distributed via a
separate companion manifest (`desktop.json` + `desktop.json.sig`) under `/cli/<X.Y.Z>/`, leaving
`a4sx-cli-binaries.json` strictly keyed by `(linux|macos|windows)-(x64|arm64)`:

- **Domain separation:** `tools/cli_release_sign.py --kind desktop` signs `b"a4sx-desktop-release/v1\n"` followed by
  the exact canonical `desktop.json` bytes (strictly distinct from `a4sx-cli-release/v1\n` and `a4sx-cli-binaries/v1\n`).
- **Schema & binding:** closed top-level object (`alg`, `artifacts`, `issued_at`, `key_id`, `release_manifest_sha256`,
  `schema_version: 1`, `version`), 1..8 artifact entries keyed by `^[a-z0-9]+(-[a-z0-9]+){1,5}$` (v0.12.35 defines
  `macos-universal-app-tar`, `macos-universal-dmg`, `windows-x64-app-zip`), closed `{sha256, size, url_path}`
  descriptors (`1..512 MiB`, strict same-origin `/cli/<X.Y.Z>/[A-Za-z0-9._-]+` without `..`), bound to
  `sha256(a4sx-cli-release.json)` and `version`. Well-formed unknown keys are ignored by clients selecting known keys;
  malformed keys or descriptors fail closed.
- **Building the packages:** release builds come from a clean git checkout of the release commit, never with
  `--commit` or `--allow-dirty`. `tools/build_desktop_release.sh` builds with pinned checksums: it downloads the
  official Go archive for the build host from go.dev (or takes `--go-archive FILE`), checks it against
  `tools/go-toolchain.sha256` before unpacking, and uses only that Go, with its own build and module caches, after
  `go mod download` and `go mod verify` in both modules. `build-info.json` names the archive and its SHA-256. A new Go
  version changes `ipcproxy-go/ui-spike/go.mod` and `tools/go-toolchain.sha256` together.
- **Stays in `cli/`:** until the next desktop manifest replaces it, also when a new CLI version is cut. Deleting it withdraws it
  for its CLI version.
- **Signing:** by hand, with `python3 -I -S tools/cli_release_sign.py desktop.json --kind desktop --release-tag v<X.Y.Z> --pubkey release-pubkey.json` (same pinned production release keys).

## Signature

- **Signing input:** `b"a4sx-cli-release/v1\n"` followed by the exact manifest bytes. The prefix stops a release
  signature from being read as any other a4sx message.
- **Algorithm:** the manifest's `alg`, which must be implemented by the CLI and equal the pinned key's
  (`TRUSTED_RELEASE_KEYS[key_id]["alg"]`): never an algorithm chosen by the manifest alone. Today the only one is **RS256**:
  RSASSA-PKCS1-v1_5 with SHA-256 and RSA of at least 2048 bits. It is checked by `mesh_rs256_ok`, the existing,
  stdlib-only verifier in the MESH VERIFIER block (`pow`, then a constant-time compare against the full expected
  encoding; no parsing of the decoded block). Another algorithm, such as Ed25519, is one entry
  in `_RELEASE_VERIFIERS` plus a key with that `alg`.
- **`.sig` file:** the signature as base64url without padding, on one line. Surrounding whitespace is ignored.

## How a release is signed

1. The manifest is built from the release commit with
   `python3 -I tools/cli_release_manifest.py --key-id <primary> -o a4sx-cli-release.json`. That needs no key and is
   deterministic (`issued_at` from `--issued-at`, else `SOURCE_DATE_EPOCH`, else the HEAD commit time).
2. It is signed by hand with `python3 -I -S tools/cli_release_sign.py`. The signer checks the manifest's structure, signs
   its exact bytes, verifies the result with its own code, and never prints the key. More: `tools/cli_release_sign.README.md`.
3. The CLI's own `release_check` runs on the result (`cli_release_manifest.py --verify-sig`).
4. Both files go into `cli/`, next to `amdx.py` and `ipc_proxy.py`, and are then served. The tag `v<version>` names that
   commit, and `.github/workflows/cli-release-manifests.yml` checks it again.

## Keys, rotation and revocation

- **Two keys pinned at all times**: a **primary** and a **backup**, generated separately and not kept in the same place.
  Losing one is not fatal.
- **Rotation:** a release signed with a still-trusted key pins the new key next to the old ones. Once that release is
  out, releases can be signed with the new key, and a later release drops the old one. The server keeps a copy of the
  pinned keys (`TRUSTED_RELEASE_KEYS` in `cli/amdx.py`), which has to change together with them.
- **Revocation (a key is compromised):** cut a release that **pins the other key and drops the compromised one**,
  signed with the other key, then rotate a fresh backup in with the next release. Every CLI that updates to it stops
  trusting the compromised key. Honest limits:
  - CLIs that haven't updated yet still trust the compromised key, and an attacker holding it could serve them a
    signed release, newer than theirs, that pins the attacker's keys. Anti-downgrade does not help there; only
    updating promptly does. Announce the revocation through every channel the owner has.
- **Anti-downgrade** stays: a signed release lower than the running CLI is refused,
  so an old signed release, for example one still pinning a revoked key, can't be replayed onto a newer CLI.
- **`next_keys`** in the manifest is reserved for announcing keys ahead of a release that pins them; 0.59.114 reads
  it but doesn't act on it. A pinned key in the new CLI's `TRUSTED_RELEASE_KEYS` is what counts.

## Not done yet

- **Installers.** `install.ps1` checks the SHA-256 of the files, not the release signature (`install.sh` checks both). The
  install page doesn't print the key's fingerprint.
- **A signed "latest" statement**, so that a server can't hold an update back unnoticed (see "Replay and freeze").
