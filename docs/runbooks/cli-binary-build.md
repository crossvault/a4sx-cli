# Building the a4sx binary (the binary route, CLI 0.59.192)

On macOS and Linux, a4sx can install as a ready-to-run program that brings its own Python 3.12 and OpenSSL 3: a
PyInstaller **onedir** folder (`tools/build_binary.py`) holding `cli/amdx.py`, `cli/ipc_proxy.py` and
`cli/browser_host.py`, packed as `a4sx-<os>-<arch>.tar.gz`. The script install (python + `a4sx.py` + `ipc_proxy.py`)
stays as the fallback, and **Windows stays on the Python installer** until there is a native package: the Windows code paths are kept compiling and tested, but no Windows binary is built or served.

- `a4sx …` is the CLI. `a4sx __ipc-proxy …` is the ipc-proxy (a hidden subcommand: every proxy start, its zygote and
  its mirrors run the binary that way). `a4sx __py-c NAME …` runs the four hooks that were `python -I -c SRC`.
- **onedir** (the default, the form that ships): one process, no unpacking at start.
- **onefile** (`--mode onefile`) is a comparison build only. It unpacks itself into a temp folder at every start and
  runs as two processes, the unpacker and its child. A SIGKILL or SIGSTOP reaches only the unpacker, so its child runs
  on as an orphan and leaves its temp folder behind. On Linux, the conformance suite with the binary as the proxy gave:
  onedir 123 passed; onefile 7 failed (the crash and freeze scenarios, and C18 claude-attach, whose state file names
  the child's pid).

## The pins

Builds use pinned checksums. `tools/build_binary.py` takes everything the program is built with from one folder
(`--inputs`, by default `<out>/.inputs`), checks each file's sha256 first, and stops with one sentence if a file, a
version or a sum doesn't fit. **For a release, build in a fresh clone** of the release's commit, never in a checkout
somebody works in: the script can't fully check the folder it is started from. Then two steps, on every system:

```sh
python3 -I tools/build_binary.py --download --out dist   # with network: fetches the pinned files, keeps only what has its sum
python3 -I tools/build_binary.py --out dist              # without network: checks them again, then builds
```

| | from | pinned in |
|---|---|---|
| PyInstaller and what it needs, the same versions on every system | PyPI, wheels only | `tools/build_binary_requirements.txt` (pip's `--require-hashes` format) |
| Linux: Ubuntu 24.04 with its Python 3.12 and OpenSSL 3.0 | the image from Docker Hub by digest; the 21 packages on top of it from Launchpad, which keeps every version | `UBUNTU_IMAGE` in `tools/build_binary_pins.py`; `tools/build_binary_ubuntu.txt` |
| macOS, Windows: python-build-standalone 3.12.16+20261201 | its GitHub release | `RUNTIME_VERSION` and `RUNTIME_SHA` in `cli/amdx.py` (a4sx's own macOS runtime); Windows: `PYTHON_SHA` in `tools/build_binary_pins.py` |

Every build makes its own environment from the checked bytes, so an environment somebody made earlier is never used: it
unpacks the standalone Python (Linux: starts a container of the image, without network, and installs the checked .debs
with `dpkg -i`), makes a venv without pip and unpacks the wheels into it. Then it compares what is installed with the
lists: the Python packages exactly, and on Linux also dpkg's whole list (the .debs and the image's own packages). The
`python3` that runs the script can be any 3.9 or later; nothing of it goes into the program. It has to be started with
`-I`, so that no `PYTHONPATH` of the machine changes what the script itself loads.

**The source is the commit.** The build stops in a checkout with changes. Then it writes `cli/` and its own scripts as
the commit has them into `<out>/.source` and works only from there, so an ignored file or one that git was told to skip
can't get into the program. If PyInstaller takes a file from anywhere else on the machine (on Windows for example a DLL
that `PATH` leads to), the build stops and names it. On Linux the .debs are checked once more in the container.

**Systems.** Pinned are the ones somebody has built and tried: linux-x64, macos-arm64 and windows-x64. For another one,
add its pins, build it there and try it first.

**To check the files by hand before the build unpacks them**, `(cd dist/.inputs && shasum -a 256 *)` and compare with
the lists above, or with the sources: `SHA256SUMS` of the python-build-standalone release, `https://pypi.org/pypi/<name>/<version>/json`,
Ubuntu's signed package lists. Files fetched another way (a browser, another machine) are fine in the folder: the build
checks them all the same.

**The build record.** Beside each archive the build writes `<archive>.build.json`: the archive's sha256, the base (the
standalone archive, or the image's digest with every .deb), every Python package, each with version, file and sha256, on
Linux also the names and versions of the image's own packages, the versions of Python and OpenSSL, a4sx's version, the
commit (`"dirty"` is false in every pinned build), and on macOS the entitlements file if one was used. Keep the two
files together and keep the record with the release's files; it isn't served. `tools/cli_binaries_manifest.py` reads it
and takes an archive only with a record of exactly this archive and exactly its own checkout's pins, in the version of
the release manifest, built from a clean git checkout; all archives of a release come from the same commit, the a4sx
files in that commit are the release manifest's, and everything else in `cli/` and the build scripts are as in the
release's commit. So a release is built from a git checkout on every machine, never from an unpacked copy, and built
again when one of these files changed after the build.

**Test builds.** `--test-build` builds the checkout's files as they are with the Python that runs the script and
whatever is installed there (PyInstaller has to be). The archive is named `a4sx-<os>-<arch>-test…`, its NOTICE starts
with "TEST BUILD", its record says `"test_build": true`, and `tools/cli_binaries_manifest.py` refuses it, also under
another name.

**Outside the pins:** the machine and its kernel, podman or docker, the `python3` that runs the script and packs the
archive, macOS's `codesign` and `notarytool`, `signtool`, and the checkout itself (the release manifest pins the CLI's
files). The record is a plain file that guards against mix-ups; what vouches for an archive is the signature on the
binaries file. Nothing protects an archive on its way from the build machine to the signing: whoever builds sends its
sha256 to whoever signs in a message of its own, and the signer compares it with the file before signing.

**New versions.** Change the version and the sums together, in one reviewed commit: wheels from PyPI's JSON
(`urls[].digests.sha256` of the wheel for each system), Python from the release's `SHA256SUMS`. For Ubuntu, in a
throwaway container of the new image: `apt-get update` (it checks Ubuntu's signature), `apt-get install -s
--no-install-recommends python3.12 libpython3.12t64 binutils` names the packages, and `apt-cache show <name>=<version>`
has each one's file name and SHA256. `UBUNTU_IMAGE_PACKAGES` is the sum of the image's own list (without packages the
.debs replace), per processor:

```sh
podman run --rm <image@digest> dpkg-query -W -f '${Package}_${Version}_${Architecture}\n' | sed 's/_[0-9]*:/_/' \
  | LC_ALL=C sort | head -c -1 | sha256sum
```

## The packed build and the install

`dist/a4sx-<os>-<arch>.tar.gz` (`<os>` macos or linux, `<arch>` arm64 or x64) holds exactly three things at its top:

- `a4sx`, the program;
- `NOTICE`, what the folder bundles and the licence texts the build machine has for it (Python's PSF licence, the
  PyInstaller bootloader's GPL with its exception, a pointer to OpenSSL's Apache 2.0 licence, and the libraries Python
  links). GNU readline is left out of the build, so no GPL library is bundled;
- `_a4sx-<version>-<build id>/`, the bundled Python and its libraries (one name per build).

It is packed deterministically: sorted entries, every mtime SOURCE_DATE_EPOCH (else the commit time of HEAD), uid and
gid 0 with no names, modes 0755 or 0644, links kept, and a gzip header without a name or time. PyInstaller's own output
is not reproducible (the build id, the signatures), so a rebuild gives another sha256: the signed manifest pins **the**
built file.

install.sh installs it like this (`a4sx update` keeps the same layout):

- `<app>` is `${XDG_DATA_HOME:-~/.local/share}/a4sx/app`;
- `<app>/<version>-<build id>/` is one unpacked build;
- `<app>/current` is a relative link to the build in use, switched in one rename;
- `~/.local/bin/a4sx` (or the bin dir install.sh picks) is a link to `<app>/current/a4sx`, and `amdx` is a link to
  `a4sx`.

What a4sx bakes into the Claude Code plugin, the hooks and the MCP configs is `<app>/current/a4sx`, so they keep
working after an update.

`update` unpacks the new build beside the others, switches `current`, and removes every build except the new one and
the one it ran from. Release flow and the signed binaries file: `docs/cli-release-manifest.md`, "The binary route".

## Measured on Linux x64 (builder host, 2026-12-18; a shared host, so about ±30%)

| | size | `--help` first / warm | `__ipc-proxy mesh-capabilities` | `__py-c ipc-info-hook` |
|---|---|---|---|---|
| script (`python3 -I amdx.py`, `ipc_proxy.py`) | 6.2 MB source | 681 / 671 ms | 213 ms | (`python -I -c`) |
| onedir (unpacked) | 27 MB unpacked | 252 / 252 ms | 70 ms | 246 ms |
| onefile (comparison) | 13.5 MB | 328 / 312 ms | 129 ms | 303 ms |

Sizes and times of the final build: see the builder's report. "First" is the first run of a fresh copy (no cache drop:
that needs root on a shared host).

## macOS arm64: a build on a Mac

Everything goes into ONE test folder, `~/a4sx-test`, so it can go into the ledger and be removed with one command.
Nothing is installed system-wide, and no PATH, shell rc or keychain is changed.

- **Python and PyInstaller:** the script fetches and checks both ("The pins"). The Python is the same archive as a4sx's
  own runtime (python-build-standalone 3.12.16, OpenSSL 3.5), unpacked fresh for each build. The `python3` below only
  runs the script; the Command Line Tools' one is enough.
- **Source:** a git checkout of the named commit (a clone, or a bundle from the builder with its sha256 in the handover
  message). An unpacked copy without git can only make a test build.

```sh
set -eu
T=~/a4sx-test
git clone <the repository or the bundle> "$T/src"
cd "$T/src"
git checkout --detach <commit>
# with network: the pinned Python and wheels, each checked, into $T/dist/.inputs
python3 -I tools/build_binary.py --download --out "$T/dist"
# the build: onedir, ad-hoc signed (every Mach-O in the folder, then the exe), packed as a tar.gz with its NOTICE
python3 -I tools/build_binary.py --out "$T/dist"
# optional, for the comparison only
python3 -I tools/build_binary.py --mode onefile --inputs "$T/dist/.inputs" --out "$T/dist-onefile"
```

The script prints the artefact (`dist/a4sx-macos-arm64.tar.gz`), its size and sha256, its build record, and "unsigned (no credentials):
ad-hoc signature applied". Then install it into the test folder exactly as install.sh lays it out, and check it. A
throwaway home keeps the Mac's own a4sx config and state out of it; A4SX_BASE points at a closed port, so nothing
reaches a server.

```sh
T=~/a4sx-test; H="$T/home"; A="$H/.local/share/a4sx/app"
mkdir -p "$H/tmp" "$H/bin" "$A"
B=$(tar -tzf "$T/dist/a4sx-macos-arm64.tar.gz" | sed -n 's|^_a4sx-\([^/]*\)/$|\1|p' | head -1); echo "build $B"
mkdir "$A/$B" && tar -xzf "$T/dist/a4sx-macos-arm64.tar.gz" -C "$A/$B"
ln -s "$B" "$A/current" && ln -s "$A/current/a4sx" "$H/bin/a4sx"
run() { env -i PATH=/usr/bin:/bin HOME="$H" TMPDIR="$H/tmp" XDG_DATA_HOME="$H/.local/share" \
          XDG_STATE_HOME="$H/.local/state" XDG_CONFIG_HOME="$H/.config" A4SX_BASE=127.0.0.1:9 "$@"; }
run "$H/bin/a4sx" --version
run "$H/bin/a4sx" --help | head -3
run "$H/bin/a4sx" __ipc-proxy mesh-capabilities
codesign -dv --verbose=4 "$A/$B/a4sx" 2>&1 | head -12
codesign --verify --deep --strict --verbose=2 "$A/$B/a4sx"
# start time: the first run, then 5 more, for each
for i in 1 2 3 4 5 6; do /usr/bin/time -p env -i PATH=/usr/bin:/bin HOME="$H" "$H/bin/a4sx" --help >/dev/null; done 2>&1 | grep real
for i in 1 2 3 4 5 6; do /usr/bin/time -p env -i PATH=/usr/bin:/bin HOME="$H" "$H/bin/a4sx" __ipc-proxy mesh-capabilities >/dev/null; done 2>&1 | grep real
du -sh "$A/$B"; ls -l "$T/dist/a4sx-macos-arm64.tar.gz"
```

Gatekeeper: record both cases, with their outputs verbatim.

Until the owner's Developer ID signing and notarization are in, the macOS binary is installed only with install.sh or curl. Never tell people to download the tarball in a browser: a quarantined copy waits on a Gatekeeper prompt and never starts.

1. **A curl-downloaded copy (no quarantine).** Serve the dist folder on this Mac only:
   ```sh
   cd "$T/dist" && python3 -m http.server 8765 --bind 127.0.0.1 & echo "server pid $!"
   curl -fsS -o "$T/curl.tar.gz" http://127.0.0.1:8765/a4sx-macos-arm64.tar.gz
   mkdir -p "$T/curl" && tar -xzf "$T/curl.tar.gz" -C "$T/curl"
   xattr -l "$T/curl.tar.gz" "$T/curl/a4sx"; spctl -a -vv -t execute "$T/curl/a4sx"; run "$T/curl/a4sx" --version
   ```
2. **A browser-downloaded copy (quarantined).** With the server still running, open
   `http://127.0.0.1:8765/a4sx-macos-arm64.tar.gz` in Safari, then:
   ```sh
   mv ~/Downloads/a4sx-macos-arm64.tar.gz "$T/browser.tar.gz"
   mkdir -p "$T/browser" && tar -xzf "$T/browser.tar.gz" -C "$T/browser"
   xattr -l "$T/browser.tar.gz" "$T/browser/a4sx"; spctl -a -vv -t execute "$T/browser/a4sx"; "$T/browser/a4sx" --version
   ```
   Record what macOS shows: whether a dialog appears, its exact text, and whether System Settings → Privacy & Security
   offers "Open Anyway". Then stop the server (`kill <server pid>`).

Optional, for the Claude Desktop question: fetch the same URL with curl from a shell inside
Claude Desktop's Code tab, and record `xattr -l` on that file.

**Created on the Mac (for the ledger).** Everything is under `~/a4sx-test/`: `src/`, `dist/` (with `.inputs/`
and `.work/`), `dist-onefile/` (with `.work/`), `home/`, `curl.tar.gz`, `curl/`, `browser.tar.gz` and
`browser/`. The only file made outside it is the Safari download, which is moved into it above. Remove it all with `rm -rf ~/a4sx-test`.

## Linux

On any Linux machine with `python3` and podman or docker, from a clean checkout of the commit to build:

```sh
python3 -I tools/build_binary.py --download --out dist   # with network: the .debs, the wheels, and the image (pull by digest)
python3 -I tools/build_binary.py --out dist              # everything else happens in the container, without network
```

The second command checks the files, starts `ubuntu@sha256:…` with `--network=none`, the commit's files and the pinned
files read-only, installs the .debs and runs itself in there. `dist/a4sx-linux-<arch>.tar.gz` and its build record come
out; the container is removed. So the program has Ubuntu 24.04's Python 3.12 and OpenSSL 3.0, whatever the machine runs.
linux-arm64 would need an arm64 machine or runner; PyInstaller doesn't cross-compile.

## Signing (not for the test binaries)

`tools/build_binary.py` has one hook per OS. Each does nothing and says "unsigned (no credentials)" when the credentials
are absent, and no secret is ever printed. The owner sets the credentials up.

| OS | variables | what runs |
|---|---|---|
| macOS | `A4SX_MAC_SIGN_ID` (a "Developer ID Application: …" identity in the keychain), optional `A4SX_MAC_ENTITLEMENTS` (a plist), optional `A4SX_MAC_NOTARY_PROFILE` (a `xcrun notarytool store-credentials` profile; `A4SX_MAC_NOTARY_KEYCHAIN` when it lives in another keychain) | PyInstaller `--codesign-identity`; then `codesign --force --options runtime --timestamp -s ID` on every Mach-O in the folder and on the exe; then `xcrun notarytool submit --wait` of a zip of the folder (a bare folder can't be stapled). Without `A4SX_MAC_SIGN_ID`: `codesign --force -s -` (ad-hoc) on the same files |
| Windows | `A4SX_WIN_SIGNTOOL` with `A4SX_WIN_SIGN_CERT_SHA1`, or with `A4SX_WIN_TS_DLIB` + `A4SX_WIN_TS_METADATA` (Azure Trusted Signing) | `signtool sign /fd SHA256 /tr … /td SHA256` on the exe (kept for later; Windows builds nothing today) |
| Linux | none | the signed release manifest pins the sha256 |

The CI matrix is a draft only, `docs/ci/cli-binary-build.yml.draft`. It is not under `.github/workflows/`, so nothing
runs. Activating it and adding its secrets go through the owner. It expects these secrets (names only):
`A4SX_MAC_CERT_P12_BASE64`, `A4SX_MAC_CERT_PASSWORD`, `A4SX_MAC_SIGN_ID`, `A4SX_MAC_NOTARY_APPLE_ID`,
`A4SX_MAC_NOTARY_TEAM_ID`, `A4SX_MAC_NOTARY_PASSWORD`. The Windows ones (`AZURE_*`, `A4SX_WIN_TS_*`) are only for a
later Windows build.

## A release with binaries (later)

The release manifest (a4sx-cli-release.json) stays exactly as it is. The binaries' pins go into a separate signed
file, a4sx-cli-binaries.json, which binds to that release manifest by its sha256:

1. Build the targets; keep each archive's build record (`<archive>.build.json`) beside it. Whoever builds sends each
   archive's sha256 to whoever signs, by message.
2. Build the binaries file: `python3 -I tools/cli_binaries_manifest.py --release-manifest cli/a4sx-cli-release.json --key-id …
   --binary macos-arm64=dist/a4sx-macos-arm64.tar.gz --binary linux-x64=… -o a4sx-cli-binaries.json` (deterministic;
   `--check` and `--verify-sig` as for the release manifest). Run it in a fresh clone at the release's commit that also has the
   commit the archives were built from: it reads each build record and refuses a test build, an archive built from other
   pins, and a commit whose a4sx files aren't the release manifest's.
3. Whoever signs compares each archive with the sha256 from the message, then signs the binaries file:
   `python3 -I -S tools/cli_release_sign.py a4sx-cli-binaries.json --kind binaries …` (its own prefix, `a4sx-cli-binaries/v1`, so
   neither signature ever passes as the other).
4. Put the pair beside the release manifest in the served CLI dir, and the artefacts at `<bin dir>/<version>/<name>`.
   Then check through the public address with curl and sha256, plus one wrong name that must answer 404.

The server serves `/cli/<version>/binaries.json(.sig)` and `/cli/<version>/a4sx-<os>-<arch>.tar.gz` only when they
match the served release. install.sh checks both signatures itself with the `openssl` command (the stock LibreSSL on a
Mac works) and stops without it. `a4sx update` never installs an unverified binary. Details:
`docs/cli-release-manifest.md`, "The binary route".

**Not done yet on the binary route:**

- `cell deploy` (Windows only), which is refused from the binary;
- cell self-update §43, which is off when frozen (its copies are script files, so a spec change comes first);
- `uninstall` of a binary install.
