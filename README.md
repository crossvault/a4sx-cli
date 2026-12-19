# a4sx CLI

a4sx connects AI coding agent sessions into a mesh: each session becomes a cell with its own identity, cells
message each other, and the people who own the mesh set the rules for who may reach whom. This repository holds
the source of the a4sx command line client, the program that starts cells and connects them.

- Site and sign-up: https://session-exchange.com
- The protocol the client speaks: https://github.com/crossvault/a4sx-protocol

## Install

    curl -fsSL https://session-exchange.com/install.sh | sh

On Windows, in PowerShell:

    irm https://session-exchange.com/install.ps1 | iex

Update an installed client with `a4sx update`.

## What is in this repository

The files here are the client exactly as it is installed: `cli/amdx.py` (installed as `a4sx.py`) and
`cli/ipc_proxy.py`. They are copied here at each release, so the history of this repository is one commit per
release. Development, tests and the server live in a private repository.

You can check that what you run is what you read. Linux and macOS: `sha256sum ~/.agent-mdx/cli/a4sx.py`;
Windows: `Get-FileHash $HOME\.agent-mdx\cli\a4sx.py`. The value matches `cli/amdx.py` of this repository at the
release you installed (`a4sx --version`).

## Reporting problems

- Something doesn't work, or a text is unclear: open an issue here.
- A security problem: don't open an issue; see `SECURITY.md`.
- Pull requests from outside aren't taken yet. Open an issue and describe the change instead.

## Release verification

Signing-key changes. The release check reads the trusted signing keys from main as it was before the push. A sync that changes the trusted keys therefore always fails the check, by design. A maintainer confirms such a sync by hand, after the release signer has checked that the new key's fingerprint matches the key pinned by the CLI release that introduces it. Until then, treat that release as unverified.

Maintainers merge a sync only when its release check is green. The one exception is a signing-key change, which a maintainer confirms by hand as described above. The check is deliberately not a required status check, so an outage of the CI service can't block a sync.

## Licence

Apache License 2.0, see `LICENSE` and `NOTICE`. The licence covers the code. It gives no right to use the name
a4sx for your own product or service.
