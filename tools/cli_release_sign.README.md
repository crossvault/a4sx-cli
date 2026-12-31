# `tools/cli_release_sign.py`: signs a release list

> Format and flow: `docs/cli-release-manifest.md`.

Releases are signed by hand with this program. The release key is never stored on GitHub.

**Boundary:** whoever holds the key can sign a malicious CLI. Signing protects against a compromised server, CDN or
edge path, not against a stolen key or a compromised computer that signs.

## Why it is standalone

This file is the only code that runs while the key is present, so it is built to be small and closed:

- **Stdlib only.** It imports nothing from this repo, and never reads, imports or executes `cli/amdx.py`. A test
  checks its imports and that it has no `exec`, `eval`, `__import__`, `importlib` or `subprocess`.
- **Own code.** It has its own RS256 (PKCS#1 v1.5, CRT, fault check) and its own manifest-structure check. Tests
  cross-verify it: its signatures equal `cryptography`'s, the CLI's `mesh_rs256_ok` accepts them, and its manifest
  rules agree with the CLI's.
- **Isolated.** Run it with `python3 -I -S`. `-I` ignores the environment's Python variables and doesn't put the
  script's directory on the import path; `-S` skips `site` (no `.pth` files, no `sitecustomize`).
- **Data in, signature out.** It gets the manifest and the pinned public key as data. It signs the manifest's exact bytes and verifies the signature with its own code before writing it.

## What it refuses

- **Outside an explicit release context.** It needs `A4SX_RELEASE_SIGN=1`, and `--release-tag` must be
  `v<version>` (plain `v*` tags; `cli-v*` tags never sign).
- **A manifest that isn't canonical, has the wrong shape, or has an `alg` other than RS256.**
- **A wrong `--pubkey`.** It refuses one whose `key_id` isn't the manifest's, or whose n/e don't match the key.
- **A key from anywhere else.** It takes the key only from `A4SX_RELEASE_KEY` (PEM), `--key-file` or `--azure-key`,
  never more than one.
  It refuses an encrypted PEM.
- **A key file it can't trust.** It opens the file first (no symlinks), then checks the open file with `fstat`: it
  must be a regular file owned by the running uid, with mode 0600 or stricter (`st_mode & 0o077 == 0`).
- **A signature that doesn't verify.** Nothing is written then.

**It never prints the key or anything derived from it.** Messages are fixed texts, key parsing errors are swallowed
into one refusal, and an unexpected error exits without a traceback. A test runs it and checks
stdout and stderr for any fragment of the PEM, d/p/q/CRT values or passphrase. The runs cover success, a truncated
PEM, an encrypted PEM, garbage, the wrong key, the wrong tag, no context and a world-readable file.

## Use

```
A4SX_RELEASE_SIGN=1 python3 -I -S tools/cli_release_sign.py unsigned/a4sx-cli-release.json --release-tag v<version> \
    --pubkey unsigned/release-pubkey.json --key-file <key file>
```

## A key in Azure Key Vault (`--azure-key`)

The key stays in the vault, which signs a checksum and never hands the key out. The output is the same `.sig` file, so
nothing that checks releases changes. Signing with a key file or `A4SX_RELEASE_KEY` works exactly as before.

```
A4SX_RELEASE_SIGN=1 A4SX_AZURE_TENANT=<id> A4SX_AZURE_CLIENT=<id> \
  python3 -I -S tools/cli_release_sign.py unsigned/a4sx-cli-release.json --release-tag "$RELEASE_TAG" \
    --pubkey tools/release-pubkey.json --azure-key https://<vault>.vault.azure.net/keys/<name>/<version>
```

- **What is sent:** only the SHA-256 of the signing input and the word `RS256`, never the manifest.
- **What is checked before anything is written:** the answer names exactly the key version asked for, and the signature
  verifies against `--pubkey` with this file's own code. A wrong key, another algorithm or one changed bit is refused.
- **The login, in a GitHub job with `id-token: write`:** the job's identity token is exchanged at Microsoft for a Key
  Vault login. Both stay in memory: they are never printed and never written to a file.
- **The login, by hand:** put a Key Vault access token in `A4SX_AZURE_TOKEN`. Setting both logins is refused.
- **Network:** HTTPS to GitHub's identity service, `login.microsoftonline.com` and the vault only. No redirects, no
  proxy from the environment, no retry, 20 seconds for each connect or read. Errors show a fixed text and at most the
  status number, never the service's own text.
