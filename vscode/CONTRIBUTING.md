# Contributing to the VS Code extension

Bug reports are welcome as issues. How changes get into this repository is in the
[CONTRIBUTING.md at the top](https://github.com/crossvault/a4sx-cli/blob/main/CONTRIBUTING.md).

TypeScript, Node.js 22. Before you hand in a change, run in this folder:

```sh
npm ci --ignore-scripts
npm run compile
npm test
```

Don't commit `node_modules/`, `out/` or `.vsix` files. `npm run test:integration` runs a few tests in a real VS Code,
which it downloads.

`deck/deck.py` is the deck of the [herdr plugin](https://github.com/crossvault/a4sx-herdr-plugin), byte for byte. Its
sha256 is pinned in `src/deck.ts`. Never edit it here: change it there, then copy the file and set the new sha256.

Files that belong to the repository but not to the extension go into `.vscodeignore`; `npm run ls` shows what the
`.vsix` contains.

## Publishing

The extension is published as `crossvaultGmbH.a4sx` to the Visual Studio Marketplace and to
[Open VSX](https://open-vsx.org) by `.github/workflows/vscode-publish.yml`, only from a `vscode-v*` tag or a manual
run, and only after the owner approves the `marketplace` environment. One approval releases both registries' jobs, and
both publish the same `.vsix`. Other pushes never package or publish it. No token is stored in this repository:

- **Marketplace:** the workflow signs in to Microsoft Entra with GitHub's OIDC token (workload identity federation).
- **Open VSX:** [trusted publishing](https://github.com/eclipse/openvsx/wiki/Trusted-Publishing). An owner of the
  namespace `crossvaultGmbH` registers this repository once under
  [Trusted Publishers](https://open-vsx.org/user-settings/trusted-publishers), for the extension `a4sx`: organization
  `crossvault`, repository `a4sx-cli`, workflow file `vscode-publish.yml`, environment `marketplace`. Open VSX deletes
  the registration when its author stops being an owner of the namespace; register it again then.

A manual run with `mode: verify` checks both sign-ins and publishes nothing. If only the Open VSX job of a release
fails, fix the cause and use *Re-run failed jobs* on that run: it publishes the same `.vsix`. Otherwise start the
workflow on that version's `vscode-v<version>` tag with `mode: publish`, `target: openvsx`; the Marketplace refuses a
version it already has.
