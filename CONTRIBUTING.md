# Contributing

Thank you for looking into a4sx.

**Issues are very welcome:** bugs, questions, ideas, a program that a4sx should support. Please say which version you use (`a4sx --version`) and which system. Never put tokens, keys or real conversations into an issue. `a4sx doctor` shows most problems.

**We can't take pull requests from outside at the moment.** If you have a fix, describe it in an issue; that helps us just as much. Should this change, it will say so here.

Security problems don't belong in an issue, see [SECURITY.md](SECURITY.md).

## How we work

- **Straight to `main`.** No long branches and no pull requests. Pull often, push small finished steps.
- **One commit, one change**, with its test. The first line says what is different now, for somebody who doesn't know the code.
- **The author stands behind it.** Whoever pulls next and finds something broken tells the author, or repairs it.
- **Every commit message ends with a level**, so that others know how carefully to look:

  ```
  The cell list no longer jumps when a cell goes offline

  Level: 2
  ```

  | Level | What it is |
  |---|---|
  | 1 | Text, comments, tests |
  | 2 | A normal change that is easy to take back |
  | 3 | Several parts change, or how something works for the user |
  | 4 | Messages, sign-in, updates or stored data could suffer |
  | 5 | Keys, encryption, signatures, permissions, or something that can't be taken back |

  Levels 4 and 5 are read by somebody else before the next release. If in doubt, take the higher one.

## Before you push

Run the tests of what you changed; the [README](README.md#build-and-test) says how. Then:

| You changed | Run |
|---|---|
| `cli/ipc_proxy.py` | `python tools/stamp_ipc_proxy_sha.py` |
| A text or the version in `cli/amdx.py` or `cli/ipc_proxy.py` | `python ipcproxy-go/gen/gen_texts.py`, then `python ipcproxy-go/gen/gen_cli_texts.py` |
| `a4sx_shared/` | `python tools/sync_shared.py`, then `python sdk/tools/vendor_scrub.py`, then `python tools/stamp_integrations_shared.py` |
| `integrations/shared/` | `python tools/stamp_integrations_shared.py` |
| `sdk/`, `mcp/`, `vscode/` | see `CONTRIBUTING.md` in that folder |
| `.github/workflows/` | `python -m pytest tests/test_workflows.py` |

Every push to `main` runs the check `ci`, and `packages` when `sdk/`, `mcp/` or `vscode/` changes. If it turns red after your push, repair it or take your commit back.

A few rules for the code:

- `cli/*.py` uses only the standard library and the package `cryptography`. The files have to work alone.
- Tests never reach another computer, a real browser or a real a4sx on yours. `tests/conftest.py` stops them.
- Made-up tokens in tests are put together at run time, or the secret scan reports them. Its exceptions are in `.gitleaks.toml`.
- Never commit a key, a token, a real conversation, or the names of customers.
