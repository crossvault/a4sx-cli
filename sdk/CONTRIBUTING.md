# Contributing to the Python SDK

Bug reports, and reports of Claude Code format changes we missed, are welcome as issues. How changes get into this
repository is in the [CONTRIBUTING.md at the top](https://github.com/crossvault/a4sx-cli/blob/main/CONTRIBUTING.md).

This folder is a package of its own (`a4sx` on PyPI). Its tests and checks run in this folder, not at the top of the
repository:

```sh
cd sdk
python -m pip install -e '.[dev]'
pytest -q
ruff check . && reuse --root . lint
```

## Rules

- One change at a time, with a test. CI runs the tests on Python 3.9-3.13.
- Tests never touch the network: SDK tests run against the local stub server in `tests/stub_server.py`,
  and a guard fails any test that opens a non-loopback connection. Use synthetic transcripts and
  token-shaped strings assembled at runtime, never real ones.
- There are no runtime dependencies (stdlib only). Please open an issue first if a change needs one.
- The client scrub (`src/a4sx/_cli_scrub.py`) and its parity vectors are generated: this package applies exactly the
  rules of the CLI. Don't edit them by hand. The rules are in `a4sx_shared/scrub_rules.py` at the top of the
  repository. After a change there, run, at the top:

  ```sh
  python tools/sync_shared.py          # the rules into cli/amdx.py
  python sdk/tools/vendor_scrub.py     # the CLI's scrub into this package, with new parity vectors
  python tools/stamp_integrations_shared.py   # the rules into the Antigravity integration
  ```

  When a rule is new, add an input that triggers it to `corpus()` in `sdk/tools/vendor_scrub.py`; the script says so.
  `tests/test_scrub.py` fails while the copy is out of date.
- The CLI (`a4sx/cli.py`) only parses, prints and maps errors; behaviour belongs in `a4sx/sdk.py`, so
  other tools get it too.
- New source files start with the SPDX header:

  ```python
  # SPDX-License-Identifier: Apache-2.0
  # Copyright 2026 crossVault GmbH
  ```

## Security issues

Don't open a public issue. See [SECURITY.md](SECURITY.md).
