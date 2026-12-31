# Contributing to the MCP server

Bug reports, and reports of MCP clients that behave differently, are welcome as issues. How changes get into this
repository is in the [CONTRIBUTING.md at the top](https://github.com/crossvault/a4sx-cli/blob/main/CONTRIBUTING.md).

This folder is a package of its own (`a4sx-mcp` on PyPI). Its tests and checks run in this folder, not at the top of
the repository, with the SDK from the folder next to it:

```sh
cd mcp
pip install -e ../sdk -e '.[dev]'
pytest -q
ruff check . && reuse --root . lint
```

## Rules

- One change at a time, with a test. CI runs the tests on Python 3.10-3.13.
- Tests never touch the network: tool tests run against the local stub server in
  `tests/stub_server.py`, protocol tests use the MCP SDK's in-process client (and one real stdio
  subprocess against the stub), and a guard fails any test that opens a non-loopback connection. Use
  synthetic transcripts and token-shaped strings assembled at runtime, never real ones.
- The tool names, input schemas, annotations and limits mirror the hosted a4sx `/mcp` server. Changing
  any of them is a compatibility change: open an issue first.
- Behaviour that is not MCP-specific (talking to the a4sx API, scrubbing, sign-in) belongs in the
  SDK (`sdk/`), not here. `pyproject.toml` names the SDK versions that fit. A release is tested against the SDK from
  PyPI, so publish the SDK first when this package needs something new from it.
- Never log tool arguments, results, transcript text or tokens.
- New source files start with the SPDX header:

  ```python
  # SPDX-License-Identifier: Apache-2.0
  # Copyright 2026 crossVault GmbH
  ```

## Security issues

Don't open a public issue. See [SECURITY.md](SECURITY.md).
