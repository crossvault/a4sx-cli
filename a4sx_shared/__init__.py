"""a4sx_shared: the code the a4sx CLI and the server share (docs/plans/a4sx-cli-split.md §1).

Stdlib only, no I/O at import. The CLI files are single-file artifacts, so they cannot import this package:
`tools/sync_shared.py` inlines each shared block into `cli/amdx.py` between BEGIN/END markers that record
SHARED_VERSION and the sha256 of the block, and `--check` fails on any drift. Edit the blocks HERE only.

The blocks (`tools/sync_shared.py` BLOCKS; every module here is one, and holds nothing the CLI does not inline):
- `a4sx_shared.scrub_rules`: the secret-scrub rules (P1a);
- `a4sx_shared.harness_presets`: the harness preset allow-lists (P1b).
Raise SHARED_VERSION when a shared block is added or changes in a way a consumer must notice; the markers then
change and the CLI copies are regenerated. SHARED_VERSION is ONE number for the whole package, not per block:
raising it rewrites the marker line of every block, also of the blocks whose body did not change. Which block
changed is told by each marker's sha256 (the content identity of that block), not by the version.
"""

SHARED_VERSION = "2"
