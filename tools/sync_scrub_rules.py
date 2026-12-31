#!/usr/bin/env python3
"""`tools/sync_shared.py` for the scrub-rules block only (#813; a4sx-cli split P1a's command, kept working).

    python tools/sync_scrub_rules.py          # rewrite the scrub block in cli/amdx.py
    python tools/sync_scrub_rules.py --check  # exit 1 if it is out of date, in bytes or in behaviour

The generator, its marker format and its checks live in `tools/sync_shared.py` (one generator for every
`a4sx_shared/` block). This module re-exports it with the scrub block bound, so P1a's callers and tests keep
their names (`SOURCE`, `BEGIN`, `END`, `body_of(text, where)`, `corpus()`, ...). Retired at P6 with the split.
P1a's `PROBES` alias is gone (#2845 review N4): the parity check runs `BLOCK.probes`, so rebinding an alias
would have changed nothing; the probes are `SCRUB_PROBES` in `tools/sync_shared.py`.
"""
from __future__ import annotations

import importlib.util
import sys
from functools import partial
from pathlib import Path

_spec = importlib.util.spec_from_file_location("_a4sx_sync_shared", Path(__file__).with_name("sync_shared.py"))
_gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_gen)
globals().update({k: v for k, v in vars(_gen).items() if not k.startswith("__")})

BLOCK = _gen.SCRUB
SOURCE, BEGIN, END = BLOCK.source, BLOCK.begin, BLOCK.end
corpus = _gen.scrub_corpus
block = partial(_gen.block, blk=BLOCK)
body_of = partial(_gen.body_of, blk=BLOCK)
marker = partial(_gen.marker, blk=BLOCK)
generated = partial(_gen.generated, blk=BLOCK)
byte_problems = partial(_gen.byte_problems, blk=BLOCK)
parity_problems = partial(_gen.parity_problems, blk=BLOCK)


def main(argv: list[str]) -> int:
    return _gen.main(argv, blocks=(BLOCK,), command="tools/sync_scrub_rules.py")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
