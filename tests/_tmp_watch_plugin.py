"""pytest plugin for tests/test_no_leaked_tmp_dirs.py's child run: logs every dir this process makes (os.mkdir, so
tempfile.mkdtemp and os.makedirs too) to $A4SX_TMP_WATCH_LOG, one absolute path a line. The guard then checks that
none of them is left, wherever it was made: a /tmp-hardcoded path never honours TMPDIR."""
from __future__ import annotations

import os

_LOG = os.environ.get("A4SX_TMP_WATCH_LOG", "")
_real_mkdir = os.mkdir


def _watched_mkdir(path, mode=0o777, *, dir_fd=None):
    _real_mkdir(path, mode, dir_fd=dir_fd)
    if _LOG and dir_fd is None:
        try:
            p = os.path.abspath(os.fspath(path))
            with open(_LOG, "a", encoding="utf-8") as f:
                f.write(p + "\n")
        except (OSError, TypeError, ValueError):
            pass


if _LOG:
    os.mkdir = _watched_mkdir
