"""#3258, review S2: the claude-stream driver's restart back-off (`_CStreamDriver._schedule_restart`) was
`CSTREAM_BACKOFF_FIRST_S * (2 ** (self.attempt - 1))`, which raises OverflowError past about 1024 restarts in a row.
The doubling now stops at 2**32 while `attempt` keeps counting."""
from __future__ import annotations

import ast
import pathlib

import pytest

from tests.test_cli_claude_stream_driver import T0, FakeClock
from tests.test_local_mode_p2_launch import amdx

SRC = pathlib.Path(amdx.__file__).read_text(encoding="utf-8")


@pytest.mark.parametrize("attempt", [5000, 10 ** 6])
def test_a_restart_after_thousands_of_failures_keeps_the_ceiling_and_never_raises(attempt):
    drv = amdx._CStreamDriver(lambda s: [], {}, ".", clock=FakeClock(), rand=lambda: 1.0)
    drv.attempt = attempt - 1
    drv._schedule_restart()
    assert drv.attempt == attempt
    assert drv.next_spawn == pytest.approx(T0 + amdx.CSTREAM_BACKOFF_MAX_S)


def test_no_unbounded_doubling_is_left_in_the_cli():
    """Every `2 ** x` / `2.0 ** x` with a variable x in amdx.py caps x with min(...)."""
    loose = []
    for node in ast.walk(ast.parse(SRC)):
        if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow) and isinstance(node.left, ast.Constant)
                and node.left.value == 2 and not isinstance(node.right, ast.Constant)
                and not (isinstance(node.right, ast.Call) and getattr(node.right.func, "id", None) == "min")):
            loose.append((node.lineno, ast.unparse(node)))
    assert loose == []
