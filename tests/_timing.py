"""Which tests measure time: they carry the marker `timing` (put on by tests/conftest.py) and may fail on a busy computer.

    python -m pytest -m "not timing" tests/<file>

A test counts when its function, or a test helper that it calls (up to three levels deep), reads one of these clocks.
"""
from __future__ import annotations

import os
import types

HERE = os.path.dirname(os.path.abspath(__file__))
CLOCKS = frozenset({"perf_counter", "perf_counter_ns", "process_time", "process_time_ns", "thread_time"})


def measures_time(fn, depth: int = 3, _seen=None) -> bool:
    fn = getattr(fn, "__func__", fn)
    code = getattr(fn, "__code__", None)
    seen = set() if _seen is None else _seen
    if code is None or code in seen:
        return False
    seen.add(code)
    names, todo = set(), [code]
    while todo:
        c = todo.pop()
        names.update(c.co_names)
        todo += [k for k in c.co_consts if isinstance(k, types.CodeType)]
    if names & CLOCKS:
        return True
    of_file = getattr(fn, "__globals__", {})
    helpers = [of_file[n] for n in names if isinstance(of_file.get(n), types.FunctionType)]
    return depth > 0 and any(measures_time(h, depth - 1, seen) for h in helpers if h.__code__.co_filename.startswith(HERE))
