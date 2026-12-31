"""guarded_env: the suite's network guard (tests/conftest.py) for a child that gets a hand-built env (review M2).

A child started with `env={"PATH": ..., "HOME": ...}` inherits none of the guard's variables, so it could reach a real
host (the CLI's default server is the production apex). Spawn it with `env=guarded_env({...})` instead: the closed
proxy, NO_PROXY, the Python child guard on PYTHONPATH and, unless the env names a base itself, A4SX_BASE. `base=False`
leaves A4SX_BASE out where the test is about which server a script picks (an installer run against a fake curl).
In a @pytest.mark.live_probe test it returns the env unchanged.
"""
from tests import conftest as _guard


def guarded_env(env: dict, base: bool = True) -> dict:
    cleaned = {k: v for k, v in env.items() if k != "CLAUDECODE" and not k.startswith("CLAUDE_CODE_")}
    claude_add = _guard.claude_isolation_env(cleaned)
    if _guard._NET_GUARD_LIFTED[0]:
        return {**cleaned, **claude_add}
    add = _guard.net_guard_env(cleaned)
    if not base:
        add.pop(_guard.NET_GUARD_BASE_VAR, None)
    return {**cleaned, **add, **claude_add}
