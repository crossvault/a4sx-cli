"""Guard: the CLI reads A4SX_<X>, then AGENT_MDX_<X>, and strips the retired legacy prefix from child envs."""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from tests._builders import load_python_module

REPO = Path(__file__).resolve().parents[1]
amdx = load_python_module(REPO / "cli" / "amdx.py", "amdx_retired_prefix", cache=False)
RETIRED = "POLARIS_"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for p in ("A4SX_", "AGENT_MDX_", RETIRED):
        for x in ("SESSION", "BASE", "API_KEY", "UPSTREAM_KEY"):
            monkeypatch.delenv(p + x, raising=False)


def test_env_prefixes_are_a4sx_then_agent_mdx():
    assert amdx.ENV_PREFIXES == ("A4SX_", "AGENT_MDX_")
    assert RETIRED not in amdx.ENV_PREFIXES and RETIRED not in amdx.HINT_ENV_PREFIXES


def test_the_retired_prefix_is_stripped_everywhere():
    assert amdx.ENV_RETIRED_PREFIXES == (RETIRED,)
    assert amdx.ENV_STRIP_LEGACY_PREFIXES == (RETIRED, "AMDX_")
    assert RETIRED in amdx.CSTREAM_ENV_DROP and "AMDX_" in amdx.CSTREAM_ENV_DROP
    assert RETIRED in amdx.GROK_ENV_NEVER and "AMDX_" in amdx.GROK_ENV_NEVER
    for k in ("API_KEY", "SESSION", "UPSTREAM_KEY", "CONFIG"):
        assert amdx._grok_env_never(RETIRED + k) and amdx._agy_env_never(RETIRED + k)
        assert RETIRED + k not in amdx._env_drop_legacy({RETIRED + k: "x"})
    ipc = load_python_module(REPO / "cli" / "ipc_proxy.py", "ipc_proxy_retired_prefix", cache=False)
    base = {p + "API_KEY": "x" for p in amdx.ENV_STRIP_LEGACY_PREFIXES} | {"PATH": "/bin"}
    assert set(ipc.grok_bridge_env("/h", base=base)) & set(base) == {"PATH"}


@pytest.mark.parametrize("x", ["SESSION", "BASE", "API_KEY", "UPSTREAM_KEY"])
def test_the_retired_prefix_is_not_read(monkeypatch, x):
    monkeypatch.setenv(RETIRED + x, "old")
    assert amdx._env_src(x) == (f"A4SX_{x}", "")
    monkeypatch.setenv(f"AGENT_MDX_{x}", "a")
    assert amdx._env_src(x) == (f"AGENT_MDX_{x}", "a")
    monkeypatch.setenv(f"A4SX_{x}", "n")
    assert amdx._env_src(x) == (f"A4SX_{x}", "n")


def test_the_retired_names_are_scrubbed_as_credentials_but_never_read(monkeypatch):
    assert {RETIRED + x for x in ("SESSION", "API_KEY", "UPSTREAM_KEY")} <= set(amdx._mesh_env_cred_vars())
    e = {RETIRED + "SESSION": "s", RETIRED + "API_KEY": "k", RETIRED + "UPSTREAM_KEY": "u", "PATH": "/bin"}
    amdx._mesh_harness_env_scrub(e)
    assert e == {"PATH": "/bin"}


def test_the_retired_prefix_constant_is_used_only_to_strip_or_refuse():
    uses = []
    for rel in ("cli/amdx.py", "cli/ipc_proxy.py"):
        tree = ast.parse((REPO / rel).read_text(encoding="utf-8"))
        parents = {}
        for node in ast.walk(tree):
            for ch in ast.iter_child_nodes(node):
                parents[ch] = node
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id == "ENV_RETIRED_PREFIXES" and isinstance(node.ctx, ast.Load):
                up = node
                while up in parents and not isinstance(up, (ast.FunctionDef, ast.Assign)):
                    up = parents[up]
                where = up.name if isinstance(up, ast.FunctionDef) else ast.unparse(up.targets[0])
                uses.append((rel, where))
    assert sorted(uses) == [("cli/amdx.py", "ENV_STRIP_LEGACY_PREFIXES"), ("cli/amdx.py", "_mesh_env_cred_vars")]
    src = (REPO / "cli" / "amdx.py").read_text(encoding="utf-8")
    assert not re.search(r"_(?:hint_)?env(?:_src)?\([^)]*(ENV_RETIRED_PREFIXES|ENV_STRIP_LEGACY_PREFIXES)", src)
    assert not re.search(r"(?:environ\.get|getenv)\([^)]*(ENV_RETIRED_PREFIXES|ENV_STRIP_LEGACY_PREFIXES)", src)
    assert not re.search(r"for \w+ in [^:\n]*ENV_STRIP_LEGACY_PREFIXES", src)
