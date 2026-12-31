"""Guard tests for #2801: legacy Python Antigravity bridge retired in favor of native Go a4sx."""
from __future__ import annotations

import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
PLUGIN_DIR = ROOT / "integrations" / "antigravity" / "a4sx-mesh"
AGY_DIR = ROOT / "integrations" / "antigravity"

RETIRED_FILES = (
    PLUGIN_DIR / "scripts" / "bridge.py",
    PLUGIN_DIR / "scripts" / "bridge_transport.py",
    PLUGIN_DIR / "scripts" / "mcp_server.py",
    PLUGIN_DIR / "scripts" / "_vendored_env_creds.py",
    PLUGIN_DIR / "sidecars" / "a4sx-mesh-bridge" / "sidecar.json",
    ROOT / "tools" / "stamp_a4sx_mesh_env_creds.py",
)

FORBIDDEN_PRIVATE_AMDX_PATTERNS = (
    r"_import_a4sx",
    r"_mesh_cells_list",
    r"_win_mirror_publish",
    r"_mesh_open_key_fd",
    r"_pf_win_inheritable",
    r"_mesh_key_root",
    r"_win_authed_line",
    r"_grok_mesh_take_notice",
    r"getattr\s*\(\s*[^,]*a4sx[^,]*,\s*['\"]_",
)


def test_python_bridge_files_are_retired():
    """#2801: legacy Python bridge, transport, MCP server, sidecar, and env-creds stamp tool are removed."""
    for p in RETIRED_FILES:
        assert not p.exists(), f"retired Python bridge file still present: {p.relative_to(ROOT)}"


def test_no_private_amdx_reach_ins_in_integrations_antigravity():
    """#2801: zero private amdx reach-ins remain anywhere in integrations/antigravity/."""
    for py in sorted(AGY_DIR.rglob("*.py")):
        src = py.read_text(encoding="utf-8")
        for pat in FORBIDDEN_PRIVATE_AMDX_PATTERNS:
            assert not re.search(pat, src), f"forbidden private amdx reach-in {pat!r} in {py.relative_to(ROOT)}"


def test_plugin_bundle_uses_native_go_mcp_and_keeps_noop_guard():
    """Plugin manifest and mcp_config.json point to native Go a4sx; pre_tool_guard.py no-op stub stays."""
    manifest = json.loads((PLUGIN_DIR / "plugin.json").read_text(encoding="utf-8"))
    assert manifest["name"] == "a4sx-mesh"
    mcp = json.loads((PLUGIN_DIR / "mcp_config.json").read_text(encoding="utf-8"))
    srv = mcp["mcpServers"]["a4sx-mesh"]
    assert srv["command"] == "a4sx" and srv["args"] == ["agy-plugin", "mcp"]
    assert json.loads((PLUGIN_DIR / "hooks.json").read_text(encoding="utf-8")) == {}
    assert (PLUGIN_DIR / "scripts" / "pre_tool_guard.py").is_file()
